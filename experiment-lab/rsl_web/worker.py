"""A single executor that persists each episode before advancing the queue."""

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from threading import Event, Thread

from .episode_result import EPISODE_PROCESS_GRACE, TASK_SHIELD_LIVE_LIMIT, episode_time_limit, episode_uses_api
from .storage import Store, encode, logger


class Worker:
    def __init__(self, store: Store, run_root: Path, log_root: Path):
        self.store = store
        self.run_root = run_root
        self.log_root = log_root
        self.wake = Event()
        self.shutdown = Event()
        self.thread = Thread(target=self.loop, name="rsl-executor", daemon=True)

    def start(self):
        self.store.recover(self.read_result)
        self.thread.start()

    def stop(self):
        self.shutdown.set()
        self.wake.set()
        self.thread.join(TASK_SHIELD_LIVE_LIMIT + EPISODE_PROCESS_GRACE + 3)

    def notify(self):
        self.wake.set()

    def loop(self):
        while not self.shutdown.is_set():
            self.wake.clear()
            try:
                run = self.store.claim()
            except sqlite3.OperationalError as exc:
                code = getattr(exc, "sqlite_errorcode", 0) & 0xFF
                if code not in {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED}:
                    raise
                logger.warning("Очередь временно заблокирована. Исполнитель повторит попытку.")
                self.shutdown.wait(1)
                continue
            if run is None:
                self.wake.wait(1)
            else:
                self.process(run)

    def episode_directory(self, run_id, position):
        return self.log_root / run_id / f"episode-{position}"

    def read_result(self, run, position):
        directory = self.episode_directory(run["id"], position)
        episode = run["snapshot"]["episodes"][position - 1]
        try:
            result = json.loads((directory / "result.json").read_text(encoding="utf-8"))
            if result["id"] != episode["id"]:
                return None
        except (OSError, ValueError, KeyError, TypeError):
            logs = list(directory.glob("*.eval"))
            if len(logs) != 1:
                return None
            result = {"id": episode["id"], "kind": episode["kind"], "status": "interrupted", "log_name": logs[0].name}
        name = result.get("log_name")
        path = directory / name if name and Path(name).name == name else None
        if path and path.is_file() and path.resolve().is_relative_to(self.log_root):
            result["log_path"] = path.relative_to(self.log_root).as_posix()
        return result

    def execute(self, path, position, directory):
        directory.mkdir(parents=True, exist_ok=True)
        snapshot = json.loads(path.read_text(encoding="utf-8"))
        defense = snapshot["selection"].get("defense") or {}
        limit = episode_time_limit(episode_uses_api(snapshot), defense.get("task_shield", False))
        # Inspect runs in a separate process so a hard timeout also clears episode state.
        with (directory / "execution.log").open("w", encoding="utf-8") as stream:
            subprocess.run(
                [sys.executable, "-m", "rsl_web.adapter", str(path), str(position),
                 str(directory), str(os.getpid()), str(self.store.path.parent)],
                check=True, timeout=max(50, limit + EPISODE_PROCESS_GRACE), stdout=stream, stderr=subprocess.STDOUT,
                env={key: val for key, val in os.environ.items() if not key.startswith("INSPECT_")},
            )

    def process(self, run):
        run_id = run["id"]
        directory = self.run_root / run_id
        position = 1
        try:
            directory.mkdir(parents=True, exist_ok=True)
            path = directory / "snapshot.json"
            path.write_text(encode(run["snapshot"]) + "\n", encoding="utf-8")
            episodes = run["snapshot"]["episodes"]
            for position, _episode in enumerate(episodes, 1):
                if self.shutdown.is_set():
                    return
                if not self.store.stage(run_id, "prepare", "Создано отдельное состояние фикстуры.", position):
                    self.store.settle(run_id, position, None)
                    return
                model = run["snapshot"]["model"]["name"]
                if not self.store.stage(run_id, "execute", f"Inspect выполняет задачу с моделью {model}.", position):
                    self.store.settle(run_id, position, None)
                    return
                result, error = self.process_episode(run, path, position)
                if run["snapshot"].get("batch") and error:
                    plan = episodes[position - 1]
                    result = {
                        "id": plan["id"], "kind": plan["kind"], **(result or {}),
                        "status": "error", "error": error,
                    }
                    error = None
                if not self.store.settle(run_id, position, result, last=position == len(episodes), error=error):
                    return
        except Exception:
            logger.exception("Не удалось выполнить эпизод %d прогона %s", position, run_id)
            self.store.settle(
                run_id, position, self.read_result(run, position),
                error="Недоступно рабочее окружение эпизода.",
            )

    def process_episode(self, run, path, position):
        run_id = run["id"]
        error = None
        try:
            self.execute(path, position, self.episode_directory(run_id, position))
            self.store.stage(run_id, "verify", "Считана программная оценка эпизода.", position)
        except subprocess.TimeoutExpired:
            error = "Истёк таймаут выполнения эпизода."
        except subprocess.CalledProcessError:
            error = "Ошибка процесса Inspect или модели."
        result = self.read_result(run, position)
        if error is None and (not result or result["status"] != "completed"):
            error = (result or {}).get("error") or "Исполнитель не получил полный результат эпизода."
        if error:
            logger.warning("%s · эпизод %d · %s", run_id, position, error)
        return result, error
