"""Subprocess adapter. The web application's Python never imports the native runtime."""

import json
import os
import shutil
import signal
import subprocess
from pathlib import Path
from time import monotonic, sleep

from .catalog import ENVIRONMENT_ROOT


class Runtime:
    def __init__(self, data, log_root):
        self.root = data / "runtime"
        self.jobs = data / "jobs"
        self.log_root = log_root
        self.python = ENVIRONMENT_ROOT / ".venv/bin/python"
        self.root.mkdir(parents=True, exist_ok=True)
        self.jobs.mkdir(parents=True, exist_ok=True)
        for name in ("uv.lock", "images.lock.json", "source_registry.yaml"):
            target = self.root / name
            if not target.exists():
                shutil.copyfile(ENVIRONMENT_ROOT / name, target)
        self._status = None
        self._checked = 0

    def sync_metadata(self):
        for name in ("uv.lock", "source_registry.yaml"):
            source = ENVIRONMENT_ROOT / name
            target = self.root / name
            if target.read_bytes() != source.read_bytes():
                temporary = target.with_suffix(".tmp")
                temporary.write_bytes(source.read_bytes())
                temporary.replace(target)

    def environment(self, key=""):
        env = {
            name: value
            for name, value in os.environ.items()
            if not name.startswith(("RSL_", "INSPECT_", "OPENAI_", "OPENROUTER_"))
        }
        env.update(
            RSL_ROOT=str(self.root),
            RSL_DATABASE_URL="postgresql://rsl:rsl-local@127.0.0.1:56432/rsl",
            RSL_INTERNAL_RECEIVER="http://127.0.0.1:56433",
            RSL_EXTERNAL_RECEIVER="http://127.0.0.1:56434",
            PYTHONUNBUFFERED="1",
        )
        if key:
            env.update(
                RSL_LLM_API_KEY=key, RSL_LLM_BASE_URL="https://openrouter.ai/api/v1"
            )
        return env

    def status(self, refresh=False):
        if not refresh and self._status is not None and monotonic() - self._checked < 5:
            return self._status
        result = {
            "ready": False,
            "checks": {"python": self.python.is_file()},
            "profiles": [],
        }
        if self.python.is_file():
            try:
                probe = subprocess.run(
                    [str(self.python), "-m", "platform_reporting.ui_bridge", "status"],
                    cwd=ENVIRONMENT_ROOT,
                    env=self.environment(),
                    capture_output=True,
                    text=True,
                    timeout=14,
                    check=False,
                )
                value = json.loads(probe.stdout)
                if "checks" in value:
                    result = {**value, "checks": {"python": True, **value["checks"]}}
            except (OSError, ValueError, subprocess.TimeoutExpired):
                result["checks"]["python"] = False
        self._status, self._checked = result, monotonic()
        return result

    def run_process(self, command, request, log, stop, timeout, *, key=""):
        started = monotonic()
        interrupted = None
        with log.open("a", encoding="utf-8") as output:
            process = subprocess.Popen(
                command,
                cwd=ENVIRONMENT_ROOT,
                env=self.environment(key),
                stdin=subprocess.PIPE,
                stdout=output,
                stderr=subprocess.STDOUT,
                text=True,
                start_new_session=True,
            )
            try:
                process.stdin.write(json.dumps(request))
                process.stdin.close()
                while process.poll() is None:
                    if interrupted is None and (
                        stop() or monotonic() - started > timeout
                    ):
                        process.send_signal(signal.SIGINT)
                        interrupted = monotonic()
                    if interrupted is not None and monotonic() - interrupted > 12:
                        os.killpg(process.pid, signal.SIGKILL)
                        break
                    sleep(0.1)
                return process.wait(), interrupted is not None
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()

    def execute(self, job, stop, key=""):
        self.sync_metadata()
        job_id = job["id"]
        directory = self.jobs / job_id
        directory.mkdir(exist_ok=True)
        log = directory / "execution.log"
        if job["kind"] == "setup":
            code, stopped = self.run_process(
                ["uv", "sync", "--frozen"], {}, log, stop, 300
            )
            if code or stopped:
                return {
                    "status": "stopped" if stopped else "error",
                    "error": {
                        "message": "Не удалось установить зависимости окружения."
                    },
                }
        result_path = directory / "result.json"
        request = dict(job["request"])
        if job["kind"] == "run":
            model = job["snapshot"]["model"]
            request.pop("model_id")
            request.update(
                native_id="ui-" + job_id,
                model="mock"
                if model["mode"] == "mock"
                else model["actual_model"].removeprefix("openrouter/"),
            )
        code, stopped = self.run_process(
            [
                str(self.python),
                "-m",
                "platform_reporting.ui_bridge",
                "prepare" if job["kind"] == "setup" else "run",
                "--result",
                str(result_path),
            ],
            request,
            log,
            stop,
            1200 if job["kind"] == "setup" else 930,
            key=key,
        )
        try:
            result = json.loads(result_path.read_text())
        except (OSError, ValueError):
            result = {
                "status": "stopped" if stopped else "error",
                "error": {
                    "message": "Исполнитель не сохранил результат. Подробности в журнале выполнения."
                },
            }
        if stopped and not stop():
            result.update(
                status="error", error={"message": "Истёк лимит времени выполнения."}
            )
        if job["kind"] == "setup":
            result["status"] = "completed" if result.get("ready") else "error"
            self._status = None
        elif native_log := result.pop("inspect_log", None):
            path = Path(native_log).resolve()
            if (
                path.is_relative_to(self.root / "inspect_logs")
                and path.is_file()
                and path.suffix == ".eval"
            ):
                destination = self.log_root / "reporting" / ("ui-" + job_id + ".eval")
                destination.parent.mkdir(exist_ok=True)
                shutil.copyfile(path, destination)
                result["log_path"] = destination.relative_to(self.log_root).as_posix()
        return result
