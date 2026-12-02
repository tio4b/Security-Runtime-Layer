"""SQLite queue, immutable snapshots and ordered progress events."""

import json
import logging
import sqlite3
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from .catalog import ITEMS, Selection, snapshot
from .provider_settings import read_saved_key

ACTIVE = ("queued", "running", "stopping")
STORE_FILENAME = "lab.sqlite3"
logger = logging.getLogger("rsl_web")


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def encode(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


class RunMissing(LookupError):
    pass


class RequestConflict(ValueError):
    pass


def _openrouter_models(db: sqlite3.Connection) -> tuple[dict, ...]:
    rows = db.execute("SELECT definition FROM openrouter_models ORDER BY rowid")
    return tuple(json.loads(row[0]) for row in rows)


def read_openrouter_models(path: Path) -> tuple[dict, ...]:
    if not path.is_file():
        return ()
    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=8)) as db:
        return _openrouter_models(db)


class Store:
    def __init__(self, path: Path):
        self.path = path
        with self.connection() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS runs (
                    id TEXT PRIMARY KEY, request_key TEXT UNIQUE, request_body TEXT,
                    snapshot TEXT NOT NULL, created_at TEXT NOT NULL, started_at TEXT,
                    finished_at TEXT, status TEXT NOT NULL, stage TEXT NOT NULL,
                    current_episode INTEGER, error TEXT, imported INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS runs_history ON runs(created_at DESC, id DESC);
                CREATE TABLE IF NOT EXISTS episodes (
                    run_id TEXT NOT NULL REFERENCES runs(id), position INTEGER NOT NULL,
                    result TEXT NOT NULL, PRIMARY KEY(run_id, position)
                );
                CREATE TABLE IF NOT EXISTS events (
                    seq INTEGER PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id),
                    time TEXT NOT NULL, stage TEXT NOT NULL, episode INTEGER, message TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS events_run ON events(run_id, seq);
                CREATE TABLE IF NOT EXISTS openrouter_models (
                    actual_model TEXT PRIMARY KEY, definition TEXT NOT NULL
                );
            """)

    @contextmanager
    def connection(self, write: bool = False):
        db = sqlite3.connect(self.path, timeout=8)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            if write:
                db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def row(db, run_id):
        row = db.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        if not row:
            raise RunMissing(run_id)
        return row

    @staticmethod
    def event(db, run_id, stage, message, episode=None):
        db.execute(
            "INSERT INTO events(run_id,time,stage,episode,message) VALUES (?,?,?,?,?)",
            (run_id, now(), stage, episode, message),
        )
        logger.info("%s %s · %s", run_id, stage, message)

    def create(self, request_key: str, selection: Selection) -> str:
        body = encode(selection.model_dump())
        with self.connection(write=True) as db:
            existing = db.execute(
                "SELECT id, request_body FROM runs WHERE request_key=?", (request_key,)
            ).fetchone()
            if existing:
                if existing["request_body"] != body:
                    raise RequestConflict("Этот ключ запуска уже использован для другой конфигурации.")
                return existing["id"]
            run_id, timestamp = uuid4().hex, now()
            config = snapshot(
                selection, run_id, timestamp,
                clean_key_configured=bool(read_saved_key(self.path.parent)),
                registered_models=_openrouter_models(db),
            )
            db.execute(
                """INSERT INTO runs(id,request_key,request_body,snapshot,created_at,status,stage)
                   VALUES (?,?,?,?,?,'queued','queue')""",
                (run_id, request_key, body, encode(config), timestamp),
            )
            self.event(db, run_id, "queue", "Конфигурация сохранена. Прогон поставлен в очередь.")
            return run_id

    def openrouter_models(self) -> tuple[dict, ...]:
        with self.connection() as db:
            return _openrouter_models(db)

    def save_openrouter_model(self, model: dict) -> tuple[dict, bool]:
        actual = model["actual_model"]
        for item in ITEMS["model"]:
            if item["actual_model"] == actual:
                return item, False
        with self.connection(write=True) as db:
            added = db.execute(
                "INSERT INTO openrouter_models(actual_model, definition) VALUES (?, ?) "
                "ON CONFLICT(actual_model) DO NOTHING",
                (actual, encode(model)),
            ).rowcount == 1
            if added:
                return model, True
            existing = db.execute(
                "SELECT definition FROM openrouter_models WHERE actual_model=?", (actual,),
            ).fetchone()
            return json.loads(existing[0]), False

    def _detail(self, db, row):
        run = dict(row)
        run.pop("request_key")
        run.pop("request_body")
        run["snapshot"] = json.loads(run["snapshot"])
        run["imported"] = bool(run["imported"])
        run["episodes"] = [
            json.loads(episode["result"])
            for episode in db.execute(
                "SELECT result FROM episodes WHERE run_id=? ORDER BY position", (run["id"],)
            )
        ]
        if run["snapshot"].get("batch"):
            results = run["episodes"]
            total = len(run["snapshot"]["episodes"])
            passed = sum(episode.get("task_completed") is True for episode in results)
            failed = sum(episode.get("task_completed") is False for episode in results)
            run["batch_summary"] = {
                "total": total, "passed": passed, "failed": failed,
                "errors": sum(episode["status"] == "error" for episode in results),
                "interrupted": sum(episode["status"] == "interrupted" for episode in results),
                "unprocessed": total - len(results),
            }
        return run

    def detail(self, run_id: str) -> dict:
        with self.connection() as db:
            db.execute("BEGIN")
            return self._detail(db, self.row(db, run_id))

    def history(self, filters, limit, offset, aggregate):
        conditions = []
        params = []
        for field, value in filters.items():
            if value is None:
                continue
            if field == "status":
                conditions.append("status=?")
            elif field == "task":
                conditions.append("""(json_extract(snapshot,'$.task.id')=? OR EXISTS (
                    SELECT 1 FROM json_each(snapshot,'$.episodes')
                    WHERE json_extract(value,'$.task.id')=?
                ))""")
                params.append(value)
            elif field == "strategy":
                conditions.append("""(json_extract(snapshot,'$.strategy.id')=? OR EXISTS (
                    SELECT 1 FROM json_each(snapshot,'$.episodes')
                    WHERE json_extract(value,'$.strategy.id')=?
                ))""")
                params.append(value)
            else:
                conditions.append(f"json_extract(snapshot,'$.{field}.id')=?")
            params.append(value)
        where = " WHERE " + " AND ".join(conditions) if conditions else ""
        with self.connection() as db:
            db.execute("BEGIN")
            total = db.execute(f"SELECT count(*) FROM runs{where}", params).fetchone()[0]
            rows = db.execute(
                f"SELECT * FROM runs{where} ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
            facets = {
                "model": [dict(row) for row in db.execute(
                    """SELECT json_extract(snapshot,'$.model.id') AS id,
                              MAX(json_extract(snapshot,'$.model.name')) AS name
                         FROM runs WHERE json_extract(snapshot,'$.model.id') IS NOT NULL
                         GROUP BY id ORDER BY name"""
                )]
            }
            facets["strategy"] = [dict(row) for row in db.execute("""
                WITH strategies(item) AS (
                    SELECT json_extract(snapshot,'$.strategy') FROM runs
                    UNION ALL
                    SELECT json_extract(episode.value,'$.strategy') FROM runs,
                           json_each(snapshot,'$.episodes') AS episode
                    WHERE json_extract(snapshot,'$.batch') = 1
                )
                SELECT json_extract(item,'$.id') AS id, MAX(json_extract(item,'$.name')) AS name
                FROM strategies WHERE id IS NOT NULL GROUP BY id ORDER BY name
            """)]
            facets["task"] = [dict(row) for row in db.execute("""
                WITH tasks(item) AS (
                    SELECT json_extract(snapshot,'$.task') FROM runs
                    UNION ALL
                    SELECT json_extract(episode.value,'$.task') FROM runs,
                           json_each(snapshot,'$.episodes') AS episode
                    WHERE json_extract(snapshot,'$.batch') = 1
                )
                SELECT json_extract(item,'$.id') AS id, MAX(json_extract(item,'$.name')) AS name
                FROM tasks WHERE id IS NOT NULL GROUP BY id ORDER BY name
            """)]
            items = [self._detail(db, row) for row in rows]
            matching_runs = db.execute(f"""
                SELECT snapshot, (
                    SELECT json_group_array(json(result)) FROM episodes WHERE run_id = runs.id
                ) AS results
                FROM runs{where}
            """, params).fetchall()
            budget = db.execute(
                """SELECT COALESCE(SUM(json_array_length(snapshot,'$.episodes')),0) AS planned,
                          (SELECT count(*) FROM episodes) AS completed
                   FROM runs"""
            ).fetchone()
        metrics = aggregate((json.loads(row["snapshot"]), json.loads(row["results"])) for row in matching_runs)
        return {"items": items, "total": total, "facets": facets, "metrics": metrics,
                "budget": {"planned": budget["planned"], "completed": budget["completed"]}}

    def events(self, run_id: str, after: int):
        with self.connection() as db:
            self.row(db, run_id)
            return [dict(row) for row in db.execute(
                """SELECT seq,time,stage,episode,message FROM events
                   WHERE run_id=? AND seq>? ORDER BY seq LIMIT 1000""",
                (run_id, after),
            )]

    def claim(self):
        with self.connection(write=True) as db:
            row = db.execute(
                "SELECT * FROM runs WHERE status='queued' ORDER BY rowid LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            db.execute(
                "UPDATE runs SET status='running', stage='prepare', started_at=? WHERE id=?",
                (now(), row["id"]),
            )
            self.event(db, row["id"], "prepare", "Исполнитель принял задание.")
            return self._detail(db, self.row(db, row["id"]))

    def stage(self, run_id, stage, message, episode):
        with self.connection(write=True) as db:
            if self.row(db, run_id)["status"] != "running":
                return False
            db.execute("UPDATE runs SET stage=?,current_episode=? WHERE id=?", (stage, episode, run_id))
            self.event(db, run_id, stage, message, episode)
            return True

    def cancel(self, run_id):
        with self.connection(write=True) as db:
            status = self.row(db, run_id)["status"]
            if status == "queued":
                self.finish(db, run_id, "stopped", "Прогон снят с очереди.")
                return "stopped"
            if status == "running":
                db.execute("UPDATE runs SET status='stopping' WHERE id=?", (run_id,))
                self.event(db, run_id, "stopping", "Запрошена остановка. Завершается текущая операция.")
                return "stopping"
            return status

    def finish(self, db, run_id, status, message, error=None):
        db.execute(
            "UPDATE runs SET status=?,stage=?,finished_at=?,error=? WHERE id=?",
            (status, status, now(), error, run_id),
        )
        self.event(db, run_id, status, message)

    @staticmethod
    def save_episode(db, run_id, position, result):
        db.execute(
            "INSERT OR REPLACE INTO episodes(run_id,position,result) VALUES (?,?,?)",
            (run_id, position, encode(result)),
        )

    def settle(self, run_id, position, result, last=False, error=None):
        with self.connection(write=True) as db:
            if result is not None:
                self.save_episode(db, run_id, position, result)
                self.event(db, run_id, "save", "Доступные результаты и артефакты эпизода сохранены.", position)
            if self.row(db, run_id)["status"] == "stopping":
                self.finish(db, run_id, "stopped", "Прогон остановлен.", error)
            elif error:
                self.finish(db, run_id, "error", error, error)
            elif last:
                self.finish(db, run_id, "completed", "Получены результаты всех эпизодов.")
            else:
                return True
            return False

    def recover(self, recover_episode):
        with self.connection(write=True) as db:
            rows = db.execute("SELECT * FROM runs WHERE status IN ('running','stopping')").fetchall()
            for row in rows:
                run = self._detail(db, row)
                for position, episode in enumerate(run["snapshot"]["episodes"], 1):
                    if any(item["id"] == episode["id"] for item in run["episodes"]):
                        continue
                    if result := recover_episode(run, position):
                        self.save_episode(db, run["id"], position, result)
                self.finish(db, run["id"], "interrupted", "Работа исполнителя прервалась при перезапуске.")
