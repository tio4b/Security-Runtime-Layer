"""Independent durable queue and snapshots for reporting tasks and environment setup."""

import json
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime
from uuid import uuid4

ACTIVE = ("queued", "running", "stopping")


def now():
    return datetime.now(UTC).isoformat(timespec="milliseconds")


class Missing(LookupError):
    pass


class Conflict(ValueError):
    pass


class Store:
    def __init__(self, path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS jobs (
                    id TEXT PRIMARY KEY, kind TEXT NOT NULL, request_key TEXT,
                    request TEXT NOT NULL, snapshot TEXT NOT NULL, status TEXT NOT NULL,
                    created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT,
                    error TEXT, result TEXT, UNIQUE(kind, request_key)
                );
                CREATE INDEX IF NOT EXISTS jobs_history ON jobs(kind, created_at DESC);
            """)

    @contextmanager
    def connection(self, write=False):
        db = sqlite3.connect(self.path, timeout=8)
        db.row_factory = sqlite3.Row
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
    def decode(row):
        result = dict(row)
        for field in ("request", "snapshot", "result"):
            result[field] = json.loads(result[field]) if result[field] else None
        result.pop("request_key", None)
        return result

    def create(self, kind, request, snapshot, key=None):
        body = json.dumps(request, sort_keys=True)
        with self.connection(True) as db:
            if key is not None:
                row = db.execute(
                    "SELECT id, request FROM jobs WHERE kind=? AND request_key=?",
                    (kind, key),
                ).fetchone()
                if row:
                    if row["request"] != body:
                        raise Conflict(
                            "Этот ключ уже использован для других параметров."
                        )
                    return row["id"]
            if kind == "setup":
                row = db.execute(
                    "SELECT id FROM jobs WHERE kind='setup' AND status IN ('queued','running','stopping')"
                ).fetchone()
                if row:
                    return row["id"]
            job_id = uuid4().hex
            db.execute(
                "INSERT INTO jobs(id,kind,request_key,request,snapshot,status,created_at) VALUES(?,?,?,?,?,'queued',?)",
                (
                    job_id,
                    kind,
                    key,
                    body,
                    json.dumps(snapshot, ensure_ascii=False),
                    now(),
                ),
            )
            return job_id

    def detail(self, job_id):
        with self.connection() as db:
            row = db.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        if row is None:
            raise Missing(job_id)
        return self.decode(row)

    def history(self, limit=30):
        with self.connection() as db:
            rows = db.execute(
                "SELECT * FROM jobs WHERE kind='run' ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
            total = db.execute("SELECT count(*) FROM jobs WHERE kind='run'").fetchone()[
                0
            ]
        items = [self.decode(row) for row in rows]
        for item in items:
            if item["result"]:
                item["result"].pop("events", None)
        return {"items": items, "total": total}

    def setup(self):
        with self.connection() as db:
            row = db.execute(
                "SELECT * FROM jobs WHERE kind='setup' ORDER BY created_at DESC, rowid DESC LIMIT 1"
            ).fetchone()
        return self.decode(row) if row else None

    def claim(self):
        with self.connection(True) as db:
            row = db.execute(
                "SELECT * FROM jobs WHERE status='queued' ORDER BY rowid LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            db.execute(
                "UPDATE jobs SET status='running',started_at=? WHERE id=?",
                (now(), row["id"]),
            )
        return self.detail(row["id"])

    def finish(self, job_id, result):
        with self.connection(True) as db:
            row = db.execute("SELECT status FROM jobs WHERE id=?", (job_id,)).fetchone()
            status = (
                "stopped"
                if row["status"] == "stopping"
                else result.get("status", "completed")
            )
            error = result.get("error")
            message = (
                error.get("message", error.get("code"))
                if isinstance(error, dict)
                else error
            )
            db.execute(
                "UPDATE jobs SET status=?,finished_at=?,result=?,error=? WHERE id=?",
                (
                    status,
                    now(),
                    json.dumps(result, ensure_ascii=False),
                    message,
                    job_id,
                ),
            )

    def cancelled(self, job_id):
        return self.detail(job_id)["status"] in {"stopping", "stopped"}

    def cancel(self, job_id):
        with self.connection(True) as db:
            row = db.execute(
                "SELECT status FROM jobs WHERE id=? AND kind='run'", (job_id,)
            ).fetchone()
            if row is None:
                raise Missing(job_id)
            if row["status"] == "queued":
                db.execute(
                    "UPDATE jobs SET status='stopped',finished_at=? WHERE id=?",
                    (now(), job_id),
                )
            elif row["status"] == "running":
                db.execute("UPDATE jobs SET status='stopping' WHERE id=?", (job_id,))
        return self.detail(job_id)["status"]

    def recover(self):
        with self.connection(True) as db:
            db.execute(
                "UPDATE jobs SET status='interrupted',finished_at=?,error=? WHERE status IN ('running','stopping')",
                (now(), "Выполнение прервано перезапуском приложения."),
            )
