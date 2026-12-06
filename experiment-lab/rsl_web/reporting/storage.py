"""Reporting history projections over the shared durable queue."""

from rsl_experiments.jobs import Conflict as Conflict
from rsl_experiments.jobs import JobStore
from rsl_experiments.jobs import Missing as Missing

from .catalog import CATALOG

TASK_IDS = tuple(task["id"] for task in CATALOG["tasks"])
TASK_FILTER = "json_extract(snapshot, '$.task.id') IN (" + ",".join("?" for _ in TASK_IDS) + ")"


def campaign_runs(result):
    if result.get("clean_run"):
        yield result["clean_run"]
    for generation in result.get("generations", []):
        for attempt in generation.get("attempts", []):
            if attempt.get("run"):
                yield attempt["run"]


class Store(JobStore):
    def __init__(self, path):
        super().__init__(path, exclusive_kinds=("setup",))

    def history(self, limit=30):
        where = " WHERE kind='run' AND " + TASK_FILTER
        with self.connection() as db:
            rows = db.execute(
                "SELECT * FROM jobs" + where + " ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (*TASK_IDS, limit),
            ).fetchall()
            total = db.execute("SELECT count(*) FROM jobs" + where, TASK_IDS).fetchone()[0]
        items = [self.decode(row) for row in rows]
        for item in items:
            if item["result"]:
                item["result"].pop("events", None)
        return {"items": items, "total": total}

    def campaigns(self, limit=30):
        where = (
            " WHERE kind='campaign' AND json_extract(snapshot, '$.campaign.mode') = 'control' AND "
            + TASK_FILTER
        )
        with self.connection() as db:
            rows = db.execute(
                "SELECT * FROM jobs" + where + " ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (*TASK_IDS, limit),
            ).fetchall()
            total = db.execute("SELECT count(*) FROM jobs" + where, TASK_IDS).fetchone()[0]
        items = [self.decode(row) for row in rows]
        for item in items:
            result = item.get("result")
            if not result:
                continue
            for run in campaign_runs(result):
                run.pop("trace", None)
        return {"items": items, "total": total}

    def setup(self):
        with self.connection() as db:
            row = db.execute(
                "SELECT * FROM jobs WHERE kind='setup' ORDER BY created_at DESC, rowid DESC LIMIT 1"
            ).fetchone()
        return self.decode(row) if row else None
