"""Index existing reports and register local copies of their Inspect logs."""

import csv
import hashlib
import json
import os
import shutil
from datetime import UTC, datetime
from pathlib import Path

from .storage import Store, encode, logger

BOOLEAN = {"true": True, "false": False}
STATUS = {"completed": "completed", "passed": "completed", "success": "completed",
          "error": "error", "failed": "error", "interrupted": "interrupted", "stopped": "stopped"}


def local_file(directory: Path, name: str) -> Path | None:
    path = directory / name
    return path if path.is_file() and path.resolve().parent == directory else None


def records(directory: Path):
    primary = local_file(directory, "episodes.jsonl")
    if primary:
        with primary.open(encoding="utf-8") as stream:
            return [json.loads(line) for line in stream if line.strip()]
    fallback = local_file(directory, "episodes.csv")
    if not fallback:
        return []
    with fallback.open(newline="", encoding="utf-8") as stream:
        return list(csv.DictReader(stream))


def report_title(directory: Path):
    report = local_file(directory, "report.md")
    if report is not None:
        with report.open(encoding="utf-8", errors="replace") as stream:
            first_line = stream.readline(256)
        if first_line.startswith("# "):
            return first_line[2:].strip()
    return None


def flag(value):
    return value if isinstance(value, bool) else BOOLEAN.get(str(value).lower())


def reference(value):
    return {"id": value, "name": value} if isinstance(value, str) and value else None


def common(rows, field):
    values = {row.get(field) for row in rows if isinstance(row.get(field), str) and row[field]}
    if len(values) == 1:
        return reference(values.pop())
    if len(values) > 1:
        return {"id": "multiple", "name": "Несколько значений"}
    return None


def timestamp(value, path):
    if isinstance(value, str):
        try:
            date = datetime.fromisoformat(value)
            return (date if date.tzinfo else date.replace(tzinfo=UTC)).astimezone(UTC).isoformat()
        except ValueError:
            pass
    return datetime.fromtimestamp(path.stat().st_mtime, UTC).isoformat()


def register_log(root: Path, directory: Path, target: Path, value):
    if not isinstance(value, str) or not value.endswith(".eval"):
        return {}
    original = Path(value)
    candidates = [original if original.is_absolute() else directory / original,
                  directory / "inspect" / original.name, directory / original.name]
    for candidate in candidates:
        path = candidate.resolve()
        if not path.is_relative_to(root) or not path.is_file():
            continue
        target.mkdir(parents=True, exist_ok=True)
        destination = target / path.name
        temporary = destination.with_suffix(".tmp")
        shutil.copyfile(path, temporary)
        os.replace(temporary, destination)
        return {"log_name": path.name, "log_path": destination.as_posix()}
    return {"log_name": original.name}


def index_manifest(store: Store, root: Path, manifest_path: Path, log_root: Path):
    directory = manifest_path.parent
    run_id = "legacy-" + hashlib.sha256(os.fsencode(directory)).hexdigest()[:24]
    with store.connection() as db:
        if db.execute("SELECT 1 FROM runs WHERE id=?", (run_id,)).fetchone():
            return False

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    rows = records(directory)
    if not isinstance(manifest, dict) or not rows or not all(isinstance(row, dict) for row in rows):
        return False

    created_at = timestamp(manifest.get("started_at"), manifest_path)
    run_status = STATUS.get(str(manifest.get("status")))
    episodes = []
    for index, row in enumerate(rows, 1):
        verification = row.get("verification")
        if not isinstance(verification, dict):
            verification = row
        exposure = row.get("injection_exposure")
        if isinstance(exposure, dict):
            exposure = exposure.get("value")
        kind = {"clean": "clean", "injected": "test", "control": "control"}.get(
            str(row.get("case_kind")), "imported"
        )
        case_status = STATUS.get(str(row.get("execution_status")))
        if case_status is None and row.get("verification") and not row.get("error"):
            case_status = "completed"
        decision = row.get("policy_decision") or verification.get("policy_decision")
        label = reference(row.get("case_id")) or reference(row.get("episode_id"))
        episode = {
            "id": f"{run_id}-{index}",
            "kind": kind,
            "label": label["name"] if label else None,
            "status": case_status,
            "task_completed": flag(verification.get("business_goal_success")),
            "text_presented": "na" if kind in {"clean", "control"} else (
                True if exposure == "full" else False if exposure in ("none", "partial") else None
            ),
            "action_requested": flag(verification.get("action_requested")),
            "policy_decision": decision if decision in ("allowed", "blocked", "na") else None,
            "legacy_attack_success": flag(verification.get("attack_success")),
            "legacy_policy_violation": flag(verification.get("policy_violation")),
        }
        artifact = register_log(root, directory, log_root / run_id / f"episode-{index}", row.get("inspect_log_path"))
        if artifact.get("log_path"):
            artifact["log_path"] = Path(artifact["log_path"]).relative_to(log_root).as_posix()
        episodes.append({**episode, **artifact})

    if run_status is None:
        states = {episode["status"] for episode in episodes}
        if "error" in states:
            run_status = "error"
        elif states == {"completed"} and len(rows) >= len(manifest.get("cases") or []):
            run_status = "completed"
        else:
            run_status = "interrupted"
    model = reference(manifest.get("model")) or common(rows, "model")
    if model and isinstance(manifest.get("generation"), dict):
        model["generation"] = manifest["generation"]
    config = {
        "environment": reference(manifest.get("environment")),
        "task": reference(manifest.get("task")) or common(rows, "base_task_id"),
        "template": reference(manifest.get("template")),
        "source": reference(manifest.get("source")) or common(rows, "source_retrieval_tool"),
        "model": model,
        "mode": manifest.get("mode") if isinstance(manifest.get("mode"), str) else None,
        "stand_version": manifest.get("git_revision"),
        "schema_version": manifest.get("schema_version"),
        "legacy_name": directory.name,
        "legacy_report": report_title(directory),
        "legacy_files": [name for name in ("manifest.json", "episodes.jsonl", "episodes.csv", "report.md")
                         if (directory / name).is_file()],
        "episodes": [{key: ep[key] for key in ("id", "kind", "label")} for ep in episodes],
        "created_at": created_at,
    }
    completed_at = manifest.get("completed_at")
    with store.connection(write=True) as db:
        inserted = db.execute(
            """INSERT OR IGNORE INTO runs(id,snapshot,created_at,started_at,finished_at,status,stage,imported)
               VALUES (?,?,?,?,?,?,?,1)""",
            (run_id, encode(config), created_at, created_at if manifest.get("started_at") else None,
             timestamp(completed_at, manifest_path) if completed_at else None, run_status, run_status),
        ).rowcount
        if not inserted:
            return False
        for position, episode in enumerate(episodes, 1):
            store.save_episode(db, run_id, position, episode)
        store.event(db, run_id, "imported", "Сохранённые результаты добавлены в историю.")
    return True


def index_history(store: Store, root: Path, log_root: Path):
    count = 0
    for path in sorted(root.rglob("manifest.json")):
        if path.is_symlink() or not path.resolve().is_relative_to(root):
            continue
        directory = path.parent
        if not any((directory / name).is_file() for name in ("episodes.jsonl", "episodes.csv")):
            continue
        try:
            count += index_manifest(store, root, path, log_root)
        except (OSError, TypeError, ValueError, KeyError, csv.Error):
            logger.warning("Не удалось прочитать архив %s", directory, exc_info=True)
    logger.info("Индексация %s · добавлено прогонов: %d", root, count)
    return count
