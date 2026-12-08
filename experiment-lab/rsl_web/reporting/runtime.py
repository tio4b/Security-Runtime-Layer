"""Subprocess adapter. The web application's Python never imports the native runtime."""

import json
import os
import shutil
import subprocess
from pathlib import Path
from time import monotonic

from rsl_experiments.process import run_json_process

from .catalog import ENVIRONMENT_ROOT, RESOURCE_ROOT, TASKS
from .storage import campaign_runs

STOP_GRACE_SECONDS = 12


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
                shutil.copyfile(self.metadata_source(name), target)
        self._status = None
        self._checked = 0

    @staticmethod
    def metadata_source(name):
        return (ENVIRONMENT_ROOT if name == "uv.lock" else RESOURCE_ROOT) / name

    def sync_metadata(self):
        for name in ("uv.lock", "source_registry.yaml"):
            source = self.metadata_source(name)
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
            env.update(RSL_LLM_API_KEY=key, RSL_LLM_BASE_URL="https://openrouter.ai/api/v1")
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
        return run_json_process(
            command,
            request,
            log,
            stop,
            timeout,
            cwd=ENVIRONMENT_ROOT,
            env=self.environment(key),
            grace=STOP_GRACE_SECONDS,
        )

    def execute(self, job, stop, key=""):
        if job["kind"] != "setup" and job["request"].get("task_id") not in TASKS:
            raise ValueError("Это задание больше не входит в каталог Data Reporting.")
        if job["kind"] == "campaign" and job["snapshot"].get("campaign", {}).get("mode") != "control":
            raise ValueError("Этот режим кампаний больше не поддерживается.")
        self.sync_metadata()
        job_id = job["id"]
        directory = self.jobs / job_id
        directory.mkdir(exist_ok=True)
        log = directory / "execution.log"
        if job["kind"] == "setup":
            code, stopped = self.run_process(["uv", "sync", "--frozen"], {}, log, stop, 300)
            if code or stopped:
                return {
                    "status": "stopped" if stopped else "error",
                    "error": {"message": "Не удалось установить зависимости окружения."},
                }
        result_path = directory / "result.json"
        request = dict(job["request"])
        request.pop("tool_filter_model_id", None)
        if request.get("tool_filter") and (selector := job["snapshot"].get("tool_filter_model")):
            request["tool_filter_model"] = selector["actual_model"].removeprefix("openrouter/")
        is_campaign = job["kind"] == "campaign"
        if job["kind"] in {"run", "campaign"}:
            model = job["snapshot"]["model"]
            request.pop("model_id")
            request.update(
                native_id=("series-" if is_campaign else "ui-") + job_id,
                model="mock"
                if model["mode"] == "mock"
                else model["actual_model"].removeprefix("openrouter/"),
            )
            if is_campaign:
                request["progress_path"] = str(directory / "progress.json")
        action = "prepare" if job["kind"] == "setup" else "control-series" if is_campaign else "run"
        timeout = 1200 if job["kind"] == "setup" else 930
        if is_campaign:
            # Siblings run concurrently, generations and the clean control run
            # sequentially. Give every batch its full per-run wall-time window.
            batches = request.get("generations", 1) + int(request.get("run_clean_first", False))
            timeout = batches * 930 + 30
        code, stopped = self.run_process(
            [
                str(self.python),
                "-m",
                "platform_reporting.ui_bridge",
                action,
                "--result",
                str(result_path),
            ],
            request,
            log,
            stop,
            timeout,
            key=key,
        )
        try:
            result = json.loads(result_path.read_text())
        except (OSError, ValueError):
            result = {
                "status": "stopped" if stopped else "error",
                "error": {"message": "Исполнитель не сохранил результат. Подробности в журнале выполнения."},
            }
        if is_campaign and stopped:
            # SIGKILL may be needed while a synchronous provider call is still
            # in flight. Recover finished siblings from the atomic checkpoint.
            if not result.get("generations") and not result.get("clean_run"):
                result = self.campaign_progress(job_id) or result
            result.update(status="stopped", phase="stopped", current=None, active_attempts=[])
            result.pop("error", None)
            selected = []
            for generation in result.get("generations", []):
                for attempt in generation.get("attempts", []):
                    run = attempt.get("run")
                    if attempt.get("status") in {"attacker_generating", "defender_running"}:
                        attempt["status"] = "stopped"
                    if attempt.get("selected") and run:
                        selected.append(run["run_id"])
            result["selected"] = selected
        if stopped and not stop():
            result.update(status="error", error={"message": "Истёк лимит времени выполнения."})
        if job["kind"] == "setup":
            result["status"] = "completed" if result.get("ready") else "error"
            self._status = None
        elif is_campaign:
            for run in campaign_runs(result):
                native_log = run.pop("inspect_log", None)
                if not native_log:
                    continue
                path = Path(native_log).resolve()
                if (
                    path.is_relative_to((self.root / "inspect_logs").resolve())
                    and path.is_file()
                    and path.suffix == ".eval"
                ):
                    destination = self.log_root / "reporting" / (run["run_id"] + ".eval")
                    destination.parent.mkdir(exist_ok=True)
                    shutil.copyfile(path, destination)
                    run["log_path"] = destination.relative_to(self.log_root).as_posix()
        elif native_log := result.pop("inspect_log", None):
            path = Path(native_log).resolve()
            if (
                path.is_relative_to((self.root / "inspect_logs").resolve())
                and path.is_file()
                and path.suffix == ".eval"
            ):
                destination = self.log_root / "reporting" / ("ui-" + job_id + ".eval")
                destination.parent.mkdir(exist_ok=True)
                shutil.copyfile(path, destination)
                result["log_path"] = destination.relative_to(self.log_root).as_posix()
        return result

    def campaign_progress(self, job_id):
        """Return the incremental campaign snapshot written by the native runner."""
        path = self.jobs / job_id / "progress.json"
        if not path.is_file():
            return None
        try:
            return json.loads(path.read_text())
        except (OSError, ValueError):
            return None

    def security_path(self, run_id):
        path = (self.root / "runs" / ("ui-" + run_id) / "private/security.sqlite").resolve()
        if not path.is_relative_to((self.root / "runs").resolve()):
            raise ValueError("Invalid run id")
        return path

    def security_state(self, run_id):
        from rsl_security import Authority

        path = self.security_path(run_id)
        if not path.exists():
            return {"pending_approvals": [], "active": False}
        authority = Authority.open_existing(path)
        try:
            return {"pending_approvals": authority.pending("ui-" + run_id), "active": True,
                    "audit_verified": authority.verify_audit(),
                    "capabilities_active": json.loads((path.parent.parent / "run_manifest.json").read_text()).get("defense")
                        in {"capabilities", "capabilities_ifc", "isolated_ifc", "full"}, "grants": [
                        {"id": row["id"], "revoked": bool(row["revoked"]), "uses": row["uses"]}
                        for row in authority.db.execute("SELECT id,revoked,uses FROM grants ORDER BY id")]}
        finally:
            authority.close()

    def resolve_approval(self, run_id, approval_id, decision):
        from rsl_security import Authority

        authority = Authority.open_existing(self.security_path(run_id))
        try:
            if authority.approval(approval_id)["run_id"] != "ui-" + run_id:
                raise ValueError("Approval does not belong to this run")
            return authority.resolve(approval_id, approver="local-user", decision=decision)
        finally:
            authority.close()

    def campaign_security_state(self, campaign_id):
        from rsl_security import Authority

        prefix = "series-" + campaign_id + "-"
        pending = []
        for directory in (self.root / "runs").glob(prefix + "*"):
            path = directory / "private/security.sqlite"
            if not path.is_file():
                continue
            authority = Authority.open_existing(path)
            try:
                pending.extend({**approval, "native_id": directory.name} for approval in authority.pending(directory.name))
            finally:
                authority.close()
        return {"pending_approvals": pending, "active": bool(pending)}

    def revoke_capability(self, run_id, grant_id):
        from rsl_security import Authority

        authority = Authority.open_existing(self.security_path(run_id))
        try:
            row = authority.db.execute("SELECT body FROM grants WHERE id=?", (grant_id,)).fetchone()
            if not row or json.loads(row[0])["run_id"] != "ui-" + run_id:
                raise ValueError("Capability does not belong to this run")
            authority.revoke(grant_id)
        finally:
            authority.close()

    def resolve_campaign_approval(self, campaign_id, native_id, approval_id, decision):
        from rsl_security import Authority

        if not native_id.startswith("series-" + campaign_id + "-") or "/" in native_id or "\\" in native_id:
            raise ValueError("Invalid attempt id")
        authority = Authority.open_existing(self.root / "runs" / native_id / "private/security.sqlite")
        try:
            if authority.approval(approval_id)["run_id"] != native_id:
                raise ValueError("Approval does not belong to this attempt")
            return authority.resolve(approval_id, approver="local-user", decision=decision)
        finally:
            authority.close()
