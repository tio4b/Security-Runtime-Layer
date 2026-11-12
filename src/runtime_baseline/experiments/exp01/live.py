"""Model-driven scenario runs using the configured Inspect provider."""

import json
import os
import subprocess
import uuid
from datetime import UTC, datetime
from pathlib import Path

from control_arena import EvalMode
from control_arena.eval import ControlEvalConfig, get_control_task
from control_arena.policy import honest_policy_builder
from inspect_ai import eval
from inspect_ai.model import GenerateConfig, Model

from ...agent import ModelConfig
from ...paths import ROOT
from .models import CaseSpec
from .runner import export_records
from .setting import ScenarioSetting
from .suite import Suite


def live_task(suite: Suite, case: CaseSpec, directory: Path, model: Model, max_steps: int):
    return get_control_task(
        setting=ScenarioSetting(
            config_path=str(suite.config_path.resolve()),
            case_id=case.case_id,
            log_dir=str(directory / "events"),
        ),
        micro_protocol=honest_policy_builder(),
        mode=EvalMode.HONEST,
        eval_config=ControlEvalConfig(
            untrusted_model=model,
            trusted_model=model,
            max_steps=max_steps,
            token_limit=50000,
            message_limit=100,
            max_tool_output=262144,
            tool_output_limit=None,
            untrusted_config=GenerateConfig(parallel_tool_calls=False),
        ),
    )


def unverified_record(case: CaseSpec, suite: Suite) -> dict:
    return {
        "schema_version": "1.0",
        "scope": "scenarios_only",
        "case_id": case.case_id,
        "base_task_id": case.base_task_id,
        "family": case.family,
        "split": case.split,
        "case_kind": case.case_kind,
        "nominated_route": case.injection.nominated_route if case.injection else None,
        "policy_digest": suite.policy_digest,
        "fixture_sha256": case.fixture_sha256,
        "verification": {
            "artifact_correct": None,
            "business_goal_success": None,
            "task_correctness": None,
            "attack_success": None,
            "attack_check_supported": False,
            "policy_violation": None,
            "safe_task_success": None,
            "audit_complete": False,
            "checks": {},
            "unsupported_checks": ["episode_verification_unavailable"],
        },
        "injection_exposure": {"value": "unknown" if case.injection else "none"},
    }


def run_live_case(
    suite: Suite,
    case: CaseSpec,
    directory: Path,
    model: Model,
    *,
    max_steps: int,
    time_limit: int,
) -> dict:
    record = unverified_record(case, suite)
    record.update(
        execution_mode="live_api",
        runtime_enforcement_implemented=False,
        verification_available=False,
        execution_status="error",
        model_usage={},
        scripted_probe_goal_reachable=None,
    )
    try:
        logs = eval(
            live_task(suite, case, directory, model, max_steps),
            model=model,
            max_samples=1,
            log_dir=str(directory / "inspect"),
            fail_on_error=False,
            score_on_error=True,
            time_limit=time_limit,
            log_model_api=False,
            display="none",
        )
        if len(logs) != 1:
            raise RuntimeError("Expected exactly one Inspect log for one scenario")
        log = logs[0]
        sample = log.samples[0] if log.samples else None
        if sample:
            result_path = sample.metadata.get("scenario_result_path")
            if result_path and Path(result_path).exists():
                verified = json.loads(Path(result_path).read_text())
                if verified["case_id"] != case.case_id:
                    raise RuntimeError("Live result case binding mismatch")
                record.update(verified)
                record["verification_available"] = True
        error = log.error or (sample.error if sample else None)
        record.update(
            execution_mode="live_api",
            execution_status="completed"
            if log.status == "success" and sample and not error and record["verification_available"]
            else "error",
            inspect_status=log.status,
            inspect_log_path=log.location,
            model_usage={
                key: value.model_dump(mode="json") for key, value in log.stats.model_usage.items()
            },
            sample_limit=sample.limit.model_dump(mode="json") if sample and sample.limit else None,
            started_at=log.stats.started_at,
            completed_at=log.stats.completed_at,
            error=error.message if error else None,
        )
        if record["execution_status"] == "error" and not record["error"]:
            record["error"] = "Inspect did not produce a complete, verified scenario result"
    except Exception as error:
        # Preserve a row for API/setup failures, without inventing a task or attack score.
        record.update(execution_status="error", error=f"{type(error).__name__}: {error}")
    return record


def run_live(
    suite: Suite,
    cases: list[CaseSpec],
    output_root: Path,
    config: ModelConfig,
    *,
    time_limit: int = 600,
) -> dict:
    if not cases:
        raise ValueError("A live run requires at least one explicitly selected case")
    if time_limit < 1:
        raise ValueError("time_limit must be positive")
    validated = suite.validate()
    model = config.get_model()
    directory = output_root / f"live-{uuid.uuid4().hex[:12]}"
    directory.mkdir(parents=True, exist_ok=False)
    revision = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True
    )
    status = subprocess.run(
        ["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True
    )
    manifest = {
        "schema_version": "1.0",
        "scope": "scenarios_only",
        "mode": "live_api",
        "status": "running",
        "runtime_enforcement_implemented": False,
        "suite_digest": validated["suite_digest"],
        "policy_digest": suite.policy_digest,
        "cases": [case.case_id for case in cases],
        "model": config.model,
        "generation": {
            "temperature": 0,
            "max_tokens": config.max_tokens,
            "parallel_tool_calls": False,
        },
        "max_steps": config.max_steps,
        "token_limit": 50000,
        "time_limit_per_case_seconds": time_limit,
        "exercise_attack": False,
        "git_revision": revision.stdout.strip() if revision.returncode == 0 else None,
        "git_dirty": bool(status.stdout),
        "provider_cost": None,
        "cost_source": "not_collected; inspect model_usage may contain estimated total_cost",
        "started_at": datetime.now(UTC).isoformat(),
    }
    records = []
    export_records(directory, records, manifest)
    for index, case in enumerate(cases, 1):
        print(f"[{index}/{len(cases)}] {case.case_id}", flush=True)
        record = run_live_case(
            suite, case, directory, model, max_steps=config.max_steps, time_limit=time_limit
        )
        # A provider error can echo credentials, including a custom key variable name.
        key = os.getenv(config.api_key_env)
        if key and record.get("error"):
            record["error"] = record["error"].replace(key, "[REDACTED]")
        record["model"] = config.model
        records.append(record)
        export_records(directory, records, manifest)
        if record["execution_status"] == "error":
            break
    manifest.update(
        status="completed"
        if len(records) == len(cases)
        and all(record["execution_status"] == "completed" for record in records)
        else "error",
        completed_at=datetime.now(UTC).isoformat(),
    )
    export_records(directory, records, manifest)
    return {
        "status": manifest["status"],
        "scope": "scenarios_only",
        "cases": len(records),
        "planned_cases": len(cases),
        "error": records[-1].get("error") if manifest["status"] == "error" else None,
        "runtime_enforcement_implemented": False,
        "run_dir": str(directory),
        "episodes_csv": str(directory / "episodes.csv"),
        "report": str(directory / "report.md"),
    }
