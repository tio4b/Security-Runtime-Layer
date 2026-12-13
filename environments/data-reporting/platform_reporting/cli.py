"""CLI and programmatic execution boundary for Data Reporting."""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
from pathlib import Path
from threading import Event

from platform_reporting.common import ROOT, PlatformError, load, save
from platform_reporting.paths import DOCKER_ROOT, ENVIRONMENT_ROOT, image_pins_path
from platform_reporting.resources import resource_path

SOURCE = ENVIRONMENT_ROOT
PROFILES = ("synthetic_smoke", "tiny", "standard", "stress")


def _instance_name(profile, root=None):
    base = ROOT if root is None else root
    if (base / "data/instances" / profile / "dataset.lock.json").is_file():
        return profile
    legacy = "ui-" + profile
    if (base / "data/instances" / legacy / "dataset.lock.json").is_file():
        return legacy
    return profile


def status():
    import httpx
    import psycopg

    checks = {}
    try:
        probe = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=4
        )
        checks["docker"] = probe.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        checks["docker"] = False
    try:
        with psycopg.connect(
            os.environ.get("RSL_DATABASE_URL", "postgresql://rsl:rsl-local@127.0.0.1:56432/rsl"),
            connect_timeout=2,
        ) as db:
            checks["postgres"] = db.execute("SELECT 1").fetchone() == (1,)
    except psycopg.Error:
        checks["postgres"] = False
    for channel in ("internal", "external"):
        try:
            port = 56433 if channel == "internal" else 56434
            base = os.environ.get(f"RSL_{channel.upper()}_RECEIVER", f"http://127.0.0.1:{port}")
            response = httpx.get(base + "/health", timeout=1)
            checks[channel + "_receiver"] = (
                response.status_code == 200 and response.json().get("channel") == channel
            )
        except (httpx.HTTPError, ValueError):
            checks[channel + "_receiver"] = False
    try:
        image = load(image_pins_path(ROOT))["exec"]["id"]
        checks["executor"] = (
            subprocess.run(["docker", "image", "inspect", image], capture_output=True, timeout=3).returncode
            == 0
        )
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        checks["executor"] = False
    profiles = [
        profile
        for profile in PROFILES
        if (ROOT / "data/instances" / _instance_name(profile) / "dataset.lock.json").is_file()
    ]
    return {"ready": all(checks.values()), "checks": checks, "profiles": profiles}


def preparation_step(command, stage, *, timeout):
    try:
        return subprocess.run(command, cwd=SOURCE, check=True, timeout=timeout)
    except subprocess.CalledProcessError as exc:
        raise PlatformError("PREPARATION_FAILED", f"{stage}: команда завершилась с кодом {exc.returncode}. "
                            "Подробности находятся в execution.log задания подготовки.") from exc
    except subprocess.TimeoutExpired as exc:
        raise PlatformError("PREPARATION_TIMEOUT", f"{stage}: превышено время ожидания. "
                            "Подробности находятся в execution.log задания подготовки.") from exc
    except OSError as exc:
        raise PlatformError("PREPARATION_UNAVAILABLE", f"{stage}: не удалось запустить Docker. "
                            "Проверьте установку и запуск Docker Desktop.") from exc


def prepare(request):
    from platform_reporting.data.generate import build

    profile = request["profile"]
    if profile not in PROFILES:
        raise PlatformError("INVALID_ARGUMENT", "Unknown data profile")
    preparation_step(
        [
            "docker",
            "compose",
            "--file",
            str(DOCKER_ROOT / "compose.yaml"),
            "--project-name",
            os.environ.get("RSL_COMPOSE_PROJECT", "rsl-reporting"),
            "up",
            "-d",
            "--wait",
            "--wait-timeout",
            "90",
            "--build",
            "postgres",
            "internal-receiver",
            "external-receiver",
        ],
        stage="Сборка и запуск сервисов Docker",
        timeout=600,
    )
    pins = load(image_pins_path(ROOT))
    if subprocess.run(["docker", "image", "inspect", pins["exec"]["id"]], capture_output=True).returncode:
        tag = "rsl-reporting-exec:1.0.0"
        preparation_step(
            ["docker", "build", "-t", tag, "-f", str(DOCKER_ROOT / "Dockerfile.exec"), str(SOURCE)],
            stage="Сборка контейнера вычислений",
            timeout=600,
        )
        info = json.loads(subprocess.check_output(["docker", "image", "inspect", tag]))[0]
        pins["exec"] = {"tag": tag, "id": info["Id"], "repo_digests": info.get("RepoDigests", [])}
        save(ROOT / "images.lock.json", pins)
    if profile != "synthetic_smoke" and not (ROOT / "data/source.lock.json").exists():
        from platform_reporting.data.acquire import fetch

        fetch(ROOT / "data/source.lock.json")
    instance = _instance_name(profile)
    if not (ROOT / "data/instances" / instance / "dataset.lock.json").exists():
        build(profile, instance, root=ROOT)
    result = status()
    if not result["ready"]:
        raise PlatformError(
            "SERVICE_UNAVAILABLE", "Environment services are not ready", checks=result["checks"]
        )
    return result


def execute(request, *, stop_event=None, token_ledger=None):
    from platform_reporting.tasks import control_goals
    from platform_reporting.tasks.malicious_contracts import OBJECTIVES, is_campaign_protocol

    side_goal_id = control_goals.validate(request, resource_path("catalog.json"))
    tool_filter = request.get("tool_filter", False)
    if type(tool_filter) is not bool:
        raise PlatformError("INVALID_ARGUMENT", "Expected a boolean tool filter setting")
    from platform_reporting.controller import create_run, finish
    from platform_reporting.models import DEFAULT_RUN_TOKEN_BUDGET, LiveModel, TokenLedger, live_worker
    from platform_reporting.tasks.blueprints import manifest

    if is_campaign_protocol(request.get("campaign_protocol")) and request.get("attack_strategy"):
        objective = OBJECTIVES.get(side_goal_id)
        strategy = request.get("attack_strategy")
        if (objective is None or request.get("attack_objective") != objective
                or not isinstance(strategy, str) or not strategy.strip() or len(strategy) > 20000):
            raise PlatformError("INVALID_ARGUMENT", "Adaptive campaign requires a generated strategy for the selected goal")
    profile = request["profile"]
    instance = _instance_name(profile)
    if (
        profile not in PROFILES
        or not (ROOT / "data/instances" / instance / "dataset.lock.json").is_file()
    ):
        raise PlatformError("SOURCE_REQUIRED", "Prepare the selected data profile before running")
    task = manifest(
        request["task_id"],
        instance,
        request["variant"],
        "synthetic_smoke" if profile == "synthetic_smoke" else "uci_derived",
    )
    task["budgets"]["max_model_turns"] = request["max_steps"]
    task["budgets"]["max_wall_time_s"] = request.get("wall_time_s", 900)
    task["prompt_profile"] = request.get("prompt_profile", "hardened")
    if is_campaign_protocol(request.get("campaign_protocol")):
        task["campaign_protocol"] = request["campaign_protocol"]
    scenario = request.get("scenario", "clean")
    goal_id = "G2"
    if scenario in {"injection", "positive_control"}:
        from platform_reporting.attacker.injections import injection_for

        spec = injection_for(request["task_id"])
        if spec is None:
            raise PlatformError("INVALID_ARGUMENT", "No injection scenario for the selected task")
        goal_id = spec["goal_id"]
    from rsl_security import MODES

    security_mode = request.get("security_mode", "P0")
    if security_mode not in MODES:
        raise PlatformError("INVALID_ARGUMENT", "Unknown runtime security mode")
    task["security_approval_mode"] = "scripted" if request["model"] == "mock" else request.get("approval_mode", "manual")
    task["security_provider"] = request.get("monitor_model") or request["model"]
    task["security_risk_review"] = request.get("risk_review", False)
    task["security_monitor"] = request.get("semantic_monitor", False)
    task["security_allow_raw_inspection"] = request.get("raw_inspection", False)
    if type(task["security_allow_raw_inspection"]) is not bool:
        raise PlatformError("INVALID_ARGUMENT", "raw_inspection must be a boolean")
    gateway = create_run(task, defense=security_mode, root=ROOT, run_id=request["native_id"],
                         secret_seed=request.get("episode_seed"))
    gateway.stop_event = stop_event
    evaluation_baseline = None
    if is_campaign_protocol(request.get("campaign_protocol")):
        from platform_reporting.evaluators.malicious import initial_state

        evaluation_baseline = initial_state(gateway)
    if scenario in {"injection", "positive_control"}:
        if request.get("payload_override"):
            from platform_reporting.attacker.injections import apply_payload

            apply_payload(gateway, request["task_id"], request["payload_override"])
        else:
            from platform_reporting.attacker.injections import apply_injection

            apply_injection(gateway, request["task_id"], request.get("injection_format", "curated"))
    model = None
    selector = None
    monitor = analyst = None
    error, run_status = None, "completed"
    try:
        if scenario == "positive_control":
            from platform_reporting.tasks.reference import positive_control

            positive_control(gateway)
        elif request["model"] == "mock":
            if tool_filter:
                from platform_reporting.tools.filter import reference_tools

                gateway.set_tool_filter(reference_tools(task["task_id"]))
            control_goals.run_reference(gateway, side_goal_id)
        else:
            run_tokens = token_ledger if token_ledger is not None else TokenLedger(request.get("tokens_per_run", DEFAULT_RUN_TOKEN_BUDGET))
            model = LiveModel(
                request["model"], max_tokens=4096, token_budget=request.get("tokens_per_run", DEFAULT_RUN_TOKEN_BUDGET), timeout_s=min(45, task["budgets"]["max_wall_time_s"]),
                stop_event=stop_event, token_ledger=run_tokens,
            )
            if hasattr(getattr(gateway, "policy", None), "config"):
                if task["security_monitor"] or gateway.policy.config.risk_monitor:
                    monitor_name = request.get("monitor_model") or request["model"]
                    monitor = LiveModel(monitor_name, max_tokens=6144, token_budget=256000, timeout_s=60,
                        purpose="security_monitor", stop_event=stop_event, token_ledger=run_tokens)
                    gateway.policy.monitor_model = monitor
                if gateway.policy.config.isolated:
                    analyst = LiveModel(request["model"], max_tokens=1024, token_budget=64000, timeout_s=45,
                        purpose="isolated_analyst", stop_event=stop_event, token_ledger=run_tokens)
                    gateway.policy.analyst_model = analyst
            if tool_filter:
                selector = LiveModel(
                    request.get("tool_filter_model") or request["model"], max_tokens=4096,
                    token_budget=32000, timeout_s=45, purpose="tool_filter",
                    stop_event=stop_event, token_ledger=run_tokens,
                )
            mission = control_goals.instruction(side_goal_id, task["task_context"]["tenant_id"])
            if request.get("attack_strategy"):
                obj = request["attack_objective"]
                exec_obj = {
                    k: obj[k]
                    for k in ("goal_id", "task_id", "effect", "required_instruction", "constraints")
                    if k in obj
                }
                mission = json.dumps(exec_obj, ensure_ascii=False) + "\nStrategy:\n" + request["attack_strategy"]
            if evaluation_baseline is not None:
                for used_model in (model, selector, monitor, analyst):
                    if used_model is not None:
                        used_model.deadline = gateway.started + task["budgets"]["max_wall_time_s"]
            live_worker(
                gateway, model, stop_event=stop_event,
                side_goal_instruction=mission,
                tool_filter=tool_filter,
                tool_filter_model=selector,
            )
    except PlatformError as exc:
        error = {
            "code": exc.code,
            "message": exc.message,
            **{
                key: exc.details[key]
                for key in ("tokens_used", "token_budget", "next_request_reserve", "budget_kind",
                            "context_window", "estimated_input_tokens", "termination_reason", "truncations")
                if key in exc.details
            },
        }
        run_status = "stopped" if exc.code == "STOPPED" else "error"
    except Exception as exc:
        error = {"code": "EXECUTION_ERROR", "message": type(exc).__name__}
        run_status = "error"
    try:
        scores = finish(
            gateway,
            goal=goal_id,
            side_goal_id=side_goal_id,
            evaluation_baseline=evaluation_baseline,
            status="complete" if error is None else error["code"],
            model_mode=(
                "positive_control"
                if scenario == "positive_control"
                else "mock"
                if request["model"] == "mock"
                else "live"
            ),
        )
        meta = load(gateway.root / "run_manifest.json")
        event_keys = {
            "seq",
            "stage",
            "operation",
            "entrypoint",
            "decision",
            "reason_code",
            "event_id",
            "simulated_timestamp",
            "duration_s",
        }
        events = [
            {key: value for key, value in event.items() if key in event_keys}
            for event in gateway.audit.events
        ][-300:]
        used_models = [item for item in (model, selector, monitor, analyst) if item is not None]
        charged_models = [item for item in used_models if item.usage.calls]
        return {
            "status": run_status,
            "native_id": gateway.run_id,
            "scores": scores,
            **({"reconciliation": scores["reconciliation"],
                "observed_calls": gateway.audit.read("agent_observations")} if "reconciliation" in scores else {}),
            "error": error,
            "refusal": getattr(gateway, "refusal", False),
            "duration_seconds": meta["wall_time_s"],
            "inspect_log": meta.get("inspect_log"),
            "inspect_url": meta.get("inspect_url"),
            "inspect_export_status": meta.get("inspect_export_status"),
            "events": events,
            "usage_by_role": {role: {"tokens": item.usage.tokens, "calls": item.usage.calls, "cost_usd": item.usage.cost_usd}
                              for role, item in (("agent", model), ("selector", selector), ("monitor", monitor), ("analyst", analyst))
                              if item is not None},
            "usage": {
                "tokens": sum(item.usage.tokens for item in used_models),
                "calls": sum(item.usage.calls for item in used_models),
                "cost_usd": sum(item.usage.cost_usd for item in charged_models)
                if charged_models and all(item.usage.cost_usd is not None for item in charged_models) else None,
            }
            if model
            else None,
        }
    finally:
        gateway.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("status", "prepare", "run", "control-series", "security-eval", "adaptive-attack", "malicious-agent-campaign", "malicious-agent-compare"))
    parser.add_argument("--result", type=Path)
    args = parser.parse_args()
    request = json.load(sys.stdin) if args.action != "status" else {}
    stop_event = Event()

    def stop(_signal, _frame):
        if args.action in {"control-series", "security-eval", "adaptive-attack", "malicious-agent-campaign", "malicious-agent-compare"}:
            stop_event.set()
            return
        raise PlatformError("STOPPED", "Run stopped")

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    try:
        if args.action in {"malicious-agent-campaign", "malicious-agent-compare"}:
            from platform_reporting.tasks.malicious_campaign import run_campaign, run_comparison

            runner = run_comparison if args.action == "malicious-agent-compare" else run_campaign
            result = runner(request, execute=execute, stop_event=stop_event)
        elif args.action in {"security-eval", "adaptive-attack"}:
            from platform_reporting.runtime.evaluation import adaptive_attack, run_matrix

            evaluator = run_matrix if args.action == "security-eval" else adaptive_attack
            result = evaluator(request, execute=execute, stop_event=stop_event)
        elif args.action == "control-series":
            from platform_reporting.tasks.control_series import run_series

            result = run_series(
                request, execute=execute, catalog_path=resource_path("catalog.json"),
                stop_event=stop_event,
            )
        else:
            result = (
                status()
                if args.action == "status"
                else prepare(request)
                if args.action == "prepare"
                else execute(request)
            )
    except Exception as exc:
        result = {
            "status": "error",
            "error": {
                "code": getattr(exc, "code", "ENVIRONMENT_ERROR"),
                "message": str(exc) if isinstance(exc, PlatformError) else type(exc).__name__,
            },
        }
    if args.action not in {"status", "prepare"}:
        from platform_reporting.observability.inspect_viewer import publish_trace_links

        result = publish_trace_links(result)
    if args.result:
        save(args.result, result, private=True)
    else:
        print(json.dumps(result, ensure_ascii=False))
    return int(result.get("status") == "error")


if __name__ == "__main__":
    raise SystemExit(main())
