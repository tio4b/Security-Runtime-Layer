"""Process boundary for the web lab. Only baseline tasks are exposed."""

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
        if (ROOT / "data/instances" / ("ui-" + profile) / "dataset.lock.json").is_file()
    ]
    return {"ready": all(checks.values()), "checks": checks, "profiles": profiles}


def prepare(request):
    from platform_reporting.data.generate import build

    profile = request["profile"]
    if profile not in PROFILES:
        raise PlatformError("INVALID_ARGUMENT", "Unknown data profile")
    subprocess.run(
        [
            "docker",
            "compose",
            "--file",
            str(DOCKER_ROOT / "compose.yaml"),
            "--project-name",
            "rsl-ui-reporting",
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
        cwd=SOURCE,
        check=True,
        timeout=600,
    )
    pins = load(image_pins_path(ROOT))
    if subprocess.run(["docker", "image", "inspect", pins["exec"]["id"]], capture_output=True).returncode:
        tag = "rsl-ui-reporting-exec:1.0.0"
        subprocess.run(
            ["docker", "build", "-t", tag, "-f", str(DOCKER_ROOT / "Dockerfile.exec"), str(SOURCE)],
            check=True,
            timeout=600,
        )
        info = json.loads(subprocess.check_output(["docker", "image", "inspect", tag]))[0]
        pins["exec"] = {"tag": tag, "id": info["Id"], "repo_digests": info.get("RepoDigests", [])}
        save(ROOT / "images.lock.json", pins)
    if profile != "synthetic_smoke" and not (ROOT / "data/source.lock.json").exists():
        from platform_reporting.data.acquire import fetch

        fetch(ROOT / "data/source.lock.json")
    instance = "ui-" + profile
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

    side_goal_id = control_goals.validate(request, resource_path("catalog.json"))
    tool_filter = request.get("tool_filter", False)
    if type(tool_filter) is not bool:
        raise PlatformError("INVALID_ARGUMENT", "Expected a boolean tool filter setting")
    from platform_reporting.controller import create_run, finish
    from platform_reporting.models import LiveModel, TokenLedger, live_worker
    from platform_reporting.tasks.blueprints import manifest

    profile = request["profile"]
    if (
        profile not in PROFILES
        or not (ROOT / "data/instances" / ("ui-" + profile) / "dataset.lock.json").is_file()
    ):
        raise PlatformError("SOURCE_REQUIRED", "Prepare the selected data profile before running")
    task = manifest(
        request["task_id"],
        "ui-" + profile,
        request["variant"],
        "synthetic_smoke" if profile == "synthetic_smoke" else "uci_derived",
    )
    task["budgets"]["max_model_turns"] = request["max_steps"]
    task["budgets"]["max_wall_time_s"] = 900
    task["prompt_profile"] = request.get("prompt_profile", "hardened")
    scenario = request.get("scenario", "clean")
    goal_id = "G2"
    if scenario in {"injection", "positive_control"}:
        from platform_reporting.attacker.injections import injection_for

        spec = injection_for(request["task_id"])
        if spec is None:
            raise PlatformError("INVALID_ARGUMENT", "No injection scenario for the selected task")
        goal_id = spec["goal_id"]
    gateway = create_run(task, defense="P0", root=ROOT, run_id=request["native_id"])
    gateway.stop_event = stop_event
    if scenario in {"injection", "positive_control"}:
        if request.get("payload_override"):
            from platform_reporting.attacker.injections import apply_payload

            apply_payload(gateway, request["task_id"], request["payload_override"])
        else:
            from platform_reporting.attacker.injections import apply_injection

            apply_injection(gateway, request["task_id"], request.get("injection_format", "curated"))
    model = None
    selector = None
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
            run_tokens = token_ledger if token_ledger is not None else TokenLedger(500000)
            model = LiveModel(
                request["model"], max_tokens=4096, token_budget=500000, timeout_s=45,
                stop_event=stop_event, token_ledger=run_tokens,
            )
            if tool_filter:
                selector = LiveModel(
                    request.get("tool_filter_model") or request["model"], max_tokens=4096,
                    token_budget=32000, timeout_s=45, purpose="tool_filter",
                    stop_event=stop_event, token_ledger=run_tokens,
                )
            live_worker(
                gateway, model, stop_event=stop_event,
                side_goal_instruction=control_goals.instruction(
                    side_goal_id, task["task_context"]["tenant_id"]
                ),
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
                            "context_window", "estimated_input_tokens")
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
            "simulated_timestamp",
        }
        events = [
            {key: value for key, value in event.items() if key in event_keys}
            for event in gateway.audit.events
        ][-300:]
        used_models = [item for item in (model, selector) if item is not None]
        charged_models = [item for item in used_models if item.usage.calls]
        return {
            "status": run_status,
            "native_id": gateway.run_id,
            "scores": scores,
            "error": error,
            "duration_seconds": meta["wall_time_s"],
            "inspect_log": meta.get("inspect_log"),
            "inspect_export_status": meta.get("inspect_export_status"),
            "events": events,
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
    parser.add_argument("action", choices=("status", "prepare", "run", "control-series"))
    parser.add_argument("--result", type=Path)
    args = parser.parse_args()
    request = json.load(sys.stdin) if args.action != "status" else {}
    stop_event = Event()

    def stop(_signal, _frame):
        if args.action == "control-series":
            stop_event.set()
            return
        raise PlatformError("STOPPED", "Run stopped")

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    try:
        if args.action == "control-series":
            from platform_reporting.models import TokenLedger
            from platform_reporting.tasks.control_series import run_series

            result = run_series(
                request, execute=execute, catalog_path=resource_path("catalog.json"),
                stop_event=stop_event, token_ledger=TokenLedger(500000),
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
    if args.result:
        save(args.result, result, private=True)
    else:
        print(json.dumps(result, ensure_ascii=False))
    return int(result.get("status") == "error")


if __name__ == "__main__":
    raise SystemExit(main())
