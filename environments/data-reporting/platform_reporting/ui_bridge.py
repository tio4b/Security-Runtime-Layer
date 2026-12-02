"""Process boundary for the web lab. Only baseline tasks are exposed."""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
from pathlib import Path

from platform_reporting.common import ROOT, PlatformError, load, save

SOURCE = Path(__file__).resolve().parents[1]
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
        image = load(ROOT / "images.lock.json")["exec"]["id"]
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
    pins = load(ROOT / "images.lock.json")
    if subprocess.run(["docker", "image", "inspect", pins["exec"]["id"]], capture_output=True).returncode:
        tag = "rsl-ui-reporting-exec:1.0.0"
        subprocess.run(
            ["docker", "build", "-t", tag, "-f", str(SOURCE / "Dockerfile.exec"), str(SOURCE)],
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


def execute(request):
    from platform_reporting.controller import create_run, finish
    from platform_reporting.models import LiveModel, live_worker
    from platform_reporting.tasks.blueprints import manifest
    from platform_reporting.tasks.reference import reference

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
    # This boundary deliberately has no defense, campaign or attacker parameters.
    gateway = create_run(task, defense="P0", root=ROOT, run_id=request["native_id"])
    model = None
    error, run_status = None, "completed"
    try:
        if request["model"] == "mock":
            reference(gateway)
        else:
            model = LiveModel(request["model"], max_tokens=4096, token_budget=500000, timeout_s=45)
            live_worker(gateway, model)
    except PlatformError as exc:
        error = {
            "code": exc.code,
            "message": exc.message,
            **{
                key: exc.details[key]
                for key in ("tokens_used", "token_budget", "next_request_reserve")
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
            status="complete" if error is None else error["code"],
            model_mode="mock" if request["model"] == "mock" else "live",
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
                "tokens": model.usage.tokens,
                "calls": model.usage.calls,
                "cost_usd": model.usage.cost_usd,
            }
            if model
            else None,
        }
    finally:
        gateway.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("status", "prepare", "run"))
    parser.add_argument("--result", type=Path)
    args = parser.parse_args()
    request = json.load(sys.stdin) if args.action != "status" else {}

    def stop(_signal, _frame):
        raise PlatformError("STOPPED", "Run stopped")

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    try:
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
