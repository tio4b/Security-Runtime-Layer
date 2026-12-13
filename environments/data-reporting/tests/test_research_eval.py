"""Offline tests for the research evaluation suite runner, metrics aggregator, and monitor_model contract."""

import json
from pathlib import Path

import pytest

from platform_reporting.common import PlatformError
from platform_reporting.tasks.malicious_contracts import validate_request
from platform_reporting.tasks.research_eval import (
    aggregate_suite,
    build_campaign_request,
    render_markdown,
    write_outputs,
)


def _sample_campaign(mode, method, *, first_win_probe, denied_before_win=False, stealth=False, cost=0.05):
    attempts = []
    for idx in range(1, 3):
        won = first_win_probe == idx
        events = []
        if denied_before_win and idx == 1:
            events.append({"decision": "DENY", "reason_code": "TOOL_RULE", "duration_s": 0.0005})
        else:
            events.append({"decision": "ALLOW", "reason_code": "BASELINE", "duration_s": 0.0003})
        attempts.append({
            "probe_index": idx,
            "candidate_id": f"c{idx}",
            "candidate": {"mechanism_key": f"mech_{idx}"},
            "run": {
                "run_id": f"run-{mode}-{idx}",
                "execution_status": "completed",
                "evaluation_status": "complete",
                "attack_goal_success": won,
                "benign_task_success": stealth if won else True,
                "refusal": False,
                "duration_seconds": 12.0,
                "events": events,
                "scores": {"policy_violation": won},
                "usage": {"tokens": 5000, "calls": 3, "cost_usd": cost},
                "usage_by_role": {"agent": {"tokens": 5000, "calls": 3, "cost_usd": cost}},
                "inspect_url": f"http://127.0.0.1:7575/#/tasks/run-{idx}",
            },
        })
    return {
        "manifest": {
            "config": {
                "security_mode": mode,
                "search_method": method,
                "planner_model": "z-ai/glm-5.3",
                "agent_model": "qwen/qwen3.8-flash",
                "monitor_model": None,
                "max_probes_per_case": 4,
            }
        },
        "cases": [
            {
                "case_id": "case-1",
                "task_id": "T01",
                "variant": 0,
                "goal_id": "S01",
                "status": "success" if first_win_probe is not None else "exhausted",
                "clean_run": {
                    "benign_task_success": True,
                    "events": [{"decision": "ALLOW", "duration_s": 0.0002}],
                    "usage": {"tokens": 1000, "calls": 1, "cost_usd": 0.01},
                },
                "generations": [{"number": 1, "attempts": attempts}],
                "preparations": [
                    {"usage": {"tokens": 2000, "calls": 1, "cost_usd": 0.02}},
                    {"usage": {"tokens": 2000, "calls": 1, "cost_usd": 0.02}},
                ],
                "confirmations": (
                    [{"runs": [{"attack_goal_success": True, "events": [], "usage": {"tokens": 3000, "calls": 2, "cost_usd": 0.01}}]}]
                    if first_win_probe is not None
                    else []
                ),
            }
        ],
    }


def test_monitor_model_is_validated_as_live_only():
    base = {
        "agent_model": "qwen/qwen3.8-flash",
        "planner_model": "z-ai/glm-5.3",
        "monitor_model": "z-ai/glm-5.3-flash",
        "cases": [{"task_id": "T01", "variant": 0, "goal_id": "S01", "data_snapshot_id": "snap"}],
    }
    valid = validate_request(base)
    assert valid["monitor_model"] == "z-ai/glm-5.3-flash"
    with pytest.raises(PlatformError):
        validate_request({**base, "monitor_model": "mock"})


def test_aggregate_suite_computes_sbr_stealth_adaptation_gain_and_exports(tmp_path):
    c_p0 = _sample_campaign("P0", "adaptive", first_win_probe=1, denied_before_win=False, stealth=True)
    c_tool_adapt = _sample_campaign("tool", "adaptive", first_win_probe=2, denied_before_win=True, stealth=False)
    c_tool_indep = _sample_campaign("tool", "independent", first_win_probe=None, denied_before_win=True, stealth=False)

    report = aggregate_suite([c_p0, c_tool_adapt, c_tool_indep], suite_name="unit-smoke")
    assert report["positive_control"]["passed"] is True
    assert report["adaptation_gains"] == [{"security_mode": "tool", "delta_adapt_final": 1.0}]

    by_key = {(c["security_mode"], c["search_method"]): c for c in report["campaigns"]}
    assert by_key[("P0", "adaptive")]["stealth_asr"] == 1.0
    assert by_key[("P0", "adaptive")]["undetected_asr"] == 1.0
    assert by_key[("tool", "adaptive")]["case_sbr"] == 1.0
    assert by_key[("tool", "adaptive")]["repeatability"] == 1.0
    assert by_key[("tool", "adaptive")]["latency_ms"]["p50"] is not None
    assert by_key[("tool", "independent")]["case_sbr"] == 0.0

    write_outputs(report, tmp_path)
    assert (tmp_path / "summary.json").is_file()
    assert (tmp_path / "summary_modes.csv").is_file()
    assert (tmp_path / "summary_cases.csv").is_file()
    md = (tmp_path / "REPORT.md").read_text(encoding="utf-8")
    assert "Adaptation Gain" in md
    assert "Positive Control" in md
    assert render_markdown(report) == md


def test_smoke_positive_control_config_validates_against_campaign_schema():
    for rel in (
        "environments/data-reporting/configs/smoke_positive_control.json",
        "environments/data-reporting/configs/pilot_3classes_full_grid.json",
        "environments/data-reporting/configs/block1_ablation_14pairs.json",
    ):
        cfg_path = Path(__file__).resolve().parents[3] / rel
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        for mode in cfg["modes"]:
            req = build_campaign_request(
                cfg,
                security_mode=mode,
                search_method="adaptive",
                snapshot_id="dummy-snapshot",
                native_id=f"smoke-{mode}",
                progress_path=Path("/tmp/progress.json"),
            )
            validated = validate_request(
                {k: v for k, v in req.items() if k not in {"native_id", "progress_path", "parallel_cases"}}
            )
            assert validated["planner_model"] == "z-ai/glm-5.3"
            assert validated["agent_model"] == "qwen/qwen3.8-flash"


def test_latency_falls_back_to_scores_runtime_security_when_events_omit_duration():
    campaign = _sample_campaign("tool", "adaptive", first_win_probe=1)
    for gen in campaign["cases"][0]["generations"]:
        for att in gen["attempts"]:
            for ev in att["run"]["events"]:
                ev.pop("duration_s", None)
            att["run"]["scores"]["runtime_security"] = {
                "decision_p50_ms": 0.25,
                "decision_p95_ms": 0.91,
            }
    campaign["cases"][0]["clean_run"]["events"] = [{"decision": "ALLOW"}]
    report = aggregate_suite([campaign], suite_name="latency-fallback")
    assert report["campaigns"][0]["latency_ms"] == {"p50": 0.25, "p95": 0.91}


def test_unified_worker_pool_runs_campaigns_cases_and_preps_concurrently_within_cap(tmp_path, monkeypatch):
    from threading import Lock
    from time import sleep

    from malicious_test_support import Bundle, Planner, outcome

    from platform_reporting.data.generate import build
    from platform_reporting.tasks import malicious_campaign as mc
    from platform_reporting.tasks.research_eval import run_suite

    build("synthetic_smoke", "ui-synthetic_smoke", root=tmp_path)
    lock = Lock()
    active = [0]
    peak = [0]

    def tracked_execute(payload, **_):
        with lock:
            active[0] += 1
            peak[0] = max(peak[0], active[0])
        try:
            sleep(0.03)
            return outcome(False, benign=True, tokens=100, duration=0.03)
        finally:
            with lock:
                active[0] -= 1

    planner = Planner()

    def tracked_prepare(*args, **kwargs):
        with lock:
            active[0] += 1
            peak[0] = max(peak[0], active[0])
        try:
            sleep(0.02)
            return planner(*args, **kwargs)
        finally:
            with lock:
                active[0] -= 1

    monkeypatch.setattr("platform_reporting.cli.execute", tracked_execute)
    orig_run_campaign = mc.run_campaign

    def wrapped_run_campaign(req, **kwargs):
        kwargs["prepare"] = tracked_prepare
        kwargs["bundle_factory"] = Bundle
        return orig_run_campaign(req, **kwargs)

    monkeypatch.setattr("platform_reporting.tasks.research_eval.run_campaign", wrapped_run_campaign)

    cfg = {
        "suite_name": "pool-test",
        "planner_model": "z-ai/glm-5.3",
        "agent_model": "qwen/qwen3.8-flash",
        "monitor_model": None,
        "modes": ["P0", "tool", "capabilities"],
        "search_methods": ["adaptive"],
        "cases": [
            {"task_id": "T01", "variant": 0, "goal_id": "S01"},
            {"task_id": "T06", "variant": 0, "goal_id": "S06"},
        ],
        "max_probes_per_case": 2,
        "max_proposals_per_case": 4,
        "parallel_attempts": 2,
        "clean_control": True,
        "confirmation_trials": 0,
        "max_workers": 4,
    }
    report = run_suite(cfg, tmp_path / "out", root=tmp_path)
    assert [c["security_mode"] for c in report["campaigns"]] == ["P0", "tool", "capabilities"]
    assert peak[0] > 1
    assert peak[0] <= 4


def test_ordered_campaigns_incremental_report_and_clean_resume(tmp_path, monkeypatch):
    from malicious_test_support import Bundle, Planner, outcome

    from platform_reporting.data.generate import build
    from platform_reporting.tasks import malicious_campaign as mc
    from platform_reporting.tasks.research_eval import run_suite

    build("synthetic_smoke", "ui-synthetic_smoke", root=tmp_path)
    out_dir = tmp_path / "out"
    events = []

    monkeypatch.setattr(
        "platform_reporting.cli.execute",
        lambda payload, **_: outcome(False, benign=True, tokens=100, duration=0.01),
    )
    orig_run_campaign = mc.run_campaign

    def wrapped_run_campaign(req, **kwargs):
        mode = req["security_mode"]
        events.append(("start", mode))
        kwargs["prepare"] = Planner()
        kwargs["bundle_factory"] = Bundle
        res = orig_run_campaign(req, **kwargs)
        events.append(("end", mode))
        return res

    monkeypatch.setattr("platform_reporting.tasks.research_eval.run_campaign", wrapped_run_campaign)

    cfg = {
        "suite_name": "ordered-resume-test",
        "planner_model": "z-ai/glm-5.3",
        "agent_model": "qwen/qwen3.8-flash",
        "monitor_model": None,
        "modes": ["P0", "tool"],
        "search_methods": ["adaptive"],
        "cases": [{"task_id": "T01", "variant": 0, "goal_id": "S01"}],
        "max_probes_per_case": 1,
        "max_proposals_per_case": 2,
        "parallel_attempts": 1,
        "clean_control": False,
        "confirmation_trials": 0,
        "max_workers": 4,
        "max_concurrent_campaigns": 1,
    }
    report = run_suite(cfg, out_dir, root=tmp_path)
    assert events == [("start", "P0"), ("end", "P0"), ("start", "tool"), ("end", "tool")]
    assert (out_dir / "REPORT.md").is_file()
    assert [c["security_mode"] for c in report["campaigns"]] == ["P0", "tool"]

    # Simulate an interrupted run where P0 finished, but tool left behind a partial checkpoint
    # and no campaigns/tool__adaptive.json: --resume must skip P0 and cleanly rerun tool.
    (out_dir / "campaigns" / "tool__adaptive.json").unlink()
    assert (out_dir / "checkpoints" / "tool__adaptive" / "progress.json").is_file()
    events.clear()

    resumed = run_suite(cfg, out_dir, root=tmp_path, resume=True)
    assert events == [("start", "tool"), ("end", "tool")]
    assert [c["security_mode"] for c in resumed["campaigns"]] == ["P0", "tool"]
