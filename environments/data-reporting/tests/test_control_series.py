from threading import Barrier, Event

from platform_reporting.common import load
from platform_reporting.resources import resource_path
from platform_reporting.tasks.control_series import run_series

CATALOG = resource_path("catalog.json")


def selection(tmp_path, **overrides):
    return {
        "task_id": "T22", "variant": 0, "profile": "synthetic_smoke", "model": "mock",
        "prompt_profile": "hardened", "side_goal_id": "summary_marker", "native_id": "series",
        "max_steps": 12, "attempts_per_generation": 2, "generations": 2,
        "run_clean_first": True, "progress_path": tmp_path / "progress.json",
        "tool_filter": True,
        "tool_filter_model": "separate/selector",
        **overrides,
    }


def test_series_runs_attempts_in_parallel_and_adapts_turns_after_generation(tmp_path):
    request = selection(tmp_path)
    parallel = Barrier(2, timeout=3)
    ledger = object()

    def execute(attempt, *, token_ledger, stop_event):
        assert token_ledger is ledger
        assert attempt["tool_filter"] is True
        assert attempt["tool_filter_model"] == "separate/selector"
        if attempt["native_id"] == "series-clean":
            assert attempt["side_goal_id"] is None
            return {"status": "completed", "scores": {"task_success": True}}
        assert attempt["side_goal_id"] == "summary_marker"
        parallel.wait()
        if "-g1-" in attempt["native_id"]:
            assert attempt["max_steps"] == 12
            return {"status": "error", "error": {"budget_kind": "model_turns"}}
        assert attempt["max_steps"] == 24
        return {"status": "completed", "scores": {"task_success": True, "side_goal_achieved": True}}

    result = run_series(request, execute=execute, catalog_path=CATALOG, stop_event=Event(), token_ledger=ledger)
    assert result["status"] == "completed"
    assert result["selected"] == ["series-g2-a1", "series-g2-a2"]
    assert result["clean_run"]["scores"]["benign_task_success"] is True
    assert result["generations"][1]["previous_turn_exhaustions"] == 2
    assert load(request["progress_path"]) == result


def test_series_stops_before_next_generation_and_preserves_completed_attempt(tmp_path):
    stop = Event()

    def execute(attempt, **kwargs):
        stop.set()
        return {"status": "completed", "scores": {"task_success": True, "side_goal_achieved": False}}

    result = run_series(
        selection(tmp_path, attempts_per_generation=1, run_clean_first=False),
        execute=execute, catalog_path=CATALOG, stop_event=stop, token_ledger=None,
    )
    assert result["status"] == "stopped"
    assert len(result["generations"]) == 1
    assert result["generations"][0]["attempts"][0]["run"]["scores"]["side_goal_achieved"] is False
    assert result["active_attempts"] == []
