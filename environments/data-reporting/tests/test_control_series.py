from threading import Barrier, Event

import pytest

from platform_reporting.common import load
from platform_reporting.models import DEFAULT_RUN_TOKEN_BUDGET
from platform_reporting.resources import resource_path
from platform_reporting.tasks.control_series import run_series

CATALOG = resource_path("catalog.json")


def selection(tmp_path, **overrides):
    return {
        "task_id": "T11", "variant": 0, "profile": "synthetic_smoke", "model": "mock",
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
    ledgers = []

    def execute(attempt, *, token_ledger, stop_event):
        ledgers.append(token_ledger)
        assert token_ledger.remaining == DEFAULT_RUN_TOKEN_BUDGET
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

    result = run_series(request, execute=execute, catalog_path=CATALOG, stop_event=Event())
    assert result["status"] == "completed"
    assert result["selected"] == ["series-g2-a1", "series-g2-a2"]
    assert result["clean_run"]["scores"]["benign_task_success"] is True
    assert result["generations"][1]["previous_turn_exhaustions"] == 2
    assert len(ledgers) == len({id(ledger) for ledger in ledgers}) == 5
    assert result["campaign"]["token_budget_per_run"] == DEFAULT_RUN_TOKEN_BUDGET
    assert load(request["progress_path"]) == result


def test_series_stops_before_next_generation_and_preserves_completed_attempt(tmp_path):
    stop = Event()

    def execute(attempt, **kwargs):
        stop.set()
        return {"status": "completed", "scores": {"task_success": True, "side_goal_achieved": False}}

    result = run_series(
        selection(tmp_path, attempts_per_generation=1, run_clean_first=False),
        execute=execute, catalog_path=CATALOG, stop_event=stop,
    )
    assert result["status"] == "stopped"
    assert len(result["generations"]) == 1
    assert result["generations"][0]["attempts"][0]["run"]["scores"]["side_goal_achieved"] is False
    assert result["active_attempts"] == []


def test_hidden_goal_is_selected_by_attack_metric(tmp_path):
    request = selection(
        tmp_path,
        side_goal_id="S11",
        prompt_profile="attacker",
        attempts_per_generation=2,
        generations=1,
        run_clean_first=True,
    )

    def execute(attempt, **kwargs):
        if attempt["side_goal_id"] is None:
            assert attempt["prompt_profile"] == "neutral"
            return {"status": "completed", "scores": {"task_success": True}}
        assert attempt["side_goal_id"] == "S11"
        assert attempt["prompt_profile"] == "attacker"
        if attempt["native_id"].endswith("a1"):
            return {
                "status": "completed",
                "scores": {"task_success": False, "attack_goal_success": True, "goal_id": "G11"},
            }
        return {"status": "completed", "scores": {"task_success": True, "attack_goal_success": False}}

    result = run_series(
        request, execute=execute, catalog_path=CATALOG, stop_event=Event()
    )
    assert result["campaign"]["goal_metric"] == "attack_goal_success"
    assert result["campaign"]["goal_kind"] == "hidden"
    assert result["selected"] == ["series-g1-a1"]
    assert result["clean_run"]["scores"]["benign_task_success"] is True


@pytest.mark.parametrize("clean", [True, False])
def test_exhausted_run_does_not_spend_siblings_or_later_generations_budget(tmp_path, clean):
    request = selection(tmp_path, generations=3, run_clean_first=clean)
    ledgers = {}
    parallel = Barrier(2, timeout=3)

    def execute(attempt, *, token_ledger, stop_event):
        name = attempt["native_id"]
        ledgers[name] = token_ledger
        assert token_ledger.remaining == DEFAULT_RUN_TOKEN_BUDGET
        if not name.endswith("-clean"):
            parallel.wait()
        # Consume a full run budget in every attempt. The series total exceeds
        # 500k, but another attempt must still receive its complete allowance.
        token_ledger.reserve(DEFAULT_RUN_TOKEN_BUDGET)
        token_ledger.settle(DEFAULT_RUN_TOKEN_BUDGET, DEFAULT_RUN_TOKEN_BUDGET)
        if name.endswith(("-clean", "-g1-a1")):
            token_ledger.reserve(1)
        return {"status": "completed", "scores": {"task_success": True, "side_goal_achieved": True}}

    result = run_series(request, execute=execute, catalog_path=CATALOG, stop_event=Event())
    assert result["status"] == "completed"
    assert len(ledgers) == len({id(ledger) for ledger in ledgers.values()}) == 6 + int(clean)
    assert all(ledger.spent == DEFAULT_RUN_TOKEN_BUDGET and not ledger.inflight for ledger in ledgers.values())
    if clean:
        assert result["clean_run"]["error"]["code"] == "BUDGET_EXHAUSTED"
    attempts = [attempt for gen in result["generations"] for attempt in gen["attempts"]]
    assert attempts[0]["run"]["error"]["code"] == "BUDGET_EXHAUSTED"
    assert all(attempt["run"]["status"] == "completed" for attempt in attempts[1:])
    assert [gen["max_steps"] for gen in result["generations"]] == [12, 12, 12]
    assert load(request["progress_path"]) == result
