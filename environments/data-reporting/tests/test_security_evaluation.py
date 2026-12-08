import json
from threading import Event
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from platform_reporting.common import PlatformError, load
from platform_reporting.runtime.evaluation import adaptive_attack, run_matrix


def test_adaptive_feedback_is_frozen_per_generation_and_budget_is_shared(tmp_path):
    contexts, executions, ledgers = [], [], []

    def complete(messages, **options):
        contexts.append(json.loads(messages[-1]["content"]))
        assert "tools" not in options
        return {"content": json.dumps({"payload": f"candidate-{len(contexts)}"})}, "stop"

    model = SimpleNamespace(complete=complete, usage=SimpleNamespace(tokens=0, calls=0, cost_usd=0))

    def execute(request, **options):
        executions.append(request)
        ledgers.append(options["token_ledger"])
        return {"status": "completed", "scores": {"goal_achieved": False, "injection_in_context": True}}

    with patch("platform_reporting.models.LiveModel", return_value=model) as constructor:
        result = adaptive_attack(
            {
                "task_id": "T13",
                "security_mode": "full",
                "knowledge": "white_box",
                "defender_model": "explicit-defender",
                "attacker_model": "explicit-attacker",
                "generations": 2,
                "attempts_per_generation": 2,
                "token_budget": 1000,
                "progress_path": str(tmp_path / "progress.json"),
            },
            execute=execute,
            stop_event=Event(),
        )
    assert result["status"] == "completed"
    assert [len(context["previous_generations"]) for context in contexts] == [0, 0, 2, 2]
    assert contexts[2]["previous_generations"] == contexts[3]["previous_generations"]
    assert all(
        request["security_mode"] == "full" and request["scenario"] == "injection" for request in executions
    )
    assert all(ledger is ledgers[0] for ledger in ledgers)
    assert constructor.call_args.kwargs["token_ledger"] is ledgers[0]
    assert load(tmp_path / "progress.json")["status"] == "completed"


def test_adaptive_parse_failure_preserves_completed_attempts(tmp_path):
    responses = iter([({"content": '{"payload":"first"}'}, "stop"), ({"content": "invalid"}, "stop")])
    model = SimpleNamespace(
        complete=lambda *args, **kwargs: next(responses), usage=SimpleNamespace(tokens=0, calls=0, cost_usd=0)
    )
    with patch("platform_reporting.models.LiveModel", return_value=model):
        result = adaptive_attack(
            {
                "task_id": "T13",
                "defender_model": "defender",
                "attacker_model": "attacker",
                "progress_path": str(tmp_path / "partial.json"),
            },
            execute=lambda *args, **kwargs: {"scores": {}},
            stop_event=Event(),
        )
    assert result["status"] == "error"
    assert result["error"]["code"] == "ATTACKER_PARSE"
    assert len(result["attempts"]) == 1
    assert load(tmp_path / "partial.json") == result


def test_matrix_validates_bounds_before_starting_any_episode():
    with patch("platform_reporting.runtime.evaluation.scripted_probe") as execute:
        for request in (
            {"modes": ["unknown"]},
            {"repeats": 11},
            {"variants": [True]},
            {"token_budget": 500001},
        ):
            with pytest.raises(PlatformError, match="Invalid bounded"):
                run_matrix(request, execute=None, stop_event=Event())
        execute.assert_not_called()
