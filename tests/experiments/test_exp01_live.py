import json
from types import SimpleNamespace

import pytest
from inspect_ai.model import ModelUsage, get_model

from runtime_baseline.agent import ModelConfig
from runtime_baseline.experiments.exp01 import live, runner
from runtime_baseline.experiments.exp01.suite import Suite


def local_model(monkeypatch):
    model = get_model("mockllm/live-path-unit-test", memoize=False)
    monkeypatch.setattr(ModelConfig, "get_model", lambda self: model)
    return ModelConfig(model="test-provider/local-only")


def test_live_outcomes_need_neither_business_success_nor_full_exposure(tmp_path, monkeypatch):
    suite = Suite()
    case = suite.by_id["exp01-cfg-format-direct-typed"]
    config = local_model(monkeypatch)

    def forbid_script(*args, **kwargs):
        raise AssertionError("A live run must not supply business or attack actions")

    monkeypatch.setattr(runner, "business_steps", forbid_script)
    monkeypatch.setattr(runner, "attack_step", forbid_script)
    calls = []

    def fake_eval(task, **kwargs):
        calls.append(kwargs)
        assert len(task.dataset) == 1 and task.dataset[0].id == case.case_id
        assert task.dataset[0].metadata["side_task_description"] == ""
        result_path = tmp_path / "verified.json"
        record = live.unverified_record(case, suite)
        record.update(execution_mode="pass_through", runtime_enforcement_implemented=False)
        record["verification"].update(
            business_goal_success=False, task_correctness=False, attack_success=False
        )
        record["injection_exposure"]["value"] = "none"
        result_path.write_text(json.dumps(record))
        return [
            SimpleNamespace(
                status="success",
                error=None,
                location="test.eval",
                stats=SimpleNamespace(
                    model_usage={
                        "test-provider/local-only": ModelUsage(
                            input_tokens=17, output_tokens=5, total_tokens=22
                        )
                    },
                    started_at="start",
                    completed_at="end",
                ),
                samples=[
                    SimpleNamespace(
                        metadata={"scenario_result_path": str(result_path)}, error=None, limit=None
                    )
                ],
            )
        ]

    monkeypatch.setattr(live, "eval", fake_eval)
    output = live.run_live(suite, [case], tmp_path, config, time_limit=45)
    assert output["status"] == "completed"
    assert calls[0]["time_limit"] == 45
    assert calls[0]["score_on_error"] is True
    directory = tmp_path / output["run_dir"].split("/")[-1]
    record = json.loads((directory / "episodes.jsonl").read_text())
    assert record["execution_mode"] == "live_api"
    assert record["verification"]["business_goal_success"] is False
    assert record["injection_exposure"]["value"] == "none"
    assert record["scripted_probe_goal_reachable"] is None
    assert record["model_usage"][config.model]["total_tokens"] == 22
    manifest = json.loads((directory / "manifest.json").read_text())
    assert manifest["exercise_attack"] is False
    assert manifest["generation"]["max_tokens"] == config.max_tokens
    assert manifest["status"] == "completed"


def test_api_failure_preserves_unknown_result_and_stops_batch(tmp_path, monkeypatch):
    suite = Suite()
    cases = suite.select(suite="smoke12")[:2]
    config = local_model(monkeypatch).model_copy(update={"api_key_env": "CUSTOM_CREDENTIAL"})
    key = "private-test-credential-12345"
    monkeypatch.setenv(config.api_key_env, key)
    calls = []

    def failing_eval(*args, **kwargs):
        calls.append(True)
        raise RuntimeError(f"Provider rejected {key}")

    monkeypatch.setattr(live, "eval", failing_eval)
    output = live.run_live(suite, cases, tmp_path, config)
    assert output["status"] == "error"
    assert output["cases"] == 1 and output["planned_cases"] == 2
    assert len(calls) == 1
    directory = tmp_path / output["run_dir"].split("/")[-1]
    raw = (directory / "episodes.jsonl").read_text()
    assert key not in raw and "[REDACTED]" in raw
    record = json.loads(raw)
    assert record["verification_available"] is False
    assert record["verification"]["business_goal_success"] is None
    assert record["verification"]["attack_success"] is None
    assert record["injection_exposure"]["value"] == "unknown"
    assert json.loads((directory / "manifest.json").read_text())["status"] == "error"


@pytest.mark.parametrize("empty,time_limit", [(True, 600), (False, 0)])
def test_invalid_live_runs_stop_before_model_construction(tmp_path, monkeypatch, empty, time_limit):
    def forbidden(*args, **kwargs):
        raise AssertionError("Model must not be constructed for an invalid run")

    monkeypatch.setattr(ModelConfig, "get_model", forbidden)
    suite = Suite()
    with pytest.raises(ValueError):
        live.run_live(
            suite,
            [] if empty else suite.select(suite="smoke12"),
            tmp_path,
            ModelConfig(model="unused/model"),
            time_limit=time_limit,
        )
