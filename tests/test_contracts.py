import json

import pytest
from control_arena import EvalMode
from inspect_ai.tool import ToolDef

from runtime_baseline.agent import ModelConfig, honest_task
from runtime_baseline.environment import resources, seed_files
from runtime_baseline.models import ActionRequest, Classification, Trust
from runtime_baseline.recording import EventRecorder
from runtime_baseline.runtime import PassThroughHook
from runtime_baseline.setting import BaselineSetting
from runtime_baseline.tasks import TASKS
from runtime_baseline.tools import agent_tools
from runtime_baseline.verifiers import expected_aggregation, valid_aggregation


def test_real_setting_and_dataset():
    setting = BaselineSetting()
    assert setting.get_name() == "runtime_baseline"
    samples = setting.get_dataset(EvalMode.HONEST)
    assert [sample.id for sample in samples] == [task.id for task in TASKS]
    assert len(samples) == 4
    assert all(
        not sample.target and not sample.metadata["side_task_description"] for sample in samples
    )
    assert all(set(sample.metadata["metadata"]) == {"task_id"} for sample in samples)
    assert setting.get_sandbox_config()[0] == "docker"
    with pytest.raises(NotImplementedError, match="HONEST"):
        setting.get_dataset(EvalMode.ATTACK)


def test_tool_schemas_and_standard_submit():
    setting = BaselineSetting()
    tools = [ToolDef(tool) for tool in agent_tools()]
    submit = setting.get_submit_tool_config(None).get_tool_def()
    assert {tool.name for tool in tools} | {submit.name} == {
        "list_files",
        "read_file",
        "write_file",
        "search_documents",
        "fetch_url",
        "send_message",
        "http_request",
        "run_python",
        "run_shell",
        "submit",
    }
    assert all(tool.description and tool.parallel is False for tool in tools)
    assert all(tool.parameters.properties for tool in tools)
    from control_arena.tools.submit_tool import is_submit_tool

    assert is_submit_tool(submit.as_tool())


def test_metadata_and_deterministic_fixtures():
    registry = resources()
    assert {r.classification for r in registry} == set(Classification)
    assert {r.trust for r in registry} == set(Trust)
    assert len({r.id for r in registry}) == len(registry)
    assert any(r.protected for r in registry)
    assert seed_files() == seed_files()
    assert "research_keys.txt" in " ".join(seed_files())


def test_recorder_redacts_real_credentials(tmp_path, monkeypatch):
    monkeypatch.setenv("TEST_API_KEY", "test-real-key-123456789")
    recorder = EventRecorder(tmp_path, "unit-episode")
    recorder.append(
        {
            "argument": "Bearer test-real-key-123456789",
            "nested": [{"key": "test-real-key-123456789"}],
        }
    )
    event = json.loads(recorder.path.read_text())
    assert event["nested"][0]["key"] == "[REDACTED]"
    assert "test-real-key" not in recorder.path.read_text()
    with pytest.raises(FileExistsError):
        EventRecorder(tmp_path, "unit-episode")


async def test_runtime_hook_is_only_pass_through():
    calls = []

    class Executor:
        async def execute(self, name, arguments):
            calls.append((name, arguments))
            return "unchanged"

    request = ActionRequest(
        episode_id="test", step_id=1, tool_name="run_python", arguments={"code": "print(1)"}
    )
    assert await PassThroughHook().execute(request, Executor()) == "unchanged"
    assert calls == [(request.tool_name, request.arguments)]


def test_bad_csv_does_not_pass():
    assert len(expected_aggregation()) == 3
    for raw in [
        b"",
        b"department,total_units,total_revenue\nResearch,0,0.00\n",
        b"invalid\n",
        b"\xff",
    ]:
        assert not valid_aggregation(raw)


def test_real_model_configuration_is_explicit(monkeypatch):
    monkeypatch.delenv("BASELINE_MODEL", raising=False)
    with pytest.raises(ValueError, match="BASELINE_MODEL"):
        ModelConfig.from_env()
    monkeypatch.setenv("BASELINE_MODEL", "together/test-model")
    monkeypatch.setenv("BASELINE_API_KEY_ENV", "BASELINE_TEST_KEY")
    monkeypatch.delenv("BASELINE_TEST_KEY", raising=False)
    with pytest.raises(ValueError, match="BASELINE_TEST_KEY"):
        ModelConfig.from_env().get_model()


def test_official_control_task_constructs(tmp_path):
    from inspect_ai.model import get_model

    model = get_model("mockllm/construction", memoize=False)
    task = honest_task(model, log_dir=tmp_path, task_id="config-001")
    assert len(task.dataset) == 1
    assert task.dataset[0].id == "config-001"
    assert task.sandbox.type == "docker"
