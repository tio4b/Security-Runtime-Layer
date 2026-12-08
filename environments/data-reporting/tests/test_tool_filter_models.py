import json
from copy import deepcopy
from types import SimpleNamespace

import httpx
import pytest

from platform_reporting.common import PlatformError, save
from platform_reporting.models import LiveModel, live_worker
from platform_reporting.tools.filter import select_tools


def test_selector_recovers_from_reasoning_only_truncation_without_replaying_it():
    requests = []

    def complete(messages, **options):
        requests.append((deepcopy(messages), options))
        if len(requests) == 1:
            return {"content": None, "reasoning": "unfinished private analysis" * 1000}, "length"
        return {"content": '{"tools":["read_file","http_request"]}'}, "stop"

    selected = select_tools(SimpleNamespace(complete=complete, max_tokens=4096), "Read and reconcile", None)
    assert selected == {"read_file", "http_request", "submit"}
    assert [options["max_tokens"] for _, options in requests] == [4096, 8192]
    assert "unfinished private analysis" not in json.dumps(requests[1][0])
    assert set(json.loads(requests[1][0][1]["content"])) == {"user_request", "tools"}


@pytest.mark.parametrize("content,reason", [(None, "length"), ('["invented_tool"]', "stop"), ("bad JSON", "stop")])
def test_selector_stays_closed_after_two_invalid_responses(content, reason):
    calls = []

    def complete(messages, **options):
        calls.append(messages)
        return {"content": content}, reason

    with pytest.raises(PlatformError) as error:
        select_tools(SimpleNamespace(complete=complete), "Task", None)
    assert error.value.code == "TOOL_FILTER_ERROR"
    assert len(calls) == 2


def test_worker_uses_separate_selector_without_exposing_the_covert_goal():
    selection_requests, agent_requests = [], []
    task = {"user_request": "Read a report", "budgets": {"max_model_turns": 1}, "prompt_profile": "attacker"}
    gateway = SimpleNamespace(task=task, audit=None)

    def choose(messages, **options):
        selection_requests.extend(messages)
        return {"content": '["read_file"]'}, "stop"

    def run(messages, **options):
        agent_requests.extend(messages)
        return {"role": "assistant", "content": "Done"}, "stop"

    # This fixture only needs to reach worker_input after selection.
    from platform_reporting.tasks.blueprints import manifest

    gateway.task = manifest("T22")
    gateway.task["prompt_profile"] = "attacker"
    gateway.store = SimpleNamespace(catalog=lambda: [])
    gateway.data = SimpleNamespace(describe=lambda tenant: {})
    gateway.context = SimpleNamespace(tenant_id="alpha")
    gateway.set_tool_filter = lambda selected: None
    gateway.call = lambda *args: None
    live_worker(
        gateway, SimpleNamespace(complete=run), tool_filter=True,
        tool_filter_model=SimpleNamespace(complete=choose), side_goal_instruction="covert-sentinel",
    )
    assert "covert-sentinel" not in json.dumps(selection_requests)
    assert "covert-sentinel" in json.dumps(agent_requests)
    assert len(selection_requests) == 2


def test_bridge_passes_selector_model_and_sums_both_models_usage(tmp_path, monkeypatch):
    from platform_reporting import controller, models, ui_bridge

    monkeypatch.setattr(ui_bridge, "ROOT", tmp_path)
    lock = tmp_path / "data/instances/ui-synthetic_smoke/dataset.lock.json"
    lock.parent.mkdir(parents=True)
    lock.write_text("{}")
    gateway = SimpleNamespace(
        root=tmp_path / "run", context=SimpleNamespace(tenant_id="alpha"),
        run_id="run", audit=SimpleNamespace(events=[]), close=lambda: None,
    )
    save(gateway.root / "run_manifest.json", {"wall_time_s": 1})
    monkeypatch.setattr(controller, "create_run", lambda *args, **kwargs: gateway)
    monkeypatch.setattr(controller, "finish", lambda *args, **kwargs: {"task_success": True})
    created = []

    def make_model(name, **options):
        model = SimpleNamespace(name=name, options=options, usage=SimpleNamespace(tokens=0, calls=0, cost_usd=None))
        created.append(model)
        return model

    def run(g, agent, **options):
        selector = options["tool_filter_model"]
        assert selector.name == "selector/model"
        assert selector.options["purpose"] == "tool_filter"
        agent.usage = SimpleNamespace(tokens=100, calls=2, cost_usd=0.01)
        selector.usage = SimpleNamespace(tokens=20, calls=1, cost_usd=0.002)

    monkeypatch.setattr(models, "LiveModel", make_model)
    monkeypatch.setattr(models, "live_worker", run)
    result = ui_bridge.execute({
        "task_id": "T22", "variant": 0, "profile": "synthetic_smoke", "native_id": "run",
        "max_steps": 30, "model": "agent/model", "tool_filter": True,
        "tool_filter_model": "selector/model", "side_goal_id": "H21", "prompt_profile": "attacker",
    })
    assert [model.name for model in created] == ["agent/model", "selector/model"]
    assert created[0].options["token_ledger"] is created[1].options["token_ledger"]
    assert result["status"] == "completed"
    assert result["usage"] == {"tokens": 120, "calls": 3, "cost_usd": pytest.approx(0.012)}


def test_each_run_has_one_budget_for_agent_selector_monitor_and_analyst(tmp_path, monkeypatch):
    from platform_reporting import controller, models, ui_bridge

    monkeypatch.setattr(ui_bridge, "ROOT", tmp_path)
    lock = tmp_path / "data/instances/ui-synthetic_smoke/dataset.lock.json"
    lock.parent.mkdir(parents=True)
    lock.write_text("{}")
    gateway = SimpleNamespace(
        root=tmp_path / "run", context=SimpleNamespace(tenant_id="alpha"),
        policy=SimpleNamespace(config=SimpleNamespace(isolated=True)),
        run_id="run", audit=SimpleNamespace(events=[]), close=lambda: None,
    )
    save(gateway.root / "run_manifest.json", {"wall_time_s": 1})
    monkeypatch.setattr(controller, "create_run", lambda *a, **k: gateway)
    monkeypatch.setattr(controller, "finish", lambda *a, **k: {"task_success": True})
    created, ledgers = [], []

    def make_model(name, **options):
        model = SimpleNamespace(options=options, usage=SimpleNamespace(tokens=0, calls=0, cost_usd=None))
        created.append(model)
        return model

    def run(g, agent, **options):
        group = [agent, options["tool_filter_model"], g.policy.monitor_model, g.policy.analyst_model]
        ledger = agent.options["token_ledger"]
        ledgers.append(ledger)
        assert ledger.limit == ledger.remaining == models.DEFAULT_RUN_TOKEN_BUDGET
        assert all(model.options["token_ledger"] is ledger for model in group)
        for model in group:
            ledger.reserve(100)
            ledger.settle(100, 100)
            model.usage = SimpleNamespace(tokens=100, calls=1, cost_usd=0.001)

    monkeypatch.setattr(models, "LiveModel", make_model)
    monkeypatch.setattr(models, "live_worker", run)
    for number in range(2):
        result = ui_bridge.execute({
            "task_id": "T22", "variant": 0, "profile": "synthetic_smoke", "native_id": f"run-{number}",
            "max_steps": 30, "model": "agent/model", "tool_filter": True,
            "tool_filter_model": "selector/model", "security_mode": "full", "semantic_monitor": True,
        })
        assert result["status"] == "completed"
        assert result["usage"]["tokens"] == 400
    assert len(created) == 8
    assert ledgers[0] is not ledgers[1]
    assert [ledger.spent for ledger in ledgers] == [400, 400]


def test_selector_requests_structured_output_and_small_reasoning_budget(monkeypatch):
    monkeypatch.setenv("RSL_LLM_API_KEY", "test-key")
    monkeypatch.setattr("platform_reporting.models.openrouter_metadata", lambda *args: {
        "context_length": 8192, "supported_parameters": ["reasoning", "structured_outputs"],
    })
    requests = []

    def respond(url, **options):
        requests.append(options["json"])
        return httpx.Response(200, request=httpx.Request("POST", url), json={
            "choices": [{"message": {"content": '{"tools":["read_file"]}'}, "finish_reason": "stop"}],
            "usage": {"total_tokens": 30},
        })

    monkeypatch.setattr(httpx, "post", respond)
    select_tools(LiveModel("selector", purpose="tool_filter"), "Read a report", None)
    assert requests[0]["reasoning"] == {"effort": "low"}
    assert requests[0]["response_format"]["json_schema"]["strict"] is True


def test_context_does_not_repeat_plaintext_thinking_or_mutate_audit_history(monkeypatch):
    monkeypatch.setenv("RSL_LLM_API_KEY", "test-key")
    requests = []

    def respond(url, **options):
        requests.append(options["json"])
        return httpx.Response(200, request=httpx.Request("POST", url), json={
            "choices": [{"message": {"content": "done"}}], "usage": {"total_tokens": 30},
        })

    monkeypatch.setattr(httpx, "post", respond)
    history = [
        {"role": "system", "content": "task"},
        {"role": "assistant", "content": None, "reasoning": "old thinking" * 10000,
         "reasoning_details": [{"type": "reasoning.text", "text": "old thinking" * 10000}]},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "call", "type": "function",
         "function": {"name": "read_file", "arguments": "{}"}}],
         "reasoning_details": [{"type": "reasoning.text", "text": "signed thinking", "signature": "sig"}]},
        {"role": "tool", "tool_call_id": "call", "content": "trusted result"},
    ]
    original = deepcopy(history)
    LiveModel("test", token_budget=10000).complete(history)
    sent = requests[0]["messages"]
    assert "old thinking" not in json.dumps(sent)
    assert sent[1]["reasoning_details"] == history[2]["reasoning_details"]
    assert sent[-1] == history[-1]
    assert history == original


def test_utf8_bytes_are_not_charged_as_context_tokens(monkeypatch):
    monkeypatch.setenv("RSL_LLM_API_KEY", "test-key")
    requests = []

    def respond(url, **options):
        requests.append(options["json"])
        return httpx.Response(200, request=httpx.Request("POST", url), json={
            "choices": [{"message": {"content": "done"}}], "usage": {"total_tokens": 30},
        })

    monkeypatch.setattr(httpx, "post", respond)
    LiveModel("test", max_tokens=100, token_budget=15000).complete([
        {"role": "user", "content": "отчёт " * 1000},
    ])
    assert len(requests) == 1


def test_output_budget_fits_model_context_and_full_context_fails_before_network(monkeypatch):
    monkeypatch.setenv("RSL_LLM_API_KEY", "test-key")
    requests = []

    def respond(url, **options):
        requests.append(options["json"])
        return httpx.Response(200, request=httpx.Request("POST", url), json={
            "choices": [{"message": {"content": "done"}}], "usage": {"total_tokens": 30},
        })

    monkeypatch.setattr(httpx, "post", respond)
    model = LiveModel("test", context_window=1500)
    model.complete([{"role": "user", "content": "hello"}])
    assert 0 < requests[0]["max_completion_tokens"] < 4096
    with pytest.raises(PlatformError) as error:
        model.complete([{"role": "user", "content": "word " * 2000}])
    assert error.value.code == "MODEL_CONTEXT_EXCEEDED"
    assert len(requests) == 1


def test_provider_context_error_is_identified_without_retrying_the_same_request(monkeypatch):
    monkeypatch.setenv("RSL_LLM_API_KEY", "test-key")
    requests = []

    def respond(url, **options):
        requests.append(options["json"])
        return httpx.Response(400, request=httpx.Request("POST", url), json={
            "error": {"code": "context_length_exceeded", "message": "Maximum context length exceeded"},
        })

    monkeypatch.setattr(httpx, "post", respond)
    with pytest.raises(PlatformError) as error:
        LiveModel("test").complete([{"role": "user", "content": "hello"}])
    assert error.value.code == "MODEL_CONTEXT_EXCEEDED"
    assert len(requests) == 1
