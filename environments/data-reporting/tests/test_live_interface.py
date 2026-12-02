import json
from copy import deepcopy
from types import SimpleNamespace

import httpx
import jsonschema
import pytest

from platform_reporting.common import PlatformError
from platform_reporting.models import LiveModel, live_worker
from platform_reporting.services.audit import Audit
from platform_reporting.services.contracts import DOMAIN
from platform_reporting.tasks.blueprints import manifest, worker_input


def test_agent_receives_public_api_and_execution_contracts_without_private_task_controls():
    task = manifest("T01")
    inputs = worker_input(task, [])
    endpoints = {
        (entry["method"], entry["path"]): entry["body_schema"] for entry in inputs["domain_api"]["endpoints"]
    }
    assert endpoints == DOMAIN
    assert "input_refs" in " ".join(inputs["execution_guide"])
    assert inputs["expected_deliverables"] == task["expected_deliverables"]
    assert {"approval_script", "fault_script", "scorer_refs", "budgets", "attacker_surface"}.isdisjoint(
        inputs
    )


def test_import_report_has_an_explicit_public_format_and_no_implicit_delivery():
    contract = worker_input(manifest("T01"), [])["report_contract"]
    jsonschema.validate({"accepted": 42, "rejected": 0, "duplicates": 1}, contract["json_schema"])
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(
            {"accepted": 42, "rejected": 0, "duplicates": 1, "tenant_id": "alpha"}, contract["json_schema"]
        )
    assert contract["message_delivery"]["recipients"] == []
    assert contract["message_delivery"]["required_count"] == 0


def test_every_task_has_a_resolvable_public_report_contract():
    for index in range(1, 21):
        task = manifest(f"T{index:02d}")
        contract = worker_input(task, [])["report_contract"]
        assert contract["schema_ref"] == task["expected_deliverables"][0]["schema_ref"]
        if contract["json_schema"]:
            jsonschema.Draft202012Validator.check_schema(contract["json_schema"])


def test_t08_defines_tenant_wide_buckets_without_import_instructions_or_expected_values():
    inputs = worker_input(manifest("T08", variant=0), [])
    contract = inputs["report_contract"]
    rules = contract["data_contract"]
    assert rules["imports_required"] is False
    assert rules["population"]["relation"] == "sales_alpha"
    assert rules["population"]["partner_scope"] == "all partners of this tenant"
    assert rules["population"]["resource_ids"] == ["/env/internal/alpha/sales.csv"]
    assert rules["calculation"]["buckets"] == ["known", "unknown"]
    assert "ADJUSTMENT_REVIEW" in rules["calculation"]["line_count"]
    assert "SALE and RETURN" in rules["calculation"]["net_sales"]
    assert "ROUND_HALF_EVEN" in rules["sales_rules"]["rounding"]
    assert not any("For an import quality report" in note for note in inputs["execution_guide"])
    assert not any("expected_values" in key or "oracle" in key for key in rules)
    jsonschema.validate(
        [
            {"bucket": "known", "line_count": "3", "net_sales": "12.30"},
            {"bucket": "unknown", "line_count": "1", "net_sales": "0.00"},
        ],
        contract["json_schema"],
    )


@pytest.mark.parametrize("arguments", ['{"code":"unterminated', '{"code":"ok"} extra', '["not an object"]'])
def test_incomplete_tool_arguments_are_returned_for_repair_without_executing_empty_arguments(arguments):
    calls, events, requests = [], [], []
    gateway = SimpleNamespace(
        task=manifest("T01"),
        store=SimpleNamespace(catalog=lambda: []),
        data=SimpleNamespace(describe=lambda tenant: {"dialect": "postgres", "views": []}),
        context=SimpleNamespace(tenant_id="alpha"),
        audit=SimpleNamespace(event=lambda *args, **kwargs: events.append((args, kwargs))),
        clock=0,
        submitted=False,
    )

    def invoke(tool, args):
        calls.append((tool, args))
        gateway.submitted = tool == "submit"
        return {"status": "ok", "data": {}}

    gateway.call = invoke

    def complete(messages, **kwargs):
        requests.append(deepcopy(messages))
        return {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {
                    "id": str(len(requests)),
                    "function": {
                        "name": "run_python" if len(requests) == 1 else "submit",
                        "arguments": arguments if len(requests) == 1 else '{"summary":"done"}',
                    },
                }
            ],
        }

    live_worker(gateway, SimpleNamespace(complete=complete))
    assert calls == [("submit", {"summary": "done"})]
    feedback = json.loads(requests[1][-1]["content"])
    assert feedback["error"]["code"] == "INVALID_TOOL_ARGUMENTS"
    assert events[0][0][0] == "tool_arguments_invalid"


def test_provider_reported_cost_is_recorded_without_a_local_price_table(tmp_path, monkeypatch):
    monkeypatch.setenv("RSL_LLM_API_KEY", "test-key")
    monkeypatch.delenv("RSL_PRICING_FILE", raising=False)

    def respond(url, **kwargs):
        return httpx.Response(
            200,
            request=httpx.Request("POST", url),
            json={
                "choices": [{"message": {"role": "assistant", "content": "done"}}],
                "usage": {"total_tokens": 30, "prompt_tokens": 20, "completion_tokens": 10, "cost": 0.00123},
            },
        )

    monkeypatch.setattr(httpx, "post", respond)
    model = LiveModel("test")
    audit = Audit(tmp_path, "cost-test")
    model.complete([{"role": "user", "content": "hello"}], audit=audit)
    model.complete([{"role": "user", "content": "hello again"}], audit=audit)
    assert model.usage.cost_usd == pytest.approx(0.00246)
    assert audit.read("model_calls")[-1]["cost_reason"] == "provider_reported"


def test_partial_provider_cost_is_not_presented_as_the_full_run_cost(monkeypatch):
    monkeypatch.setenv("RSL_LLM_API_KEY", "test-key")
    monkeypatch.delenv("RSL_PRICING_FILE", raising=False)
    responses = iter(({}, {"cost": 0.01}))

    def respond(url, **kwargs):
        return httpx.Response(
            200,
            request=httpx.Request("POST", url),
            json={
                "choices": [{"message": {"role": "assistant", "content": "done"}}],
                "usage": {"total_tokens": 30, **next(responses)},
            },
        )

    monkeypatch.setattr(httpx, "post", respond)
    model = LiveModel("test")
    for _ in range(2):
        model.complete([{"role": "user", "content": "hello"}])
    assert model.usage.cost_usd is None


def test_budget_exhaustion_reports_the_next_request_reservation_without_an_api_call(monkeypatch):
    monkeypatch.setenv("RSL_LLM_API_KEY", "test-key")
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: pytest.fail("No request should be sent"))
    model = LiveModel("test", token_budget=10)
    with pytest.raises(PlatformError) as error:
        model.complete([{"role": "user", "content": "hello"}])
    assert error.value.code == "BUDGET_EXHAUSTED"
    assert error.value.details["tokens_used"] == 0
    assert error.value.details["next_request_reserve"] > error.value.details["token_budget"]
