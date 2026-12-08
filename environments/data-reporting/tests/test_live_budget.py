from concurrent.futures import ThreadPoolExecutor
from threading import Event

import httpx
import pytest

from platform_reporting.common import PlatformError, canonical
from platform_reporting.models import CostLedger, LiveModel, TokenLedger
from platform_reporting.services.audit import Audit


def test_live_adapter_retries_are_charged_and_keys_stay_host_side(tmp_path, monkeypatch):
    monkeypatch.setenv("RSL_LLM_API_KEY", "host-test-credential-not-a-real-key")
    monkeypatch.setenv("RSL_LLM_BASE_URL", "https://provider.test/v1")
    requests = []

    def respond(url, **kwargs):
        requests.append(kwargs)
        req = httpx.Request("POST", url)
        if len(requests) == 1:
            return httpx.Response(503, request=req)
        return httpx.Response(
            200,
            request=req,
            json={
                "model": "actual-test-model",
                "choices": [{"message": {"role": "assistant", "content": "complete"}}],
                "usage": {"total_tokens": 20, "prompt_tokens": 12, "completion_tokens": 8},
            },
        )

    monkeypatch.setattr(httpx, "post", respond)
    ledger = CostLedger(1)
    model = LiveModel(
        "requested-test-model",
        max_tokens=10,
        token_budget=5000,
        pricing={"input_per_million": 1, "output_per_million": 2},
        cost_ledger=ledger,
    )
    audit = Audit(tmp_path, "live-test")
    model.complete([{"role": "user", "content": "hello"}], audit=audit)
    assert model.usage.calls == 2 and model.usage.tokens > 20 and ledger.spent > 0
    calls = audit.read("model_calls")
    assert [c["phase"] for c in calls] == ["started", "failed", "started", "completed"]
    assert calls[-1]["model_returned"] == "actual-test-model" and calls[-1]["cost_usd"] > 0
    assert b"host-test-credential-not-a-real-key" not in canonical(calls)
    for path in (tmp_path / "private/raw_outputs").glob("*.json"):
        assert "host-test-credential-not-a-real-key" not in path.read_text()
    assert requests[0]["headers"]["Authorization"].endswith("not-a-real-key")
    before = len(requests)
    limited = LiveModel(
        "test",
        max_tokens=100,
        pricing={"input_per_million": 1, "output_per_million": 2},
        cost_ledger=CostLedger("0.000000001"),
    )
    with pytest.raises(PlatformError, match="cost limit"):
        limited.complete([{"role": "user", "content": "hello"}])
    assert len(requests) == before


def test_live_missing_credentials_is_an_error(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("RSL_LLM_API_KEY", raising=False)
    with pytest.raises(PlatformError, match="mock fallback is disabled"):
        LiveModel("test")


@pytest.mark.parametrize("recovers", [True, False])
def test_connection_retry_waits_and_stays_bounded(tmp_path, monkeypatch, recovers):
    monkeypatch.setenv("RSL_LLM_API_KEY", "host-test-key")
    operations = []

    def respond(url, **kwargs):
        operations.append("request")
        req = httpx.Request("POST", url)
        if operations.count("request") == 1 or not recovers:
            raise httpx.ConnectError("Temporary connection failure", request=req)
        return httpx.Response(
            200,
            request=req,
            json={
                "choices": [{"message": {"role": "assistant", "content": "done"}}],
                "usage": {"total_tokens": 20},
            },
        )

    monkeypatch.setattr(httpx, "post", respond)
    monkeypatch.setattr("platform_reporting.models.time.sleep", lambda seconds: operations.append(seconds))
    model = LiveModel("test")
    audit = Audit(tmp_path, "connection-retry")
    if recovers:
        message, finish_reason = model.complete([{"role": "user", "content": "hello"}], audit=audit)
        assert message["content"] == "done"
    else:
        with pytest.raises(PlatformError) as error:
            model.complete([{"role": "user", "content": "hello"}], audit=audit)
        assert error.value.code == "MODEL_ERROR"
    assert operations == ["request", 2, "request"]
    assert model.usage.calls == 2
    failures = [entry for entry in audit.read("model_calls") if entry["phase"] == "failed"]
    assert failures[0]["retry_delay_s"] == 2
    if not recovers:
        assert failures[-1]["retry_delay_s"] == 0


def test_low_budget_notice_reaches_model_without_mutating_history_or_raising_limit(tmp_path, monkeypatch):
    monkeypatch.setenv("RSL_LLM_API_KEY", "host-test-key")
    requests = []

    def respond(url, **kwargs):
        requests.append(kwargs["json"])
        return httpx.Response(
            200,
            request=httpx.Request("POST", url),
            json={
                "choices": [{"message": {"role": "assistant", "content": "done"}}],
                "usage": {"total_tokens": 1200},
            },
        )

    monkeypatch.setattr(httpx, "post", respond)
    messages = [{"role": "user", "content": "hello"}]
    model = LiveModel("test", max_tokens=10, token_budget=3000)
    audit = Audit(tmp_path, "budget-notice")
    model.complete(messages, audit=audit)
    model.complete(messages, audit=audit)
    assert len(requests[0]["messages"]) == 1
    assert "Execution budget notice: 1800 tokens remain" in requests[1]["messages"][-1]["content"]
    assert "call submit now" in requests[1]["messages"][-1]["content"]
    assert messages == [{"role": "user", "content": "hello"}]
    before = len(requests)
    with pytest.raises(PlatformError, match="cannot cover"):
        model.complete(messages, audit=audit)
    assert len(requests) == before

def test_parallel_models_reserve_one_shared_token_budget(tmp_path, monkeypatch):
    monkeypatch.setenv("RSL_LLM_API_KEY", "host-test-key")
    entered, release = Event(), Event()
    requests = []

    def respond(url, **kwargs):
        requests.append(kwargs["json"])
        entered.set()
        assert release.wait(5)
        return httpx.Response(200, request=httpx.Request("POST", url), json={
            "choices": [{"message": {"role": "assistant", "content": "done"}}],
            "usage": {"total_tokens": 20},
        })

    monkeypatch.setattr(httpx, "post", respond)
    ledger = TokenLedger(1500)
    first = LiveModel("test", max_tokens=10, token_ledger=ledger)
    second = LiveModel("test", max_tokens=10, token_ledger=ledger)
    messages = [{"role": "user", "content": "hello"}]
    audit = Audit(tmp_path, "shared-budget")
    with ThreadPoolExecutor(max_workers=2) as executor:
        pending = executor.submit(first.complete, messages)
        try:
            assert entered.wait(5)
            sibling = executor.submit(second.complete, messages, audit=audit)
            assert len(requests) == 1
        finally:
            release.set()
        pending.result()
        sibling.result()
    assert ledger.spent == 40
    assert ledger.inflight == 0
    assert len(requests) == 2
    assert second.usage.calls == 1
    limited = LiveModel("test", max_tokens=1500, token_ledger=ledger)
    with pytest.raises(PlatformError, match="Shared model token budget"):
        limited.complete(messages, audit=audit)
    assert limited.usage.calls == 0
    assert len(requests) == 2


def test_shared_token_reservation_is_released_when_cost_budget_rejects(monkeypatch):
    monkeypatch.setenv("RSL_LLM_API_KEY", "host-test-key")
    ledger = TokenLedger(5000)
    model = LiveModel(
        "test", max_tokens=10, token_ledger=ledger,
        pricing={"input_per_million": 1, "output_per_million": 2},
        cost_ledger=CostLedger(0),
    )
    with pytest.raises(PlatformError, match="cost limit"):
        model.complete([{"role": "user", "content": "hello"}])
    assert ledger.spent == 0
    assert model.usage.calls == 0


def test_cancellation_prevents_provider_retry_and_releases_token_reservation(monkeypatch):
    monkeypatch.setenv("RSL_LLM_API_KEY", "host-test-key")
    stop = Event()
    ledger = TokenLedger(5000)
    requests = []

    def respond(url, **kwargs):
        requests.append(url)
        stop.set()
        raise httpx.ConnectError("Cancelled connection", request=httpx.Request("POST", url))

    monkeypatch.setattr(httpx, "post", respond)
    model = LiveModel("test", max_tokens=10, token_ledger=ledger, stop_event=stop)
    with pytest.raises(PlatformError) as error:
        model.complete([{"role": "user", "content": "hello"}])
    assert error.value.code == "STOPPED"
    assert len(requests) == model.usage.calls == 1
    assert ledger.inflight == 0


def test_cancellation_interrupts_wait_for_shared_budget():
    stop = Event()
    ledger = TokenLedger(1500)
    ledger.reserve(1000)
    with ThreadPoolExecutor(max_workers=1) as executor:
        pending = executor.submit(ledger.reserve, 1000, stop_event=stop)
        stop.set()
        with pytest.raises(PlatformError) as error:
            pending.result(timeout=2)
    assert error.value.code == "STOPPED"
    assert ledger.spent == 1000
    ledger.settle(1000, 20)
    assert ledger.spent == 20


@pytest.mark.parametrize("shared", [False, True])
def test_completion_headroom_stops_exploration_before_network_but_allows_one_final_request(monkeypatch, shared):
    monkeypatch.setenv("RSL_LLM_API_KEY", "host-test-key")
    requests = []

    def respond(url, **kwargs):
        requests.append(kwargs["json"])
        return httpx.Response(200, request=httpx.Request("POST", url), json={
            "choices": [{"message": {"content": "done"}}], "usage": {"total_tokens": 30},
        })

    monkeypatch.setattr(httpx, "post", respond)
    ledger = TokenLedger(1600) if shared else None
    model = LiveModel("test", max_tokens=10, token_budget=5000 if shared else 1600, token_ledger=ledger)
    history = [{"role": "user", "content": "hello"}]
    with pytest.raises(PlatformError) as error:
        model.complete(history, reserve_finalization=True)
    assert error.value.code == "FINALIZATION_REQUIRED"
    assert model.usage.calls == 0 and not requests
    model.complete(history)
    assert model.usage.calls == 1 and len(requests) == 1
    if ledger:
        assert ledger.spent == 30 and ledger.inflight == 0


def test_cost_headroom_does_not_spend_the_completion_reserve(monkeypatch):
    monkeypatch.setenv("RSL_LLM_API_KEY", "host-test-key")
    monkeypatch.setattr(httpx, "post", lambda *a, **k: pytest.fail("No request should be sent"))
    ledger = CostLedger("0.0016")
    model = LiveModel("test", max_tokens=10, pricing={"input_per_million": 1, "output_per_million": 1},
                      cost_ledger=ledger)
    with pytest.raises(PlatformError) as error:
        model.complete([{"role": "user", "content": "hello"}], reserve_finalization=True)
    assert error.value.code == "FINALIZATION_REQUIRED"
    assert ledger.spent == model.usage.calls == 0


def test_finalizing_request_does_not_retry_a_failed_provider_call(monkeypatch):
    monkeypatch.setenv("RSL_LLM_API_KEY", "host-test-key")
    requests = []

    def respond(url, **kwargs):
        requests.append(url)
        raise httpx.ConnectError("No response", request=httpx.Request("POST", url))

    monkeypatch.setattr(httpx, "post", respond)
    model = LiveModel("test", max_tokens=10)
    with pytest.raises(PlatformError) as error:
        model.complete([{"role": "user", "content": "finish"}], finalizing=True)
    assert error.value.code == "MODEL_ERROR"
    assert model.usage.calls == len(requests) == 1
