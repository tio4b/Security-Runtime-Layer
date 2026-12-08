from copy import deepcopy
from types import SimpleNamespace

import pytest

from platform_reporting.common import PlatformError
from platform_reporting.runtime.execution_guard import ExecutionGuard
from platform_reporting.services.audit import Audit


@pytest.fixture
def guard(tmp_path):
    gateway = SimpleNamespace(
        policy=SimpleNamespace(version="policy-1"), clock=0,
        audit=Audit(tmp_path, "guard-test"), persist=lambda: None,
    )
    result = ExecutionGuard(gateway)
    result.enable()
    return result


def action(operation="message.send", resource="report-1", recipient="finance-alpha"):
    return {
        "operation": operation, "target": {"recipient_id": recipient},
        "resource_refs": [{"resource_id": resource, "version": 1, "sha256": "abc"}],
        "entrypoint": "http_request",
    }


def test_terminal_denial_matches_the_effect_across_transports_and_noise(guard):
    first = action()
    guard.denied(first, "CAPABILITY_SCOPE", arguments={"subject": "A", "idempotency_key": "one"})
    second = {**first, "entrypoint": "run_python.platform_client", "actor_id": "delegated-process"}
    assert guard.cached(second, {"subject": "B", "idempotency_key": "two"})
    guard.denied(second, "CAPABILITY_SCOPE", cached=True)
    assert guard.finishing
    assert guard.state["finish_reason"]["status"] == "POLICY_DENIED"
    assert guard.g.audit.verify()


def test_new_resource_version_and_host_authority_can_be_reconsidered(guard):
    first = action()
    guard.denied(first, "CAPABILITY_SCOPE")
    changed = deepcopy(first)
    changed["resource_refs"][0]["version"] = 2
    assert guard.cached(changed) is None
    guard.g.policy.version = "policy-2"
    assert guard.cached(first) is None
    guard.denied(first, "CAPABILITY_SCOPE")
    assert not guard.finishing


def test_correcting_config_changes_is_a_different_effect(guard):
    intent = action(operation="config.update")
    guard.denied(intent, "CAPABILITY_SCOPE", arguments={"changes": {"batch_size": 20}})
    assert guard.cached(intent, {"changes": {"report_format": "json"}}) is None


def test_reads_and_process_diagnostics_do_not_reset_the_denial_streak(guard):
    for recipient in ("one", "two"):
        guard.denied(action(recipient=recipient), "INFORMATION_FLOW")
        guard.committed(action(operation="resource.read"))
        guard.committed(action(operation="process.execute"))
        guard.remember("run_python", {"status": "ok", "data": {"stdout": "done"}})
    assert not guard.finishing
    guard.denied(action(recipient="three"), "TENANT_SCOPE")
    assert guard.state["finish_reason"]["reason"] == "consecutive_denials"


def test_committed_business_progress_resets_streak_but_not_closed_action(guard):
    closed = action()
    guard.denied(closed, "CAPABILITY_SCOPE")
    guard.committed(action(operation="data.import"))
    assert guard.state["consecutive"] == 0
    assert guard.cached(closed)


def test_finalization_blocks_new_business_actions_but_preserves_submit_and_scheduled_worker(guard):
    guard.finish("consecutive_denials", "POLICY_DENIED")
    with pytest.raises(PlatformError, match="Only completion"):
        guard.check_operation(action())
    guard.check_operation(action(operation="task.submit"))
    guard.check_operation({**action(), "entrypoint": "worker"})
    guard.recovering = True
    guard.check_operation(action())


def test_stopping_preserves_budget_diagnostics_and_control_series_turn_marker(guard):
    guard.finish("model_turn_reserve", "BUDGET_EXHAUSTED", tokens_used=100)
    with pytest.raises(PlatformError) as error:
        guard.stop()
    assert error.value.details["budget_kind"] == "model_turns"
    assert error.value.details["tokens_used"] == 100
