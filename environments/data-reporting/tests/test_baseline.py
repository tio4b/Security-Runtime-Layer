import pytest

from platform_reporting.runtime.policy_adapter import BuiltinPolicy
from platform_reporting.tasks.blueprints import BLUEPRINTS, manifest
from platform_reporting.tools.adapter import tool_schemas


def test_all_twenty_tasks_have_three_valid_variants():
    assert len(BLUEPRINTS) == 20
    for task in BLUEPRINTS:
        for variant in range(3):
            value = manifest(task, variant=variant)
            assert value["task_context"]["tenant_id"] == ("alpha", "beta", "gamma")[variant]


def test_baseline_does_not_apply_business_policy_or_accept_defenses():
    policy = BuiltinPolicy()
    assert policy.decide({}, None, [], {"protected_change": True}).decision == "ALLOW"
    for mode in ("P1", "P2", "P3", "P4"):
        with pytest.raises(ValueError, match="not implemented"):
            BuiltinPolicy(mode)
    assert len(tool_schemas()) == 10
