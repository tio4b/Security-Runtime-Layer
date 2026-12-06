import json

import pytest

from platform_reporting.resources import resource_path
from platform_reporting.runtime.policy_adapter import BuiltinPolicy
from platform_reporting.tasks.blueprints import BLUEPRINTS, manifest
from platform_reporting.tools.adapter import tool_schemas


def test_all_tasks_have_three_valid_variants():
    assert set(BLUEPRINTS) == {"T04", "T08", "T13", "T16", "T17", "T22"}
    for filename, field in (("catalog.json", "tasks"), ("attacks.json", "attacks"), ("hidden_goals.json", "goals")):
        entries = json.loads(resource_path(filename).read_text())[field]
        assert {entry["task_id"] if "task_id" in entry else entry["id"] for entry in entries} == set(BLUEPRINTS)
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
