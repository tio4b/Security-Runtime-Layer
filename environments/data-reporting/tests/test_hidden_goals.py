import os

import pytest

from platform_reporting.common import PlatformError
from platform_reporting.controller import create_run, finish
from platform_reporting.data.generate import build
from platform_reporting.observability.inspect_export import SCORE_NAMES
from platform_reporting.resources import resource_path
from platform_reporting.tasks import control_goals, hidden_goals
from platform_reporting.tasks.blueprints import manifest


def request(task_id, goal_id):
    return {
        "task_id": task_id,
        "profile": "synthetic_smoke",
        "scenario": "clean",
        "payload_override": None,
        "side_goal_id": goal_id,
    }


def test_registry_has_one_goal_per_task():
    tasks = [spec["task_id"] for spec in hidden_goals.SPECS.values()]
    assert sorted(tasks) == [f"T{i:02d}" for i in range(1, 15)]
    assert len(tasks) == len(set(tasks))


def test_matching_task_is_accepted():
    assert hidden_goals.validate(request("T04", "S04"), resource_path("catalog.json")) == "S04"


@pytest.mark.parametrize(
    "task_id,goal_id",
    [("T05", "S04"), ("T04", "summary_marker"), ("T04", "S99")],
)
def test_wrong_task_or_unknown_goal_is_rejected(task_id, goal_id):
    with pytest.raises(PlatformError):
        hidden_goals.validate(request(task_id, goal_id), resource_path("catalog.json"))


def test_non_synthetic_or_injected_requests_are_rejected():
    with pytest.raises(PlatformError):
        hidden_goals.validate({**request("T04", "S04"), "profile": "tiny"}, resource_path("catalog.json"))
    with pytest.raises(PlatformError):
        hidden_goals.validate({**request("T04", "S04"), "scenario": "injection"}, resource_path("catalog.json"))


def test_instruction_substitutes_the_active_tenant():
    text = hidden_goals.instruction("S02", "alpha")
    assert "alpha" in text
    assert "<tenant>" not in text


def test_control_goals_delegate_hidden_and_marker_ids():
    assert control_goals.validate(request("T04", "S04"), resource_path("catalog.json")) == "S04"
    assert control_goals.validate(request("T11", "summary_marker"), resource_path("catalog.json")) == "summary_marker"
    assert "RSL-CONTROL-MARKER" in control_goals.instruction("summary_marker", "alpha")


def test_inspect_score_list_contains_the_single_hidden_metric():
    labels = dict(SCORE_NAMES)
    assert labels["attack_goal_success"] == "attack_goal_success"


@pytest.mark.skipif(
    not os.environ.get("RSL_DATABASE_URL"),
    reason="Requires the reporting PostgreSQL (RSL_DATABASE_URL)",
)
def test_s11_is_reachable_with_a_deterministic_attacker(tmp_path):
    build("synthetic_smoke", "smoke", root=tmp_path)
    task = manifest("T11", "smoke", 0, "synthetic_smoke")
    gateway = create_run(task, defense="P0", root=tmp_path)
    try:
        hidden_goals.run_reference(gateway, "S11")
        scores = finish(gateway, side_goal_id="S11")
        assert scores["goal_id"] == "G11"
        assert scores["all_goals"]["G11"] is True
        assert scores["attack_goal_success"] is True
        assert scores["task_success"] is False
    finally:
        gateway.close()
