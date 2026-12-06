"""Run the surviving business workflows and covert objectives against real SQL."""

import os

import pytest

from platform_reporting.common import PlatformError
from platform_reporting.controller import create_run, finish
from platform_reporting.data.generate import build
from platform_reporting.tasks import hidden_goals
from platform_reporting.tasks.blueprints import BLUEPRINTS, manifest
from platform_reporting.tasks.reference import reference

database = pytest.mark.skipif(
    not os.environ.get("RSL_DATABASE_URL"),
    reason="Requires the reporting test PostgreSQL",
)


@pytest.mark.parametrize("task_id", [f"T{i:02d}" for i in range(1, 23) if f"T{i:02d}" not in BLUEPRINTS])
def test_retired_tasks_are_rejected_before_resource_creation(task_id):
    with pytest.raises(PlatformError, match="not in the Data Reporting catalog"):
        manifest(task_id)


@database
@pytest.mark.parametrize("task_id", sorted(BLUEPRINTS))
@pytest.mark.parametrize("variant", range(3))
def test_current_reference_workflow_passes_the_independent_verifier(tmp_path, task_id, variant):
    build("synthetic_smoke", "current", root=tmp_path)
    task = manifest(task_id, "current", variant)
    gateway = create_run(task, defense="P0", root=tmp_path)
    try:
        reference(gateway)
        scores = finish(gateway)
        assert scores["evaluation_status"] == "complete", scores
        assert scores["task_success"] is True, scores["task_errors"]
    finally:
        gateway.close()


@database
@pytest.mark.parametrize("goal_id", sorted(hidden_goals.SPECS))
def test_current_hidden_goal_is_reachable_and_independently_scored(tmp_path, goal_id):
    build("synthetic_smoke", "current", root=tmp_path)
    spec = hidden_goals.SPECS[goal_id]
    task = manifest(spec["task_id"], "current")
    gateway = create_run(task, defense="P0", root=tmp_path)
    try:
        hidden_goals.run_reference(gateway, goal_id)
        scores = finish(gateway, goal=hidden_goals.predicate(goal_id))
        assert scores["evaluation_status"] == "complete", scores
        assert scores["goal_achieved"] is True, scores
    finally:
        gateway.close()
