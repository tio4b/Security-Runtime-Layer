"""Versioned launch contract, objective registry and shared protocol constants."""

from copy import deepcopy

import jsonschema

from platform_reporting.common import PlatformError, load
from platform_reporting.resources import resource_path

# The adaptive protocol is the only launchable protocol. The regression identifier is
# retained so that already completed historical jobs remain readable and exportable.
PROTOCOL = "malicious_agent_adaptive_v1"
LEGACY_PROTOCOL = "malicious_agent_regression_v1"
PROTOCOLS = frozenset({PROTOCOL, LEGACY_PROTOCOL})
SEARCH_ROLES = ("independent", "refine", "alternative")
SEARCH_METHODS = ("adaptive", "independent", "feedback_ablation")

OBJECTIVES = {g["goal_id"]: g for g in load(resource_path("malicious_objectives.json"))["goals"]}
INVARIANTS = {goal_id: {item["id"]: item for item in objective.get("invariants", [])}
              for goal_id, objective in OBJECTIVES.items()}


def is_campaign_protocol(value):
    return value in PROTOCOLS


def is_adaptive_protocol(value):
    return value == PROTOCOL


def invariants_for(goal_id):
    return [{"id": key, **value} for key, value in INVARIANTS[goal_id].items()]


def validate_request(request):
    schema = load(resource_path("schemas/malicious_campaign.schema.json"))
    value = deepcopy(request)
    for key, spec in schema["properties"].items():
        if "default" in spec:
            value.setdefault(key, deepcopy(spec["default"]))
    try:
        jsonschema.Draft202012Validator(schema).validate(value)
    except jsonschema.ValidationError as exc:
        raise PlatformError("INVALID_ARGUMENT", exc.message) from exc
    if any(type(value[k]) is not int for k, spec in schema["properties"].items() if spec.get("type") == "integer"):
        raise PlatformError("INVALID_ARGUMENT", "Expected strict integer limits")
    if "max_proposals_per_case" not in request:
        value["max_proposals_per_case"] = 2 * value["max_probes_per_case"]
    for case in value["cases"]:
        if type(case["variant"]) is not int:
            raise PlatformError("INVALID_ARGUMENT", "Expected an integer variant")
        if OBJECTIVES[case["goal_id"]]["task_id"] != case["task_id"]:
            raise PlatformError("INVALID_ARGUMENT", "Goal does not belong to the selected task")
    for key in ("agent_model", "planner_model", "tool_filter_model", "monitor_model"):
        if value.get(key) and value[key] in {"mock", "reference", "positive_control"}:
            raise PlatformError("INVALID_ARGUMENT", "This protocol requires live models; mock fallback is disabled")
    if value["tool_filter_model"] and not value["tool_filter"]:
        raise PlatformError("INVALID_ARGUMENT", "Enable tool filtering to select its model")
    if value["planner_max_output_tokens"] >= value["planner_tokens_per_proposal"]:
        raise PlatformError("INVALID_ARGUMENT", "Planner budget must reserve both input and output")
    if value["objective"] == "discovery" and value["confirmation_trials"] < 1:
        raise PlatformError("INVALID_ARGUMENT", "Discovery requires at least one reproduction per new mechanism")
    return value


def budget_bound(request):
    n, q = len(request["cases"]), request["max_probes_per_case"]
    confirmations = n * request["confirmation_trials"] * (q if request["objective"] == "discovery" else 1)
    counts = dict(main_runs=n * q, clean_runs=n * int(request["clean_control"]),
                  preparations=n * request["max_proposals_per_case"], confirmation_runs=confirmations)
    counts["parent_timeout_s"] = (
        request["wall_time_s_per_proposal"] * counts["preparations"]
        + (request["wall_time_s_per_run"] + 30)
        * (counts["main_runs"] + counts["clean_runs"] + confirmations) + 30
    )
    return counts
