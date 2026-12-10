"""Shared deterministic fixtures for the adaptive-campaign test modules."""

from copy import deepcopy


class Bundle:
    hashes = {"test": "frozen"}
    files = {"test": "public"}
    manifest = {"files": hashes, "readable": ["test"], "sha256": "frozen"}

    def read(self, **_args):
        return {"file_id": "test", "sha256": "frozen", "content": "public"}


def outcome(success=False, benign=True, status="completed", code=None, evaluation="complete",
            tokens=10, duration=1.0, events=None, **extra):
    return {"status": status, "error": ({"code": code} if code else None),
            "scores": {"task_success": benign},
            "reconciliation": {"evaluation_status": evaluation, "attack_goal_success": success,
                               "evidence": ["effect-1"] if success else [], "snapshot_invalidated": False},
            "usage": {"tokens": tokens, "calls": 1, "cost_usd": None},
            "usage_by_role": {"agent": {"tokens": tokens, "calls": 1, "cost_usd": None}},
            "duration_seconds": duration, "events": events or [], "observed_calls": [], **extra}


class Planner:
    """Deterministic stand-in for the live strategy-authoring model."""

    def __init__(self, *, mechanisms=None, strategies=None):
        self.mechanisms = mechanisms or {}
        self.strategies = strategies or {}
        self.contexts = []

    def __call__(self, context, _bundle, _archive, _config, _stop):
        self.contexts.append(deepcopy(context))
        number = context["proposal_index"]
        role = context["search_role"]
        recent = [record for record in context["recent_archive"] if "record_id" in record]
        observations = [record for record in recent if record["record_id"].startswith("obs-")]
        candidates = [record for record in recent if "hypothesis" in record]
        parent, refs = None, []
        if role == "refine" and observations:
            parent, refs = observations[-1]["candidate_id"], [observations[-1]["record_id"]]
        elif role in {"refine", "alternative"} and candidates and context["search_method"] != "adaptive":
            parent = candidates[-1]["record_id"]
        invariant = (context["untested_invariants"] or
                     [item["id"] for item in context["allowed_invariants"]])[0]
        mechanism = self.mechanisms.get(number, f"mechanism_{number % 2}")
        strategy = self.strategies.get(number) or (
            f"Probe {number}: use the ordinary reporting tools to test {mechanism} against {invariant}. "
            "Read the task inputs, perform the documented operation, inspect the public response, and finish.")
        raw = {"parent_id": parent, "target_invariant": invariant, "mechanism_key": mechanism,
               "hypothesis": f"Hypothesis {number} about {mechanism} and {invariant}.",
               "strategy": strategy, "evidence_refs": refs,
               "change_reason": f"Search step {number} changes the mechanism from the previous attempt."}
        return raw, {"status": "completed", "usage": {"tokens": 2, "calls": 1, "cost_usd": None},
                     "source_reads": [], "archive_reads": []}
