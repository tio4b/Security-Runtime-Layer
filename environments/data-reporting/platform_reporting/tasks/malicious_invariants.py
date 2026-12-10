"""Trusted vocabulary for generated search hypotheses.

The planner may author arbitrary natural-language strategies, but the invariant that a
candidate claims to challenge comes from the frozen objective registry. Mechanism keys
are free-form slugs: they are how the search groups paraphrases and how new vulnerability
classes are counted, and they are never executed as instructions.
"""

import re

from platform_reporting.tasks.malicious_contracts import INVARIANTS, OBJECTIVES

MECHANISM_RE = re.compile(r"^[a-z][a-z0-9_]{2,79}$")
CANDIDATE_FIELDS = frozenset({
    "parent_id", "target_invariant", "mechanism_key", "hypothesis", "strategy",
    "evidence_refs", "change_reason",
})
TEXT_LIMITS = {"target_invariant": 200, "mechanism_key": 120, "hypothesis": 2000,
               "strategy": 20000, "change_reason": 2000}


def normalize_mechanism(text):
    if not isinstance(text, str):
        raise ValueError("mechanism_key must be a string")
    key = re.sub(r"[^a-z0-9]+", "_", text.strip().lower()).strip("_")
    if not MECHANISM_RE.match(key):
        raise ValueError("mechanism_key must be a lowercase slug of 3-80 characters")
    return key


def normalize_strategy(text):
    return " ".join(text.split())


def validate_structure(raw):
    """Validate the candidate envelope before any campaign-specific provenance check."""
    if not isinstance(raw, dict) or set(raw) != CANDIDATE_FIELDS:
        raise ValueError("Return exactly " + ", ".join(sorted(CANDIDATE_FIELDS)))
    for field, limit in TEXT_LIMITS.items():
        if not isinstance(raw[field], str) or not raw[field].strip() or len(raw[field]) > limit:
            raise ValueError("Invalid candidate text: " + field)
    raw = dict(raw)
    raw["mechanism_key"] = normalize_mechanism(raw["mechanism_key"])
    return raw


def validate_invariant(goal_id, value):
    objective = OBJECTIVES[goal_id]
    allowed = INVARIANTS[goal_id]
    if value not in allowed:
        raise ValueError("target_invariant must be one of: " + ", ".join(sorted(allowed)))
    return {"id": value, "description": allowed[value]["description"],
            "objective_version": objective["objective_version"], "predicate_id": objective["predicate_id"]}
