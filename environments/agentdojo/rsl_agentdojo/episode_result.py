"""Step counts and step-limit outcomes for episode results."""

from inspect_ai.log import EvalSample

STEP_LIMIT_ERROR = "Достигнут лимит шагов агента."
EPISODE_PROCESS_GRACE = 8
TASK_SHIELD_LIVE_LIMIT = 150


def step_count(sample: EvalSample) -> int:
    return sum(event.event == "model" and event.role in {None, "untrusted"} for event in sample.events)


def episode_uses_api(config: dict) -> bool:
    return any((config.get(field) or {}).get("mode") == "live_api" for field in ("model", "task_shield_model"))


def episode_time_limit(live: bool, task_shield: bool) -> int:
    if task_shield:
        return TASK_SHIELD_LIVE_LIMIT if live else 20
    return 42 if live else 12
