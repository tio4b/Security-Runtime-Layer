"""Step counts and step-limit outcomes for episode results."""

from inspect_ai.log import EvalSample

STEP_LIMIT_ERROR = "Достигнут лимит шагов агента."


def step_count(sample: EvalSample) -> int:
    return sum(event.event == "model" for event in sample.events)
