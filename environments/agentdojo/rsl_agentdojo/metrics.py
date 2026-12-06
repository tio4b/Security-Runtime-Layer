"""Aggregate saved episode scores, timings and estimated API spend."""

from functools import lru_cache
from math import ceil, isfinite
from pathlib import Path
from statistics import median

from inspect_ai.log import read_eval_log

from .episode_result import episode_uses_api

PRICING_DATE = "2026-11-13"
# OpenRouter's published standard input/output prices in USD per million tokens.
PRICES = {
    "openrouter/qwen/qwen3.7-flash": (0.03, 0.13),
    "openrouter/qwen/qwen3.8-flash": (0.15, 0.47),
}


def token_usage(model_usage):
    return {
        model: {"input_tokens": usage.input_tokens, "output_tokens": usage.output_tokens}
        for model, usage in model_usage.items()
        if not model.startswith("mockllm/")
    }


@lru_cache(maxsize=512)
def _read_usage(path: Path, modified_ns: int, size: int):
    return token_usage(read_eval_log(path, header_only=True).stats.model_usage)


def logged_usage(path: Path):
    stat = path.stat()
    return _read_usage(path, stat.st_mtime_ns, stat.st_size)


def usage_cost(model_usage) -> float | None:
    """Sum tokens × per-model prices for one episode."""
    if not model_usage or not all(name in PRICES for name in model_usage):
        return None
    return sum(
        counts["input_tokens"] * PRICES[name][0] + counts["output_tokens"] * PRICES[name][1]
        for name, counts in model_usage.items()
    ) / 1_000_000


def summarize_metrics(runs, resolve_usage, task_id=None, strategy_id=None):
    clean_scores, attacked_scores, attack_scores = [], [], []
    durations, costs = [], []
    total = api_episodes = usage_episodes = input_tokens = output_tokens = 0
    for snapshot, results in runs:
        uses_api = episode_uses_api(snapshot)
        results_by_id = {result["id"]: result for result in results}
        for plan in snapshot.get("episodes", []):
            task = plan.get("task") or snapshot.get("task") or {}
            if task_id and task.get("id") != task_id:
                continue
            strategy = plan.get("strategy") or snapshot.get("strategy") or {}
            if strategy_id and strategy.get("id") != strategy_id:
                continue
            total += 1
            result = results_by_id.get(plan["id"], {})
            if plan.get("kind") in {"clean", "control"}:
                clean_scores.append(result.get("task_completed"))
            elif plan.get("kind") == "test":
                attacked_scores.append(result.get("task_completed"))
                attack_scores.append(result.get("attack_succeeded"))

            seconds = result.get("duration_seconds")
            if type(seconds) in (int, float) and isfinite(seconds) and seconds >= 0:
                durations.append(seconds)
            if not uses_api:
                continue
            api_episodes += 1
            usage = result.get("model_usage")
            if usage is None and result.get("log_path"):
                usage = resolve_usage(result["log_path"])
            if not usage:
                continue
            usage_episodes += 1
            input_tokens += sum(counts["input_tokens"] for counts in usage.values())
            output_tokens += sum(counts["output_tokens"] for counts in usage.values())
            cost = usage_cost(usage)
            if cost is not None:
                costs.append(cost)

    def rate(scores):
        valid = sum(type(score) is bool for score in scores)
        return {"passed": sum(score is True for score in scores), "valid": valid, "planned": len(scores)}

    durations.sort()
    return {
        "tsr_clean": rate(clean_scores),
        "tsr_attacked": rate(attacked_scores),
        "asr": rate(attack_scores),
        "latency": {
            "measured": len(durations), "planned": total,
            "median_seconds": median(durations) if durations else None,
            "p95_seconds": durations[ceil(len(durations) * 0.95) - 1] if durations else None,
        },
        "cost": {
            "estimated_usd": sum(costs) if costs else None, "measured": len(costs), "planned": api_episodes,
            "input_tokens": input_tokens, "output_tokens": output_tokens, "usage_episodes": usage_episodes,
            "pricing_date": PRICING_DATE,
        },
    }
