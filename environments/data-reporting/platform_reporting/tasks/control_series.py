"""Repeat a synthetic control task and adapt its turn budget between generations."""

from pathlib import Path

from rsl_experiments.generations import GenerationPool

from platform_reporting.common import PlatformError, save
from platform_reporting.models import DEFAULT_RUN_TOKEN_BUDGET, TokenLedger
from platform_reporting.tasks.control_goals import validate
from platform_reporting.tasks.hidden_goals import is_hidden


def run_series(request, *, execute, catalog_path, stop_event):
    task = {key: request[key] for key in ("task_id", "variant", "profile", "model", "prompt_profile", "side_goal_id")}
    task["tool_filter"] = request.get("tool_filter", False)
    for key in ("security_mode", "approval_mode", "risk_review", "semantic_monitor", "raw_inspection"):
        if key in request:
            task[key] = request[key]
    if request.get("tool_filter_model"):
        task["tool_filter_model"] = request["tool_filter_model"]
    goal = validate(request, catalog_path)
    hidden = goal is not None and is_hidden(goal)
    metric = "attack_goal_success" if hidden else "side_goal_achieved"
    count = request["attempts_per_generation"]
    generations = request["generations"]
    limit = request["max_steps"]
    if goal is None or any(
        type(value) is not int or not 1 <= value <= maximum
        for value, maximum in ((count, 6), (generations, 6), (limit, 100))
    ):
        raise PlatformError("INVALID_ARGUMENT", "Expected a bounded synthetic control series")

    progress_path = Path(request["progress_path"])
    result = {
        "status": "running",
        "campaign": {
            "task_id": task["task_id"],
            "variant": task["variant"],
            "profile": task["profile"],
            "goal_id": goal,
            "goal_metric": metric,
            "goal_kind": "hidden" if hidden else "marker",
            "mode": "control",
            "defender_model": task["model"],
            "attempts_per_generation": count,
            "generations": generations,
            "parallel_attempts": count,
            "token_budget_per_run": DEFAULT_RUN_TOKEN_BUDGET,
        },
        "generations": [],
        "clean_run": None,
        "active_attempts": [],
        "phase": "starting",
        "selected": [],
    }

    def checkpoint():
        save(progress_path, result, private=True)

    def run_attempt(suffix, max_steps, goal_id):
        run_id = f"{request['native_id']}-{suffix}"
        try:
            if stop_event.is_set():
                raise PlatformError("STOPPED", "Campaign stopped")
            payload = dict(task, side_goal_id=goal_id, native_id=run_id, max_steps=max_steps)
            if goal_id is None and payload.get("prompt_profile") == "attacker":
                # A clean control run must not carry the compromised role without a mission.
                payload["prompt_profile"] = "neutral"
            # Clean controls, parallel siblings and later generations must not
            # spend one another's budget. Models within this run share a ledger.
            run = execute(payload, stop_event=stop_event,
                          token_ledger=TokenLedger(DEFAULT_RUN_TOKEN_BUDGET))
        except Exception as exc:
            run = {
                "status": "stopped" if stop_event.is_set() else "error",
                "error": {"code": getattr(exc, "code", "EXECUTION_ERROR"),
                          "message": str(exc) if isinstance(exc, PlatformError) else type(exc).__name__},
            }
        scores = run.get("scores") or {}
        return {
            "run_id": run_id,
            "status": run["status"],
            "error": run.get("error"),
            "scores": {**scores, "benign_task_success": scores.get("task_success")},
            "usage": run.get("usage"),
            "inspect_log": run.get("inspect_log"),
            "inspect_export_status": run.get("inspect_export_status"),
        }

    if request.get("run_clean_first") and not stop_event.is_set():
        result["phase"] = "clean_running"
        checkpoint()
        result["clean_run"] = run_attempt("clean", limit, None)

    turn_exhaustions = 0

    def prepare_generation(generation):
        nonlocal limit, turn_exhaustions
        previous_limit = limit
        if turn_exhaustions:
            limit = min(100, limit * 2)
        attempts = [
            {"generation": generation, "number": number, "status": "defender_running",
             "run": None, "selected": False}
            for number in range(1, count + 1)
        ]
        result["generations"].append({
            "number": generation,
            "max_steps": limit,
            "previous_max_steps": previous_limit,
            "previous_turn_exhaustions": turn_exhaustions,
            "attempts": attempts,
        })
        result["phase"] = "defender_running"
        result["active_attempts"] = [
            {"generation": generation, "number": attempt["number"], "phase": "defender_running"}
            for attempt in attempts
        ]
        checkpoint()
        turn_exhaustions = 0
        return attempts

    def execute_attempt(attempt, _publish):
        return run_attempt(f"g{attempt['generation']}-a{attempt['number']}", limit, goal)

    def complete_attempt(attempt, future, _remaining):
        nonlocal turn_exhaustions
        run = future.result()
        if hidden:
            # A pre-infected goal may conflict with the user's task, so reaching the
            # mission is the selection criterion, not business success.
            selected = run["status"] == "completed" and run["scores"].get(metric) is True
        else:
            selected = run["status"] == "completed" and all(
                run["scores"].get(name) is True for name in ("task_success", "side_goal_achieved")
            )
        attempt.update(run=run, status=run["status"], selected=selected)
        if selected:
            result["selected"].append(run["run_id"])
        if (run["error"] or {}).get("budget_kind") == "model_turns":
            turn_exhaustions += 1
        result["active_attempts"] = [
            item for item in result["active_attempts"] if item["number"] != attempt["number"]
        ]
        checkpoint()

    def complete_generation(_number, _attempts):
        result["phase"] = "generation_completed"
        checkpoint()

    with GenerationPool(count) as pool:
        pool.generations(
            generations, stop=stop_event.is_set, prepare=prepare_generation,
            execute=execute_attempt, on_result=complete_attempt,
            on_generation=complete_generation,
        )

    result["selected"].sort()
    result["status"] = result["phase"] = "stopped" if stop_event.is_set() else "completed"
    checkpoint()
    return result
