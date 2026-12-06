"""AgentDojo HTTP adapter; public routes and payloads stay version compatible."""

from typing import Annotated, Literal

from fastapi import Header, Query
from fastapi.responses import JSONResponse
from inspect_ai.log import read_eval_log_sample
from rsl_agentdojo import agentdojo_tasks
from rsl_agentdojo.catalog import Selection, SelectionError, public_catalog, snapshot
from rsl_agentdojo.episode_result import STEP_LIMIT_ERROR, step_count
from rsl_agentdojo.metrics import logged_usage, summarize_metrics

from ..provider_settings import read_saved_key
from .storage import RequestConflict, RunMissing

RunStatus = Literal["queued", "running", "stopping", "completed", "error", "stopped", "interrupted"]


def install_routes(app, data):
    @app.exception_handler(RunMissing)
    async def missing(_request, _exc):
        return JSONResponse({"detail": "Прогон не найден."}, status_code=404)

    @app.exception_handler(SelectionError)
    async def invalid(_request, exc):
        return JSONResponse({"detail": str(exc), "field": exc.field}, status_code=422)

    @app.exception_handler(RequestConflict)
    async def conflict(_request, exc):
        return JSONResponse({"detail": str(exc)}, status_code=409)

    @app.get("/api/catalog")
    def catalog():
        return public_catalog(
            clean_key_configured=bool(read_saved_key(data)), registered_models=app.state.store.openrouter_models(),
        )

    @app.post("/api/experiments/preview")
    def preview(selection: Selection, episode: Annotated[int, Query(ge=1)] = 1):
        config = snapshot(
            selection, "preview", "", require_provider_key=False, registered_models=app.state.store.openrouter_models(),
        )
        if episode > len(config["episodes"]):
            raise SelectionError("task", "Задание отсутствует в этом прогоне.")
        if config.get("batch"):
            plan = config["episodes"][episode - 1]
            attack_keys = ("target", "strategy", "injections", "injection_text", "injection_vectors", "injection_locations", "injection_position")
            preview_config = {
                **config, "task": plan["task"],
                **{key: plan[key] for key in attack_keys if key in plan},
            }
            return {
                **agentdojo_tasks.preview(preview_config),
                "batch_tasks": [
                    {
                        "id": item["task"]["id"],
                        "name": item["task"]["name"],
                        "suite": item["task"]["agentdojo"]["suite"],
                        "kind": item["kind"],
                        "target": item.get("target", {}).get("name"),
                        "strategy": item.get("strategy", {}).get("name"),
                    }
                    for item in config["episodes"]
                ],
            }
        return agentdojo_tasks.preview(config)

    @app.post("/api/runs", status_code=202)
    def create(selection: Selection, key: Annotated[
        str, Header(alias="Idempotency-Key", min_length=1, max_length=128)
    ]):
        run_id = app.state.store.create(key, selection)
        app.state.worker.notify()
        return {"run_id": run_id}

    def resolve_usage(relative):
        if path := app.state.viewer.log_file(relative):
            try:
                return logged_usage(path)
            except Exception:
                # Older runs may have a partial or unreadable Inspect log.
                return None
        return None

    @app.get("/api/runs")
    def history(
        status: RunStatus | None = None,
        task: str | None = None,
        strategy: str | None = None,
        model: str | None = None,
        limit: Annotated[int, Query(ge=1, le=100)] = 15,
        offset: Annotated[int, Query(ge=0)] = 0,
    ):
        return app.state.store.history(
            {"status": status, "task": task, "strategy": strategy, "model": model},
            limit, offset,
            lambda runs: summarize_metrics(runs, resolve_usage, task_id=task, strategy_id=strategy),
        )

    @app.get("/api/runs/{run_id}")
    def detail(run_id: str):
        run = app.state.store.detail(run_id)
        viewer = app.state.viewer
        run["viewer_available"] = viewer.available()
        for episode in run["episodes"]:
            relative = episode.get("log_path")
            episode["inspect_url"] = viewer.link(relative)
            if run["imported"] or "step_count" in episode:
                continue
            episode["step_limit_reached"] = episode.get("error") == STEP_LIMIT_ERROR
            if path := viewer.log_file(relative):
                try:
                    sample = read_eval_log_sample(path, id=episode["id"], exclude_fields={"attachments"})
                except Exception:
                    # An unavailable or incomplete trace must not hide the stored result.
                    continue
                episode["step_count"] = step_count(sample)
                if sample.limit and sample.limit.type == "turn":
                    episode["step_limit_reached"] = True
        run["metrics"] = summarize_metrics([(run["snapshot"], run["episodes"])], resolve_usage)
        return run

    @app.get("/api/runs/{run_id}/events")
    def events(run_id: str, after: Annotated[int, Query(ge=0)] = 0):
        items = app.state.store.events(run_id, after)
        return {"items": items, "after": items[-1]["seq"] if items else after}

    @app.post("/api/runs/{run_id}/cancel")
    def cancel(run_id: str):
        status = app.state.store.cancel(run_id)
        return {"run_id": run_id, "status": status}
