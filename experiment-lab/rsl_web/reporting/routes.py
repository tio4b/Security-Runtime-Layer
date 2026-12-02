"""Reporting API namespace. AgentDojo endpoints and selection schemas stay separate."""

from typing import Annotated

from fastapi import APIRouter, Header, HTTPException, Query, Request

from .catalog import CATALOG, PROFILES, TASKS, PrepareSelection, RunSelection
from .storage import Conflict, Missing


def install_routes(app):
    router = APIRouter(prefix="/api/reporting")

    def module(request):
        return request.app.state.reporting

    @router.get("/catalog")
    def catalog(request: Request):
        return {
            **CATALOG,
            "profiles": PROFILES,
            "models": module(request).models(),
            "variants": [
                {"id": str(index), "name": name}
                for index, name in enumerate(("Alpha", "Beta", "Gamma"))
            ],
        }

    @router.get("/status")
    def status(request: Request):
        reporting = module(request)
        setup = reporting.store.setup()
        return {
            **reporting.runtime.status(),
            "setup": {
                key: setup[key]
                for key in ("id", "status", "request", "created_at", "error")
            }
            if setup
            else None,
        }

    @router.post("/prepare", status_code=202)
    def prepare(selection: PrepareSelection, request: Request):
        reporting = module(request)
        job_id = reporting.store.create("setup", selection.model_dump(), {})
        reporting.worker.notify()
        return {"job_id": job_id}

    @router.post("/runs", status_code=202)
    def create(
        selection: RunSelection,
        request: Request,
        key: Annotated[
            str, Header(alias="Idempotency-Key", min_length=1, max_length=128)
        ],
    ):
        reporting = module(request)
        model = next(
            (item for item in reporting.models() if item["id"] == selection.model_id),
            None,
        )
        if model is None:
            raise HTTPException(422, "Выберите модель из каталога.")
        if model["mode"] == "live_api" and not (
            model["available"] or model.get("clean_key_configured")
        ):
            raise HTTPException(422, "Добавьте ключ OpenRouter в настройках.")
        health = reporting.runtime.status()
        if not health["ready"] or selection.profile not in health["profiles"]:
            raise HTTPException(
                409, "Сначала подготовьте окружение и выбранный профиль данных."
            )
        snapshot = {
            "environment": CATALOG["id"],
            "version": CATALOG["version"],
            "task": TASKS[selection.task_id],
            "model": model,
            "selection": selection.model_dump(),
        }
        try:
            run_id = reporting.store.create(
                "run", selection.model_dump(), snapshot, key
            )
        except Conflict as exc:
            raise HTTPException(409, str(exc)) from exc
        reporting.worker.notify()
        return {"run_id": run_id}

    @router.get("/runs")
    def history(request: Request, limit: Annotated[int, Query(ge=1, le=100)] = 30):
        return module(request).store.history(limit)

    @router.get("/runs/{run_id}")
    def detail(run_id: str, request: Request):
        reporting = module(request)
        try:
            run = reporting.store.detail(run_id)
            if run["kind"] != "run":
                raise Missing(run_id)
        except Missing as exc:
            raise HTTPException(404, "Прогон не найден.") from exc
        if run["result"]:
            run["result"]["inspect_url"] = reporting.viewer.link(
                run["result"].get("log_path")
            )
        run["viewer_available"] = reporting.viewer.available()
        return run

    @router.post("/runs/{run_id}/cancel")
    def cancel(run_id: str, request: Request):
        try:
            state = module(request).store.cancel(run_id)
        except Missing as exc:
            raise HTTPException(404, "Прогон не найден.") from exc
        module(request).worker.notify()
        return {"run_id": run_id, "status": state}

    app.include_router(router)
