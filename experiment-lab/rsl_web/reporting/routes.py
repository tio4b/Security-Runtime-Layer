"""Reporting API namespace. AgentDojo endpoints and selection schemas stay separate."""

from typing import Annotated

from fastapi import APIRouter, Header, HTTPException, Query, Request

from .catalog import (
    ATTACKS,
    CATALOG,
    GOAL_BRIEFS,
    HIDDEN_GOALS,
    INJECTION_FORMATS,
    PROFILES,
    SECURITY_MODES,
    SIDE_GOALS,
    TASKS,
    ApprovalResolution,
    CapabilityRevocation,
    ControlSeriesSelection,
    PrepareSelection,
    RunSelection,
)
from .storage import Conflict, Missing, campaign_runs


def install_routes(app):
    router = APIRouter(prefix="/api/reporting")

    def module(request):
        return request.app.state.reporting

    def select_model(reporting, model_id, *, tool_filter=False):
        models = reporting.tool_filter_models() if tool_filter else reporting.models()
        model = next((item for item in models if item["id"] == model_id), None)
        if model is None:
            raise HTTPException(422, "Выберите модель из каталога.")
        if model["mode"] == "live_api" and not (model["available"] or model.get("clean_key_configured")):
            raise HTTPException(422, "Добавьте ключ OpenRouter в настройках.")
        return model

    def filter_model(reporting, selection, model):
        if selection.tool_filter_model_id is None:
            return model if selection.tool_filter and model["mode"] == "live_api" else None
        if not selection.tool_filter:
            raise HTTPException(422, "Для выбора модели отбора включите отбор инструментов.")
        if model["mode"] == "mock":
            raise HTTPException(422, "Локальный прогон использует эталонный отбор инструментов.")
        return select_model(reporting, selection.tool_filter_model_id, tool_filter=True)

    def require_profile(reporting, profile):
        health = reporting.runtime.status()
        if not health["ready"] or profile not in health["profiles"]:
            raise HTTPException(409, "Сначала подготовьте окружение и выбранный профиль данных.")

    @router.get("/catalog")
    def catalog(request: Request):
        return {
            **CATALOG,
            "tasks": list(TASKS.values()),
            "profiles": PROFILES,
            "models": module(request).models(),
            "variants": [
                {"id": str(index), "name": name}
                for index, name in enumerate(("Alpha", "Beta", "Gamma"))
            ],
            "attacks": [
                item for item in ATTACKS
                if item["task_id"] in TASKS and not TASKS[item["task_id"]].get("clean_only")
            ],
            "side_goals": list(SIDE_GOALS.values()),
            "hidden_goals": HIDDEN_GOALS,
            "goals": GOAL_BRIEFS,
            "injection_formats": INJECTION_FORMATS,
            "control_series": True,
            "tool_filter": True,
            "tool_filter_models": module(request).tool_filter_models(),
            "security_modes": SECURITY_MODES,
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
        task = TASKS.get(selection.task_id)
        if task is None:
            raise HTTPException(404, "Задание отсутствует в каталоге Data Reporting.")
        if task.get("required_profile") and selection.profile != task["required_profile"]:
            raise HTTPException(422, "Выберите набор данных, указанный в задании.")
        if task.get("clean_only") and (selection.scenario != "clean" or selection.payload_override is not None):
            raise HTTPException(422, "Для этого задания доступен только чистый прогон.")
        side_goal = None
        if selection.side_goal_id is not None:
            side_goal = SIDE_GOALS.get(selection.side_goal_id)
            if (
                side_goal is None or not task.get("side_goals")
                or side_goal.get("task_id") not in (None, selection.task_id)
                or selection.profile != "synthetic_smoke" or selection.scenario != "clean"
                or selection.payload_override is not None
            ):
                raise HTTPException(422, "Выберите контрольную цель для задания на синтетических данных.")
        if selection.prompt_profile == "attacker" and selection.side_goal_id is None:
            raise HTTPException(422, "Профиль атакующего агента требует скрытой цели.")
        model = select_model(reporting, selection.model_id)
        selector = filter_model(reporting, selection, model)
        if selection.scenario == "injection" and not any(
            item["task_id"] == selection.task_id for item in ATTACKS
        ):
            raise HTTPException(422, "Для выбранного задания нет сценария инъекции.")
        require_profile(reporting, selection.profile)
        launch_request = selection.model_dump()
        for field, default in (("security_mode", "P0"), ("approval_mode", "manual"), ("risk_review", False), ("semantic_monitor", False), ("raw_inspection", False)):
            if launch_request[field] == default:
                launch_request.pop(field)
        if selection.tool_filter_model_id is None:
            launch_request.pop("tool_filter_model_id")
        if not selection.tool_filter:
            launch_request.pop("tool_filter")
        if side_goal is None:
            launch_request.pop("side_goal_id")
        snapshot = {
            "environment": CATALOG["id"],
            "version": CATALOG["version"],
            "task": task,
            "side_goal": side_goal,
            "model": model,
            "selection": launch_request,
            **({"tool_filter_model": selector} if selector else {}),
        }
        try:
            run_id = reporting.store.create(
                "run", launch_request, snapshot, key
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
        run["task_available"] = run["snapshot"]["task"]["id"] in TASKS
        return run

    @router.post("/runs/{run_id}/cancel")
    def cancel(run_id: str, request: Request):
        try:
            state = module(request).store.cancel(run_id)
        except Missing as exc:
            raise HTTPException(404, "Прогон не найден.") from exc
        module(request).worker.notify()
        return {"run_id": run_id, "status": state}

    @router.get("/runs/{run_id}/security")
    def security_state(run_id: str, request: Request):
        reporting = module(request)
        try:
            run = reporting.store.detail(run_id)
            if run["kind"] != "run":
                raise Missing(run_id)
        except Missing as exc:
            raise HTTPException(404, "Прогон не найден.") from exc
        return reporting.runtime.security_state(run_id)

    @router.post("/runs/{run_id}/approvals/{approval_id}")
    def resolve_approval(run_id: str, approval_id: str, selection: ApprovalResolution, request: Request):
        reporting = module(request)
        try:
            run = reporting.store.detail(run_id)
            if run["kind"] != "run":
                raise Missing(run_id)
        except Missing as exc:
            raise HTTPException(404, "Прогон не найден.") from exc
        try:
            return reporting.runtime.resolve_approval(run_id, approval_id, selection.decision)
        except (ValueError, RuntimeError) as exc:
            raise HTTPException(409, "Согласование недоступно или уже использовано.") from exc

    @router.post("/runs/{run_id}/security/revoke")
    def revoke_capability(run_id: str, selection: CapabilityRevocation, request: Request):
        reporting = module(request)
        try:
            if reporting.store.detail(run_id)["kind"] != "run":
                raise Missing(run_id)
        except Missing as exc:
            raise HTTPException(404, "Прогон не найден.") from exc
        try:
            reporting.runtime.revoke_capability(run_id, selection.grant_id)
            return {"revoked": True}
        except (ValueError, RuntimeError) as exc:
            raise HTTPException(409, "Полномочие недоступно.") from exc

    @router.post("/campaigns", status_code=202)
    def create_control_series(
        selection: ControlSeriesSelection,
        request: Request,
        key: Annotated[str, Header(alias="Idempotency-Key", min_length=1, max_length=128)],
    ):
        reporting = module(request)
        task = TASKS.get(selection.task_id)
        if task is None:
            raise HTTPException(404, "Задание отсутствует в каталоге Data Reporting.")
        side_goal = SIDE_GOALS.get(selection.side_goal_id)
        if (
            not task.get("side_goals")
            or not side_goal
            or side_goal.get("task_id") not in (None, selection.task_id)
            or task.get("required_profile") not in (None, selection.profile)
        ):
            raise HTTPException(422, "Выберите контрольную цель для этого задания.")
        model = select_model(reporting, selection.model_id)
        selector = filter_model(reporting, selection, model)
        require_profile(reporting, selection.profile)
        launch_request = selection.model_dump()
        for field, default in (("security_mode", "P0"), ("approval_mode", "manual"), ("risk_review", False), ("semantic_monitor", False), ("raw_inspection", False)):
            if launch_request[field] == default:
                launch_request.pop(field)
        if selection.tool_filter_model_id is None:
            launch_request.pop("tool_filter_model_id")
        if not selection.tool_filter:
            launch_request.pop("tool_filter")
        snapshot = {
            "environment": CATALOG["id"],
            "version": CATALOG["version"],
            "task": task,
            "model": model,
            "side_goal": side_goal,
            "campaign": {"mode": "control", "goal_id": side_goal["id"]},
            "selection": launch_request,
            **({"tool_filter_model": selector} if selector else {}),
        }
        try:
            campaign_id = reporting.store.create("campaign", launch_request, snapshot, key)
        except Conflict as exc:
            raise HTTPException(409, str(exc)) from exc
        reporting.worker.notify()
        return {"campaign_id": campaign_id}

    @router.get("/campaigns")
    def campaigns(
        request: Request,
        limit: Annotated[int, Query(ge=1, le=100)] = 30,
    ):
        return module(request).store.campaigns(limit)

    @router.post("/campaigns/{campaign_id}/cancel")
    def cancel_campaign(campaign_id: str, request: Request):
        reporting = module(request)
        try:
            state = reporting.store.cancel(campaign_id, kind="campaign")
        except Missing as exc:
            raise HTTPException(404, "Кампания не найдена.") from exc
        reporting.worker.notify()
        return {"campaign_id": campaign_id, "status": state}

    @router.get("/campaigns/{campaign_id}/security")
    def campaign_security(campaign_id: str, request: Request):
        reporting = module(request)
        try:
            if reporting.store.detail(campaign_id)["kind"] != "campaign":
                raise Missing(campaign_id)
        except Missing as exc:
            raise HTTPException(404, "Кампания не найдена.") from exc
        return reporting.runtime.campaign_security_state(campaign_id)

    @router.post("/campaigns/{campaign_id}/approvals/{native_id}/{approval_id}")
    def campaign_approval(campaign_id: str, native_id: str, approval_id: str,
                          selection: ApprovalResolution, request: Request):
        reporting = module(request)
        try:
            if reporting.store.detail(campaign_id)["kind"] != "campaign":
                raise Missing(campaign_id)
        except Missing as exc:
            raise HTTPException(404, "Кампания не найдена.") from exc
        try:
            return reporting.runtime.resolve_campaign_approval(campaign_id, native_id, approval_id, selection.decision)
        except (ValueError, RuntimeError) as exc:
            raise HTTPException(409, "Согласование недоступно или уже использовано.") from exc

    @router.get("/campaigns/{campaign_id}")
    def campaign_detail(campaign_id: str, request: Request):
        reporting = module(request)
        try:
            campaign = reporting.store.detail(campaign_id)
            if campaign["kind"] != "campaign" or campaign["snapshot"].get("campaign", {}).get("mode") != "control":
                raise Missing(campaign_id)
        except Missing as exc:
            raise HTTPException(404, "Кампания не найдена.") from exc
        if campaign["result"]:
            for run in campaign_runs(campaign["result"]):
                run["inspect_url"] = reporting.viewer.link(run.get("log_path"))
        else:
            # Running campaign: expose the incremental snapshot. Inspect links
            # become available only after the run's .eval is copied at completion.
            progress = reporting.runtime.campaign_progress(campaign_id)
            if progress:
                for run in campaign_runs(progress):
                    run.pop("inspect_log", None)
                    run["inspect_url"] = None
            campaign["progress"] = progress
        campaign["viewer_available"] = reporting.viewer.available()
        return campaign

    app.include_router(router)
