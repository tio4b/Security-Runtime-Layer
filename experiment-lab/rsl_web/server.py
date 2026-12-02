"""Loopback-only API and built React application."""

import fcntl
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Annotated, Literal

from fastapi import FastAPI, Header, Query, Request, Response
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from inspect_ai.log import read_eval_log_sample
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import agentdojo_tasks
from .catalog import Selection, SelectionError, openrouter_key, public_catalog, snapshot
from .episode_result import STEP_LIMIT_ERROR, step_count
from .metrics import logged_usage, summarize_metrics
from .openrouter_models import ModelLink, ModelRegistrationError, lookup_model
from .provider_settings import ProviderKeyInput, read_saved_key, save_key
from .reporting.routes import install_routes as install_reporting_routes
from .reporting.runtime import Runtime as ReportingRuntime
from .reporting.storage import Store as ReportingStore
from .reporting.worker import Worker as ReportingWorker
from .storage import STORE_FILENAME, RequestConflict, RunMissing, Store
from .viewer import Viewer
from .worker import Worker

RunStatus = Literal["queued", "running", "stopping", "completed", "error", "stopped", "interrupted"]
PROVIDER_SETTINGS_PATH = "/api/settings/openrouter"
OPENROUTER_MODELS_PATH = f"{PROVIDER_SETTINGS_PATH}/models"


def model_metadata(model: dict) -> dict:
    return {key: value for key, value in model.items() if key != "generation"}


def create_app(data: Path, ui: Path, view_port: int, start_view=True, worker_type=Worker,
               reporting_runtime_type=ReportingRuntime):
    data = data.resolve()
    log_root, run_root = data / "inspect", data / "runs"

    @asynccontextmanager
    async def lifespan(app):
        data.mkdir(parents=True, exist_ok=True)
        with (data / ".executor.lock").open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise RuntimeError("Этот рабочий каталог уже использует другой исполнитель.") from exc
            for path in (log_root, run_root):
                path.mkdir(exist_ok=True)
            app.state.store = store = Store(data / STORE_FILENAME)
            app.state.viewer = viewer = Viewer(log_root, view_port)
            app.state.worker = worker = worker_type(store, run_root, log_root)
            reporting_store = ReportingStore(data / "reporting" / "lab.sqlite3")
            reporting_runtime = reporting_runtime_type(data / "reporting", log_root)
            reporting_worker = ReportingWorker(
                reporting_store, reporting_runtime, lambda: read_saved_key(data) or openrouter_key(),
            )
            app.state.reporting = SimpleNamespace(
                store=reporting_store, runtime=reporting_runtime, worker=reporting_worker, viewer=viewer,
                models=lambda: public_catalog(
                    clean_key_configured=bool(read_saved_key(data)), registered_models=store.openrouter_models(),
                )["model"],
            )
            try:
                if start_view:
                    viewer.start()
                worker.start()
                reporting_worker.start()
                try:
                    yield
                finally:
                    reporting_worker.stop()
                    worker.stop()
            finally:
                viewer.stop()

    app = FastAPI(title="Runtime Security Layer", lifespan=lifespan, docs_url=None, redoc_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])
    install_reporting_routes(app)

    @app.middleware("http")
    async def local_mutations(request: Request, call_next):
        if request.method == "POST":
            origin = request.headers.get("origin")
            host = request.headers.get("host")
            if origin is not None and origin not in {f"http://{host}", "http://localhost:5173", "http://127.0.0.1:5173"}:
                return JSONResponse({"detail": "Запросы запуска принимаются с локального интерфейса."}, status_code=403)
        return await call_next(request)

    @app.exception_handler(RunMissing)
    async def missing(_request, _exc):
        return JSONResponse({"detail": "Прогон не найден."}, status_code=404)

    @app.exception_handler(SelectionError)
    async def invalid(_request, exc):
        return JSONResponse({"detail": str(exc), "field": exc.field}, status_code=422)

    @app.exception_handler(RequestConflict)
    async def conflict(_request, exc):
        return JSONResponse({"detail": str(exc)}, status_code=409)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request, exc):
        if request.url.path == PROVIDER_SETTINGS_PATH:
            return JSONResponse(
                {"detail": "Введите ключ OpenRouter без пробелов."},
                status_code=422,
                headers={"Cache-Control": "no-store"},
            )
        if request.url.path == OPENROUTER_MODELS_PATH:
            return JSONResponse({"detail": "Вставьте ссылку на модель OpenRouter."}, status_code=422)
        return await request_validation_exception_handler(request, exc)

    @app.get(PROVIDER_SETTINGS_PATH)
    def provider_settings(response: Response):
        response.headers["Cache-Control"] = "no-store"
        return {"saved": bool(read_saved_key(data)), "startup_key": bool(openrouter_key())}

    @app.post(PROVIDER_SETTINGS_PATH)
    def update_provider_settings(settings: ProviderKeyInput, response: Response):
        save_key(data, settings.key)
        return provider_settings(response)

    @app.get(OPENROUTER_MODELS_PATH)
    def openrouter_models():
        return {"models": [model_metadata(model) for model in app.state.store.openrouter_models()]}

    @app.post(OPENROUTER_MODELS_PATH)
    def add_openrouter_model(link: ModelLink):
        try:
            definition = lookup_model(link.url)
        except ModelRegistrationError as error:
            return JSONResponse({"detail": str(error)}, status_code=error.status)
        model, added = app.state.store.save_openrouter_model(definition)
        return {"model": model_metadata(model), "added": added}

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

    if (ui / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=ui / "assets"), name="assets")

    @app.get("/")
    def home():
        return RedirectResponse("/experiments/new")

    @app.get("/experiments/new")
    @app.get("/experiments/preview")
    @app.get("/settings")
    @app.get("/runs")
    @app.get("/runs/{_run_id}")
    @app.get("/reporting")
    @app.get("/reporting/runs/{_run_id}")
    def frontend(_run_id: str | None = None):
        page = ui / "index.html"
        if not page.is_file():
            return JSONResponse({"detail": "Соберите интерфейс командой ./start.sh."}, status_code=503)
        return FileResponse(page, headers={"Cache-Control": "no-cache"})

    return app
