"""Loopback-only API and built React application."""

import fcntl
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace

from fastapi import FastAPI, Request, Response
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from rsl_experiments.models import openrouter_key, public_models
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .agentdojo.routes import install_routes as install_agentdojo_routes
from .agentdojo.storage import STORE_FILENAME, Store
from .agentdojo.worker import Worker
from .openrouter_models import ModelLink, ModelRegistrationError, lookup_model
from .provider_settings import ProviderKeyInput, read_saved_key, save_key
from .reporting.routes import install_routes as install_reporting_routes
from .reporting.runtime import Runtime as ReportingRuntime
from .reporting.storage import Store as ReportingStore
from .reporting.worker import Worker as ReportingWorker
from .viewer import Viewer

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
                models=lambda: [model for model in public_models(
                    clean_key_configured=bool(read_saved_key(data)), registered_models=store.openrouter_models(),
                ) if model.get("supports_tools", True)],
                tool_filter_models=lambda: [model for model in public_models(
                    clean_key_configured=bool(read_saved_key(data)), registered_models=store.openrouter_models(),
                ) if model["mode"] == "live_api"],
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
    install_agentdojo_routes(app, data)
    install_reporting_routes(app)

    @app.middleware("http")
    async def local_mutations(request: Request, call_next):
        if request.method == "POST":
            origin = request.headers.get("origin")
            host = request.headers.get("host")
            if origin is not None and origin not in {f"http://{host}", "http://localhost:5173", "http://127.0.0.1:5173"}:
                return JSONResponse({"detail": "Запросы запуска принимаются с локального интерфейса."}, status_code=403)
        return await call_next(request)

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
    @app.get("/reporting/redteam")
    @app.get("/reporting/series/{_campaign_id}")
    @app.get("/reporting/redteam/{_campaign_id}")
    def frontend(_run_id: str | None = None, _campaign_id: str | None = None):
        page = ui / "index.html"
        if not page.is_file():
            return JSONResponse({"detail": "Соберите интерфейс командой ./start.sh."}, status_code=503)
        return FileResponse(page, headers={"Cache-Control": "no-cache"})

    return app
