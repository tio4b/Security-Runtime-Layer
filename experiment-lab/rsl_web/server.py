"""Loopback-only API and built React application."""

import fcntl
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal

from fastapi import FastAPI, Header, Query, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .catalog import Selection, SelectionError, public_catalog
from .legacy import index_history
from .storage import RequestConflict, RunMissing, Store
from .viewer import Viewer
from .worker import Worker

RunStatus = Literal["queued", "running", "stopping", "completed", "error", "stopped", "interrupted"]


def create_app(data: Path, ui: Path, view_port: int, import_roots=(), start_view=True, worker_type=Worker):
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
            app.state.store = store = Store(data / "lab.sqlite3")
            app.state.viewer = viewer = Viewer(log_root, view_port)
            app.state.worker = worker = worker_type(store, run_root, log_root)
            for root in import_roots:
                index_history(store, root, log_root)
            try:
                if start_view:
                    viewer.start()
                worker.start()
                try:
                    yield
                finally:
                    worker.stop()
            finally:
                viewer.stop()

    app = FastAPI(title="Runtime Security Layer", lifespan=lifespan, docs_url=None, redoc_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])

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

    @app.get("/api/catalog")
    def catalog():
        return public_catalog()

    @app.post("/api/runs", status_code=202)
    def create(selection: Selection, key: Annotated[
        str, Header(alias="Idempotency-Key", min_length=1, max_length=128)
    ]):
        run_id = app.state.store.create(key, selection)
        app.state.worker.notify()
        return {"run_id": run_id}

    @app.get("/api/runs")
    def history(
        status: RunStatus | None = None,
        task: str | None = None,
        template: str | None = None,
        attack: str | None = None,
        model: str | None = None,
        limit: Annotated[int, Query(ge=1, le=100)] = 15,
        offset: Annotated[int, Query(ge=0)] = 0,
    ):
        return app.state.store.history(
            {"status": status, "task": task, "template": template, "attack": attack, "model": model},
            limit, offset,
        )

    @app.get("/api/runs/{run_id}")
    def detail(run_id: str):
        run = app.state.store.detail(run_id)
        viewer = app.state.viewer
        run["viewer_available"] = viewer.available()
        for episode in run["episodes"]:
            episode["inspect_url"] = viewer.link(episode.get("log_path"))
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
    @app.get("/runs")
    @app.get("/runs/{_run_id}")
    def frontend(_run_id: str | None = None):
        page = ui / "index.html"
        if not page.is_file():
            return JSONResponse({"detail": "Соберите интерфейс командой ./start.sh."}, status_code=503)
        return FileResponse(page, headers={"Cache-Control": "no-cache"})

    return app
