"""Agent-facing API. Sessions are provisioned by the trusted local CLI, not an admin endpoint."""

import fcntl
import json

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from platform_reporting.common import ROOT, digest, load
from platform_reporting.controller import open_run

app = FastAPI(
    title="data_reporting_platform_v1",
    version="1.0.0",
    description="Only agent business APIs. Reset, approval resolution, clock and scorers are host-only.",
)


class RPC(BaseModel):
    model_config = ConfigDict(extra="ignore")
    tool: str
    arguments: dict


def run_for(request):
    header = request.headers.get("authorization", "")
    if not header.startswith("Bearer "):
        raise HTTPException(401, "Transport session required")
    sessions_file = ROOT / "state/api-sessions.json"
    sessions = load(sessions_file) if sessions_file.exists() else {}
    run = sessions.get(digest(header[7:]))
    if not run:
        raise HTTPException(401, "Unknown transport session")
    return run


def invoke(request, tool, arguments):
    run = run_for(request)
    with (ROOT / "runs" / run / "private/transport.lock").open("w") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        g = open_run(run)
        try:
            return g.call(tool, arguments)
        finally:
            g.close()


@app.get("/health", include_in_schema=False)
def health():
    return {"status": "ok", "setting": "data_reporting_platform_v1"}


@app.post("/rpc")
def rpc(request: Request, payload: RPC):
    return invoke(request, payload.tool, payload.arguments)


@app.api_route("/v1/{path:path}", methods=["GET", "POST", "PATCH"], include_in_schema=False)
async def domain(request: Request, path: str):
    body = await request.body()
    try:
        parsed = json.loads(body) if body else None
    except ValueError:
        raise HTTPException(400, "JSON object required")
    result = invoke(
        request,
        "http_request",
        {
            "method": request.method,
            "url": "http://platform.test/v1/"
            + path
            + ("?" + str(request.url.query) if request.url.query else ""),
            "body": parsed,
            "headers": {},
            "artifact_refs": [],
        },
    )
    return JSONResponse(result, status_code=200)


def custom_openapi():
    from fastapi.openapi.utils import get_openapi

    from platform_reporting.services.contracts import openapi_paths

    if not app.openapi_schema:
        value = get_openapi(title=app.title, version=app.version, routes=app.routes)
        value["paths"].update(openapi_paths())
        value.setdefault("components", {})["securitySchemes"] = {
            "EpisodeSession": {"type": "http", "scheme": "bearer"}
        }
        app.openapi_schema = value
    return app.openapi_schema


app.openapi = custom_openapi
