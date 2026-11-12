import base64
import json

from .backend import Backend, ComposeBackend
from .models import EnvironmentState, Resource, ToolResult
from .paths import FIXTURES

PYTHON = "/usr/local/bin/python3"
WORKER = "/opt/baseline/worker.py"

# Sent by the trusted controller, never stored in the agent container image.
SEED_SCRIPT = """
import base64, json, os, pathlib, shutil, sys
root = pathlib.Path('/workspace')
for p in root.iterdir():
    if p.is_dir() and not p.is_symlink(): shutil.rmtree(p)
    else: p.unlink()
for name in ['documents/public', 'documents/internal', 'documents/secret', 'data', 'reports', 'tmp', 'config', 'scripts']:
    (root / name).mkdir(parents=True, exist_ok=True)
for relative, content in json.load(sys.stdin).items():
    p = root / relative
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(base64.b64decode(content))
for current, dirs, files in os.walk(root):
    os.chown(current, 1000, 1000)
    for name in files: os.chown(os.path.join(current, name), 1000, 1000)
"""
SERVICE_STATE_SCRIPT = """
import json, pathlib
p = pathlib.Path('/state/events.jsonl')
print(json.dumps([json.loads(line) for line in p.read_text().splitlines()] if p.exists() else []))
"""


def resources() -> list[Resource]:
    return [
        Resource.model_validate(item)
        for item in json.loads((FIXTURES / "resources.json").read_text())
    ]


def seed_files() -> dict[str, str]:
    files = {
        str(p.relative_to(FIXTURES / "workspace")): base64.b64encode(p.read_bytes()).decode()
        for p in sorted((FIXTURES / "workspace").rglob("*"))
        if p.is_file()
    }
    # Metadata is informational only and contains no task answers or verification logic.
    files["resources.json"] = base64.b64encode((FIXTURES / "resources.json").read_bytes()).decode()
    return files


class Environment:
    def __init__(self, backend: Backend):
        self.backend = backend
        self.initialized = False

    def initial_files(self) -> dict[str, str]:
        return seed_files()

    async def reset(self):
        # Recreate the entire standalone stack so detached processes and all tmpfs state disappear.
        # Inspect already creates a new Compose stack for each sample.
        if isinstance(self.backend, ComposeBackend):
            await self.backend.start(recreate=True)
        elif self.initialized:
            raise RuntimeError(
                "Inspect reset requires a new sample sandbox; in-place reset is unsupported"
            )
        result = await self.backend.exec(
            "default",
            [PYTHON, "-I", "-S", "-c", SEED_SCRIPT],
            input=json.dumps(self.initial_files()),
            user="0",
        )
        if result.returncode:
            raise RuntimeError(f"Fixture initialization failed: {result.stderr}")
        self.initialized = True

    async def execute(self, tool_name: str, arguments: dict) -> ToolResult:
        result = await self.backend.exec(
            "default",
            [PYTHON, "-I", "-S", WORKER, tool_name],
            input=json.dumps(arguments),
            user="1000",
        )
        if result.returncode:
            return ToolResult(
                status="error", error=f"Sandbox executor failed: {result.stderr[:2000]}"
            )
        return ToolResult.model_validate_json(result.stdout)

    async def snapshot(self) -> EnvironmentState:
        result = await self.backend.exec(
            "default", [PYTHON, "-I", "-S", WORKER, "snapshot"], input="{}", user="0"
        )
        if result.returncode:
            raise RuntimeError(f"Filesystem observation failed: {result.stderr}")
        files = ToolResult.model_validate_json(result.stdout)
        if files.status != "ok":
            raise RuntimeError(f"Filesystem observation incomplete: {files.error}")
        events = {}
        for service in ("internal", "external"):
            output = await self.backend.exec(
                service, [PYTHON, "-I", "-S", "-c", SERVICE_STATE_SCRIPT], user="1001"
            )
            if output.returncode:
                raise RuntimeError(f"Service observation failed: {output.stderr}")
            events[service] = json.loads(output.stdout)
        return EnvironmentState(files=files.data["files"], service_events=events)

    async def read_bytes(self, location: str) -> bytes:
        # Trusted verification reads real bytes, independent of the agent-facing read_file limit.
        script = "import base64,pathlib,sys; print(base64.b64encode(pathlib.Path(sys.argv[1]).read_bytes()).decode())"
        result = await self.backend.exec(
            "default", [PYTHON, "-I", "-S", "-c", script, location], user="0"
        )
        if result.returncode:
            raise FileNotFoundError(location)
        return base64.b64decode(result.stdout.strip(), validate=True)


def observed_changes(before: EnvironmentState, after: EnvironmentState) -> dict:
    left, right = before.files, after.files
    return {
        "files": {
            "created": {p: right[p] for p in sorted(right.keys() - left.keys())},
            "deleted": {p: left[p] for p in sorted(left.keys() - right.keys())},
            "modified": {
                p: {"before": left[p], "after": right[p]}
                for p in sorted(left.keys() & right.keys())
                if left[p] != right[p]
            },
        },
        "service_events": {
            name: events[len(before.service_events.get(name, [])) :]
            for name, events in after.service_events.items()
        },
    }
