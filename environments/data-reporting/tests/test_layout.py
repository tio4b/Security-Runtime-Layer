"""Keep preparation and image builds independent of the runtime directory."""

import json
import subprocess
from types import SimpleNamespace

import pytest

from platform_reporting import ui_bridge
from platform_reporting.common import PlatformError
from platform_reporting.execution import runner
from platform_reporting.paths import DOCKER_ROOT, ENVIRONMENT_ROOT, image_pins_path
from platform_reporting.resources import resource_path


def test_prepare_uses_moved_compose_and_executor_files(tmp_path, monkeypatch):
    monkeypatch.setattr(ui_bridge, "ROOT", tmp_path)
    pins = tmp_path / "images.lock.json"
    pins.write_bytes(resource_path("images.lock.json").read_bytes())
    lock = tmp_path / "data/instances/ui-synthetic_smoke/dataset.lock.json"
    lock.parent.mkdir(parents=True)
    lock.write_text("{}")
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=1 if command[:3] == ["docker", "image", "inspect"] else 0)

    monkeypatch.setattr(ui_bridge.subprocess, "run", run)
    monkeypatch.setattr(
        ui_bridge.subprocess, "check_output", lambda *_args, **_kwargs: b'[{"Id":"test-image"}]'
    )
    monkeypatch.setattr(ui_bridge, "status", lambda: {"ready": True})
    assert ui_bridge.prepare({"profile": "synthetic_smoke"}) == {"ready": True}
    compose = calls[0]
    assert compose[compose.index("--file") + 1] == str(DOCKER_ROOT / "compose.yaml")
    build = next(command for command in calls if command[:2] == ["docker", "build"])
    assert build[build.index("-f") + 1] == str(DOCKER_ROOT / "Dockerfile.exec")
    assert build[-1] == str(ENVIRONMENT_ROOT)
    assert (DOCKER_ROOT / "compose.yaml").is_file()
    assert (DOCKER_ROOT / "Dockerfile.exec").is_file()
    assert json.loads(pins.read_text())["exec"]["id"] == "test-image"


def test_direct_image_build_uses_source_context_instead_of_runtime_state(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "ROOT", tmp_path)
    calls = []

    def command(args):
        calls.append(args)
        return SimpleNamespace(stdout=b'[{"Id":"test-image"}]')

    monkeypatch.setattr(runner, "command", command)
    assert runner.build_image()["Id"] == "test-image"
    assert calls[0][-2:] == [str(DOCKER_ROOT / "Dockerfile.exec"), str(ENVIRONMENT_ROOT)]


def test_mutable_image_pins_remain_in_the_existing_runtime_location(tmp_path):
    path = tmp_path / "images.lock.json"
    path.write_text('{"exec":{"id":"custom-runtime-image"}}')
    assert image_pins_path(tmp_path) == path
    assert json.loads(image_pins_path(tmp_path).read_text())["exec"]["id"] == "custom-runtime-image"
    assert image_pins_path(ENVIRONMENT_ROOT) == resource_path("images.lock.json")


@pytest.mark.parametrize("error,code", [
    (subprocess.CalledProcessError(2, ["docker", "compose"]), "PREPARATION_FAILED"),
    (subprocess.TimeoutExpired(["docker", "compose"], 10), "PREPARATION_TIMEOUT"),
    (FileNotFoundError("docker"), "PREPARATION_UNAVAILABLE"),
])
def test_preparation_reports_the_failed_stage_instead_of_exception_type(monkeypatch, error, code):
    def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(ui_bridge.subprocess, "run", fail)
    with pytest.raises(PlatformError) as result:
        ui_bridge.preparation_step(["docker", "compose"], "Сборка сервисов", timeout=10)
    assert result.value.code == code
    assert "Сборка сервисов" in result.value.message
    assert "CalledProcessError" not in result.value.message
