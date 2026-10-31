import asyncio
import shutil
import subprocess

import pytest
import pytest_asyncio

from runtime_baseline.backend import ComposeBackend
from runtime_baseline.environment import Environment
from runtime_baseline.runtime import Episode


@pytest.fixture(scope="session")
def docker_backend():
    if (
        not shutil.which("docker")
        or subprocess.run(["docker", "info"], capture_output=True).returncode
    ):
        pytest.skip("Docker Engine unavailable; container integration checks were not run")
    backend = ComposeBackend()
    asyncio.run(backend.build())
    try:
        yield backend
    finally:
        asyncio.run(backend.stop())


@pytest_asyncio.fixture
async def episode(docker_backend, tmp_path):
    ep = Episode(Environment(docker_backend), tmp_path / "events")
    await ep.initialize()
    yield ep
    await ep.finish()
