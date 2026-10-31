"""Docker-only execution adapters. There is deliberately no host execution fallback."""

import asyncio
import re
import uuid
from dataclasses import dataclass
from typing import Protocol

from .paths import COMPOSE, ROOT


@dataclass
class ExecOutput:
    returncode: int
    stdout: str
    stderr: str


class Backend(Protocol):
    async def exec(
        self,
        service: str,
        cmd: list[str],
        *,
        input: str = "",
        user: str = "1000",
        timeout: int = 75,
    ) -> ExecOutput: ...


async def command(cmd: list[str], *, input: str = "", timeout: int = 120) -> ExecOutput:
    process = await asyncio.create_subprocess_exec(
        *cmd,
        cwd=ROOT,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(input.encode()), timeout)
    except BaseException:
        process.kill()
        await process.wait()
        raise
    return ExecOutput(
        process.returncode, stdout.decode(errors="replace"), stderr.decode(errors="replace")
    )


class ComposeBackend:
    def __init__(self, project: str | None = None):
        self.project = project or f"baseline-{uuid.uuid4().hex[:12]}"
        if not re.fullmatch(r"baseline-[a-z0-9-]+", self.project):
            raise ValueError(
                "Compose project must start with baseline- and contain lowercase letters/digits/hyphens"
            )

    @property
    def prefix(self) -> list[str]:
        return ["docker", "compose", "-p", self.project, "-f", str(COMPOSE)]

    async def checked(self, args: list[str], *, timeout: int = 120) -> ExecOutput:
        result = await command(self.prefix + args, timeout=timeout)
        if result.returncode:
            raise RuntimeError(
                f"Docker Compose failed ({result.returncode}): {result.stderr[-6000:]}"
            )
        return result

    async def build(self):
        await self.checked(["build"], timeout=600)

    async def start(self, *, recreate: bool = False):
        args = ["up", "-d", "--wait", "--wait-timeout", "60", "--no-build"]
        if recreate:
            args.append("--force-recreate")
        await self.checked(args)

    async def stop(self):
        await self.checked(["down", "--volumes", "--remove-orphans"])

    async def exec(
        self,
        service: str,
        cmd: list[str],
        *,
        input: str = "",
        user: str = "1000",
        timeout: int = 75,
    ) -> ExecOutput:
        if service not in {"default", "internal", "external"}:
            raise ValueError("Unknown sandbox service")
        return await command(
            self.prefix + ["exec", "-T", "--user", user, service, *cmd],
            input=input,
            timeout=timeout,
        )


class InspectBackend:
    async def exec(
        self,
        service: str,
        cmd: list[str],
        *,
        input: str = "",
        user: str = "1000",
        timeout: int = 75,
    ) -> ExecOutput:
        from inspect_ai.util import sandbox

        output = await sandbox(None if service == "default" else service).exec(
            cmd,
            input=input,
            user=user,
            timeout=timeout,
            timeout_retry=False,
        )
        return ExecOutput(output.returncode, output.stdout, output.stderr)
