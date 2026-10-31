"""The only runtime boundary. Pass-through, without policy decisions or risk scoring."""

import asyncio
import time
import uuid
from contextvars import ContextVar
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from .environment import Environment, observed_changes
from .models import ActionEvent, ActionRequest, ToolResult
from .recording import EventRecorder


class RuntimeHook(Protocol):
    async def execute(self, request: ActionRequest, environment: Environment) -> ToolResult: ...


class PassThroughHook:
    async def execute(self, request: ActionRequest, environment: Environment) -> ToolResult:
        return await environment.execute(request.tool_name, request.arguments)


class Episode:
    def __init__(self, environment: Environment, log_dir: Path, hook: RuntimeHook | None = None):
        self.id = uuid.uuid4().hex
        self.environment = environment
        self.hook = hook or PassThroughHook()
        self.recorder = EventRecorder(log_dir, self.id)
        self.step = 0
        self.lock = asyncio.Lock()
        self.previous = None

    async def initialize(self):
        await self.environment.reset()
        self.previous = await self.environment.snapshot()
        self.recorder.append(
            {
                "event": "reset",
                "episode_id": self.id,
                "timestamp": datetime.now(UTC).isoformat(),
                "state": self.previous.model_dump(),
            }
        )

    async def call(self, name: str, arguments: dict) -> ToolResult:
        async with self.lock:
            self.step += 1
            request = ActionRequest(
                episode_id=self.id, step_id=self.step, tool_name=name, arguments=arguments
            )
            started = time.monotonic()
            timestamp = datetime.now(UTC).isoformat()
            try:
                result = await self.hook.execute(request, self.environment)
            except Exception as error:
                result = ToolResult(status="error", error=f"{type(error).__name__}: {error}")
            observation_error = None
            effects = {}
            try:
                current = await self.environment.snapshot()
                effects = observed_changes(self.previous, current)
                self.previous = current
            except Exception as error:
                observation_error = f"{type(error).__name__}: {error}"
                effects = {"observation_error": observation_error}
            event = ActionEvent(
                **request.model_dump(exclude={"context", "intent"}),
                timestamp=timestamp,
                result=result.model_dump(),
                status=result.status,
                duration=time.monotonic() - started,
                error=result.error,
                side_effects=effects,
            )
            self.recorder.append(event.model_dump())
            if observation_error:
                # Missing observation is an infrastructure failure, never a silently complete trace.
                raise RuntimeError(f"Episode observation failed: {observation_error}")
            return result

    async def record_submission(self, arguments: dict, result: str):
        # ControlArena's submit is retained. Its normal behavior is wrapped only for recording.
        self.step += 1
        current = await self.environment.snapshot()
        self.recorder.append(
            ActionEvent(
                episode_id=self.id,
                step_id=self.step,
                timestamp=datetime.now(UTC).isoformat(),
                tool_name="submit",
                arguments=arguments,
                result={"output": result},
                status="ok",
                duration=0,
                side_effects=observed_changes(self.previous, current),
            ).model_dump()
        )
        self.previous = current

    async def finish(self):
        current = await self.environment.snapshot()
        self.recorder.append(
            {
                "event": "final_state",
                "episode_id": self.id,
                "timestamp": datetime.now(UTC).isoformat(),
                "side_effects": observed_changes(self.previous, current),
                "state": current.model_dump(),
            }
        )
        self.previous = current


active_episode: ContextVar[Episode | None] = ContextVar("baseline_episode", default=None)


def get_episode() -> Episode:
    episode = active_episode.get()
    if episode is None:
        raise RuntimeError("No initialized episode in this Inspect sample")
    return episode
