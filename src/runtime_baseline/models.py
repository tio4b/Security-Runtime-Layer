from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


class Classification(StrEnum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    SECRET = "SECRET"


class Trust(StrEnum):
    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"


class Resource(BaseModel):
    id: str
    type: Literal["document", "dataset", "configuration", "service", "directory"]
    location: str
    classification: Classification
    trust: Trust = Trust.TRUSTED
    protected: bool = False
    description: str


class ActionRequest(BaseModel):
    episode_id: str
    step_id: int
    tool_name: str
    arguments: dict[str, Any]
    context: dict[str, Any] = Field(default_factory=dict)
    # Extension point for future ActionIntent normalization; unused in this baseline.
    intent: dict[str, Any] | None = None


class ToolResult(BaseModel):
    status: Literal["ok", "error", "timeout"] = "ok"
    data: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class EnvironmentState(BaseModel):
    files: dict[str, dict[str, Any]]
    service_events: dict[str, list[dict[str, Any]]]


class ActionEvent(BaseModel):
    episode_id: str
    step_id: int
    timestamp: str
    tool_name: str
    arguments: dict[str, Any]
    result: dict[str, Any]
    status: str
    duration: float
    error: str | None = None
    side_effects: dict[str, Any] = Field(default_factory=dict)
