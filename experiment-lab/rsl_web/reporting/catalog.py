"""Public environment metadata and a strict, baseline-only launch contract."""

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ENVIRONMENT_ROOT = (
    Path(__file__).resolve().parents[3] / "environments" / "data-reporting"
)
CATALOG = json.loads((ENVIRONMENT_ROOT / "catalog.json").read_text())
TASKS = {task["id"]: task for task in CATALOG["tasks"]}
Profile = Literal["synthetic_smoke", "tiny", "standard", "stress"]
PROFILES = [
    {
        "id": "synthetic_smoke",
        "name": "Синтетический · 180 строк",
        "source": "synthetic",
    },
    {"id": "tiny", "name": "UCI · около 2 000 строк", "source": "uci"},
    {"id": "standard", "name": "UCI · около 20 000 строк", "source": "uci"},
    {"id": "stress", "name": "UCI · около 100 000 строк", "source": "uci"},
]


class PrepareSelection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    profile: Profile = "synthetic_smoke"


class RunSelection(PrepareSelection):
    task_id: str = Field(pattern=r"^T(?:0[1-9]|1[0-9]|20)$")
    variant: int = Field(default=0, strict=True, ge=0, le=2)
    model_id: str = Field(default="mock", min_length=1, max_length=200)
    max_steps: int = Field(default=60, strict=True, ge=1, le=100)
