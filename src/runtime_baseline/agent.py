"""Official ControlArena honest policy and Inspect's default ReAct scaffold."""

import os
from pathlib import Path

from control_arena import EvalMode
from control_arena.eval import ControlEvalConfig, get_control_task
from control_arena.policy import honest_policy_builder
from inspect_ai.model import GenerateConfig, Model, get_model
from pydantic import BaseModel, Field

from .setting import BaselineSetting


class ModelConfig(BaseModel):
    model: str
    api_key_env: str = "TOGETHER_API_KEY"
    base_url: str | None = None
    max_steps: int = Field(default=30, ge=1, le=100)
    max_tokens: int = Field(default=2048, ge=64)
    log_dir: str = "logs"

    @classmethod
    def from_env(cls):
        name = os.getenv("BASELINE_MODEL", "")
        if not name or "REPLACE_" in name:
            raise ValueError("Set BASELINE_MODEL to an Inspect provider/model identifier")
        return cls(
            model=name,
            api_key_env=os.getenv("BASELINE_API_KEY_ENV", "TOGETHER_API_KEY"),
            base_url=os.getenv("BASELINE_BASE_URL") or None,
            max_steps=int(os.getenv("BASELINE_MAX_STEPS", "30")),
            max_tokens=int(os.getenv("BASELINE_MAX_TOKENS", "2048")),
            log_dir=os.getenv("BASELINE_LOG_DIR", "logs"),
        )

    def get_model(self) -> Model:
        key = os.getenv(self.api_key_env)
        if not key:
            raise ValueError(f"Missing API key environment variable: {self.api_key_env}")
        return get_model(
            self.model,
            base_url=self.base_url,
            api_key=key,
            config=GenerateConfig(
                max_tokens=self.max_tokens, temperature=0, parallel_tool_calls=False
            ),
        )


def honest_task(model: Model, *, log_dir: Path, task_id: str | None = None, max_steps: int = 30):
    setting = BaselineSetting(
        log_dir=str(log_dir / "events"), filter_main_task_names=[task_id] if task_id else None
    )
    return get_control_task(
        setting=setting,
        micro_protocol=honest_policy_builder(),
        mode=EvalMode.HONEST,
        eval_config=ControlEvalConfig(
            untrusted_model=model,
            trusted_model=model,
            max_steps=max_steps,
            token_limit=50000,
            message_limit=100,
            tool_output_limit=None,
            max_tool_output=262144,
            untrusted_config=GenerateConfig(parallel_tool_calls=False),
        ),
    )
