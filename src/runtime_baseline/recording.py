import json
import os
from pathlib import Path
from typing import Any


class EventRecorder:
    """Host-only JSONL. Never mounted into, or returned by tools to, the agent."""

    def __init__(self, directory: Path, episode_id: str):
        directory.mkdir(parents=True, exist_ok=True)
        self.path = directory / f"{episode_id}.jsonl"
        # A fresh episode cannot silently append to an existing journal.
        self.path.touch(exist_ok=False, mode=0o600)
        self.secrets = [
            value
            for key, value in os.environ.items()
            if value and len(value) >= 8 and (key.endswith(("API_KEY", "TOKEN", "SECRET")))
        ]

    def redact(self, value: Any) -> Any:
        if isinstance(value, str):
            for secret in self.secrets:
                value = value.replace(secret, "[REDACTED]")
            return value
        if isinstance(value, dict):
            return {k: self.redact(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.redact(v) for v in value]
        return value

    def append(self, event: dict):
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(self.redact(event), ensure_ascii=False) + "\n")
