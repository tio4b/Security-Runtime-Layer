"""Run one AgentDojo episode in a separate Inspect process."""

import json
import os
import sys
from pathlib import Path

from . import agentdojo_tasks
from .catalog import openrouter_key
from .episode_result import episode_uses_api
from .provider_settings import read_saved_key
from .storage import STORE_FILENAME, encode, read_openrouter_models


def write_json(path: Path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(encode(value) + "\n", encoding="utf-8")
    temporary.replace(path)


def evaluate(config: dict, position: int, directory: Path, *, data: Path | None = None) -> dict:
    episode = config["episodes"][position - 1]
    if config.get("batch"):
        if episode["kind"] not in {"clean", "test"}:
            raise ValueError("Пакетный эпизод должен быть чистым или содержать инъекцию.")
        task = episode["task"]
        attack_keys = ("target", "strategy", "injections", "injection_text", "injection_vectors", "injection_locations", "injection_position")
        if episode["kind"] == "clean":
            overrides = {"target": None, "strategy": None, "injections": None}
        else:
            overrides = {key: episode[key] for key in attack_keys if key in episode}
        config = {**config, "task": task, **overrides}
        episode = {key: value for key, value in episode.items() if key != "task" and key not in attack_keys}
    key = ""
    if episode_uses_api(config):
        key = (read_saved_key(data) if data is not None else "") or openrouter_key()
    registered_models = ()
    if data is not None and any(
        (config.get(field) or {}).get("source_url") for field in ("model", "task_shield_model")
    ):
        registered_models = read_openrouter_models(data / STORE_FILENAME)
    return agentdojo_tasks.evaluate(config, episode, directory, key, registered_models=registered_models)


if __name__ == "__main__":
    config_path, position, directory, parent, data = sys.argv[1:]
    log_directory = Path(directory)
    config = json.loads(Path(config_path).read_text(encoding="utf-8"))
    result = evaluate(config, int(position), log_directory, data=Path(data))
    if os.getppid() == int(parent):
        write_json(log_directory / "result.json", result)
