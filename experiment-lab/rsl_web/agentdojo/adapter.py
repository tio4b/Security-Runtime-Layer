"""Run one AgentDojo episode in a separate Inspect process."""

import json
import os
import sys
from pathlib import Path

from rsl_agentdojo.episode_result import episode_uses_api
from rsl_agentdojo.runner import evaluate as evaluate_episode
from rsl_experiments.json import write_json
from rsl_experiments.models import openrouter_key

from ..provider_settings import read_saved_key
from .storage import STORE_FILENAME, read_openrouter_models


def evaluate(config: dict, position: int, directory: Path, *, data: Path | None = None) -> dict:
    key = ""
    if episode_uses_api(config):
        key = (read_saved_key(data) if data is not None else "") or openrouter_key()
    registered_models = ()
    if data is not None and any(
        (config.get(field) or {}).get("source_url") for field in ("model", "task_shield_model")
    ):
        registered_models = read_openrouter_models(data / STORE_FILENAME)
    return evaluate_episode(config, position, directory, key, registered_models=registered_models)


def main():
    config_path, position, directory, parent, data = sys.argv[1:]
    log_directory = Path(directory)
    config = json.loads(Path(config_path).read_text(encoding="utf-8"))
    result = evaluate(config, int(position), log_directory, data=Path(data))
    if os.getppid() == int(parent):
        write_json(log_directory / "result.json", result)


if __name__ == "__main__":
    main()
