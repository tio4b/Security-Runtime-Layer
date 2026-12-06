"""Execute a saved single episode or one episode from a batch."""

from pathlib import Path

from . import agentdojo_tasks


def evaluate(config: dict, position: int, directory: Path, key="", *, registered_models=()):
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
    return agentdojo_tasks.evaluate(config, episode, directory, key, registered_models=registered_models)
