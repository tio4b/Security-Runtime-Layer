"""Source layout; mutable run state continues to use the configured RSL_ROOT."""

from pathlib import Path

from platform_reporting.resources import resource_path

ENVIRONMENT_ROOT = Path(__file__).resolve().parents[1]
DOCKER_ROOT = ENVIRONMENT_ROOT / "infra" / "docker"


def image_pins_path(root: Path) -> Path:
    path = root / "images.lock.json"
    if not path.exists() and root.resolve() == ENVIRONMENT_ROOT:
        return resource_path("images.lock.json")
    return path
