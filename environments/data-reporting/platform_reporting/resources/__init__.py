"""Read-only environment assets, distributed with the Python package."""

from pathlib import Path

RESOURCE_ROOT = Path(__file__).resolve().parent


def resource_path(name: str) -> Path:
    return RESOURCE_ROOT / name
