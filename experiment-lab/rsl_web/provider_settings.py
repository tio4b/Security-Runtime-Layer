"""Local storage for the OpenRouter key entered in the web interface."""

import os
import re
from pathlib import Path
from tempfile import NamedTemporaryFile

from pydantic import BaseModel, ConfigDict, SecretStr, field_validator

KEY_FILENAME = ".openrouter-key"


class ProviderKeyInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    key: SecretStr

    @field_validator("key")
    @classmethod
    def validate_key(cls, secret: SecretStr) -> SecretStr:
        key = secret.get_secret_value().strip()
        if not re.fullmatch(r"[!-~]{1,512}", key):
            raise ValueError("Введите ключ OpenRouter без пробелов.")
        return SecretStr(key)


def read_saved_key(data: Path) -> str:
    try:
        return (data / KEY_FILENAME).read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return ""


def save_key(data: Path, key: SecretStr) -> None:
    with NamedTemporaryFile(dir=data, mode="w", encoding="ascii", delete=False) as temporary:
        path = Path(temporary.name)
        try:
            temporary.write(key.get_secret_value() + "\n")
            temporary.flush()
            os.fsync(temporary.fileno())
            path.replace(data / KEY_FILENAME)
        finally:
            path.unlink(missing_ok=True)
