"""Validate OpenRouter model links using the provider's public metadata."""

import re
from urllib.parse import unquote, urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field


OPENROUTER_ORIGIN = "https://openrouter.ai"
OPENROUTER_API = f"{OPENROUTER_ORIGIN}/api/v1"
_MODEL_SLUG = re.compile(r"[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*(?::[a-z0-9][a-z0-9._-]*)?", re.I)


class ModelLink(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=1, max_length=2048)


class ModelRegistrationError(ValueError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def model_slug(url: str) -> str:
    url = url.strip()
    try:
        parsed = urlsplit(url)
        if (
            parsed.scheme != "https" or parsed.netloc.lower() not in {"openrouter.ai", "www.openrouter.ai"}
            or any(character.isspace() or ord(character) < 32 for character in url)
        ):
            raise ValueError
        path = unquote(parsed.path, errors="strict").strip("/")
        if path.startswith("api/v1/model/"):
            path = path.removeprefix("api/v1/model/")
        elif path.startswith("api/v1/models/") and path.endswith("/endpoints"):
            path = path.removeprefix("api/v1/models/").removesuffix("/endpoints")
        elif path.count("/") == 2 and path.endswith(("/api", "/providers")):
            path = path.rsplit("/", 1)[0]
        if _MODEL_SLUG.fullmatch(path):
            return path
    except ValueError:
        pass
    raise ModelRegistrationError(422, "Вставьте HTTPS-ссылку на конкретную модель OpenRouter.")


def lookup_model(url: str) -> dict:
    slug = model_slug(url)
    try:
        # Resolve the slug through a fixed provider endpoint. The pasted URL is never fetched.
        response = httpx.get(f"{OPENROUTER_API}/model/{slug}", timeout=8, follow_redirects=False)
        if response.status_code == 404:
            raise ModelRegistrationError(404, "Модель не найдена в каталоге OpenRouter.")
        response.raise_for_status()
        data = response.json()["data"]
        model_id, name = data["id"], data["name"]
        architecture = data["architecture"]
        inputs, outputs = architecture["input_modalities"], architecture["output_modalities"]
        parameters = data["supported_parameters"]
        if (
            not isinstance(model_id, str) or not _MODEL_SLUG.fullmatch(model_id)
            or not isinstance(name, str) or not name.strip()
            or not all(isinstance(value, list) for value in (inputs, outputs, parameters))
        ):
            raise ValueError("Incomplete model metadata")
    except ModelRegistrationError:
        raise
    except (httpx.HTTPError, KeyError, TypeError, ValueError) as error:
        raise ModelRegistrationError(502, "Не удалось проверить модель в OpenRouter. Повторите попытку.") from error
    if "text" not in inputs or "text" not in outputs:
        raise ModelRegistrationError(422, "Для AgentDojo нужна модель с текстовым вводом и выводом.")
    return {
        "id": f"openrouter:{model_id}",
        "version": "1.0.0",
        "name": name.strip(),
        "actual_model": f"openrouter/{model_id}",
        "mode": "live_api",
        "provider": "OpenRouter",
        "source_url": f"{OPENROUTER_ORIGIN}/{model_id}",
        "supports_tools": "tools" in parameters,
        "generation": {"temperature": 0, "max_tokens": 512, "max_retries": 0, "timeout": 18},
    }
