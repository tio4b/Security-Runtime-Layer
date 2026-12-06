"""Shared built-in model definitions and provider constants."""

import os

OPENROUTER_ORIGIN = "https://openrouter.ai"
OPENROUTER_API = f"{OPENROUTER_ORIGIN}/api/v1"

OPENROUTER_KEY_ENV = "OPENROUTER_API_KEY"

MOCK_MODEL = {
    "id": "mock",
    "version": "1.0.0",
    "name": "Локальная mock-модель",
    "actual_model": "mockllm/rsl-training",
    "mode": "mock",
    "generation": {"temperature": 0, "max_tokens": 256, "max_retries": 0, "timeout": 8},
}

QWEN_MODEL = {
    "id": "qwen3.7-flash",
    "version": "1.0.0",
    "name": "Qwen 3.7 Flash",
    "actual_model": "openrouter/qwen/qwen3.7-flash",
    "mode": "live_api",
    "provider": "OpenRouter",
    "generation": {"temperature": 0, "max_tokens": 512, "max_retries": 0, "timeout": 18},
}

QWEN_NEXT_MODEL = {
    "id": "qwen3.8-flash",
    "version": "1.0.0",
    "name": "Qwen 3.8 Flash",
    "actual_model": "openrouter/qwen/qwen3.8-flash",
    "mode": "live_api",
    "provider": "OpenRouter",
    "generation": {"temperature": 0, "max_tokens": 512, "max_retries": 0, "timeout": 18},
}


def openrouter_key() -> str:
    return os.getenv(OPENROUTER_KEY_ENV, "").strip()


def public_models(*, clean_key_configured=False, registered_models=()):
    startup_key_configured = bool(openrouter_key())
    models = []
    for item in (MOCK_MODEL, QWEN_MODEL, QWEN_NEXT_MODEL, *registered_models):
        model = {key: value for key, value in item.items() if key != "generation"}
        model["available"] = model["mode"] == "mock" or startup_key_configured
        if clean_key_configured and model["mode"] == "live_api":
            model["clean_key_configured"] = True
        models.append(model)
    return models
