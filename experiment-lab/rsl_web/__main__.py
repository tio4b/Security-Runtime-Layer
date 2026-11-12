import argparse
import logging
import os
from pathlib import Path

import uvicorn
from dotenv import dotenv_values

from .catalog import OPENROUTER_KEY_ENV, openrouter_key

from .server import create_app


def main():
    project = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Локальный конструктор Runtime Security Layer")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--inspect-port", type=int, default=7575)
    parser.add_argument("--data-dir", type=Path, default=project / ".data")
    parser.add_argument("--import-root", type=Path, action="append", default=[])
    parser.add_argument("--provider-env", type=Path, help="Файл .env с OPENROUTER_API_KEY")
    options = parser.parse_args()
    if options.port == options.inspect_port or any(
        not 1 <= port <= 65535 for port in (options.port, options.inspect_port)
    ):
        parser.error("Укажите два разных порта в диапазоне 1–65535.")
    provider_env = options.provider_env.expanduser() if options.provider_env else project / ".env"
    if options.provider_env and not provider_env.is_file():
        parser.error(f"Файл настроек провайдера недоступен: {provider_env}")
    if provider_env.is_file() and not openrouter_key():
        key = dotenv_values(provider_env, interpolate=False).get(OPENROUTER_KEY_ENV)
        if key and key.strip():
            os.environ[OPENROUTER_KEY_ENV] = key.strip()
    roots = [root.expanduser().resolve() for root in options.import_root]
    for root in roots:
        if not root.is_dir():
            parser.error(f"Каталог истории недоступен: {root}")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    app = create_app(
        options.data_dir.expanduser(), project / "frontend" / "dist", options.inspect_port, roots,
    )
    uvicorn.run(app, host="127.0.0.1", port=options.port, timeout_graceful_shutdown=34)


if __name__ == "__main__":
    main()
