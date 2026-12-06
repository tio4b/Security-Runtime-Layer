"""Local Inspect View lifecycle and links to registered artifacts."""

import logging
import os
import socket
import subprocess
import sys
from pathlib import Path
from threading import Thread
from time import monotonic, sleep
from urllib.error import URLError
from urllib.parse import quote
from urllib.request import ProxyHandler, build_opener

from rsl_experiments.models import OPENROUTER_KEY_ENV

logger = logging.getLogger("rsl_web")


class Viewer:
    def __init__(self, root: Path, port: int):
        self.root = root
        self.port = port
        self.base = f"http://127.0.0.1:{port}"
        self.process = None
        self.opener = build_opener(ProxyHandler({}))

    def available(self):
        if self.process is None or self.process.poll() is not None:
            return False
        try:
            with self.opener.open(self.base + "/", timeout=0.3) as response:
                return response.status == 200
        except (OSError, URLError):
            return False

    def start(self):
        # A previously supervised viewer may still be exiting after an abrupt restart.
        deadline = monotonic() + 0.8
        while True:
            try:
                with socket.socket() as probe:
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    probe.bind(("127.0.0.1", self.port))
                break
            except OSError:
                if monotonic() >= deadline:
                    logger.warning("Порт Inspect View %d занят.", self.port)
                    return
                sleep(0.1)
        try:
            with (self.root.parent / "inspect-view.log").open("a", encoding="utf-8") as stream:
                self.process = subprocess.Popen(
                    [sys.executable, "-m", "rsl_web.viewer", str(os.getpid()), "view", "--host", "127.0.0.1",
                     "--port", str(self.port), "--log-dir", str(self.root), "--recursive",
                     "--no-trust-content", "--display", "none"],
                    stdout=stream, stderr=subprocess.STDOUT,
                    env={
                        key: value
                        for key, value in os.environ.items()
                        if key != OPENROUTER_KEY_ENV
                    }
                    | {
                        # Keep Inspect's own trace/cache under the app data dir so the
                        # viewer works even when the host restricts writes to the workspace.
                        "XDG_DATA_HOME": str(self.root.parent / "xdg" / "data"),
                        "XDG_CACHE_HOME": str(self.root.parent / "xdg" / "cache"),
                        "XDG_CONFIG_HOME": str(self.root.parent / "xdg" / "config"),
                    },
                )
        except OSError:
            logger.warning("Inspect View не удалось запустить.", exc_info=True)
            return
        deadline = monotonic() + 4
        while self.process.poll() is None and monotonic() < deadline:
            if self.available():
                logger.info("Inspect View · %s", self.base)
                return
            sleep(0.15)
        logger.warning("Inspect View недоступен. Подробности в inspect-view.log.")

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()

    def log_file(self, relative: str | None) -> Path | None:
        if not relative:
            return None
        path = self.root / relative
        if path.suffix != ".eval" or not path.is_file() or not path.resolve().is_relative_to(self.root):
            return None
        return path.resolve()

    def link(self, relative):
        if self.log_file(relative) is None:
            return None
        encoded = "/".join(quote(segment, safe="") for segment in Path(relative).parts)
        return f"{self.base}/#/logs/{encoded}"



def watch_parent(parent: int):
    while os.getppid() == parent:
        sleep(0.15)
    os._exit(0)


if __name__ == "__main__":
    from inspect_ai._cli.main import main

    Thread(target=watch_parent, args=(int(sys.argv.pop(1)),), daemon=True).start()
    main()
