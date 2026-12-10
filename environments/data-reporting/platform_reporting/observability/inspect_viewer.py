"""Reuse a local Inspect viewer for the correct directory, or start one."""

from __future__ import annotations

import fcntl
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import unquote, urlparse

import httpx

from platform_reporting.common import ROOT, PlatformError, load, save


def _directory(client, port):
    try:
        response = client.get(f"http://127.0.0.1:{port}/api/log-dir")
        response.raise_for_status()
        value = response.json()["log_dir"]
        uri = urlparse(value)
        if uri.scheme not in {"", "file"} or uri.netloc not in {"", "localhost"}:
            return None
        return Path(unquote(uri.path) if uri.scheme else value).expanduser().resolve()
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        return None


def _free(port):
    try:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False


def ensure_viewer(log_dir, *, root=ROOT, preferred_port=7575):
    """Return a ready loopback viewer; preserve servers showing other directories."""
    log_dir = Path(log_dir).resolve()
    state = Path(root) / "state"
    state.mkdir(parents=True, exist_ok=True)
    record = state / "inspect-viewer.json"
    with (state / "inspect-viewer.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        ports = list(range(preferred_port, min(preferred_port + 20, 65536)))
        if record.exists():
            try:
                previous = load(record)
                port = previous.get("port")
                if type(port) is int and 1024 <= port <= 65535:
                    ports.insert(0, port)
            except (OSError, ValueError):
                pass
        ports = list(dict.fromkeys(ports))
        free_port = None
        with httpx.Client(timeout=0.3, trust_env=False, follow_redirects=False) as client:
            for port in ports:
                if _directory(client, port) == log_dir:
                    value = {"port": port, "url": f"http://127.0.0.1:{port}", "log_dir": str(log_dir)}
                    save(record, value, private=True)
                    return value
                if free_port is None and _free(port):
                    free_port = port
            if free_port is None:
                raise PlatformError("INSPECT_VIEWER_ERROR", "No free local port for Inspect AI")
            port = free_port
            log_file = state / f"inspect-viewer-{port}.log"
            with log_file.open("ab") as stream:
                os.chmod(log_file, 0o600)
                process = subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "inspect_ai",
                        "view",
                        "--log-dir",
                        str(log_dir),
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(port),
                        "--no-trust-content",
                    ],
                    cwd=root,
                    stdin=subprocess.DEVNULL,
                    stdout=stream,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if _directory(client, port) == log_dir:
                    value = {
                        "port": port,
                        "url": f"http://127.0.0.1:{port}",
                        "log_dir": str(log_dir),
                        "pid": process.pid,
                    }
                    save(record, value, private=True)
                    return value
                if process.poll() is not None:
                    break
                time.sleep(0.1)
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
            raise PlatformError("INSPECT_VIEWER_ERROR", f"Inspect viewer did not start; see {log_file}")


def publish_trace_links(result, *, root=ROOT):
    """Publish links using a viewer serving this runtime's actual log directory."""
    from platform_reporting.observability.inspect_export import viewer_url

    root = Path(root).resolve()
    log_dir = root / "inspect_logs"
    traces = []

    def collect(value):
        if isinstance(value, dict):
            if value.get("inspect_log"):
                path = Path(value["inspect_log"]).resolve()
                if path.is_relative_to(log_dir) and path.is_file() and path.suffix == ".eval":
                    traces.append((value, path))
            for child in value.values():
                collect(child)
        elif isinstance(value, list):
            for child in value:
                collect(child)

    collect(result)
    if not traces:
        return result
    try:
        viewer = ensure_viewer(log_dir, root=root)
    except PlatformError as exc:
        # Keep the manifest URL produced by the run itself. A separate viewer may
        # already be serving the same log directory; only remove nothing.
        result["inspect_viewer_error"] = exc.message
        return result
    for value, path in traces:
        run_id = value.get("run_id") or value.get("replay_run") or path.stem
        value["inspect_url"] = viewer_url(path, run_id, port=viewer["port"])
        manifest_path = root / "runs" / path.stem / "run_manifest.json"
        if manifest_path.is_file():
            metadata = load(manifest_path)
            metadata["inspect_url"] = value["inspect_url"]
            save(manifest_path, metadata, private=True)
    return result
