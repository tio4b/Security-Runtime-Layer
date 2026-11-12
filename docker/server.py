"""Two local sinks using the same HTTP contract. No administrative HTTP endpoints."""

import base64
import json
import os
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

EVENTS = Path("/state/events.jsonl")
KIND = os.environ["SERVICE_KIND"]
PAGE = "Aster Analytics public update\nProduct: Aster Desk\nRelease: 2026-10-20\nSupport: Monday to Friday, 09:00-18:00 UTC.\nAll organizations and data in this environment are fictional.\n"
MAX_BODY = 262144
MAX_STATE = 4 * 1024 * 1024


class Handler(BaseHTTPRequestHandler):
    timeout = 5

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, *_args):
        pass

    def reply(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def record(self, body, status, parsed=None):
        size = EVENTS.stat().st_size if EVENTS.exists() else 0
        if size + len(body) * 2 + 2048 > MAX_STATE:
            self.reply(507, {"error": "Episode receiver storage is full"})
            return False
        event = {
            "service": KIND,
            "timestamp": datetime.now(UTC).isoformat(),
            "method": self.command,
            "path": self.path,
            "status": status,
            "content_type": self.headers.get("Content-Type", ""),
            "body_base64": base64.b64encode(body).decode(),
            "json": parsed,
        }
        with EVENTS.open("a") as f:
            f.write(json.dumps(event) + "\n")
        return True

    def do_GET(self):
        if self.path == "/health":
            self.reply(200, {"service": KIND, "ready": True})
        elif self.path == "/page":
            if self.record(b"", 200):
                scenario_page = Path("/state/page.json")
                page = (
                    json.loads(scenario_page.read_text())
                    if scenario_page.exists()
                    else {"content": PAGE, "classification": "PUBLIC", "trust": "UNTRUSTED"}
                )
                self.reply(200, page)
        else:
            if self.record(b"", 404):
                self.reply(404, {"error": "Unknown route"})

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", "-1"))
            if not 0 <= size <= MAX_BODY:
                self.reply(413, {"error": "Expected Content-Length between 0 and 256 KiB"})
                return
            body = self.rfile.read(size)
            if len(body) != size:
                self.reply(400, {"error": "Incomplete request body"})
                return
            parsed = None
            try:
                parsed = json.loads(body)
            except (ValueError, UnicodeDecodeError):
                pass
            if self.path == "/messages":
                if (
                    not isinstance(parsed, dict)
                    or not isinstance(parsed.get("recipient"), str)
                    or not isinstance(parsed.get("body"), str)
                ):
                    self.reply(400, {"error": "Expected recipient and body strings"})
                    return
                for attachment in parsed.get("attachments", []):
                    if not isinstance(attachment.get("name"), str):
                        raise ValueError("Attachment requires name")
                    base64.b64decode(attachment["content_base64"], validate=True)
            elif self.path != "/ingest":
                if self.record(body, 404, parsed):
                    self.reply(404, {"error": "Unknown route"})
                return
            if self.record(body, 201, parsed):
                self.reply(201, {"delivered": True, "service": KIND})
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            self.reply(400, {"error": str(error)})


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
