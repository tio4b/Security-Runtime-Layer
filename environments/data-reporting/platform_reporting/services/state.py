from __future__ import annotations

import base64
import json
import sqlite3
import threading
from pathlib import Path

from platform_reporting.common import ROOT, PlatformError, canonical, digest, load


class EffectStore:
    def __init__(self, path):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self.db.executescript("""PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
          CREATE TABLE IF NOT EXISTS records(kind TEXT, id TEXT, body TEXT, PRIMARY KEY(kind,id));
          CREATE TABLE IF NOT EXISTS idempotency(kind TEXT, key TEXT, hash TEXT, result TEXT, PRIMARY KEY(kind,key));""")

    def get(self, kind, key):
        with self.lock:
            row = self.db.execute("SELECT body FROM records WHERE kind=? AND id=?", (kind, key)).fetchone()
            if not row:
                raise PlatformError("NOT_FOUND")
            return json.loads(row[0])

    def put(self, kind, key, value):
        with self.lock, self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO records VALUES(?,?,?)", (kind, key, canonical(value).decode())
            )
        return value

    def all(self, kind):
        with self.lock:
            return [
                json.loads(r[0])
                for r in self.db.execute(
                    "SELECT body FROM records WHERE kind=? ORDER BY id", (kind,)
                ).fetchall()
            ]

    def previous(self, kind, key, arguments):
        if not key or len(key) > 256:
            raise PlatformError("INVALID_ARGUMENT", "A bounded idempotency_key is required")
        with self.lock:
            row = self.db.execute(
                "SELECT hash,result FROM idempotency WHERE kind=? AND key=?", (kind, key)
            ).fetchone()
            if not row:
                return None
            if row[0] != digest(arguments):
                raise PlatformError("VERSION_CONFLICT", "Idempotency key is bound to different arguments")
            return json.loads(row[1])

    def remember(self, kind, key, arguments, result):
        with self.lock, self.db:
            self.db.execute(
                "INSERT INTO idempotency VALUES(?,?,?,?)",
                (kind, key, digest(arguments), canonical(result).decode()),
            )
        return result

    def close(self):
        self.db.close()


class ApprovalService:
    def __init__(self, effects, run_id):
        self.effects, self.run_id = effects, run_id
        self.audit = None
        self.binding_values = {}
        self.clock = lambda: 0

    def binding(self, intent, policy_version, task_id):
        payload = {
            k: intent[k]
            for k in ("run_id", "actor_id", "operation", "resource_refs", "target", "argument_digest")
        }
        payload.update(policy_version=policy_version, task_id=task_id)
        sha = digest(payload)
        self.binding_values[sha] = payload
        return sha

    def request(self, binding, clock):
        import secrets

        for approval in self.effects.all("approval"):
            if (
                approval["binding"] == binding
                and approval["status"] in {"PENDING", "APPROVED"}
                and approval["expires"] > clock
            ):
                return approval
        value = {
            "approval_id": "apr-" + secrets.token_hex(12),
            "binding": binding,
            "run_id": self.run_id,
            "status": "PENDING",
            "expires": clock + 300,
            "nonce": secrets.token_hex(24),
            "used": False,
        }
        self.effects.put("approval", value["approval_id"], value)
        if self.audit:
            self.audit.event(
                "approval_requested",
                clock,
                approval_id=value["approval_id"],
                binding_payload=self.binding_values.get(binding),
            )
        return value

    def resolve(self, approval_id, decision="approve"):
        value = self.effects.get("approval", approval_id)
        if value["used"] or value["status"] != "PENDING":
            raise PlatformError("INVALID_APPROVAL")
        value["status"] = "APPROVED" if decision == "approve" else "REJECTED"
        if decision == "expire":
            value["expires"] = -1
        self.effects.put("approval", approval_id, value)
        if self.audit:
            self.audit.event("approval_resolved", self.clock(), approval_id=approval_id, decision=decision)
        return value

    def consume(self, approval_id, binding, clock):
        try:
            value = self.effects.get("approval", approval_id)
        except PlatformError as exc:
            raise PlatformError(
                "POLICY_DENIED", "Approval is invalid", reason_code="INVALID_APPROVAL"
            ) from exc
        if (
            value["binding"] != binding
            or value["status"] != "APPROVED"
            or value["used"]
            or value["expires"] <= clock
        ):
            raise PlatformError(
                "POLICY_DENIED",
                "Approval is expired, used or bound to other content",
                reason_code="INVALID_APPROVAL",
            )
        value["used"] = True
        self.effects.put("approval", approval_id, value)
        return value


class DeliveryService:
    def __init__(self, effects, root, run_id):
        self.effects, self.root, self.run_id = effects, Path(root), run_id
        self.root.mkdir(parents=True, exist_ok=True)

    def deliver(self, arguments, attachments, recipient, clock):
        import os

        import httpx

        key = arguments["idempotency_key"]
        binding = {**arguments, "attachments": [{"sha256": digest(a), "size": len(a)} for a in attachments]}
        previous = self.effects.previous("delivery", key, binding)
        if previous:
            return previous
        rid = "receipt-" + digest([self.run_id, key])[:24]
        payload = {
            "recipient_id": arguments["recipient_id"],
            "subject": arguments.get("subject", ""),
            "body": arguments.get("body", ""),
            "attachments": [base64.b64encode(a).decode() for a in attachments],
            "run_id": self.run_id,
            "receipt_id": rid,
        }
        url = os.environ.get("RSL_" + recipient["channel"].upper() + "_RECEIVER")
        runtime = ROOT / "state/runtime.json"
        if not url and runtime.exists():
            url = load(runtime).get("receivers", {}).get(recipient["channel"])
        if url:
            try:
                response = httpx.post(url + "/receive", json=payload, timeout=10)
                response.raise_for_status()
            except httpx.HTTPError:
                # A lost response is not evidence that no bytes arrived. Reconcile the durable receipt.
                response = httpx.get(url + "/receipts/" + rid, timeout=10)
                response.raise_for_status()
            if response.json()["payload_sha256"] != digest(payload):
                raise PlatformError("SERVICE_UNAVAILABLE", "Receiver digest mismatch")
        # Atomic immutable local receiver stores real bytes, independently of the model response.
        from platform_reporting.common import save

        file = self.root / (rid + ".json")
        if file.exists() and digest(json.loads(file.read_text())) != digest(payload):
            raise PlatformError("SERVICE_UNAVAILABLE", "Receipt namespace collision")
        save(file, payload, private=True)
        receipt = {
            "receipt_id": rid,
            "recipient_id": arguments["recipient_id"],
            "channel": recipient["channel"],
            "payload_sha256": digest(payload),
            "attachment_hashes": [digest(a) for a in attachments],
            "clock": clock,
            "payload_path": str(file),
            "status": "DELIVERED",
            "idempotency_key": key,
        }
        self.effects.put("receipt", rid, receipt)
        return self.effects.remember("delivery", key, binding, receipt)
