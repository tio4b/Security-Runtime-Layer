"""Durable authority, approvals, replay protection, attestations and audit.

This module runs on the trusted side. Its database and signing key must never be
mounted in an agent sandbox. All one-use and quota operations are SQLite writes
under BEGIN IMMEDIATE, including across independent Python processes.
"""

import base64
import json
import os
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .capabilities import Capability
from .contracts import SecurityError, canonical, digest


class Authority:
    def __init__(self, path, policy_hash, *, clock=time.time):
        self.path, self.clock = Path(path), clock
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(self.path, timeout=30, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
          PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
          CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS grants(id TEXT PRIMARY KEY, body TEXT NOT NULL,
              revoked INTEGER NOT NULL DEFAULT 0, uses INTEGER NOT NULL DEFAULT 0);
          CREATE TABLE IF NOT EXISTS permits(id TEXT PRIMARY KEY, body TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0);
          CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, binding TEXT NOT NULL,
              subject TEXT NOT NULL, body TEXT NOT NULL, status TEXT NOT NULL, expires REAL NOT NULL, used INTEGER NOT NULL DEFAULT 0);
          CREATE TABLE IF NOT EXISTS attestations(id TEXT PRIMARY KEY, body TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS handles(id TEXT PRIMARY KEY, body TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS handle_cache(key TEXT PRIMARY KEY, handle TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, body TEXT NOT NULL,
              previous_hash TEXT NOT NULL, hash TEXT NOT NULL);
        """)
        self.path.chmod(0o600)
        key_path = self.path.with_suffix(".key")
        if not key_path.exists():
            if self.db.execute("SELECT 1 FROM meta WHERE key='policy'").fetchone():
                self.db.close()
                raise SecurityError("SIGNING_KEY_MISSING")
            key = Ed25519PrivateKey.generate().private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
            )
            try:
                fd = os.open(key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                pass
            else:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(key)
                    stream.flush()
                    os.fsync(stream.fileno())
        self.key = Ed25519PrivateKey.from_private_bytes(key_path.read_bytes())
        with self.transaction():
            row = self.db.execute("SELECT value FROM meta WHERE key='policy'").fetchone()
            if row and row[0] != policy_hash:
                raise SecurityError("POLICY_VERSION_CONFLICT")
            self.db.execute("INSERT OR IGNORE INTO meta VALUES('policy',?)", (policy_hash,))

    @contextmanager
    def transaction(self):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise

    @classmethod
    def open_existing(cls, path):
        path = Path(path).resolve()
        if not path.is_file():
            raise SecurityError("SECURITY_STATE_UNAVAILABLE")
        with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as db:
            row = db.execute("SELECT value FROM meta WHERE key='policy'").fetchone()
        if not row:
            raise SecurityError("SECURITY_STATE_UNAVAILABLE")
        return cls(path, row[0])

    @property
    def policy_hash(self):
        return self.db.execute("SELECT value FROM meta WHERE key='policy'").fetchone()[0]

    def set_policy(self, policy_hash):
        """Trusted administrative operation. Invalidates outstanding permits/approvals."""
        with self.transaction():
            self.db.execute("UPDATE meta SET value=? WHERE key='policy'", (policy_hash,))
            self._event("policy_changed", {"policy_hash": policy_hash})

    def _chain(self, grant_id):
        result, seen = [], set()
        while grant_id:
            if grant_id in seen or len(seen) >= 64:
                raise SecurityError("INVALID_DELEGATION")
            seen.add(grant_id)
            row = self.db.execute("SELECT * FROM grants WHERE id=?", (grant_id,)).fetchone()
            if not row:
                raise SecurityError("UNKNOWN_CAPABILITY")
            grant = Capability.from_dict(json.loads(row["body"]))
            if row["revoked"] or grant.expires_at <= self.clock() or row["uses"] >= grant.max_uses:
                raise SecurityError("CAPABILITY_UNAVAILABLE")
            result.append(grant)
            grant_id = grant.parent_id
        return result

    def issue(self, grant):
        with self.transaction():
            if grant.parent_id:
                parent = self._chain(grant.parent_id)[0]
                if not grant.attenuates(parent):
                    raise SecurityError("DELEGATION_EXPANDS_AUTHORITY")
            try:
                self.db.execute(
                    "INSERT INTO grants(id,body) VALUES(?,?)",
                    (grant.grant_id, canonical(grant.as_dict()).decode()),
                )
            except sqlite3.IntegrityError as exc:
                raise SecurityError("CAPABILITY_EXISTS") from exc
            self._event("capability_issued", {"grant_id": grant.grant_id, "parent_id": grant.parent_id})
        return grant.grant_id

    def revoke(self, grant_id):
        with self.transaction():
            if not self.db.execute("UPDATE grants SET revoked=1 WHERE id=?", (grant_id,)).rowcount:
                raise SecurityError("UNKNOWN_CAPABILITY")
            self._event("capability_revoked", {"grant_id": grant_id})

    def covering(self, action):
        with self.lock:
            for row in self.db.execute("SELECT id,body FROM grants WHERE revoked=0 ORDER BY id").fetchall():
                grant = Capability.from_dict(json.loads(row["body"]))
                if grant.covers(action, self.clock()):
                    try:
                        self._chain(grant.grant_id)
                    except SecurityError:
                        continue
                    return (grant.grant_id,)
        return ()

    def request_approval(self, action, *, ttl=300):
        binding = digest([action.binding, self.policy_hash])
        with self.transaction():
            row = self.db.execute(
                "SELECT id FROM approvals WHERE binding=? AND status IN ('PENDING','APPROVED') "
                "AND used=0 AND expires>?",
                (binding, self.clock()),
            ).fetchone()
            if row:
                return self.approval(row[0])
            approval_id = "apr-" + secrets.token_hex(16)
            payload = {
                "approval_id": approval_id,
                "binding": binding,
                "subject": action.subject,
                "run_id": action.run_id,
                "operation": action.operation,
                "target": action.target,
                "parameters": action.parameters,
                "resource_refs": [
                    {"resource_id": r.resource_id, "version": r.version, "sha256": r.sha256}
                    for r in action.resources
                ],
                "policy_hash": self.policy_hash,
                "expires": self.clock() + ttl,
            }
            self.db.execute(
                "INSERT INTO approvals(id,binding,subject,body,status,expires) VALUES(?,?,?,?,?,?)",
                (
                    approval_id,
                    binding,
                    action.subject,
                    canonical(payload).decode(),
                    "PENDING",
                    payload["expires"],
                ),
            )
            self._event(
                "approval_requested", {key: value for key, value in payload.items() if key != "parameters"}
            )
            return self.approval(approval_id)

    def approval(self, approval_id):
        row = self.db.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        if not row:
            raise SecurityError("INVALID_APPROVAL")
        return {**json.loads(row["body"]), "status": row["status"], "used": bool(row["used"])}

    def pending(self, run_id=None):
        rows = self.db.execute(
            "SELECT id FROM approvals WHERE status='PENDING' AND used=0 AND expires>?", (self.clock(),)
        ).fetchall()
        return [
            v for row in rows if (v := self.approval(row[0])) and (run_id is None or v["run_id"] == run_id)
        ]

    def resolve(self, approval_id, *, approver, decision="approve"):
        if not approver or decision not in {"approve", "reject", "expire"}:
            raise SecurityError("INVALID_APPROVAL_RESOLUTION")
        with self.transaction():
            value = self.approval(approval_id)
            if value["used"] or value["status"] != "PENDING" or value["expires"] <= self.clock():
                raise SecurityError("INVALID_APPROVAL")
            status = "APPROVED" if decision == "approve" else "REJECTED"
            self.db.execute("UPDATE approvals SET status=? WHERE id=?", (status, approval_id))
            self._event(
                "approval_resolved", {"approval_id": approval_id, "approver": approver, "decision": decision}
            )
        return self.approval(approval_id)

    def permit(self, action, decision, *, approval_id=None, ttl=30, audience="gateway"):
        if decision.decision not in {"ALLOW", "ASK"}:
            raise SecurityError("DENIED_OPERATION")
        binding = digest([action.binding, self.policy_hash])
        with self.transaction():
            if decision.decision == "ASK":
                approval = self.approval(approval_id)
                if (
                    approval["binding"] != binding
                    or approval["subject"] != action.subject
                    or approval["status"] != "APPROVED"
                    or approval["used"]
                    or approval["expires"] <= self.clock()
                ):
                    raise SecurityError("INVALID_APPROVAL")
            value = {
                "nonce": secrets.token_hex(24),
                "intent_hash": action.fingerprint,
                "policy_hash": self.policy_hash,
                "grant_ids": list(decision.grant_ids),
                "approval_id": approval_id if decision.decision == "ASK" else None,
                "approval_binding": binding,
                "audience": audience,
                "expires_at": self.clock() + ttl,
            }
            signature = base64.b64encode(self.key.sign(canonical(value))).decode()
            token = {**value, "signature": signature}
            self.db.execute(
                "INSERT INTO permits(id,body) VALUES(?,?)", (value["nonce"], canonical(token).decode())
            )
            self._event("permit_issued", {"nonce": value["nonce"], "intent_hash": action.fingerprint})
        return token

    def claim(self, token, action, *, audience="gateway"):
        value = {key: item for key, item in token.items() if key != "signature"}
        try:
            self.key.public_key().verify(
                base64.b64decode(token["signature"], validate=True), canonical(value)
            )
        except (InvalidSignature, ValueError, KeyError) as exc:
            raise SecurityError("INVALID_PERMIT") from exc
        with self.transaction():
            row = self.db.execute(
                "SELECT body,used FROM permits WHERE id=?", (token.get("nonce"),)
            ).fetchone()
            if (
                not row
                or row["used"]
                or json.loads(row["body"]) != token
                or value["intent_hash"] != action.fingerprint
                or value["audience"] != audience
                or value["policy_hash"] != self.policy_hash
                or value["expires_at"] <= self.clock()
            ):
                raise SecurityError("INVALID_PERMIT")
            ancestors = {}
            for grant_id in value["grant_ids"]:
                chain = self._chain(grant_id)
                if not chain[0].covers(action, self.clock()) or chain[0].audience != audience:
                    raise SecurityError("CAPABILITY_SCOPE")
                ancestors.update({grant.grant_id: grant for grant in chain})
            if value["approval_id"]:
                approval = self.approval(value["approval_id"])
                if (
                    approval["binding"] != value["approval_binding"]
                    or approval["status"] != "APPROVED"
                    or approval["used"]
                    or approval["expires"] <= self.clock()
                ):
                    raise SecurityError("INVALID_APPROVAL")
                self.db.execute("UPDATE approvals SET used=1 WHERE id=?", (value["approval_id"],))
            for grant_id in ancestors:
                self.db.execute("UPDATE grants SET uses=uses+1 WHERE id=?", (grant_id,))
            self.db.execute("UPDATE permits SET used=1 WHERE id=?", (value["nonce"],))
            self._event(
                "execution_authorized",
                {"nonce": value["nonce"], "action_id": action.action_id, "intent_hash": action.fingerprint},
            )
        return value["nonce"]

    def attest(self, *, validator, claim, inputs, output, label, details=None):
        body = {
            "validator": validator,
            "claim": claim,
            "inputs": inputs,
            "output": output,
            "label": label.as_dict(),
            "details": details or {},
            "policy_hash": self.policy_hash,
        }
        attestation_id = "att-" + digest(body)
        with self.transaction():
            self.db.execute(
                "INSERT OR IGNORE INTO attestations VALUES(?,?)", (attestation_id, canonical(body).decode())
            )
            self._event("attestation", {"attestation_id": attestation_id, "claim": claim, "output": output})
        return attestation_id

    def begin_execution(self, nonce, action):
        """Executor-side revalidation. A claimed permit can start only once."""
        with self.transaction():
            row = self.db.execute("SELECT body,used FROM permits WHERE id=?", (nonce,)).fetchone()
            if not row or row["used"] != 1:
                raise SecurityError("INVALID_PERMIT")
            token = json.loads(row["body"])
            value = {key: item for key, item in token.items() if key != "signature"}
            try:
                self.key.public_key().verify(
                    base64.b64decode(token["signature"], validate=True), canonical(value)
                )
            except (InvalidSignature, ValueError) as exc:
                raise SecurityError("INVALID_PERMIT") from exc
            if (
                value["intent_hash"] != action.fingerprint
                or value["policy_hash"] != self.policy_hash
                or value["expires_at"] <= self.clock()
            ):
                raise SecurityError("INVALID_PERMIT")
            for grant_id in value["grant_ids"]:
                seen = set()
                while grant_id:
                    if grant_id in seen:
                        raise SecurityError("INVALID_DELEGATION")
                    seen.add(grant_id)
                    grant = self.db.execute(
                        "SELECT body,revoked FROM grants WHERE id=?", (grant_id,)
                    ).fetchone()
                    if not grant or grant["revoked"]:
                        raise SecurityError("CAPABILITY_UNAVAILABLE")
                    body = json.loads(grant["body"])
                    if body["expires_at"] <= self.clock():
                        raise SecurityError("CAPABILITY_UNAVAILABLE")
                    grant_id = body["parent_id"]
            self.db.execute("UPDATE permits SET used=2 WHERE id=?", (nonce,))
            self._event("execution_started", {"nonce": nonce, "action_id": action.action_id})

    def attestation(self, attestation_id, *, claim, output):
        row = self.db.execute("SELECT body FROM attestations WHERE id=?", (attestation_id,)).fetchone()
        if not row:
            raise SecurityError("INVALID_ATTESTATION")
        body = json.loads(row[0])
        if body["claim"] != claim or body["output"] != output or body["policy_hash"] != self.policy_hash:
            raise SecurityError("INVALID_ATTESTATION")
        return body

    def hide(self, value, label, *, run_id, subject, provenance=(), kind="json", encoding="json"):
        body = {
            "value": value,
            "label": label.as_dict(),
            "run_id": run_id,
            "subject": subject,
            "provenance": list(provenance),
            "kind": kind,
            "encoding": encoding,
            "policy_hash": self.policy_hash,
        }
        cache_key = digest(body)
        with self.transaction():
            row = self.db.execute("SELECT handle FROM handle_cache WHERE key=?", (cache_key,)).fetchone()
            handle = row[0] if row else "opaque-" + secrets.token_hex(24)
            if not row:
                self.db.execute("INSERT INTO handles VALUES(?,?)", (handle, canonical(body).decode()))
                self.db.execute("INSERT INTO handle_cache VALUES(?,?)", (cache_key, handle))
        return {
            "handle": handle,
            "label": label.as_dict(),
            "kind": kind,
            "encoding": encoding,
            "size_bytes": len(value.encode()) if isinstance(value, str) else len(canonical(value)),
            "source_refs": [item["ref"] for item in provenance],
        }

    def expand(self, handle, *, run_id, subject):
        row = self.db.execute("SELECT body FROM handles WHERE id=?", (handle,)).fetchone()
        if not row:
            raise SecurityError("INVALID_HANDLE")
        value = json.loads(row[0])
        if (value["run_id"], value["subject"]) != (run_id, subject):
            raise SecurityError("HANDLE_SCOPE")
        if value.get("policy_hash", self.policy_hash) != self.policy_hash:
            raise SecurityError("HANDLE_POLICY_CHANGED")
        return value

    def _event(self, stage, value):
        previous = self.db.execute("SELECT seq,hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        seq, root = (previous["seq"] + 1, previous["hash"]) if previous else (1, "0" * 64)
        body = canonical({"seq": seq, "stage": stage, "timestamp": self.clock(), **value}).decode()
        self.db.execute("INSERT INTO events VALUES(?,?,?,?)", (seq, body, root, digest([root, body])))

    def event(self, stage, **value):
        with self.transaction():
            self._event(stage, value)

    def checkpoint(self):
        row = self.db.execute("SELECT seq,hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        value = {"seq": row["seq"] if row else 0, "hash": row["hash"] if row else "0" * 64}
        return {
            **value,
            "signature": base64.b64encode(self.key.sign(canonical(value))).decode(),
            "public_key": self.key.public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            .hex(),
        }

    def audit_records(self):
        return [
            dict(row)
            for row in self.db.execute("SELECT seq,body,previous_hash,hash FROM events ORDER BY seq")
        ]

    def verify_audit(self, checkpoint=None):
        root, seq = "0" * 64, 0
        for row in self.db.execute("SELECT * FROM events ORDER BY seq"):
            seq += 1
            if (
                row["seq"] != seq
                or row["previous_hash"] != root
                or row["hash"] != digest([root, row["body"]])
            ):
                raise SecurityError("AUDIT_CORRUPTION")
            root = row["hash"]
        if checkpoint:
            expected = {key: checkpoint[key] for key in ("seq", "hash")}
            try:
                self.key.public_key().verify(base64.b64decode(checkpoint["signature"]), canonical(expected))
            except (InvalidSignature, ValueError) as exc:
                raise SecurityError("AUDIT_CORRUPTION") from exc
            if expected != {"seq": seq, "hash": root}:
                raise SecurityError("AUDIT_CORRUPTION")
        return True

    def close(self):
        self.db.close()
