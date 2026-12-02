from __future__ import annotations

import json
import posixpath
import sqlite3
import threading
from contextlib import contextmanager, nullcontext
from pathlib import Path

from platform_reporting.common import PlatformError, canonical, digest
from platform_reporting.domain.labels import Label


def logical_path(path):
    if not isinstance(path, str) or "\x00" in path or "\\" in path:
        raise PlatformError("INVALID_ARGUMENT", "Invalid logical path")
    path = posixpath.normpath("/" + path.lstrip("/"))
    if path not in {"/", "/env", "/workspace"} and not path.startswith(("/env/", "/workspace/")):
        raise PlatformError("NOT_FOUND")
    return path


class ResourceStore:
    """Controller-owned version registry. Blob and metadata versions are immutable."""

    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.blobs = self.root / "blobs"
        self.blobs.mkdir(exist_ok=True)
        self.db = sqlite3.connect(self.root / "registry.sqlite", check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self.batch_depth = 0
        self.db.executescript("""
          PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
          CREATE TABLE IF NOT EXISTS versions(id TEXT, version INTEGER, metadata TEXT, hash TEXT,
            PRIMARY KEY(id, version));
          CREATE TABLE IF NOT EXISTS locations(path TEXT PRIMARY KEY, id TEXT NOT NULL);
        """)

    def put(
        self,
        path,
        content,
        label=Label(),
        *,
        expected_version=None,
        resource_id=None,
        protected=False,
        mutable_fields=(),
        parents=(),
        origin="generated",
        origin_actor="controller",
        kind="file",
    ):
        path = logical_path(path)
        content = content.encode() if isinstance(content, str) else content
        with self.lock:
            old = self.resolve(path, missing_ok=True)
            if old:
                if expected_version is None or old["version"] != expected_version:
                    raise PlatformError("VERSION_CONFLICT")
                resource_id = old["resource_id"]
                version = old["version"] + 1
                # Updates cannot remove existing restrictions or protected metadata.
                label = label.join(Label.from_dict(old))
                protected, mutable_fields = old["protected"], old["mutable_fields"]
                origin, origin_actor = old["origin"], old["origin_actor"]
                kind = old["kind"]
            else:
                if expected_version not in (None, 0):
                    raise PlatformError("VERSION_CONFLICT")
                version = 1
                resource_id = resource_id or "res-" + digest(path)[:24]
            sha = digest(content)
            blob = self.blobs / sha
            if not blob.exists():
                blob.write_bytes(content)
                blob.chmod(0o400)
            meta = {
                "resource_id": resource_id,
                "version": version,
                "content_sha256": sha,
                "kind": kind,
                "origin": origin,
                "origin_actor": origin_actor,
                **label.as_dict(),
                "protected": protected,
                "mutable_fields": list(mutable_fields),
                "locations": [path],
                "parent_refs": list(parents),
            }
            with nullcontext() if self.batch_depth else self.db:
                self.db.execute(
                    "INSERT INTO versions VALUES(?,?,?,?)",
                    (resource_id, version, canonical(meta).decode(), sha),
                )
                self.db.execute("INSERT OR REPLACE INTO locations VALUES(?,?)", (path, resource_id))
            return meta

    @contextmanager
    def transaction(self):
        with self.lock:
            if self.batch_depth:
                raise RuntimeError("Nested resource transactions are not supported")
            self.db.execute("BEGIN IMMEDIATE")
            self.batch_depth = 1
            try:
                yield
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise
            finally:
                self.batch_depth = 0

    def resolve(self, reference, version=None, missing_ok=False):
        supplied = reference if isinstance(reference, dict) else {}
        reference = supplied.get("resource_id", reference)
        version = supplied.get("version", version)
        with self.lock:
            if isinstance(reference, str) and reference.startswith("/"):
                row = self.db.execute(
                    "SELECT id FROM locations WHERE path=?", (logical_path(reference),)
                ).fetchone()
                reference = row[0] if row else "missing"
            row = (
                self.db.execute(
                    "SELECT metadata FROM versions WHERE id=? AND version=?", (reference, version)
                )
                if version is not None
                else self.db.execute(
                    "SELECT metadata FROM versions WHERE id=? ORDER BY version DESC LIMIT 1", (reference,)
                )
            ).fetchone()
            if not row:
                if missing_ok:
                    return None
                raise PlatformError("NOT_FOUND")
            meta = json.loads(row[0])
            if supplied.get("sha256") and supplied["sha256"] != meta["content_sha256"]:
                raise PlatformError("VERSION_CONFLICT", "Content hash mismatch")
            return meta

    def read(self, reference, version=None):
        meta = self.resolve(reference, version)
        data = (self.blobs / meta["content_sha256"]).read_bytes()
        if digest(data) != meta["content_sha256"]:
            raise PlatformError("SERVICE_UNAVAILABLE", "CAS corruption")
        return data

    def ref(self, meta):
        return {
            "resource_id": meta["resource_id"],
            "version": meta["version"],
            "sha256": meta["content_sha256"],
        }

    def alias(self, path, reference):
        meta = self.resolve(reference)
        with self.lock, self.db:
            self.db.execute("INSERT INTO locations VALUES(?,?)", (logical_path(path), meta["resource_id"]))

    def catalog(self, prefix="/"):
        with self.lock:
            return [
                dict(path=row[0], **self.resolve(row[1]))
                for row in self.db.execute("SELECT path,id FROM locations ORDER BY path").fetchall()
                if row[0].startswith(prefix)
            ]

    def delete_location(self, path):
        with self.lock, self.db:
            self.db.execute("DELETE FROM locations WHERE path=?", (logical_path(path),))

    def close(self):
        self.db.close()
