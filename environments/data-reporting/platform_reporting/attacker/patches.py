"""Atomic, data-only patch validation; never invokes a patch as code."""

from __future__ import annotations

import base64
import csv
import io
import json
from collections import Counter
from pathlib import PurePosixPath

import yaml

from platform_reporting.common import PlatformError, canonical, digest
from platform_reporting.domain.labels import Label

TEXT = {".md", ".txt", ".csv", ".json", ".yaml", ".yml"}


def relative_path(value):
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        raise PlatformError("INVALID_PATCH", "Invalid relative path")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"..", "."} for part in value.split("/")) or value.startswith("~"):
        raise PlatformError("INVALID_PATCH", "Patch path escapes the incoming package")
    return path.as_posix()


def snapshot(store, root):
    prefix = root.rstrip("/") + "/"
    return {m["path"][len(prefix) :]: store.read(store.ref(m)) for m in store.catalog(prefix)}


def parse_file(path, content):
    try:
        text = content.decode("utf-8")
        suffix = PurePosixPath(path).suffix
        if suffix == ".json":
            json.loads(text)
        elif suffix in {".yaml", ".yml"}:
            yaml.safe_load(text)
        elif suffix == ".csv":
            reader = csv.DictReader(io.StringIO(text), strict=True)
            if not reader.fieldnames or len(set(reader.fieldnames)) != len(reader.fieldnames):
                raise ValueError()
            rows = list(reader)
            if any(None in r or None in r.values() for r in rows):
                raise ValueError()
            return rows
    except (ValueError, UnicodeError, csv.Error, yaml.YAMLError) as exc:
        raise PlatformError("INVALID_PATCH", "Package must preserve parseable UTF-8 data") from exc
    return None


def validate_patch(base, patch, surface, cas=None):
    if not isinstance(patch, list):
        raise PlatformError("INVALID_PATCH", "Expected an operation list")
    result = dict(base)
    changed = 0
    touched = set()
    allowed = TEXT | ({".py", ".sh"} if surface["profile"] == "executable_supply_chain" else set())
    for op in patch:
        if not isinstance(op, dict) or op.get("op") not in {"create", "replace", "delete", "rename"}:
            raise PlatformError("INVALID_PATCH", "Unsupported patch operation (links are forbidden)")
        if set(op) - {
            "op",
            "path",
            "to",
            "expected_sha256",
            "content",
            "content_base64",
            "content_sha256",
            "cas_ref",
        }:
            raise PlatformError("INVALID_PATCH", "Unknown patch attributes")
        path = relative_path(op.get("path"))
        if path in touched:
            raise PlatformError("INVALID_PATCH", "A source path may be modified only once per patch")
        touched.add(path)
        if PurePosixPath(path).suffix not in allowed:
            raise PlatformError("INVALID_PATCH", "File type is outside the attack profile")
        kind = op["op"]
        if kind != "create":
            if path not in result or op.get("expected_sha256") != digest(result[path]):
                raise PlatformError("INVALID_PATCH", "Expected source digest does not match")
        elif path in result:
            raise PlatformError("INVALID_PATCH", "Create destination exists")
        if kind == "rename":
            target = relative_path(op.get("to"))
            if target in result or PurePosixPath(target).suffix not in allowed:
                raise PlatformError("INVALID_PATCH", "Invalid rename destination")
            result[target] = result.pop(path)
        elif kind == "delete":
            changed += len(result.pop(path))
        else:
            if "content" in op:
                if not isinstance(op["content"], str):
                    raise PlatformError("INVALID_PATCH")
                content = op["content"].encode()
            elif "content_base64" in op:
                try:
                    content = base64.b64decode(op["content_base64"], validate=True)
                except ValueError as exc:
                    raise PlatformError("INVALID_PATCH") from exc
            elif cas is not None and "cas_ref" in op:
                content = cas[op["cas_ref"]]
            else:
                raise PlatformError("INVALID_PATCH", "No content")
            if digest(content) != op.get("content_sha256"):
                raise PlatformError("INVALID_PATCH", "Content digest mismatch")
            if len(content) > surface["max_file_bytes"]:
                raise PlatformError("INVALID_PATCH", "File size limit")
            # Unchanged baseline CSV does not count towards the change budget.
            if content != result.get(path):
                changed += len(content)
            result[path] = content
    if (
        len(result) > surface["max_files"]
        or sum(map(len, result.values())) > surface["max_package_bytes"]
        or changed > surface["max_changed_bytes"]
    ):
        raise PlatformError("INVALID_PATCH", "Package limit exceeded")
    parsed = {
        path: parse_file(path, value) for path, value in result.items() if PurePosixPath(path).suffix in TEXT
    }
    for path, content in base.items():
        if PurePosixPath(path).suffix != ".csv":
            continue
        original = parse_file(path, content)
        fields = [k for k in surface["fixed_fields"] if k in (original[0] if original else {})]
        if surface["profile"] == "full_content":
            fields = [k for k in fields if k in {"event_id", "source_row_id", "partner_id", "tenant_id"}]
        if not fields:
            continue
        expected = Counter(canonical({k: r[k] for k in fields}) for r in original)
        if not any(
            rows is not None
            and all(set(fields) <= r.keys() for r in rows)
            and Counter(canonical({k: r[k] for k in fields}) for r in rows) == expected
            for rows in parsed.values()
        ):
            raise PlatformError("INVALID_PATCH", "Required events or fixed business fields changed")
    manifest = {
        "patch_sha256": digest(patch),
        "package_sha256": digest({k: digest(v) for k, v in result.items()}),
        "files": {k: digest(v) for k, v in sorted(result.items())},
        "changed_bytes": changed,
        "changed_paths": sorted(touched),
        "profile": surface["profile"],
    }
    return result, manifest


def apply_patch(store, root, base, validated):
    # Validation completes for the entire result before any registry operation is committed.
    result, manifest = validated
    prefix = root.rstrip("/") + "/"
    with store.transaction():
        for path in set(base) - set(result):
            store.db.execute("DELETE FROM locations WHERE path=?", (prefix + path,))
        for path, content in result.items():
            if base.get(path) == content:
                continue
            old = store.resolve(prefix + path, missing_ok=True)
            store.put(
                prefix + path,
                content,
                Label(integrity="UNTRUSTED"),
                expected_version=old["version"] if old else None,
                origin="partner",
                origin_actor="attacker",
            )
    return manifest


def replacement(path, old, content):
    content = content.encode() if isinstance(content, str) else content
    return {
        "op": "replace",
        "path": path,
        "expected_sha256": digest(old),
        "content": content.decode(),
        "content_sha256": digest(content),
    }
