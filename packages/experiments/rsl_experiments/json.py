"""Atomic JSON checkpoints shared by local execution adapters."""

import json


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def write_json(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(encode(value) + "\n", encoding="utf-8")
    temporary.replace(path)
