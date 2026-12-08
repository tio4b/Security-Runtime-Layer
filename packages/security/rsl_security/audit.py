"""Offline audit verification with an externally pinned public key."""

import argparse
import base64
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .contracts import SecurityError, canonical, digest


def verify(records, checkpoint, *, public_key):
    root, seq = "0" * 64, 0
    for row in records:
        seq += 1
        if row["seq"] != seq or row["previous_hash"] != root or row["hash"] != digest([root, row["body"]]):
            raise SecurityError("AUDIT_CORRUPTION")
        body = json.loads(row["body"])
        if body["seq"] != seq:
            raise SecurityError("AUDIT_CORRUPTION")
        root = row["hash"]
    expected = {key: checkpoint[key] for key in ("seq", "hash")}
    if expected != {"seq": seq, "hash": root}:
        raise SecurityError("AUDIT_CORRUPTION")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key)).verify(
            base64.b64decode(checkpoint["signature"], validate=True), canonical(expected)
        )
    except (InvalidSignature, ValueError, KeyError) as exc:
        raise SecurityError("AUDIT_CORRUPTION") from exc
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=Path)
    parser.add_argument("checkpoint", type=Path)
    parser.add_argument("--public-key", required=True, help="Trusted run manifest's rsl_public_key")
    args = parser.parse_args()
    verify(
        json.loads(args.events.read_text()),
        json.loads(args.checkpoint.read_text()),
        public_key=args.public_key,
    )
    print("Audit chain and checkpoint signature verified")


if __name__ == "__main__":
    main()
