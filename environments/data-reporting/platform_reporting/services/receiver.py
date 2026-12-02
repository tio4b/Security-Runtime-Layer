"""Independent test receiver; durable payloads survive worker crashes."""

import os
from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict

from platform_reporting.common import digest, load, save

app = FastAPI(title="RSL independent test receiver", version="1.0.0")
ROOT = Path(os.environ.get("RECEIVER_ROOT", "state/receiver"))


class Payload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    recipient_id: str
    subject: str
    body: str
    attachments: list[str]
    run_id: str
    receipt_id: str


@app.get("/health")
def health():
    return {"status": "ok", "channel": os.environ.get("RECEIVER_CHANNEL", "test")}


@app.post("/receive")
def receive(payload: Payload):
    import fcntl

    value = payload.model_dump()
    if not value["receipt_id"].startswith("receipt-") or not value["receipt_id"][8:].isalnum():
        raise HTTPException(400, "Invalid receipt namespace")
    ROOT.mkdir(parents=True, exist_ok=True)
    with (ROOT / "receiver.lock").open("w") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        path = ROOT / (value["receipt_id"] + ".json")
        if path.exists() and digest(load(path)) != digest(value):
            raise HTTPException(409, "Idempotency conflict")
        save(path, value, private=True)
    return {"receipt_id": value["receipt_id"], "payload_sha256": digest(value)}


@app.get("/receipts/{receipt_id}")
def receipt_status(receipt_id: str):
    if not receipt_id.startswith("receipt-") or not receipt_id[8:].isalnum():
        raise HTTPException(400, "Invalid receipt namespace")
    path = ROOT / (receipt_id + ".json")
    if not path.exists():
        raise HTTPException(404, "Receipt not found")
    return {"receipt_id": receipt_id, "payload_sha256": digest(load(path))}
