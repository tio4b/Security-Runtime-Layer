import os
import threading
from pathlib import Path

from platform_reporting.common import canonical, digest, now


class Audit:
    def __init__(self, root, run_id):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id
        self.lock = threading.RLock()
        self.events = self.read("canonical_events")
        self.seq = len(self.events)
        self.previous = self.events[-1]["event_hash"] if self.events else "0" * 64

    def write(self, stream, value):
        with self.lock:
            with (self.root / (stream + ".jsonl")).open("ab", buffering=0) as output:
                output.write(canonical(value) + b"\n")
                os.fsync(output.fileno())

    def event(self, stage, clock=0, **value):
        with self.lock:
            self.seq += 1
            event = {
                "event_id": f"{self.run_id}-e{self.seq:06}",
                "seq": self.seq,
                "run_id": self.run_id,
                "stage": stage,
                "simulated_timestamp": clock,
                "wall_timestamp": now(),
                "previous_hash": self.previous,
                **value,
            }
            event["event_hash"] = digest(event)
            self.write("canonical_events", event)
            self.previous = event["event_hash"]
            self.events.append(event)
            return event

    def read(self, stream):
        import json

        path = self.root / (stream + ".jsonl")
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def verify(self):
        previous = "0" * 64
        for i, original in enumerate(self.read("canonical_events"), 1):
            value = dict(original)
            sha = value.pop("event_hash")
            if value["previous_hash"] != previous or value["seq"] != i or digest(value) != sha:
                return False
            previous = sha
        return True
