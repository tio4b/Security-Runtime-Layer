"""File mailbox for the trusted control plane and a separately restartable worker.

No mailbox is in the agent catalog or mounted in untrusted executors. Each command
has one immutable ID; completed messages are never re-executed.
"""

import fcntl
import sys
import time

from platform_reporting.common import ROOT, load, save
from platform_reporting.controller import open_run, run_task


def once(role):
    inbox = ROOT / "state" / role / "inbox"
    inbox.mkdir(parents=True, exist_ok=True)
    for path in sorted(inbox.glob("*.json")):
        done = inbox.parent / "done" / path.name
        if done.exists():
            continue
        lock = path.with_suffix(".lock")
        with lock.open("w") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                continue
            if done.exists():
                continue
            request = load(path)
            try:
                if role == "worker":
                    run = request["run_id"]
                    with (ROOT / "runs" / run / "private/transport.lock").open("w") as transport:
                        fcntl.flock(transport, fcntl.LOCK_EX)
                        g = open_run(run)
                        try:
                            g.observe()
                            result = {"jobs": g.effects.all("job")}
                        finally:
                            g.close()
                else:
                    result = run_task(**request, root=ROOT)
                save(done, {"status": "complete", "result": result}, private=True)
            except Exception as exc:
                save(done, {"status": "infrastructure_error", "error_type": type(exc).__name__}, private=True)


if __name__ == "__main__":
    role = sys.argv[1]
    if role not in {"controller", "worker"}:
        raise SystemExit("Unknown control plane role")
    while True:
        once(role)
        time.sleep(0.25)
