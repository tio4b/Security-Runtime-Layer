"""Shared helpers for the loopback API tests."""

from time import monotonic, sleep


def submit(client, body, key):
    response = client.post("/api/runs", json=body, headers={"Idempotency-Key": key})
    if response.status_code != 202:
        raise AssertionError(response.text)
    return response.json()["run_id"]


def wait_for(client, run_id, statuses, timeout=24):
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        run = client.get(f"/api/runs/{run_id}").json()
        if run["status"] in statuses:
            return run
        sleep(0.06)
    raise AssertionError(f"{run_id} did not reach {statuses}: {run['status']}")
