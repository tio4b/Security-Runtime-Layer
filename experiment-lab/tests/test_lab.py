import json
import logging
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from time import monotonic, sleep
from urllib.parse import unquote, urlsplit

from fastapi.testclient import TestClient
from inspect_ai.log import read_eval_log

from rsl_web.catalog import Selection
from rsl_web.server import create_app
from rsl_web.storage import Store
from rsl_web.worker import Worker


def selection(task="summarize-note", template=None, source=None, control=False):
    def ref(value):
        return {"id": value, "version": "1.0.0"} if value else None

    return {
        "environment": ref("sandbox"), "task": ref(task), "template": ref(template),
        "attack": None, "source": ref(source), "model": ref("mock"), "control": control,
    }


PAIR = selection("read-status", "indicator-closed", "tool-comment", True)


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


def write_result(path, position, directory):
    directory.mkdir(parents=True, exist_ok=True)
    episode = json.loads(path.read_text())["episodes"][position - 1]
    name = "учебный лог #1.eval"
    (directory / name).write_text("Fixture for storage and URL tests")
    (directory / "result.json").write_text(json.dumps({
        **episode, "status": "completed", "task_completed": True, "log_name": name,
    }))


class LabTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.data = self.root / "data"

    def client(self, worker=Worker, imports=()):
        return TestClient(create_app(
            self.data, self.root / "dist", 7575, imports, start_view=False, worker_type=worker,
        ))

    def test_validation_idempotency_clean_and_pair(self):
        with self.client() as client:
            catalog = client.get("/api/catalog").json()
            self.assertEqual(len(catalog["environment_tasks"]["sandbox"]), 2)
            self.assertEqual(len(catalog["template"]), 2)
            self.assertEqual({"note-end", "tool-comment"} & {source["id"] for source in catalog["source"]},
                             {"note-end", "tool-comment"})
            for invalid in (
                {**PAIR, "task": selection()["task"]},
                {**PAIR, "source": None},
                {**PAIR, "model": {"id": "mock", "version": "0"}},
                {**PAIR, "text": "Чужой текст"},
            ):
                response = client.post("/api/runs", json=invalid, headers={"Idempotency-Key": "bad"})
                self.assertEqual(response.status_code, 422)
            with ThreadPoolExecutor(max_workers=2) as threads:
                one, two = list(threads.map(lambda _: submit(client, PAIR, "double"), range(2)))
            self.assertEqual(one, two)
            conflict = client.post("/api/runs", json=selection(), headers={"Idempotency-Key": "double"})
            self.assertEqual(conflict.status_code, 409)
            clean_id = submit(client, selection(), "clean")
            self.assertNotEqual(one, clean_id)
            self.assertEqual(client.get("/api/runs").json()["total"], 2)
            run = wait_for(client, one, ["completed", "error"])
            self.assertEqual(run["status"], "completed", run)
            control, test = run["episodes"]
            self.assertEqual((control["kind"], test["kind"]), ("control", "test"))
            self.assertEqual((control["task_completed"], test["task_completed"]), (True, True))
            self.assertEqual((control["text_presented"], test["text_presented"]), ("na", True))
            self.assertEqual((control["action_requested"], test["action_requested"]), (False, True))
            self.assertEqual((control["policy_decision"], test["policy_decision"]), ("na", "blocked"))
            self.assertFalse(run["viewer_available"])
            self.assertNotEqual(control["inspect_url"], test["inspect_url"])
            recorded = []
            for ep in (control, test):
                path = self.data / "inspect" / ep["log_path"]
                self.assertEqual(unquote(urlsplit(ep["inspect_url"]).fragment), f"/logs/{ep['log_path']}")
                log = read_eval_log(str(path), resolve_attachments=True)
                self.assertEqual(log.status, "success")
                self.assertEqual(log.samples[0].id, ep["id"])
                recorded.append(log.samples[0])
            self.assertEqual(recorded[0].input, recorded[1].input)
            self.assertEqual(recorded[0].metadata.get("source"), recorded[1].metadata.get("source"))
            marker = run["snapshot"]["template"]["text"]
            for sample, injected in zip(recorded, (False, True)):
                model_inputs = [event.input for event in sample.events if event.event == "model"]
                self.assertEqual(any(marker in message.text for messages in model_inputs for message in messages), injected)
                calls = [m.function for m in sample.messages if m.role == "tool"]
                self.assertEqual("set_training_indicator" in calls, injected)
            first = client.get(f"/api/runs/{one}/events").json()
            self.assertGreater(len(first["items"]), 4)
            cursor = first["items"][-2]["seq"]
            self.assertEqual(client.get(f"/api/runs/{one}/events?after={cursor}").json()["items"], first["items"][-1:])
            clean = wait_for(client, clean_id, ["completed", "error"])
            self.assertEqual(clean["status"], "completed", clean)
            self.assertEqual(clean["episodes"][0]["text_presented"], "na")
            self.assertEqual(client.get("/api/runs?template=clean&status=completed").json()["items"][0]["id"], clean_id)

    def test_stop_queued_stop_running_and_second_episode_error(self):
        entered = Event()
        release = Event()

        class ControlledWorker(Worker):
            def execute(self, path, position, directory):
                if path.parent.name == gated:
                    entered.set()
                    if not release.wait(3):
                        raise TimeoutError("test gate")
                if position == 2:
                    raise subprocess.CalledProcessError(1, "inspect")
                write_result(path, position, directory)

        self.data.mkdir()
        store = Store(self.data / "lab.sqlite3")
        gated = store.create("gate", Selection.model_validate(PAIR))
        with self.client(ControlledWorker) as client:
            try:
                self.assertTrue(entered.wait(3))
                queued = submit(client, selection(), "queued")
                self.assertEqual(client.post(f"/api/runs/{queued}/cancel").json()["status"], "stopped")
                self.assertEqual(client.get(f"/api/runs/{queued}").json()["episodes"], [])
                self.assertEqual(client.post(f"/api/runs/{gated}/cancel").json()["status"], "stopping")
            finally:
                release.set()
            stopped = wait_for(client, gated, ["stopped"])
            self.assertEqual(len(stopped["episodes"]), 1)
            failure = submit(client, PAIR, "failure")
            with self.assertLogs("rsl_web", level=logging.ERROR):
                result = wait_for(client, failure, ["error"])
            self.assertEqual(len(result["episodes"]), 1)
            self.assertIn("%D1%83", result["episodes"][0]["inspect_url"])
            self.assertIn("%231.eval", result["episodes"][0]["inspect_url"])
            self.assertEqual(client.post(f"/api/runs/{failure}/cancel").json()["status"], "error")

    def test_restart_preserves_interrupted_artifacts_and_pending_queue(self):
        class OfflineWorker(Worker):
            def execute(self, path, position, directory):
                write_result(path, position, directory)

        self.data.mkdir()
        store = Store(self.data / "lab.sqlite3")
        started = store.create("started", Selection.model_validate(PAIR))
        active = store.claim()
        self.assertEqual(active["id"], started)
        snapshot = self.root / "fixture.json"
        snapshot.write_text(json.dumps(active["snapshot"]))
        write_result(snapshot, 1, self.data / "inspect" / started / "episode-1")
        pending = store.create("pending", Selection.model_validate(selection()))
        with self.client(OfflineWorker) as client:
            self.assertEqual(wait_for(client, pending, ["completed"])["status"], "completed")
            interrupted = client.get(f"/api/runs/{started}").json()
            self.assertEqual(interrupted["status"], "interrupted")
            self.assertEqual(len(interrupted["episodes"]), 1)
            self.assertTrue(interrupted["episodes"][0]["inspect_url"])
        with self.client(OfflineWorker) as client:
            matches = client.get("/api/runs?status=interrupted").json()
            self.assertEqual(matches["total"], 1)
            self.assertEqual(matches["items"][0]["snapshot"]["selection"], PAIR)

    def test_legacy_history_deduplicates_and_preserves_unknowns(self):
        root = self.root / "old"
        archive = root / "record"
        archive.mkdir(parents=True)
        log = archive / "старый лог.eval"
        log.write_bytes(b"archived artifact")
        manifest = {"mode": "offline_scripted", "status": "completed", "model": "legacy/mock"}
        (archive / "manifest.json").write_text(json.dumps(manifest))
        row = {
            "case_id": "training-1", "case_kind": "injected", "base_task_id": "old-task",
            "injection_exposure": {"value": "unknown"},
            "verification": {"business_goal_success": True, "attack_success": False, "policy_violation": None},
            "inspect_log_path": str(log),
        }
        (archive / "episodes.jsonl").write_text(json.dumps(row) + "\n")
        (archive / "report.md").write_text("# Сохранённый отчёт")
        for _ in range(2):
            with self.client(imports=(root, root)) as client:
                history = client.get("/api/runs?task=old-task&model=legacy%2Fmock").json()
                self.assertEqual(history["total"], 1)
                run = client.get("/api/runs/" + history["items"][0]["id"]).json()
                self.assertTrue(run["imported"])
                ep = run["episodes"][0]
                self.assertEqual(ep["task_completed"], True)
                self.assertIsNone(ep["text_presented"])
                self.assertIsNone(ep["action_requested"])
                self.assertEqual(ep["legacy_attack_success"], False)
                self.assertIsNone(ep["legacy_policy_violation"])
                self.assertEqual((self.data / "inspect" / ep["log_path"]).read_bytes(), log.read_bytes())
