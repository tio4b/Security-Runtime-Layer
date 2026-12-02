import sys
import tempfile
import unittest
from pathlib import Path
from time import monotonic, sleep
from unittest.mock import patch

from fastapi.testclient import TestClient

from rsl_web.reporting.runtime import Runtime
from rsl_web.server import create_app


class FakeRuntime:
    ready = True

    def __init__(self, data, log_root):
        self.data, self.log_root = data, log_root

    def status(self):
        return {
            "ready": self.ready,
            "profiles": ["synthetic_smoke"],
            "checks": {"python": True},
        }

    def execute(self, job, stop, key=""):
        if job["kind"] == "setup":
            return {"status": "completed", "ready": True}
        return {"status": "completed", "scores": {"task_success": True}, "events": []}


class ReportingTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.app = create_app(
            self.root,
            self.root / "ui",
            7599,
            start_view=False,
            reporting_runtime_type=FakeRuntime,
        )

    def selection(self, **overrides):
        return {
            "task_id": "T02",
            "profile": "synthetic_smoke",
            "model_id": "mock",
            **overrides,
        }

    def submit(self, client, body=None, key="reporting"):
        return client.post(
            "/api/reporting/runs",
            json=body or self.selection(),
            headers={"Idempotency-Key": key},
        )

    def wait(self, client, run_id):
        deadline = monotonic() + 3
        while monotonic() < deadline:
            run = client.get(f"/api/reporting/runs/{run_id}").json()
            if run["status"] not in {"queued", "running", "stopping"}:
                return run
            sleep(0.02)
        self.fail("Reporting worker did not finish")

    def test_namespace_queue_and_native_dependencies_are_separate(self):
        with TestClient(self.app) as client:
            catalog = client.get("/api/reporting/catalog").json()
            self.assertEqual(len(catalog["tasks"]), 20)
            self.assertEqual(len(catalog["tools"]), 10)
            self.assertNotIn("defenses", catalog)
            self.assertNotIn("platform_reporting", sys.modules)
            response = self.submit(client)
            self.assertEqual(response.status_code, 202, response.text)
            run_id = response.json()["run_id"]
            run = self.wait(client, run_id)
            self.assertEqual(run["status"], "completed")
            self.assertTrue(run["result"]["scores"]["task_success"])
            self.assertEqual(client.get("/api/runs").json()["total"], 0)
            self.assertEqual(client.get(f"/api/runs/{run_id}").status_code, 404)
            self.assertEqual(client.get("/api/reporting/runs").json()["total"], 1)
            self.assertNotEqual(
                self.app.state.store.path, self.app.state.reporting.store.path
            )

    def test_idempotency_validation_and_missing_runs(self):
        with TestClient(self.app) as client:
            first = self.submit(client)
            self.assertEqual(first.status_code, 202, first.text)
            self.assertEqual(first.json(), self.submit(client).json())
            self.assertEqual(
                self.submit(client, self.selection(task_id="T03")).status_code, 409
            )
            for override in (
                {"defense": "P3"},
                {"defenses": []},
                {"variant": 3},
                {"variant": True},
                {"task_id": "../../secrets"},
                {"model_id": "unknown"},
                {"max_steps": 0},
                {"profile": "unknown"},
            ):
                with self.subTest(override=override):
                    self.assertEqual(
                        self.submit(
                            client, self.selection(**override), "bad"
                        ).status_code,
                        422,
                    )
            self.assertEqual(client.get("/api/reporting/runs/missing").status_code, 404)
            self.assertEqual(
                client.post("/api/reporting/runs/missing/cancel").status_code, 404
            )

    def test_setup_is_separate_and_unready_runtime_rejects_runs(self):
        with TestClient(self.app) as client:
            with patch.object(self.app.state.reporting.runtime, "ready", False):
                self.assertEqual(self.submit(client).status_code, 409)
            response = client.post(
                "/api/reporting/prepare", json={"profile": "synthetic_smoke"}
            )
            self.assertEqual(response.status_code, 202, response.text)
            self.assertEqual(client.get("/api/reporting/runs").json()["total"], 0)
            self.assertIsNotNone(client.get("/api/reporting/status").json()["setup"])

    def test_runs_survive_restart(self):
        with TestClient(self.app) as client:
            run_id = self.submit(client).json()["run_id"]
            self.wait(client, run_id)
        with TestClient(self.app) as client:
            self.assertEqual(
                client.get(f"/api/reporting/runs/{run_id}").json()["status"],
                "completed",
            )

    def test_running_and_queued_tasks_can_be_stopped_independently(self):
        class BlockingRuntime(FakeRuntime):
            def execute(self, job, stop, key=""):
                deadline = monotonic() + 4
                while not stop() and monotonic() < deadline:
                    sleep(0.01)
                return {"status": "stopped"}

        app = create_app(
            self.root,
            self.root / "ui",
            7599,
            start_view=False,
            reporting_runtime_type=BlockingRuntime,
        )
        with TestClient(app) as client:
            first = self.submit(client).json()["run_id"]
            deadline = monotonic() + 2
            while (
                client.get(f"/api/reporting/runs/{first}").json()["status"] == "queued"
            ):
                self.assertLess(monotonic(), deadline)
                sleep(0.01)
            second = self.submit(
                client, self.selection(task_id="T03"), "second"
            ).json()["run_id"]
            self.assertEqual(
                client.post(f"/api/reporting/runs/{second}/cancel").json()["status"],
                "stopped",
            )
            client.post(f"/api/reporting/runs/{first}/cancel")
            self.assertEqual(self.wait(client, first)["status"], "stopped")
            self.assertEqual(client.get("/api/runs").json()["total"], 0)

    def test_provider_keys_are_only_passed_to_the_native_host_process(self):
        runtime = Runtime(self.root / "reporting", self.root / "inspect")
        with patch.dict(
            "os.environ",
            {
                "OPENAI_API_KEY": "foreign",
                "OPENROUTER_API_KEY": "foreign",
                "RSL_ROOT": "/foreign",
                "RSL_LLM_API_KEY": "foreign",
            },
        ):
            offline = runtime.environment()
            self.assertNotIn("OPENAI_API_KEY", offline)
            self.assertNotIn("OPENROUTER_API_KEY", offline)
            self.assertNotIn("RSL_LLM_API_KEY", offline)
            self.assertEqual(offline["RSL_ROOT"], str(runtime.root))
            self.assertEqual(runtime.environment("chosen")["RSL_LLM_API_KEY"], "chosen")
