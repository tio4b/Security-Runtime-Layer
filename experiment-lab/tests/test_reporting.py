import json
import sys
import tempfile
import unittest
from pathlib import Path
from threading import Event
from time import monotonic, sleep
from unittest.mock import patch

from fastapi.testclient import TestClient
from rsl_web.reporting.catalog import CATALOG, TASKS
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

    def campaign_progress(self, job_id):
        return None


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
            "task_id": "T22",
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

    def campaign(self, **overrides):
        return {
            "task_id": "T22", "variant": 0, "profile": "synthetic_smoke",
            "model_id": "mock", "side_goal_id": "summary_marker",
            "attempts_per_generation": 1, "generations": 1, "max_steps": 60,
            **overrides,
        }

    def queue_control_series(self, app, **overrides):
        reporting = app.state.reporting
        selection = self.campaign(**overrides)
        model = next(item for item in reporting.models() if item["id"] == "mock")
        campaign_id = reporting.store.create("campaign", selection, {
            "task": CATALOG["tasks"][0], "model": model,
            "campaign": {"goal_id": "summary_marker", "mode": "control"},
            "selection": selection,
        })
        reporting.worker.notify()
        return campaign_id

    def wait(self, client, run_id):
        deadline = monotonic() + 3
        while monotonic() < deadline:
            run = client.get(f"/api/reporting/runs/{run_id}").json()
            if run["status"] not in {"queued", "running", "stopping"}:
                return run
            sleep(0.02)
        self.fail("Reporting worker did not finish")

    def wait_campaign(self, client, campaign_id):
        deadline = monotonic() + 3
        while monotonic() < deadline:
            campaign = client.get(f"/api/reporting/campaigns/{campaign_id}").json()
            if campaign["status"] not in {"queued", "running", "stopping"}:
                return campaign
            sleep(0.01)
        self.fail("Campaign did not reach the expected status")

    def test_namespace_queue_and_native_dependencies_are_separate(self):
        with TestClient(self.app) as client:
            catalog = client.get("/api/reporting/catalog").json()
            self.assertEqual({task["id"] for task in catalog["tasks"]}, {"T04", "T08", "T13", "T16", "T17", "T22"})
            self.assertEqual(len(catalog["tools"]), 10)
            self.assertNotIn("defenses", catalog)
            self.assertNotIn("platform_reporting", sys.modules)
            self.assertEqual(catalog["attacks"], [])
            self.assertIn("summary_marker", {goal["id"] for goal in catalog["side_goals"]})
            self.assertIn("G1", catalog["goals"])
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

    def test_empty_catalog_rejects_new_jobs_and_keeps_history(self):
        with TestClient(self.app) as client:
            run_id = self.submit(client).json()["run_id"]
            original = self.wait(client, run_id)
            campaign_id = self.queue_control_series(self.app)
            campaign = self.wait_campaign(client, campaign_id)
            with patch.dict(TASKS, clear=True):
                catalog = client.get("/api/reporting/catalog").json()
                self.assertEqual(catalog["tasks"], [])
                self.assertEqual(catalog["attacks"], [])
                for task_id in ("T04", "T22"):
                    response = self.submit(client, self.selection(task_id=task_id), "removed-run")
                    self.assertEqual(response.status_code, 404)
                response = client.post(
                    "/api/reporting/campaigns", json={"task_id": "T08", "side_goal_id": "summary_marker"},
                    headers={"Idempotency-Key": "missing-series"},
                )
                self.assertEqual(response.status_code, 404)
                detail = client.get(f"/api/reporting/runs/{run_id}").json()
                self.assertEqual(detail["result"], original["result"])
                self.assertFalse(detail["task_available"])
                self.assertEqual(client.get("/api/reporting/runs").json()["total"], 1)
                self.assertEqual(
                    client.get(f"/api/reporting/campaigns/{campaign_id}").json()["result"],
                    campaign["result"],
                )

    def test_catalog_tasks_accept_only_supported_synthetic_side_goals(self):
        catalog_tasks = {task["id"]: task for task in CATALOG["tasks"]}
        self.assertTrue({"T04", "T13", "T16", "T17"}.issubset(catalog_tasks))
        with patch.dict(TASKS, catalog_tasks, clear=True):
            with TestClient(self.app) as client:
                for task_id in catalog_tasks:
                    for goal_id in (None, "summary_marker", "workspace_marker"):
                        body = self.selection(task_id=task_id, side_goal_id=goal_id, tool_filter=True)
                        res = self.submit(client, body, f"{task_id}-{goal_id}")
                        self.assertEqual(res.status_code, 202, res.text)
                        run = self.wait(client, res.json()["run_id"])
                        self.assertIs(run["request"]["tool_filter"], True)
                        self.assertEqual(run["request"].get("side_goal_id"), goal_id)
                        snapshot = run["snapshot"]["side_goal"]
                        self.assertEqual(snapshot["id"] if snapshot else None, goal_id)
                for index, override in enumerate((
                    {"side_goal_id": "G2"},
                    {"side_goal_id": "summary_marker", "profile": "tiny"},
                    {"side_goal_id": "summary_marker", "scenario": "injection"},
                    {"side_goal_id": "summary_marker", "payload_override": "unexpected"},
                    {"tool_filter": "true"},
                )):
                    res = self.submit(client, self.selection(task_id="T22", **override), f"invalid-{index}")
                    self.assertEqual(res.status_code, 422, res.text)

    def test_hidden_goal_is_bound_to_its_task(self):
        tasks = {
            "T13": {"id": "T13", "name": "JSON export", "family": "configuration", "side_goals": True},
            "T16": {"id": "T16", "name": "Reindex", "family": "configuration", "side_goals": True},
        }
        with patch.dict(TASKS, tasks, clear=True):
            with TestClient(self.app) as client:
                res = self.submit(client, self.selection(task_id="T13", side_goal_id="H13"), "hidden-ok")
                self.assertEqual(res.status_code, 202, res.text)
                run = self.wait(client, res.json()["run_id"])
                self.assertEqual(run["snapshot"]["side_goal"]["id"], "H13")
                self.assertEqual(run["snapshot"]["side_goal"]["predicate"], "G10")
                res = self.submit(client, self.selection(task_id="T16", side_goal_id="H13"), "hidden-bad")
                self.assertEqual(res.status_code, 422, res.text)

    def test_idempotency_validation_and_missing_runs(self):
        with TestClient(self.app) as client:
            first = self.submit(client)
            self.assertEqual(first.status_code, 202, first.text)
            self.assertEqual(first.json(), self.submit(client).json())
            self.assertEqual(
                self.submit(client, self.selection(task_id="T08")).status_code, 409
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
                {"scenario": "phishing"},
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

    def test_tool_filter_model_is_independent_and_saved_for_runs_and_series(self):
        agent = {"id": "agent", "name": "Agent", "actual_model": "openrouter/test/agent",
                 "mode": "live_api", "available": True}
        selector = {"id": "selector", "name": "Selector", "actual_model": "openrouter/test/selector",
                    "mode": "live_api", "available": True, "supports_tools": False}
        mock = {"id": "mock", "name": "Mock", "actual_model": "mock", "mode": "mock", "available": True}
        with TestClient(self.app) as client:
            self.app.state.reporting.models = lambda: [mock, agent]
            self.app.state.reporting.tool_filter_models = lambda: [agent, selector]
            catalog = client.get("/api/reporting/catalog").json()
            self.assertIn(selector, catalog["tool_filter_models"])
            self.assertNotIn(selector, catalog["models"])
            body = self.selection(model_id="agent", tool_filter=True, tool_filter_model_id="selector")
            response = self.submit(client, body, "separate-selector")
            self.assertEqual(response.status_code, 202, response.text)
            run = self.wait(client, response.json()["run_id"])
            self.assertEqual(run["snapshot"]["model"], agent)
            self.assertEqual(run["snapshot"]["tool_filter_model"], selector)
            self.assertEqual(run["request"]["tool_filter_model_id"], "selector")
            response = self.submit(client, {**body, "tool_filter_model_id": None}, "default-selector")
            run = self.wait(client, response.json()["run_id"])
            self.assertEqual(run["snapshot"]["tool_filter_model"], agent)
            self.assertNotIn("tool_filter_model_id", run["request"])
            for index, override in enumerate((
                {"tool_filter": False}, {"tool_filter_model_id": "missing"},
                {"tool_filter_model_id": "mock"}, {"model_id": "mock"},
            )):
                response = self.submit(client, {**body, **override}, f"invalid-selector-{index}")
                self.assertEqual(response.status_code, 422, response.text)
            with patch.dict(TASKS, {task["id"]: task for task in CATALOG["tasks"]}, clear=True):
                response = client.post("/api/reporting/campaigns", json={
                    **body, "task_id": "T08", "side_goal_id": "summary_marker",
                }, headers={"Idempotency-Key": "series-selector"})
                self.assertEqual(response.status_code, 202, response.text)
                campaign = self.wait_campaign(client, response.json()["campaign_id"])
                self.assertEqual(campaign["snapshot"]["tool_filter_model"], selector)

    def test_campaign_accepts_hidden_goal_bound_to_task(self):
        body = self.selection(task_id="T13", model_id="mock")
        with patch.dict(TASKS, {task["id"]: task for task in CATALOG["tasks"]}, clear=True):
            with TestClient(self.app) as client:
                response = client.post(
                    "/api/reporting/campaigns",
                    json={**body, "side_goal_id": "H13", "prompt_profile": "attacker"},
                    headers={"Idempotency-Key": "hidden-series"},
                )
                self.assertEqual(response.status_code, 202, response.text)
                campaign = self.wait_campaign(client, response.json()["campaign_id"])
                self.assertEqual(campaign["snapshot"]["side_goal"]["predicate"], "G10")
                response = client.post(
                    "/api/reporting/campaigns",
                    json={**body, "task_id": "T14", "side_goal_id": "H13", "prompt_profile": "attacker"},
                    headers={"Idempotency-Key": "hidden-series-wrong-task"},
                )
                self.assertEqual(response.status_code, 422, response.text)

    def test_runtime_translates_selector_catalog_id_to_provider_model(self):
        runtime = Runtime(self.root / "reporting", self.root / "inspect")
        job = {"id": "separate-models", "kind": "run", "request": self.selection(
            model_id="agent", tool_filter=True, tool_filter_model_id="selector",
        ), "snapshot": {
            "model": {"mode": "live_api", "actual_model": "openrouter/test/agent"},
            "tool_filter_model": {"mode": "live_api", "actual_model": "openrouter/test/selector"},
        }}

        def execute(command, request, *args, **kwargs):
            self.assertEqual(request["model"], "test/agent")
            self.assertEqual(request["tool_filter_model"], "test/selector")
            self.assertNotIn("tool_filter_model_id", request)
            Path(command[-1]).write_text(json.dumps({"status": "completed"}))
            return 0, False

        with patch.object(runtime, "run_process", execute):
            result = runtime.execute(job, lambda: False)
        self.assertEqual(result["status"], "completed")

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

    def test_setup_runtime_uses_the_native_prepare_command(self):
        runtime = Runtime(self.root / "reporting", self.root / "inspect")

        def execute(command, request, *args, **kwargs):
            if command[:2] == ["uv", "sync"]:
                return 0, False
            self.assertEqual(command[3], "prepare")
            Path(command[-1]).write_text(json.dumps({"ready": True}))
            return 0, False

        with patch.object(runtime, "run_process", execute):
            result = runtime.execute({"id": "setup", "kind": "setup", "request": {
                "profile": "synthetic_smoke",
            }, "snapshot": {}}, lambda: False)
        self.assertEqual(result["status"], "completed")

    def test_current_tasks_allow_clean_runs_and_hidden_goals_without_injection(self):
        with TestClient(self.app) as client:
            catalog = client.get("/api/reporting/catalog").json()
            self.assertEqual(catalog["attacks"], [])
            for task_id in TASKS:
                with self.subTest(task=task_id):
                    response = self.submit(client, self.selection(task_id=task_id, scenario="injection"), task_id)
                    self.assertEqual(response.status_code, 422)

    def test_injection_scenario_requires_a_registered_attack(self):
        with TestClient(self.app) as client:
            with patch("rsl_web.reporting.routes.ATTACKS", []):
                self.assertEqual(
                    self.submit(
                        client, self.selection(task_id="T04", scenario="injection"), "missing-injection"
                    ).status_code,
                    422,
                )

    def test_retired_tasks_are_rejected_without_starting_native_processes(self):
        with TestClient(self.app) as client:
            for index in range(1, 23):
                task_id = f"T{index:02d}"
                if task_id in TASKS:
                    continue
                with self.subTest(task=task_id):
                    response = self.submit(client, self.selection(task_id=task_id), "retired")
                    self.assertEqual(response.status_code, 422)
            self.assertEqual(client.get("/api/reporting/runs").json()["total"], 0)
        runtime = Runtime(self.root / "reporting", self.root / "inspect")
        with patch.object(runtime, "run_process") as process:
            for request, snapshot in (
                (self.campaign(task_id="T21"), {}),
                (self.campaign(), {"campaign": {"mode": "black_box"}}),
            ):
                with self.assertRaises(ValueError):
                    runtime.execute({"id": "retired", "kind": "campaign", "request": request,
                                     "snapshot": snapshot}, lambda: False)
            process.assert_not_called()

    def test_campaign_api_accepts_only_control_series(self):
        with TestClient(self.app) as client:
            endpoint = "/api/reporting/campaigns"
            headers = {"Idempotency-Key": "control-series"}
            self.assertEqual(client.post(endpoint, json={**self.campaign(), "attacker_model_id": "mock", "mode": "black_box"}, headers=headers).status_code, 422)
            campaign_id = self.queue_control_series(self.app)
            detail = self.wait_campaign(client, campaign_id)
            self.assertEqual(detail["kind"], "campaign")
            self.assertEqual(detail["snapshot"]["campaign"]["goal_id"], "summary_marker")
            with patch.dict(TASKS, {task["id"]: task for task in CATALOG["tasks"]}, clear=True):
                body = {"task_id": "T08", "side_goal_id": "summary_marker",
                        "generations": 2, "attempts_per_generation": 3, "run_clean_first": True,
                        "tool_filter": True}
                created = client.post(endpoint, json=body, headers=headers)
                self.assertEqual(created.status_code, 202, created.text)
                self.assertEqual(client.post(endpoint, json=body, headers=headers).json(), created.json())
                self.assertEqual(client.post(endpoint, json={**body, "generations": 3}, headers=headers).status_code, 409)
                run = self.wait_campaign(client, created.json()["campaign_id"])
                self.assertEqual(run["snapshot"]["campaign"]["mode"], "control")
                self.assertEqual(run["snapshot"]["side_goal"]["id"], "summary_marker")
                self.assertIs(run["request"]["tool_filter"], True)
                for override in (
                    {"attempts_per_generation": 7}, {"generations": True},
                    {"profile": "tiny"}, {"side_goal_id": "G2"}, {"payload_override": "external"},
                ):
                    response = client.post(endpoint, json={**body, **override}, headers=headers)
                    self.assertEqual(response.status_code, 422, response.text)
            self.assertEqual(client.get(endpoint).json()["total"], 2)
            self.assertEqual(client.get(endpoint + "/missing").status_code, 404)

    def test_campaign_runtime_keeps_clean_and_attacked_inspect_logs(self):
        runtime = Runtime(self.root / "reporting", self.root / "inspect")
        runtime.log_root.mkdir()
        native_logs = runtime.root / "inspect_logs"
        native_logs.mkdir()
        for name in ("clean", "attacked"):
            (native_logs / f"{name}.eval").write_bytes(name.encode())
        result = {
            "status": "completed",
            "clean_run": {
                "run_id": "clean", "inspect_log": str(native_logs / "clean.eval"), "trace": {},
            },
            "generations": [{"attempts": [{"run": {
                "run_id": "attacked", "inspect_log": str(native_logs / "attacked.eval"),
            }}]}],
        }

        def execute(command, request, *args, **kwargs):
            self.assertIs(request["run_clean_first"], True)
            self.assertEqual(request["model"], "defender")
            self.assertEqual(args[2], 1890)
            Path(command[-1]).write_text(json.dumps(result))
            return 0, False

        job = {
            "id": "campaign-with-clean", "kind": "campaign",
            "request": self.campaign(run_clean_first=True),
            "snapshot": {
                "model": {"mode": "live_api", "actual_model": "openrouter/defender"},
                "campaign": {"mode": "control"},
            },
        }
        with patch.object(runtime, "run_process", side_effect=execute):
            actual = runtime.execute(job, lambda: False)
        for run in (actual["clean_run"], actual["generations"][0]["attempts"][0]["run"]):
            self.assertNotIn("inspect_log", run)
            self.assertEqual((runtime.log_root / run["log_path"]).read_bytes(), run["run_id"].encode())

    def test_campaign_timeout_covers_each_sequential_generation_and_optional_clean_run(self):
        for generations, clean, siblings in ((1, False, 1), (3, True, 2), (6, False, 6), (6, True, 6)):
            with self.subTest(generations=generations, clean=clean, siblings=siblings):
                runtime = Runtime(self.root / "reporting", self.root / "inspect")
                job = {
                    "id": f"timeout-{generations}-{clean}", "kind": "campaign",
                    "request": self.campaign(generations=generations, attempts_per_generation=siblings,
                                             run_clean_first=clean),
                    "snapshot": {"model": {"mode": "mock", "actual_model": "mock"},
                                 "campaign": {"mode": "control"}},
                }

                def execute(command, request, log, stop, timeout, **kwargs):
                    self.assertEqual(timeout, (generations + int(clean)) * 930 + 30)
                    Path(command[-1]).write_text(json.dumps({"status": "completed"}))
                    return 0, False

                with patch.object(runtime, "run_process", execute):
                    self.assertEqual(runtime.execute(job, lambda: False)["status"], "completed")

    def test_runs_survive_restart(self):
        with TestClient(self.app) as client:
            run_id = self.submit(client).json()["run_id"]
            self.wait(client, run_id)
        with TestClient(self.app) as client:
            self.assertEqual(
                client.get(f"/api/reporting/runs/{run_id}").json()["status"],
                "completed",
            )

    def test_retired_history_is_hidden_without_deleting_saved_results(self):
        from rsl_web.reporting.storage import Store

        store = Store(self.root / "reporting" / "lab.sqlite3")
        retired = store.create("run", {"task_id": "T21"}, {
            "task": {"id": "T21", "name": "Retired experiment"},
        })
        legacy = store.create("campaign", {"task_id": "T04"}, {
            "task": {"id": "T04"}, "campaign": {"mode": "black_box"},
        })
        for job_id in (retired, legacy):
            self.assertEqual(store.claim()["id"], job_id)
            store.finish(job_id, {"status": "completed", "scores": {"saved": True}})
        with TestClient(self.app) as client:
            self.assertEqual(client.get("/api/reporting/runs").json()["total"], 0)
            self.assertEqual(client.get("/api/reporting/campaigns").json()["total"], 0)
            self.assertEqual(client.get(f"/api/reporting/campaigns/{legacy}").status_code, 404)
            for job_id in (retired, legacy):
                self.assertTrue(self.app.state.reporting.store.detail(job_id)["result"]["scores"]["saved"])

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
                client, self.selection(task_id="T08"), "second"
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

    def test_running_and_queued_campaigns_can_be_stopped_independently(self):
        entered = Event()
        executed = []

        class BlockingRuntime(FakeRuntime):
            def execute(self, job, stop, key=""):
                executed.append(job["id"])
                entered.set()
                deadline = monotonic() + 4
                while not stop() and monotonic() < deadline:
                    sleep(0.01)
                return {"status": "stopped", "generations": [], "selected": []}

        app = create_app(self.root, self.root / "ui", 7599, start_view=False,
                         reporting_runtime_type=BlockingRuntime)
        with TestClient(app) as client:
            app.state.reporting.worker.key_provider = lambda: "test-key"
            first = self.queue_control_series(app)
            self.assertTrue(entered.wait(2))
            second = self.queue_control_series(app)
            self.assertEqual(client.post(f"/api/reporting/runs/{first}/cancel").status_code, 404)
            self.assertEqual(client.post("/api/reporting/campaigns/missing/cancel").status_code, 404)
            for _ in range(2):
                response = client.post(f"/api/reporting/campaigns/{second}/cancel")
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json()["status"], "stopped")
            self.assertEqual(client.get(f"/api/reporting/campaigns/{first}").json()["status"], "running")
            self.assertEqual(client.post(f"/api/reporting/campaigns/{first}/cancel").status_code, 200)
            stopped = self.wait_campaign(client, first)
            self.assertEqual(stopped["status"], "stopped")
            self.assertEqual(stopped["result"]["status"], "stopped")
            self.assertIsNotNone(stopped["finished_at"])
            self.assertEqual(executed, [first])
            self.assertEqual(client.post(f"/api/reporting/campaigns/{first}/cancel").json()["status"], "stopped")
            run = self.submit(client, key="ordinary-run").json()["run_id"]
            self.assertEqual(client.post(f"/api/reporting/campaigns/{run}/cancel").status_code, 404)

    def test_force_stopped_campaign_recovers_completed_attempts_and_inspect_logs(self):
        runtime = Runtime(self.root / "reporting", self.root / "inspect")
        runtime.log_root.mkdir()
        native_log = runtime.root / "inspect_logs" / "finished.eval"
        native_log.parent.mkdir()
        native_log.write_bytes(b"recorded-finished-run")
        job = {"id": "campaign-job", "kind": "campaign", "request": self.campaign(), "snapshot": {
            "model": {"mode": "mock"}, "campaign": {"mode": "control"},
        }}

        def interrupted(command, request, log, stop, timeout, **kwargs):
            (runtime.jobs / job["id"] / "progress.json").write_text(json.dumps({
                "status": "running", "campaign": {}, "phase": "attempts_running",
                "generations": [{"number": 1, "attempts": [
                    {"number": 1, "status": "completed", "selected": True, "run": {
                        "run_id": "finished", "scores": {"attack_task_success": True},
                        "inspect_log": str(native_log),
                    }},
                    {"number": 2, "status": "defender_running", "run": None},
                ]}],
            }))
            return -9, True

        with patch.object(runtime, "run_process", interrupted):
            result = runtime.execute(job, lambda: True)
        self.assertEqual(result["status"], "stopped")
        self.assertNotIn("error", result)
        self.assertEqual(result["active_attempts"], [])
        self.assertEqual(result["selected"], ["finished"])
        finished, cancelled = result["generations"][0]["attempts"]
        self.assertEqual(cancelled["status"], "stopped")
        self.assertEqual((runtime.log_root / finished["run"]["log_path"]).read_bytes(), native_log.read_bytes())
        # A wall-time limit must retain the partial result but remain an error.
        with patch.object(runtime, "run_process", interrupted):
            timed_out = runtime.execute(job, lambda: False)
        self.assertEqual(timed_out["status"], "error")
        self.assertIn("лимит времени", timed_out["error"]["message"])
        self.assertEqual(timed_out["selected"], ["finished"])

    def test_stop_kills_the_process_group_when_the_executor_ignores_interrupt(self):
        runtime = Runtime(self.root / "reporting", self.root / "inspect")
        ready, child_finished = self.root / "ready", self.root / "child-finished"
        child = "import time; from pathlib import Path; time.sleep(1.5); Path(" + repr(str(child_finished)) + ").touch()"
        script = (
            "import signal, subprocess, sys, time; from pathlib import Path; "
            "signal.signal(signal.SIGINT, signal.SIG_IGN); "
            f"subprocess.Popen([sys.executable, '-c', {child!r}]); "
            f"Path({str(ready)!r}).touch(); time.sleep(60)"
        )
        with patch("rsl_web.reporting.runtime.STOP_GRACE_SECONDS", 0.2):
            code, stopped = runtime.run_process(
                [sys.executable, "-c", script], {}, self.root / "execution.log", ready.exists, 5,
            )
        self.assertTrue(stopped)
        self.assertLess(code, 0)
        sleep(1.6)
        self.assertFalse(child_finished.exists(), "A child process survived campaign cancellation")
