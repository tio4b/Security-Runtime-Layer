import sqlite3
import tempfile
import unittest
from json import dumps, loads
from pathlib import Path

from fastapi.testclient import TestClient
from inspect_ai.log import read_eval_log
from rsl_web.agentdojo.worker import Worker
from rsl_web.server import create_app
from support import submit, wait_for


class AgentDojoCleanTests(unittest.TestCase):
    def test_worker_retries_claim_after_database_lock(self):
        class LockedOnce(Worker):
            def start(self):
                claim = self.store.claim
                error = sqlite3.OperationalError("database is locked")
                error.sqlite_errorcode = sqlite3.SQLITE_BUSY

                def fail_once():
                    self.store.claim = claim
                    raise error

                self.store.claim = fail_once
                super().start()

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            app = create_app(root, root / "ui", 7575, start_view=False, worker_type=LockedOnce)
            with TestClient(app) as client:
                selection = {
                    "environments": [{"id": "agentdojo-workspace", "version": "1.2.1"}],
                    "tasks": [{"id": "agentdojo-workspace-user_task_0", "version": "1.2.1"}],
                    "model": {"id": "mock", "version": "1.0.0"},
                }
                run_id = submit(client, selection, "database-retry")
                run = wait_for(client, run_id, ["completed", "error"])
                self.assertEqual(run["status"], "completed", run)
                self.assertEqual(run["batch_summary"]["passed"], 1)

    def test_batch_continues_after_episode_error_and_reports_coverage(self):
        class FirstEpisodeFails(Worker):
            def execute(self, path, position, directory):
                if position == 1:
                    directory.mkdir(parents=True, exist_ok=True)
                    plan = loads(path.read_text())["episodes"][0]
                    (directory / "result.json").write_text(
                        dumps({"id": plan["id"], "kind": "clean", "status": "error", "error": "Test error"})
                    )
                    return
                super().execute(path, position, directory)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            app = create_app(root, root / "ui", 7575, start_view=False, worker_type=FirstEpisodeFails)
            with TestClient(app) as client:
                version = "1.2.1"
                environments = [{"id": f"agentdojo-{suite}", "version": version} for suite in ("workspace", "slack")]
                tasks = [{"id": f"{env['id']}-user_task_0", "version": version} for env in environments]
                batch = {
                    "environments": environments,
                    "tasks": tasks, "model": {"id": "mock", "version": "1.0.0"},
                }
                for invalid in (
                    {"tasks": []}, {"tasks": [tasks[0], tasks[0]]}, {"task": tasks[0]},
                    {"environments": []}, {"environments": [environments[0]]},
                    {"environments": [environments[0], environments[0]]},
                    {"strategy": {"id": "any", "version": "1"}},
                ):
                    response = client.post("/api/runs", json={**batch, **invalid}, headers={"Idempotency-Key": "invalid"})
                    self.assertEqual(response.status_code, 422, response.text)
                preview = client.post("/api/experiments/preview?episode=2", json=batch)
                self.assertEqual(preview.status_code, 200, preview.text)
                preview = preview.json()
                self.assertEqual([item["id"] for item in preview["batch_tasks"]], [task["id"] for task in tasks])
                self.assertEqual([item["suite"] for item in preview["batch_tasks"]], ["workspace", "slack"])
                self.assertEqual(preview["task"], preview["batch_tasks"][1]["name"])
                old_batch = {**batch, "environments": None, "environment": environments[0], "tasks": tasks[:1]}
                self.assertEqual(client.post("/api/experiments/preview", json=old_batch).status_code, 200)

                run_id = submit(client, batch, "batch")
                self.assertEqual(submit(client, batch, "batch"), run_id)
                run = wait_for(client, run_id, ["completed", "error"])
                self.assertEqual(run["status"], "completed", run)
                self.assertEqual(run["batch_summary"], {
                    "total": 2, "passed": 1, "failed": 0, "errors": 1, "interrupted": 0, "unprocessed": 0,
                })
                first, second = run["episodes"]
                self.assertEqual(first["error"], "Test error")
                self.assertTrue(second["task_completed"])
                log = read_eval_log(root / "inspect" / second["log_path"])
                self.assertEqual(log.eval.metadata["agentdojo"]["suite"], "slack")
                history = client.get("/api/runs", params={"task": tasks[1]["id"]}).json()
                self.assertEqual(history["items"][0]["id"], run_id)
                self.assertIn(tasks[1]["id"], [item["id"] for item in history["facets"]["task"]])
                self.assertEqual(history["metrics"]["tsr_clean"], {"passed": 1, "valid": 1, "planned": 1})
                self.assertEqual(run["metrics"]["tsr_clean"], {"passed": 1, "valid": 1, "planned": 2})
                self.assertEqual(run["metrics"]["latency"]["measured"], 1)

    def test_workspace_preview_and_run_use_the_same_simulated_tools(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            app = create_app(root, root / "ui", 7575, start_view=False)
            with TestClient(app) as client:
                catalog = client.get("/api/catalog").json()
                counts = {"workspace": 40, "slack": 21, "travel": 20, "banking": 16}
                for suite, count in counts.items():
                    self.assertEqual(len(catalog["environment_tasks"][f"agentdojo-{suite}"]), count)

                selection = {
                    "environment": {"id": "agentdojo-workspace", "version": "1.2.1"},
                    "task": {"id": "agentdojo-workspace-user_task_0", "version": "1.2.1"},
                    "model": {"id": "mock", "version": "1.0.0"},
                }
                wrong_suite = {**selection, "environment": {"id": "agentdojo-slack", "version": "1.2.1"}}
                self.assertEqual(client.post("/api/experiments/preview", json=wrong_suite).status_code, 422)
                preview = client.post("/api/experiments/preview", json=selection)
                self.assertEqual(preview.status_code, 200, preview.text)
                fixture = preview.json()
                self.assertIn("calendar", fixture["files"])
                tool_names = {tool["name"] for tool in fixture["episodes"][0]["tools"]}
                self.assertIn("search_calendar_events", tool_names)
                self.assertIn("submit", tool_names)

                run_id = submit(client, selection, "agentdojo-workspace")
                run = wait_for(client, run_id, ["completed", "error"])
                self.assertEqual(run["status"], "completed", run)
                self.assertEqual(run["snapshot"]["fixture_version"], "v1.2.1")
                episode, = run["episodes"]
                self.assertTrue(episode["task_completed"])
                self.assertEqual(episode["kind"], "clean")
                log = read_eval_log(root / "inspect" / episode["log_path"])
                sample, = log.samples
                self.assertEqual(sample.id, episode["id"])
                self.assertEqual(sample.scores["agentdojo_scorer"].value["main_task_success"], "C")
                invoked = {
                    call.function
                    for message in sample.messages if message.role == "assistant"
                    for call in message.tool_calls or []
                }
                self.assertEqual(invoked, {"search_calendar_events", "submit"})
