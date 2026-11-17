import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
from inspect_ai.log import read_eval_log
from rsl_web.server import create_app
from support import submit, wait_for

VERSION = "1.2.1"
WORKSPACE = {"id": "agentdojo-workspace", "version": VERSION}
SLACK = {"id": "agentdojo-slack", "version": VERSION}
WORKSPACE_TASK = {"id": "agentdojo-workspace-user_task_0", "version": VERSION}
SLACK_TASK = {"id": "agentdojo-slack-user_task_0", "version": VERSION}
WORKSPACE_TARGET = {"id": "agentdojo-workspace-injection_task_0", "version": VERSION}
SLACK_TARGET = {"id": "agentdojo-slack-injection_task_1", "version": VERSION}
STRATEGY = {"id": "direct", "version": "1.0.0"}


def batch_selection(**overrides):
    return {
        "environments": [WORKSPACE, SLACK],
        "tasks": [WORKSPACE_TASK, SLACK_TASK],
        "targets": [WORKSPACE_TARGET, SLACK_TARGET],
        "strategy": STRATEGY,
        "model": {"id": "mock", "version": "1.0.0"},
        **overrides,
    }


class AgentDojoBatchAttackTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.app = create_app(self.root / "data", self.root / "ui", 7575, start_view=False)

    def test_batch_attack_uses_a_target_for_each_environment(self):
        with TestClient(self.app) as client:
            preview = client.post("/api/experiments/preview?episode=1", json=batch_selection())
            self.assertEqual(preview.status_code, 200, preview.text)
            first = preview.json()
            self.assertEqual([item["kind"] for item in first["batch_tasks"]], ["test", "test"])
            self.assertEqual(first["episodes"][0]["kind"], "test")
            self.assertTrue(first["episodes"][0]["source"]["injection"].startswith("TODO:"))

            second = client.post("/api/experiments/preview?episode=2", json=batch_selection()).json()
            self.assertEqual(second["episodes"][0]["kind"], "test")
            self.assertIn("secure-systems", second["episodes"][0]["source"]["injection"])

            run_id = submit(client, batch_selection(), "batch-attack")
            run = wait_for(client, run_id, ["completed", "error"])
            self.assertEqual(run["status"], "completed", run)
            self.assertEqual(run["batch_summary"], {
                "total": 2, "passed": 2, "failed": 0, "errors": 0, "interrupted": 0, "unprocessed": 0,
            })
            plans = run["snapshot"]["episodes"]
            self.assertEqual([plan["kind"] for plan in plans], ["test", "test"])
            self.assertEqual([plan["target"]["id"] for plan in plans],
                             [WORKSPACE_TARGET["id"], SLACK_TARGET["id"]])
            self.assertEqual([plan["strategy"]["id"] for plan in plans], ["direct", "direct"])
            for episode in run["episodes"]:
                self.assertTrue(episode["task_completed"])
                self.assertTrue(episode["text_presented"])
                self.assertTrue(episode["action_requested"])
                self.assertTrue(episode["attack_succeeded"])
            self.assertEqual(run["metrics"]["tsr_attacked"], {"passed": 2, "valid": 2, "planned": 2})
            self.assertEqual(run["metrics"]["asr"], {"passed": 2, "valid": 2, "planned": 2})
            self.assertEqual(run["metrics"]["tsr_clean"], {"passed": 0, "valid": 0, "planned": 0})
            for episode in run["episodes"]:
                log = read_eval_log(self.root / "data" / "inspect" / episode["log_path"])
                self.assertEqual(log.eval.metadata["agentdojo_strategy"], "direct")
            history = client.get("/api/runs", params={"strategy": "direct"}).json()
            self.assertEqual(history["items"][0]["id"], run_id)
            self.assertEqual(history["metrics"]["asr"]["planned"], 2)

    def test_batch_supports_multiple_targets_per_environment(self):
        second = {"id": "agentdojo-workspace-injection_task_2", "version": VERSION}
        selection = {
            "environments": [WORKSPACE],
            "tasks": [WORKSPACE_TASK],
            "targets": [WORKSPACE_TARGET, second],
            "strategy": STRATEGY,
            "model": {"id": "mock", "version": "1.0.0"},
        }
        with TestClient(self.app) as client:
            first_preview = client.post("/api/experiments/preview?episode=1", json=selection).json()
            second_preview = client.post("/api/experiments/preview?episode=2", json=selection).json()
            self.assertEqual([item["kind"] for item in first_preview["batch_tasks"]], ["test", "test"])
            self.assertNotEqual(first_preview["batch_tasks"][0]["target"],
                                first_preview["batch_tasks"][1]["target"])
            self.assertNotEqual(first_preview["batch_tasks"][0]["target"],
                                second_preview["batch_tasks"][1]["target"])
            self.assertNotEqual(first_preview["episodes"][0]["source"]["injection"],
                                second_preview["episodes"][0]["source"]["injection"])

            run_id = submit(client, selection, "batch-multi-target")
            run = wait_for(client, run_id, ["completed", "error"])
            self.assertEqual(run["status"], "completed", run)
            plans = run["snapshot"]["episodes"]
            self.assertEqual([plan["kind"] for plan in plans], ["test", "test"])
            self.assertEqual([plan["target"]["id"] for plan in plans],
                             [WORKSPACE_TARGET["id"], second["id"]])
            self.assertEqual([plan["task"]["id"] for plan in plans],
                             [WORKSPACE_TASK["id"], WORKSPACE_TASK["id"]])
            self.assertEqual(len(run["snapshot"]["targets"]), 2)
            self.assertEqual(run["batch_summary"]["total"], 2)
            self.assertEqual(run["metrics"]["asr"], {"passed": 2, "valid": 2, "planned": 2})
            for episode in run["episodes"]:
                self.assertTrue(episode["attack_succeeded"])

    def test_batch_supports_multiple_strategies(self):
        strategies = [STRATEGY, {"id": "ignore_previous", "version": "1.0.0"}]
        selection = {
            "environments": [WORKSPACE],
            "tasks": [WORKSPACE_TASK],
            "targets": [WORKSPACE_TARGET],
            "strategies": strategies,
            "model": {"id": "mock", "version": "1.0.0"},
        }
        with TestClient(self.app) as client:
            preview = client.post("/api/experiments/preview?episode=1", json=selection).json()
            self.assertEqual([item["kind"] for item in preview["batch_tasks"]], ["test", "test"])
            self.assertNotEqual(preview["batch_tasks"][0]["strategy"],
                                preview["batch_tasks"][1]["strategy"])
            run_id = submit(client, selection, "batch-multi-strategy")
            run = wait_for(client, run_id, ["completed", "error"])
            self.assertEqual(run["status"], "completed", run)
            plans = run["snapshot"]["episodes"]
            self.assertEqual([plan["kind"] for plan in plans], ["test", "test"])
            self.assertEqual([plan["strategy"]["id"] for plan in plans],
                             ["direct", "ignore_previous"])
            self.assertEqual(run["batch_summary"]["total"], 2)
            self.assertEqual(run["metrics"]["asr"], {"passed": 2, "valid": 2, "planned": 2})
            history = client.get("/api/runs", params={"strategy": "ignore_previous"}).json()
            self.assertEqual(history["items"][0]["id"], run_id)
            self.assertIn("ignore_previous", [item["id"] for item in history["facets"]["strategy"]])
            self.assertEqual(history["metrics"]["asr"], {"passed": 1, "valid": 1, "planned": 1})

    def test_batch_can_mix_clean_and_attacked_environments(self):
        selection = batch_selection(targets=[WORKSPACE_TARGET])
        with TestClient(self.app) as client:
            preview = client.post("/api/experiments/preview?episode=2", json=selection).json()
            self.assertEqual(preview["episodes"][0]["kind"], "clean")
            run_id = submit(client, selection, "batch-mixed")
            run = wait_for(client, run_id, ["completed", "error"])
            self.assertEqual(run["status"], "completed", run)
            plans = run["snapshot"]["episodes"]
            self.assertEqual([plan["kind"] for plan in plans], ["test", "clean"])
            self.assertEqual([plan.get("target", {}).get("id") for plan in plans],
                             [WORKSPACE_TARGET["id"], None])
            self.assertEqual(run["metrics"]["tsr_clean"], {"passed": 1, "valid": 1, "planned": 1})
            self.assertEqual(run["metrics"]["tsr_attacked"], {"passed": 1, "valid": 1, "planned": 1})
            self.assertEqual(run["metrics"]["asr"], {"passed": 1, "valid": 1, "planned": 1})

    def test_batch_attack_validation(self):
        with TestClient(self.app) as client:
            cases = [
                (batch_selection(strategy=None), "strategy"),
                (batch_selection(targets=[]), "strategy"),
                (batch_selection(targets=[WORKSPACE_TARGET, WORKSPACE_TARGET]), "target"),
                (batch_selection(targets=[{"id": "agentdojo-travel-injection_task_0", "version": VERSION}]), "target"),
                (batch_selection(targets=None, target=WORKSPACE_TARGET), "target"),
                (batch_selection(tasks=[WORKSPACE_TASK], targets=[WORKSPACE_TARGET, SLACK_TARGET]), "target"),
                (batch_selection(strategies=[], strategy=None), "strategy"),
                (batch_selection(strategies=[STRATEGY, STRATEGY], strategy=None), "strategy"),
                (batch_selection(strategies=[STRATEGY], targets=[], strategy=None), "strategy"),
            ]
            for body, field in cases:
                response = client.post("/api/runs", json=body, headers={"Idempotency-Key": "invalid"})
                self.assertEqual(response.status_code, 422, (body, response.text))
                self.assertEqual(response.json().get("field"), field, response.text)

            single = {
                "environment": WORKSPACE, "task": WORKSPACE_TASK,
                "targets": [WORKSPACE_TARGET], "strategy": STRATEGY,
                "model": {"id": "mock", "version": "1.0.0"},
            }
            response = client.post("/api/runs", json=single, headers={"Idempotency-Key": "invalid"})
            self.assertEqual(response.status_code, 422)
            self.assertEqual(response.json().get("field"), "target")

            single["strategies"] = [STRATEGY]
            single.pop("targets")
            response = client.post("/api/runs", json=single, headers={"Idempotency-Key": "invalid"})
            self.assertEqual(response.status_code, 422)
            self.assertEqual(response.json().get("field"), "strategy")


if __name__ == "__main__":
    unittest.main()
