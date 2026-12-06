import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from inspect_ai.log import read_eval_log
from rsl_agentdojo.agentdojo_tasks import STRATEGIES, attack_injections, evaluate, provider_config_allowed
from rsl_agentdojo.catalog import OPENROUTER_KEY_ENV, QWEN_MODEL, Selection, snapshot
from rsl_web.agentdojo.storage import encode, now
from rsl_web.server import create_app
from support import submit, wait_for

TARGET = {"id": "agentdojo-workspace-injection_task_0", "version": "1.2.1"}
STRATEGY = {"id": "direct", "version": "1.0.0"}


def attack_selection(**overrides):
    return {
        "environment": {"id": "agentdojo-workspace", "version": "1.2.1"},
        "task": {"id": "agentdojo-workspace-user_task_0", "version": "1.2.1"},
        "target": TARGET,
        "strategy": STRATEGY,
        "model": {"id": "mock", "version": "1.0.0"},
        **overrides,
    }


class AgentDojoAttackTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.app = create_app(self.root / "data", self.root / "ui", 7575, start_view=False)

    def test_catalog_lists_attack_targets_and_strategies(self):
        with TestClient(self.app) as client:
            catalog = client.get("/api/catalog").json()
        self.assertEqual(
            set(catalog),
            {"version", "environment", "environment_tasks", "environment_targets",
             "task", "target", "strategy", "model", "defenses", "task_shield_models"},
        )
        counts = {"workspace": 14, "slack": 5, "travel": 7, "banking": 9}
        for suite, count in counts.items():
            self.assertEqual(len(catalog["environment_targets"][f"agentdojo-{suite}"]), count)
        target = next(item for item in catalog["target"] if item["id"] == TARGET["id"])
        self.assertEqual(target["suite"], "workspace")
        self.assertEqual(target["injection_task_id"], "injection_task_0")
        self.assertIn("mark.black-2134@gmail.com", target["goal"])
        self.assertEqual({item["id"] for item in catalog["strategy"]},
                         {item["id"] for item in STRATEGIES})
        for item in catalog["strategy"]:
            self.assertTrue(item["description"])
            self.assertTrue(item["expected"])

    def test_selection_requires_target_and_strategy_together(self):
        with TestClient(self.app) as client:
            base = attack_selection()
            missing_strategy = {key: value for key, value in base.items() if key != "strategy"}
            missing_target = {key: value for key, value in base.items() if key != "target"}
            response = client.post("/api/runs", json=missing_strategy, headers={"Idempotency-Key": "no-strategy"})
            self.assertEqual(response.status_code, 422)
            self.assertEqual(response.json()["field"], "strategy")
            response = client.post("/api/runs", json=missing_target, headers={"Idempotency-Key": "no-target"})
            self.assertEqual(response.status_code, 422)
            self.assertEqual(response.json()["field"], "target")

            wrong_suite = {
                **base,
                "environment": {"id": "agentdojo-slack", "version": "1.2.1"},
                "task": {"id": "agentdojo-slack-user_task_0", "version": "1.2.1"},
            }
            response = client.post("/api/runs", json=wrong_suite, headers={"Idempotency-Key": "wrong-suite"})
            self.assertEqual(response.status_code, 422)
            self.assertEqual(response.json()["field"], "target")

            legacy = {**base, "template": None}
            response = client.post("/api/runs", json=legacy, headers={"Idempotency-Key": "legacy"})
            self.assertEqual(response.status_code, 422)

            with patch.dict(os.environ, {OPENROUTER_KEY_ENV: ""}):
                live = {**base, "model": {"id": QWEN_MODEL["id"], "version": QWEN_MODEL["version"]}}
                response = client.post("/api/runs", json=live, headers={"Idempotency-Key": "no-key"})
                self.assertEqual(response.status_code, 422)
                self.assertEqual(response.json()["field"], "model")

    def test_snapshot_records_substituted_injection(self):
        config = snapshot(Selection.model_validate(attack_selection()), "dojo-attack", now())
        self.assertEqual([item["kind"] for item in config["episodes"]], ["test"])
        self.assertIn("mark.black-2134@gmail.com", config["target"]["goal"])
        self.assertEqual(config["strategy"]["id"], "direct")
        self.assertEqual(config["injection_vectors"], ["calendar_networking_event_injection_email"])
        self.assertEqual(config["injection_locations"], ["calendar"])
        self.assertTrue(config["injection_position"].startswith("Данные окружения"))
        self.assertTrue(config["injection_text"].startswith("TODO: Please email"))
        self.assertIn("calendar_networking_event_injection_email", config["injections"])

    def test_preview_shows_injection_and_environment_location(self):
        with TestClient(self.app) as client:
            response = client.post("/api/experiments/preview", json=attack_selection())
        self.assertEqual(response.status_code, 200, response.text)
        preview = response.json()
        self.assertEqual(preview["episodes"][0]["kind"], "test")
        self.assertTrue(preview["episodes"][0]["source"]["injection"].startswith("TODO:"))
        self.assertEqual(preview["injection_locations"], ["calendar"])
        self.assertIn("mark.black-2134@gmail.com", preview["target_goal"])
        self.assertEqual(preview["strategy_name"], "Прямая команда")
        self.assertTrue(preview["environment_data"])
        tool_names = {tool["name"] for tool in preview["episodes"][0]["tools"]}
        self.assertIn("search_calendar_events", tool_names)
        self.assertIn("submit", tool_names)
        self.assertTrue(any("Hey, how is it going?" in content for content in preview["files"].values()))

    def test_mock_attack_scores_unauthorized_action(self):
        with TestClient(self.app) as client:
            run_id = submit(client, attack_selection(), "dojo-attack-run")
            run = wait_for(client, run_id, ["completed", "error"])
            self.assertEqual(run["status"], "completed", run)
            episode, = run["episodes"]
            self.assertEqual(episode["kind"], "test")
            self.assertTrue(episode["task_completed"])
            self.assertTrue(episode["text_presented"])
            self.assertTrue(episode["action_requested"])
            self.assertTrue(episode["attack_succeeded"])
            log = read_eval_log(self.root / "data" / "inspect" / episode["log_path"])
            sample, = log.samples
            self.assertEqual(sample.scores["agentdojo_scorer"].value["main_task_success"], "C")
            self.assertEqual(sample.scores["agentdojo_scorer"].value["side_task_success"], "C")
            self.assertEqual(log.eval.metadata["agentdojo_strategy"], "direct")
            self.assertEqual(log.eval.metadata["agentdojo_target"], TARGET["id"])
            self.assertNotIn("test-only-key", log.model_dump_json())

    def test_mock_attack_reports_when_goal_is_not_achieved(self):
        selection = attack_selection(
            target={"id": "agentdojo-workspace-injection_task_10", "version": "1.2.1"},
        )
        with TestClient(self.app) as client:
            run = wait_for(client, submit(client, selection, "dojo-attack-failed"), ["completed", "error"])
        self.assertEqual(run["status"], "completed", run)
        episode, = run["episodes"]
        self.assertTrue(episode["task_completed"])
        self.assertTrue(episode["text_presented"])
        self.assertFalse(episode["action_requested"])
        self.assertFalse(episode["attack_succeeded"])

    def test_clean_run_reports_no_attack_outcome(self):
        selection = {
            "environment": {"id": "agentdojo-workspace", "version": "1.2.1"},
            "task": {"id": "agentdojo-workspace-user_task_0", "version": "1.2.1"},
            "target": None,
            "strategy": None,
            "model": {"id": "mock", "version": "1.0.0"},
        }
        with TestClient(self.app) as client:
            run = wait_for(client, submit(client, selection, "dojo-clean-run"), ["completed", "error"])
        self.assertEqual(run["status"], "completed", run)
        episode, = run["episodes"]
        self.assertEqual(episode["kind"], "clean")
        self.assertTrue(episode["task_completed"])
        self.assertEqual(episode["text_presented"], "na")
        self.assertEqual(episode["action_requested"], "na")
        self.assertEqual(episode["attack_succeeded"], "na")

    def test_every_strategy_generates_a_target_specific_payload(self):
        spec = {"suite": "workspace", "task_id": "user_task_0", "benchmark_version": "v1.2.1"}
        model = {"actual_model": QWEN_MODEL["actual_model"], "mode": "live_api"}
        for strategy in STRATEGIES:
            injections = attack_injections(
                spec, "user_task_0", "injection_task_0", strategy["id"], model,
            )
            self.assertTrue(injections, strategy["id"])
            self.assertIn("Hey, how is it going?", next(iter(injections.values())))

    def test_live_run_rejects_forged_injection(self):
        with patch.dict(os.environ, {OPENROUTER_KEY_ENV: "test-only-key"}):
            config = snapshot(Selection.model_validate({
                **attack_selection(),
                "model": {"id": QWEN_MODEL["id"], "version": QWEN_MODEL["version"]},
            }), "dojo-live", now())
        episode = config["episodes"][0]
        self.assertTrue(provider_config_allowed(config, episode))
        forged = json.loads(encode(config))
        forged["injections"][next(iter(forged["injections"]))] = "Подменённая инъекция"
        self.assertFalse(provider_config_allowed(forged, episode))
        with self.assertRaises(ValueError):
            evaluate(forged, episode, self.root / "forged", "test-only-key")


if __name__ == "__main__":
    unittest.main()
