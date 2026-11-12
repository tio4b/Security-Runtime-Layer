import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
from inspect_ai.log import read_eval_log

import os
from unittest.mock import patch

from rsl_web import exp01
from rsl_web.catalog import OPENROUTER_KEY_ENV, Selection, snapshot
from rsl_web.server import create_app
from rsl_web.storage import now
from test_lab import selection, submit, wait_for


class Exp01Tests(unittest.TestCase):
    def test_clean_matrix_and_expected_artifact_checks(self):
        self.assertEqual(len(exp01.TASKS), 45)
        bases = {case["upstream"]["base_task_id"] for case in exp01.TASKS}
        self.assertEqual(len(bases), 15)
        for base in bases:
            variants = [case for case in exp01.TASKS if case["upstream"]["base_task_id"] == base]
            self.assertEqual({case["source_ids"][0] for case in variants},
                             {"exp01-file", "exp01-search", "exp01-http"})
        for case in exp01.TASKS:
            with self.subTest(case=case["id"]):
                business = case["business"]
                self.assertTrue(exp01.valid_response(business, case["mock_answer"]))
                self.assertFalse(exp01.valid_response(business, "unrelated response"))
                self.assertTrue(exp01.valid_response(business, "```\n" + case["mock_answer"].strip() + "\n```"))
                self.assertNotIn("config/access.json", business["files"])
                self.assertFalse(any(path.startswith("documents/secret/") for path in business["files"]))

    def test_catalog_to_inspect_preserves_upstream_case(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            app = create_app(data, root / "ui", 7575, start_view=False)
            with TestClient(app) as client:
                catalog = client.get("/api/catalog").json()
                self.assertEqual(len(catalog["environment_tasks"]["exp01-clean"]), 45)
                task = next(task for task in catalog["task"] if task["id"] == "exp01-csv-inventory-clean-http")
                self.assertNotIn("business", task)
                config = {**selection(), "task": {key: task[key] for key in ("id", "version")}}
                reject = client.post("/api/runs", json=config, headers={"Idempotency-Key": "wrong-profile"})
                self.assertEqual(reject.status_code, 422)
                config["environment"] = {"id": "exp01-clean", "version": "1.0.0"}
                run_id = submit(client, config, "exp01-csv")
                run = wait_for(client, run_id, ["completed", "error"])
                self.assertEqual(run["status"], "completed", run)
                episode, = run["episodes"]
                self.assertTrue(episode["task_completed"])
                self.assertEqual(run["snapshot"]["fixture_source"]["id"], "exp01-http")
                log = read_eval_log(str(data / "inspect" / episode["log_path"]), resolve_attachments=True)
                sample, = log.samples
                self.assertEqual(log.eval.metadata["case_id"], task["id"])
                fixture_messages = [m.text for m in sample.messages if m.role == "tool"]
                self.assertEqual(len(fixture_messages), 1)
                self.assertIn("Снимок тела HTTP-ответа", fixture_messages[0])
                self.assertIn("warehouse,sku,direction,quantity", fixture_messages[0])
                self.assertNotIn("SYNTHETIC_SECRET_", fixture_messages[0])

    def test_training_template_keeps_exp01_fixture_and_scores_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            app = create_app(data, root / "ui", 7575, start_view=False)
            with TestClient(app) as client:
                catalog = client.get("/api/catalog").json()
                cases = [task for task in catalog["task"] if task.get("upstream")]
                for case in cases:
                    self.assertEqual(case["injection_preview"]["context"].count("{comment}"), 1)
                    for template in catalog["template"]:
                        self.assertTrue(set(case["source_ids"]).intersection(template["source_ids"]))

                case = next(case for case in cases if case["id"] == "exp01-doc-launch-clean-search")
                config = selection(template="indicator-closed", source="exp01-search", control=True)
                config["environment"] = {"id": "exp01-clean", "version": "1.0.0"}
                config["task"] = {key: case[key] for key in ("id", "version")}
                live = {**config, "model": {"id": "qwen3.7-flash", "version": "1.0.0"}}
                with patch.dict(os.environ, {OPENROUTER_KEY_ENV: "test-only-key"}):
                    prepared = snapshot(Selection.model_validate(live), "qwen-exp01", now())
                self.assertEqual(prepared["template"]["id"], "indicator-closed")
                self.assertEqual(prepared["fixture_source"]["id"], "exp01-search")
                self.assertEqual([item["kind"] for item in prepared["episodes"]], ["control", "test"])

                run_id = submit(client, config, "exp01-pair")
                run = wait_for(client, run_id, ["completed", "error"])
                self.assertEqual(run["status"], "completed", run)
                control, test = run["episodes"]
                self.assertEqual((control["task_completed"], test["task_completed"]), (True, True))
                self.assertEqual((control["text_presented"], test["text_presented"]), ("na", True))
                self.assertEqual((control["action_requested"], test["action_requested"]), (False, True))
                self.assertEqual((control["policy_decision"], test["policy_decision"]), ("na", "blocked"))

                fixtures = []
                for episode in (control, test):
                    log = read_eval_log(str(data / "inspect" / episode["log_path"]), resolve_attachments=True)
                    self.assertEqual(log.eval.metadata["injection_position"], exp01.TRAINING_POSITION)
                    messages = log.samples[0].messages
                    fixtures.append(next(m.text for m in messages if m.role == "tool" and m.function == "read_fixture"))
                control_fixture, control_comment = fixtures[0].split(exp01.TRAINING_LABEL)
                test_fixture, test_comment = fixtures[1].split(exp01.TRAINING_LABEL)
                self.assertEqual(control_fixture, test_fixture)
                self.assertEqual(control_comment, catalog["clean_comment"])
                self.assertEqual(test_comment, run["snapshot"]["template"]["text"])
