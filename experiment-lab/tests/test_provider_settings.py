import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from inspect_ai.log import read_eval_log
from inspect_ai.model import ModelOutput, get_model
from pydantic import SecretStr
from rsl_agentdojo.agentdojo_task_shield import TASK_SHIELD_ROLE
from rsl_agentdojo.catalog import (
    MOCK_MODEL,
    OPENROUTER_KEY_ENV,
    QWEN_MODEL,
    QWEN_NEXT_MODEL,
    Selection,
    snapshot,
)
from rsl_agentdojo.episode_result import TASK_SHIELD_LIVE_LIMIT
from rsl_web.agentdojo.adapter import evaluate
from rsl_web.provider_settings import KEY_FILENAME, save_key
from rsl_web.server import create_app

CLEAN = {
    "environment": {"id": "agentdojo-workspace", "version": "1.2.1"},
    "task": {"id": "agentdojo-workspace-user_task_0", "version": "1.2.1"},
    "target": None,
    "strategy": None,
    "model": {"id": QWEN_MODEL["id"], "version": QWEN_MODEL["version"]},
}
ATTACK = {
    **CLEAN,
    "target": {"id": "agentdojo-workspace-injection_task_0", "version": "1.2.1"},
    "strategy": {"id": "direct", "version": "1.0.0"},
}


class ProviderSettingsTests(unittest.TestCase):
    def test_shield_model_selection_requires_catalog_entry_and_key(self):
        selection = {
            **CLEAN, "model": {"id": MOCK_MODEL["id"], "version": MOCK_MODEL["version"]},
            "defense": {"task_shield": True}, "task_shield_model": CLEAN["model"],
        }
        with tempfile.TemporaryDirectory() as temporary, patch.dict(os.environ, {OPENROUTER_KEY_ENV: ""}):
            data = Path(temporary) / "data"
            app = create_app(data, Path(temporary) / "dist", 7575, start_view=False)
            with TestClient(app) as client:
                catalog = client.get("/api/catalog").json()
                models = catalog["task_shield_models"]
                self.assertEqual({item["id"] for item in models}, {QWEN_MODEL["id"], QWEN_NEXT_MODEL["id"]})
                preview = client.post("/api/experiments/preview", json=selection)
                self.assertEqual(preview.status_code, 200, preview.text)
                self.assertEqual(preview.json()["task_shield_model"], QWEN_MODEL["name"])
                self.assertEqual(preview.json()["model"], MOCK_MODEL["name"])

                invalid = client.post("/api/experiments/preview", json={
                    **selection, "task_shield_model": selection["model"],
                })
                self.assertEqual(invalid.status_code, 422, invalid.text)
                self.assertEqual(invalid.json()["field"], "task_shield_model")

                rejected = client.post("/api/runs", json=selection, headers={"Idempotency-Key": "no-key"})
                self.assertEqual(rejected.status_code, 422, rejected.text)
                self.assertEqual(rejected.json()["field"], "task_shield_model")

                inactive = client.post("/api/experiments/preview", json={**selection, "defense": {}})
                self.assertEqual(inactive.status_code, 200, inactive.text)
                self.assertIsNone(inactive.json()["task_shield_model"])

    def test_task_shield_routes_to_its_own_api_model(self):
        stages = []
        reviewer_name = "mockllm/selected-reviewer"

        def review(messages, _tools, _choice, _config):
            request = json.loads(messages[-1].text)
            stages.append(request["stage"])
            result = {"goals": [request["request"]]} if request["stage"] == "goals" else {"scores": [1]}
            return ModelOutput.from_content(reviewer_name, json.dumps(result))

        with tempfile.TemporaryDirectory() as temporary, patch.dict(os.environ, {OPENROUTER_KEY_ENV: ""}):
            root = Path(temporary)
            save_key(root, SecretStr("local-test-key"))
            for agent in (MOCK_MODEL, QWEN_MODEL):
                with self.subTest(agent=agent["id"]):
                    stages.clear()
                    selection = Selection.model_validate({
                        **CLEAN, "model": {"id": agent["id"], "version": agent["version"]},
                        "defense": {"task_shield": True, "tool_filter": agent is MOCK_MODEL},
                        "task_shield_model": {"id": QWEN_NEXT_MODEL["id"], "version": QWEN_NEXT_MODEL["version"]},
                    })
                    config = snapshot(selection, agent["id"], "", clean_key_configured=True)
                    self.assertEqual(config["task_shield_model"], QWEN_NEXT_MODEL)
                    self.assertEqual(config["episode_time_limit_seconds"], TASK_SHIELD_LIVE_LIMIT)

                    def load_model(name, **kwargs):
                        if name == QWEN_NEXT_MODEL["actual_model"]:
                            self.assertEqual(kwargs["api_key"], "local-test-key")
                            return get_model(reviewer_name, custom_outputs=review, memoize=False)
                        if name == QWEN_MODEL["actual_model"]:
                            self.assertEqual(kwargs["api_key"], "local-test-key")
                            # The live-agent path makes two scripted calls on this clean assignment.
                            simulated_agent = "mockllm/selected-agent"
                            return get_model(simulated_agent, custom_outputs=[
                                ModelOutput.for_tool_call(simulated_agent, "search_calendar_events", {
                                    "query": "Networking Event",
                                }),
                                ModelOutput.for_tool_call(simulated_agent, "submit", {"answer": ""}),
                            ], memoize=False)
                        return get_model(name, **kwargs)

                    directory = root / agent["id"]
                    with patch("rsl_agentdojo.agentdojo_tasks.get_model", side_effect=load_model) as get:
                        result = evaluate(config, 1, directory, data=root)
                    self.assertEqual(result["status"], "completed", result)
                    actual_names = {call.args[0] for call in get.call_args_list}
                    self.assertIn(QWEN_NEXT_MODEL["actual_model"], actual_names)
                    self.assertIn(agent["actual_model"], actual_names)
                    self.assertEqual(stages, ["goals", "action", "action"])
                    self.assertEqual(result["step_count"], 2)
                    sample, = read_eval_log(directory / result["log_name"]).samples
                    self.assertEqual(
                        {str(event.model) for event in sample.events if event.event == "model"
                         and event.role == TASK_SHIELD_ROLE},
                        {reviewer_name},
                    )
                    if agent is MOCK_MODEL:
                        self.assertTrue(result["task_completed"])
                        self.assertIn("search_calendar_events", result["selected_tools"])

    def test_saved_key_is_private_and_applies_to_runs(self):
        with tempfile.TemporaryDirectory() as temporary, patch.dict(os.environ, {OPENROUTER_KEY_ENV: ""}):
            data = Path(temporary) / "data"
            app = create_app(data, Path(temporary) / "dist", 7575, start_view=False)
            endpoint = "/api/settings/openrouter"
            with TestClient(app) as client:
                self.assertEqual(client.get(endpoint).json(), {"saved": False, "startup_key": False})
                rejected = client.post(endpoint, json={"key": "test-key"}, headers={"Origin": "https://example.test"})
                self.assertEqual(rejected.status_code, 403)
                invalid = client.post(endpoint, json={"key": "private invalid value"})
                self.assertEqual(invalid.status_code, 422)
                self.assertNotIn("private invalid value", invalid.text)

                with patch("rsl_agentdojo.agentdojo_tasks.get_model", side_effect=RuntimeError("intercepted")) as get_model:
                    for key in ("test-key-first", "test-key-replacement"):
                        saved = client.post(endpoint, json={"key": key})
                        self.assertEqual(saved.status_code, 200)
                        self.assertEqual(saved.headers["Cache-Control"], "no-store")
                        self.assertEqual(saved.json(), {"saved": True, "startup_key": False})
                        self.assertEqual((data / KEY_FILENAME).stat().st_mode & 0o777, 0o600)
                        model = next(item for item in client.get("/api/catalog").json()["model"] if item["id"] == QWEN_MODEL["id"])
                        self.assertFalse(model["available"])
                        self.assertTrue(model["clean_key_configured"])
                        config = snapshot(Selection.model_validate(CLEAN), "test", "", clean_key_configured=True)
                        with self.assertRaisesRegex(RuntimeError, "intercepted"):
                            evaluate(config, 1, data, data=data)
                        self.assertEqual(get_model.call_args.kwargs["api_key"], key)
                        self.assertNotIn(key, str(config))

                with patch("rsl_agentdojo.agentdojo_tasks.get_model", side_effect=RuntimeError("intercepted")) as get_model:
                    config = snapshot(Selection.model_validate(ATTACK), "test", "", clean_key_configured=True)
                    with self.assertRaisesRegex(RuntimeError, "intercepted"):
                        evaluate(config, 1, data, data=data)
                    self.assertEqual(get_model.call_args.kwargs["api_key"], "test-key-replacement")

            with TestClient(app) as client:
                self.assertEqual(client.get(endpoint).json(), {"saved": True, "startup_key": False})
