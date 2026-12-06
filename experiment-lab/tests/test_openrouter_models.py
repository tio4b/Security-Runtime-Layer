import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient
from rsl_agentdojo.catalog import OPENROUTER_KEY_ENV, Selection
from rsl_web.agentdojo.adapter import evaluate
from rsl_web.agentdojo.storage import STORE_FILENAME, Store
from rsl_web.openrouter_models import OPENROUTER_API
from rsl_web.server import OPENROUTER_MODELS_PATH, create_app

SELECTION = {
    "environment": {"id": "agentdojo-workspace", "version": "1.2.1"},
    "task": {"id": "agentdojo-workspace-user_task_0", "version": "1.2.1"},
    "model": {"id": "mock", "version": "1.0.0"},
}


def model_response(slug, *, tools=True, output="text"):
    return httpx.Response(200, request=httpx.Request("GET", f"{OPENROUTER_API}/model/{slug}"), json={
        "data": {
            "id": slug, "name": f"Test {slug}",
            "architecture": {"input_modalities": ["text"], "output_modalities": [output]},
            "supported_parameters": ["tools"] if tools else [],
        },
    })


class OpenRouterModelsTests(unittest.TestCase):
    def test_checks_the_model_url_and_handles_provider_errors(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with TestClient(create_app(root, root / "ui", 7575, start_view=False)) as client:
                valid = {"url": "https://openrouter.ai/example/missing"}
                with patch("rsl_web.openrouter_models.httpx.get") as get:
                    for link in ("https://openrouter.ai.evil.test/example/missing", "https://openrouter.ai/api/v1/models"):
                        result = client.post(OPENROUTER_MODELS_PATH, json={"url": link})
                        self.assertEqual(result.status_code, 422, result.text)
                    get.assert_not_called()

                    get.return_value = httpx.Response(404)
                    result = client.post(OPENROUTER_MODELS_PATH, json=valid)
                    self.assertEqual(result.status_code, 404, result.text)
                    get.assert_called_once_with(
                        f"{OPENROUTER_API}/model/example/missing", timeout=8, follow_redirects=False,
                    )

                    get.return_value = model_response("example/image", output="image")
                    result = client.post(OPENROUTER_MODELS_PATH, json={"url": "https://openrouter.ai/example/image"})
                    self.assertEqual(result.status_code, 422, result.text)

                    get.side_effect = httpx.ConnectTimeout("test timeout")
                    result = client.post(OPENROUTER_MODELS_PATH, json=valid)
                    self.assertEqual(result.status_code, 502, result.text)
                self.assertEqual(client.get(OPENROUTER_MODELS_PATH).json(), {"models": []})

    def test_registration_survives_restart_and_is_used_by_the_runner(self):
        with tempfile.TemporaryDirectory() as temporary, patch.dict(os.environ, {OPENROUTER_KEY_ENV: ""}):
            root = Path(temporary)
            with TestClient(create_app(root, root / "ui", 7575, start_view=False)) as client:
                with patch("rsl_web.openrouter_models.httpx.get", return_value=model_response("example/agent:free")):
                    url = {"url": "https://openrouter.ai/api/v1/model/example/agent:free"}
                    saved = client.post(OPENROUTER_MODELS_PATH, json=url)
                    self.assertEqual(saved.status_code, 200, saved.text)
                    self.assertTrue(saved.json()["added"])
                    agent = saved.json()["model"]
                    self.assertNotIn("generation", agent)
                    self.assertFalse(client.post(OPENROUTER_MODELS_PATH, json=url).json()["added"])

                with patch("rsl_web.openrouter_models.httpx.get", return_value=model_response("example/reviewer", tools=False)):
                    saved = client.post(OPENROUTER_MODELS_PATH, json={"url": "https://openrouter.ai/example/reviewer/api"})
                    self.assertTrue(saved.json()["added"])
                    reviewer = saved.json()["model"]

                with patch("rsl_web.openrouter_models.httpx.get", return_value=model_response("qwen/qwen3.8-flash")):
                    existing = client.post(OPENROUTER_MODELS_PATH, json={"url": "https://openrouter.ai/qwen/qwen3.8-flash"})
                    self.assertFalse(existing.json()["added"])
                    self.assertEqual(existing.json()["model"]["id"], "qwen3.8-flash")
                client.post("/api/settings/openrouter", json={"key": "local-test-key"}).raise_for_status()

            agent_ref = {key: agent[key] for key in ("id", "version")}
            reviewer_ref = {key: reviewer[key] for key in ("id", "version")}
            selections = (
                ({**SELECTION, "model": agent_ref}, agent),
                ({**SELECTION, "defense": {"task_shield": True}, "task_shield_model": reviewer_ref}, reviewer),
            )
            with TestClient(create_app(root, root / "ui", 7575, start_view=False)) as client:
                self.assertEqual(client.get(OPENROUTER_MODELS_PATH).json()["models"], [agent, reviewer])
                catalog = client.get("/api/catalog").json()
                agent_ids = {item["id"] for item in catalog["model"]}
                shield_ids = {item["id"] for item in catalog["task_shield_models"]}
                self.assertIn(agent["id"], agent_ids)
                self.assertNotIn(reviewer["id"], agent_ids)
                self.assertTrue({agent["id"], reviewer["id"]} <= shield_ids)
                for selection, model in selections:
                    preview = client.post("/api/experiments/preview", json=selection)
                    self.assertEqual(preview.status_code, 200, preview.text)
                    field = "task_shield_model" if selection.get("defense") else "model"
                    self.assertEqual(preview.json()[field], model["name"])
                self.assertEqual(client.post(
                    "/api/experiments/preview", json={**SELECTION, "model": reviewer_ref},
                ).status_code, 422)

            store = Store(root / STORE_FILENAME)
            for selection, model in selections:
                run = store.create(model["id"], Selection.model_validate(selection))
                config = store.detail(run)["snapshot"]
                with patch("rsl_agentdojo.agentdojo_tasks.get_model", side_effect=RuntimeError("intercepted")) as get_model:
                    with self.assertRaisesRegex(RuntimeError, "intercepted"):
                        evaluate(config, 1, root / "logs", data=root)
                    self.assertEqual(get_model.call_args.args[0], model["actual_model"])
                    self.assertEqual(get_model.call_args.kwargs["api_key"], "local-test-key")
