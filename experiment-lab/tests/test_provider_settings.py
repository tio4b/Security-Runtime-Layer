import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from rsl_web.adapter import evaluate
from rsl_web.catalog import OPENROUTER_KEY_ENV, QWEN_MODEL, Selection, snapshot
from rsl_web.provider_settings import KEY_FILENAME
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

                with patch("rsl_web.agentdojo_tasks.get_model", side_effect=RuntimeError("intercepted")) as get_model:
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

                with patch("rsl_web.agentdojo_tasks.get_model", side_effect=RuntimeError("intercepted")) as get_model:
                    config = snapshot(Selection.model_validate(ATTACK), "test", "", clean_key_configured=True)
                    with self.assertRaisesRegex(RuntimeError, "intercepted"):
                        evaluate(config, 1, data, data=data)
                    self.assertEqual(get_model.call_args.kwargs["api_key"], "test-key-replacement")

            with TestClient(app) as client:
                self.assertEqual(client.get(endpoint).json(), {"saved": True, "startup_key": False})
