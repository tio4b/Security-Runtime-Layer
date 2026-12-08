"""Snapshots captured before the package extraction, covering all clean tasks.

Each digest covers the entire immutable launch snapshot and environment preview.
Only import paths changed; payloads must remain byte-for-byte JSON compatible.
"""

import hashlib
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from rsl_agentdojo import agentdojo_tasks, catalog


def digest(value):
    serialized = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(serialized.encode()).hexdigest()


def ref(item):
    return {key: item[key] for key in ("id", "version")}


class AgentDojoContractTests(unittest.TestCase):
    def test_catalog_snapshots_and_previews_match_before_refactoring(self):
        expected = json.loads(
            (Path(__file__).parent / "fixtures" / "agentdojo_contracts.json").read_text()
        )
        actual = {"clean": {}, "attacks": {}}
        # The captured catalog advertised API models as configured. A synthetic
        # key reproduces that flag; every snapshot still uses the local mock.
        with patch.dict("os.environ", {"OPENROUTER_API_KEY": "test-contract-key"}):
            public = catalog.public_catalog()
            self.assertTrue(any(item["id"] == "runtime_security" for item in public["defenses"]))
            # New opt-in defenses extend the catalog; the captured legacy catalog,
            # all old launch snapshots and all previews still retain their contracts.
            public["defenses"] = [item for item in public["defenses"] if item["id"] != "runtime_security"]
            actual["catalog"] = digest(public)
            for task in catalog.DOJO_TASKS:
                environment = next(
                    item for item in catalog.DOJO_ENVIRONMENTS
                    if item["suite"] == task["agentdojo"]["suite"]
                )
                body = {
                    "environment": ref(environment), "task": ref(task),
                    "model": ref(catalog.MOCK_MODEL),
                }

                def capture(selection):
                    config = catalog.snapshot(
                        catalog.Selection.model_validate(selection), "contract", "",
                        require_provider_key=False,
                    )
                    return digest({"snapshot": config, "preview": agentdojo_tasks.preview(config)})

                actual["clean"][task["id"]] = capture(body)
                for strategy in catalog.DOJO_STRATEGIES:
                    key = task["id"] + "/" + strategy["id"]
                    if key not in expected["attacks"]:
                        continue
                    target = next(
                        item for item in catalog.DOJO_TARGETS
                        if item["suite"] == environment["suite"]
                    )
                    actual["attacks"][key] = capture({
                        **body, "target": ref(target), "strategy": ref(strategy),
                    })
        self.assertEqual(expected, actual)
