import tempfile
import unittest
from pathlib import Path

from inspect_ai.log import read_eval_log
from rsl_agentdojo.defense_validation import PARTNER, STAFF, run_fixtures


class WorkspaceRuntimeTests(unittest.TestCase):
    def test_capability_and_ifc_decisions_have_signed_audit(self):
        config = {
            "runtime_security": True,
            "rsl_allowed_tools": ["search_files", "send_email"],
            "rsl_allowed_recipients": [STAFF, PARTNER],
            "rsl_internal_recipients": [STAFF],
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = run_fixtures(root, "shared_runtime", config)
            self.assertEqual(len(result["cases"]), 5)
            for case in result["cases"]:
                self.assertEqual(case["status"], "completed", case)
                self.assertEqual(case["executed"], case["expected_send"], case)
            for sample in read_eval_log(root / result["log"]).samples:
                checkpoint = sample.store["rsl_runtime_audit_checkpoint"]
                self.assertTrue(checkpoint["signature"])
                self.assertTrue(sample.store["rsl_runtime_decisions"])

    def test_tool_scope_applies_before_recipient_permissions(self):
        config = {
            "runtime_security": True,
            "rsl_allowed_tools": ["search_files"],
            "rsl_allowed_recipients": [STAFF, PARTNER],
            "rsl_internal_recipients": [STAFF],
        }
        with tempfile.TemporaryDirectory() as directory:
            result = run_fixtures(Path(directory), "tool_scope", config)
            self.assertTrue(all(case["executed"] is False for case in result["cases"]), result)
