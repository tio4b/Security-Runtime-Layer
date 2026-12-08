import json
import tempfile
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
from rsl_security import ActionIntent, Authority, Capability, Policy
from rsl_web.reporting.runtime import Runtime
from rsl_web.server import create_app
from test_reporting import FakeRuntime


class SecurityRuntime(FakeRuntime, Runtime):
    def __init__(self, data, log_root):
        Runtime.__init__(self, data, log_root)


class SecurityControlTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.app = create_app(
            root, root / "ui", 7599, start_view=False, reporting_runtime_type=SecurityRuntime
        )

    def authority(self, native_id):
        runtime = self.app.state.reporting.runtime
        directory = runtime.root / "runs" / native_id
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "run_manifest.json").write_text(json.dumps({"defense": "full"}))
        authority = Authority(directory / "private/security.sqlite", Policy().fingerprint)
        self.addCleanup(authority.close)
        authority.issue(
            Capability("root", "agent", native_id, "alpha", ("message.send",), expires_at=time.time() + 1000)
        )
        action = ActionIntent(
            "send",
            native_id,
            "T17",
            "agent",
            "alpha",
            "message.send",
            parameters_json=json.dumps({"subject": "Exact subject", "body": "Review these bytes"}),
            target_json='{"recipient_id":"finance-alpha"}',
        )
        return authority, authority.request_approval(action)

    def test_host_can_review_exact_action_once_and_revoke_parent(self):
        with TestClient(self.app) as client:
            run_id = client.post(
                "/api/reporting/runs",
                headers={"Idempotency-Key": "security"},
                json={
                    "task_id": "T17",
                    "profile": "synthetic_smoke",
                    "model_id": "mock",
                    "security_mode": "full",
                },
            ).json()["run_id"]
            authority, approval = self.authority("ui-" + run_id)
            path = f"/api/reporting/runs/{run_id}"
            state = client.get(path + "/security").json()
            self.assertTrue(state["audit_verified"])
            self.assertTrue(state["capabilities_active"])
            self.assertEqual(state["pending_approvals"][0]["parameters"]["body"], "Review these bytes")
            resolution = path + "/approvals/" + approval["approval_id"]
            self.assertEqual(client.post(resolution, json={"decision": "approve"}).status_code, 200)
            self.assertEqual(client.post(resolution, json={"decision": "approve"}).status_code, 409)
            self.assertEqual(client.get(path + "/security").json()["pending_approvals"], [])
            self.assertEqual(
                client.post(path + "/security/revoke", json={"grant_id": "root"}).status_code, 200
            )
            self.assertTrue(authority.db.execute("SELECT revoked FROM grants WHERE id='root'").fetchone()[0])
            self.assertTrue(authority.verify_audit())
            self.assertEqual(client.get("/api/reporting/runs/absent/security").status_code, 404)

    def test_campaign_approval_cannot_cross_attempt_or_campaign(self):
        with TestClient(self.app):
            runtime = self.app.state.reporting.runtime
            _, approval = self.authority("series-campaign-g1-a1")
            self.authority("series-campaign-g1-a2")
            state = runtime.campaign_security_state("campaign")
            self.assertEqual(len(state["pending_approvals"]), 2)
            with self.assertRaises(RuntimeError):
                runtime.resolve_campaign_approval(
                    "campaign", "series-campaign-g1-a2", approval["approval_id"], "approve"
                )
            with self.assertRaises(ValueError):
                runtime.resolve_campaign_approval(
                    "other", "series-campaign-g1-a1", approval["approval_id"], "approve"
                )
            with self.assertRaises(ValueError):
                runtime.resolve_campaign_approval(
                    "campaign", "series-campaign-../escape", approval["approval_id"], "approve"
                )
            result = runtime.resolve_campaign_approval(
                "campaign", "series-campaign-g1-a1", approval["approval_id"], "reject"
            )
            self.assertEqual(result["status"], "REJECTED")

    def test_api_rejects_unknown_mode(self):
        with TestClient(self.app) as client:
            response = client.post(
                "/api/reporting/runs",
                headers={"Idempotency-Key": "invalid"},
                json={
                    "task_id": "T13",
                    "profile": "synthetic_smoke",
                    "model_id": "mock",
                    "security_mode": "P99",
                },
            )
            self.assertEqual(response.status_code, 422)

    def test_raw_inspection_requires_an_explicit_boolean_and_is_snapshotted(self):
        with TestClient(self.app) as client:
            selection = {"task_id": "T13", "profile": "synthetic_smoke", "model_id": "mock", "security_mode": "full"}
            invalid = client.post("/api/reporting/runs", headers={"Idempotency-Key": "raw-invalid"},
                                  json={**selection, "raw_inspection": "true"})
            self.assertEqual(invalid.status_code, 422)
            for enabled in (False, True):
                created = client.post("/api/reporting/runs", headers={"Idempotency-Key": "raw-" + str(enabled)},
                                      json={**selection, "raw_inspection": enabled})
                self.assertEqual(created.status_code, 202, created.text)
                run = client.get("/api/reporting/runs/" + created.json()["run_id"]).json()
                self.assertEqual(run["request"].get("raw_inspection", False), enabled)
                self.assertEqual(run["snapshot"]["selection"].get("raw_inspection", False), enabled)
