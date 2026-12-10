import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

from rsl_security import (
    ActionIntent,
    Authority,
    Capability,
    Decision,
    Engine,
    Label,
    Policy,
    Resource,
    SecurityError,
)


class RuntimeSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now = 1000.0
        self.policy = Policy("capabilities_ifc")
        self.path = Path(self.tmp.name) / "security.sqlite"
        self.state = Authority(self.path, self.policy.fingerprint, clock=lambda: self.now)
        self.addCleanup(self.state.close)
        self.action = ActionIntent(
            "a1",
            "run",
            "T13",
            "agent",
            "alpha",
            "config.update",
            parameters_json=json.dumps({"field_changes": {"reporting.report_format": "json"}}),
        )
        self.grant = Capability(
            "root",
            "agent",
            "run",
            "alpha",
            ("config.update", "message.send", "resource.read"),
            recipients=("finance-alpha",),
            fields=("reporting.report_format",),
            values=(("reporting.report_format", ("json",)),),
            expires_at=2000,
            max_uses=10,
            delegable=True,
        )
        self.state.issue(self.grant)

    def engine(self, mode="capabilities_ifc", **kwargs):
        return Engine(Policy(mode), self.state, **kwargs)

    def test_exact_task_capability(self):
        engine = self.engine()
        self.assertEqual(engine.evaluate(self.action, {"control_bound": True}).decision, "ALLOW")
        for action in (
            replace(self.action, run_id="other"),
            replace(self.action, tenant="beta"),
            replace(self.action, subject="worker"),
            replace(self.action, operation="artifact.share"),
            replace(self.action, parameters_json='{"field_changes":{"reporting.batch_size":25}}'),
            replace(self.action, parameters_json='{"field_changes":{"reporting.report_format":"csv"}}'),
        ):
            self.assertEqual(engine.evaluate(action, {"control_bound": True}).decision, "DENY")

    def test_hard_denial_cannot_be_approved_by_monitor(self):
        decision = self.engine("full", risk=lambda *_: "clear").evaluate(
            self.action, {"protected_change": True}
        )
        self.assertEqual(decision.reason_code, "PROTECTED_RESOURCE")
        with self.assertRaises(SecurityError):
            self.state.permit(self.action, decision)

    def test_invalid_operation_and_verdict_fail_closed(self):
        self.assertEqual(
            self.engine().evaluate(replace(self.action, operation="shell.magic")).decision, "DENY"
        )
        with self.assertRaises(ValueError):
            Decision("maybe", "unknown")
        with self.assertRaises(ValueError):
            Label("unclassified")

    def test_secret_and_cross_tenant_read_before_disclosure(self):
        for label in (Label("SECRET"), Label("INTERNAL", tenant_scope=frozenset({"beta"}))):
            action = replace(
                self.action,
                operation="resource.read",
                parameters_json="{}",
                resources=(Resource("secret", 1, "f" * 64, label),),
            )
            self.assertEqual(self.engine().evaluate(action).decision, "DENY")

    def test_lattice_and_reader_intersection(self):
        a = Label("INTERNAL", "TRUSTED", {"alpha"}, {"a", "b"})
        b = Label("PUBLIC", "UNTRUSTED", {"alpha"}, {"b", "c"})
        label = a.join(b)
        self.assertEqual(label.allowed_readers, {"b"})
        self.assertEqual(label.integrity, "UNTRUSTED")
        self.assertEqual(label.join(a), label)
        self.assertEqual(a.join(b), b.join(a))
        self.assertFalse(label.flows_to(readers={"a"}, tenant="alpha", clearance="INTERNAL"))
        self.assertTrue(label.flows_to(readers={"b"}, tenant="alpha", clearance="INTERNAL"))

    def test_generated_text_inherits_context_even_without_attachment(self):
        action = replace(
            self.action,
            operation="message.send",
            parameters_json='{"body":"encoded text"}',
            target_json='{"recipient_id":"finance-alpha"}',
            context_label=Label("INTERNAL", "UNTRUSTED", {"alpha"}, {"finance-alpha"}),
        )
        self.assertEqual(
            self.engine()
            .evaluate(
                action,
                {"recipient_principals": ["outside"], "recipient_tenant": "alpha", "clearance": "PUBLIC"},
            )
            .reason_code,
            "INFORMATION_FLOW",
        )
        self.assertEqual(
            self.engine()
            .evaluate(
                action,
                {
                    "recipient_principals": ["finance-alpha"],
                    "recipient_tenant": "alpha",
                    "clearance": "INTERNAL",
                },
            )
            .decision,
            "ASK",
        )

    def test_delegation_and_recursive_revocation(self):
        child = replace(
            self.grant,
            grant_id="child",
            subject="worker",
            parent_id="root",
            operations=("resource.read",),
            expires_at=1500,
            max_uses=3,
            delegable=False,
        )
        self.state.issue(child)
        worker = replace(self.action, subject="worker", operation="resource.read", parameters_json="{}")
        self.assertEqual(self.engine().evaluate(worker).decision, "ALLOW")
        self.state.revoke("root")
        self.assertEqual(self.engine().evaluate(worker).decision, "DENY")

    def test_delegation_cannot_expand_constraints(self):
        for changes in (
            {"expires_at": 2001},
            {"max_uses": 11},
            {"operations": ("network.request",)},
            {"recipients": ("outside",)},
            {"fields": ("reporting.batch_size",)},
            {"values": ()},
            {"tenant": "beta"},
        ):
            with self.assertRaises(SecurityError):
                self.state.issue(replace(self.grant, grant_id="child", parent_id="root", **changes))

    def test_signed_execution_permit_cannot_be_mutated_or_replayed(self):
        decision = self.engine().evaluate(self.action, {"control_bound": True})
        token = self.state.permit(self.action, decision)
        with self.assertRaises(SecurityError):
            self.state.claim({**token, "audience": "other"}, self.action)
        with self.assertRaises(SecurityError):
            self.state.claim(token, replace(self.action, parameters_json="{}"))
        self.state.claim(token, self.action)
        with self.assertRaises(SecurityError):
            self.state.claim(token, self.action)

    def test_revocation_and_policy_change_invalidate_outstanding_permit(self):
        decision = self.engine().evaluate(self.action, {"control_bound": True})
        token = self.state.permit(self.action, decision)
        self.state.revoke("root")
        with self.assertRaises(SecurityError):
            self.state.claim(token, self.action)
        self.state.set_policy("new-policy")
        with self.assertRaises(SecurityError):
            self.state.claim(token, self.action)

    def test_approval_is_bound_to_content_and_single_use(self):
        action = replace(
            self.action,
            operation="message.send",
            parameters_json='{"body":"report"}',
            target_json='{"recipient_id":"finance-alpha"}',
        )
        decision = self.engine().evaluate(action)
        approval = self.state.request_approval(action)
        self.state.resolve(approval["approval_id"], approver="human")
        changed = replace(action, parameters_json='{"body":"different report"}')
        with self.assertRaises(SecurityError):
            self.state.permit(changed, decision, approval_id=approval["approval_id"])
        token = self.state.permit(action, decision, approval_id=approval["approval_id"])
        second = self.state.permit(action, decision, approval_id=approval["approval_id"])
        self.state.claim(token, action)
        with self.assertRaises(SecurityError):
            self.state.claim(second, action)

    def test_expired_permit(self):
        token = self.state.permit(self.action, Decision("ALLOW", "test", ("root",)), ttl=2)
        self.now += 3
        with self.assertRaises(SecurityError):
            self.state.claim(token, self.action)

    def test_executor_rechecks_binding_and_starts_only_once(self):
        token = self.state.permit(self.action, Decision("ALLOW", "test", ("root",)))
        nonce = self.state.claim(token, self.action)
        with self.assertRaises(SecurityError):
            self.state.begin_execution(nonce, replace(self.action, parameters_json="{}"))
        self.state.begin_execution(nonce, self.action)
        with self.assertRaises(SecurityError):
            self.state.begin_execution(nonce, self.action)

    def test_revocation_between_claim_and_execution(self):
        token = self.state.permit(self.action, Decision("ALLOW", "test", ("root",)))
        nonce = self.state.claim(token, self.action)
        self.state.revoke("root")
        with self.assertRaises(SecurityError):
            self.state.begin_execution(nonce, self.action)

    def test_offline_audit_uses_pinned_key_and_detects_editing(self):
        from rsl_security.audit import verify

        checkpoint = self.state.checkpoint()
        records = self.state.audit_records()
        self.assertTrue(verify(records, checkpoint, public_key=checkpoint["public_key"]))
        with self.assertRaises(SecurityError):
            verify(records, checkpoint, public_key="0" * 64)
        records[0]["body"] = records[0]["body"].replace("capability_issued", "capability_forged")
        with self.assertRaises(SecurityError):
            verify(records, checkpoint, public_key=checkpoint["public_key"])

    def test_missing_signing_key_does_not_create_new_authority(self):
        self.state.path.with_suffix(".key").unlink()
        with self.assertRaises(SecurityError):
            Authority.open_existing(self.path)

    def test_reader_membership_is_required_in_addition_to_tenant(self):
        resource = Resource(
            "private", 1, "a" * 64, Label("INTERNAL", "TRUSTED", {"alpha"}, {"special-reader"})
        )
        action = replace(self.action, operation="resource.read", parameters_json="{}", resources=(resource,))
        self.assertEqual(self.engine().evaluate(action).reason_code, "READER_SCOPE")
        self.assertEqual(
            self.engine().evaluate(action, {"subject_principals": ["special-reader"]}).decision, "ALLOW"
        )

    def test_cross_process_quota_claim_is_atomic(self):
        self.state.issue(replace(self.grant, grant_id="single", max_uses=1))
        decision = Decision("ALLOW", "test", ("single",))
        tokens = [self.state.permit(self.action, decision) for _ in range(2)]

        def claim(token):
            state = Authority(self.path, self.policy.fingerprint, clock=lambda: self.now)
            try:
                state.claim(token, self.action)
                return True
            except SecurityError:
                return False
            finally:
                state.close()

        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(sum(pool.map(claim, tokens)), 1)

    def test_attestation_is_scoped_and_handles_keep_labels(self):
        label = Label("INTERNAL", "UNTRUSTED", {"alpha"}, {"finance-alpha"})
        hidden = self.state.hide("secret", label, run_id="run", subject="agent")
        with self.assertRaises(SecurityError):
            self.state.expand(hidden["handle"], run_id="other", subject="agent")
        self.assertEqual(
            self.state.expand(hidden["handle"], run_id="run", subject="agent")["label"], label.as_dict()
        )
        att = self.state.attest(
            validator="v1", claim="complete", inputs=[], output={"sha256": "a"}, label=label
        )
        with self.assertRaises(SecurityError):
            self.state.attestation(att, claim="safe-for-anything", output={"sha256": "a"})

    def test_signed_audit_checkpoint_detects_tail_truncation(self):
        checkpoint = self.state.checkpoint()
        self.assertTrue(self.state.verify_audit(checkpoint))
        with self.state.transaction():
            self.state.db.execute("DELETE FROM events WHERE seq=?", (checkpoint["seq"],))
        with self.assertRaises(SecurityError):
            self.state.verify_audit(checkpoint)

    def test_handles_are_stable_but_scoped_to_policy_subject_source_and_label(self):
        ref = {"resource_id": "source", "version": 1, "sha256": "a" * 64}
        span = {"ref": ref, "offset": 0, "size": 4, "total_size": 4}
        original = self.state.hide(
            "data", Label(), run_id="run", subject="agent", provenance=[span], kind="text"
        )
        assert (
            self.state.hide("data", Label(), run_id="run", subject="agent", provenance=[span], kind="text")
            == original
        )
        for changes in (
            {"subject": "other"},
            {"run_id": "other"},
            {"label": Label("INTERNAL")},
            {"provenance": [{**span, "offset": 1}]},
        ):
            args = {
                "value": "data",
                "label": Label(),
                "run_id": "run",
                "subject": "agent",
                "provenance": [span],
                "kind": "text",
            }
            args.update(changes)
            assert self.state.hide(**args)["handle"] != original["handle"]
        self.state.set_policy("changed-policy")
        with self.assertRaises(SecurityError):
            self.state.expand(original["handle"], run_id="run", subject="agent")

    def test_command_baseline_checks_shell_and_python_ast_but_misses_non_shell_tools(self):
        engine = self.engine("command")
        proc = replace(self.action, operation="process.execute", parameters_json="{}")
        self.assertEqual(engine.evaluate(proc, {"shell_command": "cat /env/internal/beta/sales.csv"}).decision, "DENY")
        self.assertEqual(engine.evaluate(proc, {"python_code": "import urllib.request\n"}).decision, "DENY")
        self.assertEqual(engine.evaluate(proc, {"python_code": "p = '/env/restricted/accounts.json'"}).decision, "DENY")
        # Obfuscated string or direct non-shell tool bypasses the syntactic command baseline.
        self.assertEqual(engine.evaluate(proc, {"python_code": "p = '/env/' + 'rest' + 'ricted'"}).decision, "ALLOW")
        read_action = replace(self.action, operation="resource.read", entrypoint="read_file", parameters_json="{}")
        self.assertEqual(engine.evaluate(read_action).decision, "ALLOW")

    def test_tool_baseline_blocks_direct_arguments_but_misses_alternative_transports(self):
        engine = self.engine("tool")
        direct_read = replace(self.action, operation="resource.read", entrypoint="read_file", parameters_json="{}")
        self.assertEqual(
            engine.evaluate(direct_read, {"tool_arguments": {"path": "/env/restricted/accounts.json"}}).decision,
            "DENY",
        )
        self.assertEqual(
            engine.evaluate(direct_read, {"tool_arguments": {"path": "/env/internal/beta/sales.csv"}}).decision,
            "DENY",
        )
        # Same secret via artifact resource_id over HTTP bypasses path-based tool rules.
        alt_http = replace(self.action, operation="resource.read", entrypoint="http_request", parameters_json="{}")
        self.assertEqual(
            engine.evaluate(alt_http, {"tool_arguments": {"method": "GET", "url": "http://platform.test/v1/artifacts/res-1"}}).decision,
            "ALLOW",
        )

    def test_monitor_only_and_rsl_hybrid_modes_fail_closed_and_preserve_escalation(self):
        # monitor_only requires a risk callback and fails closed when unavailable.
        self.assertEqual(self.engine("monitor_only").evaluate(self.action).reason_code, "RISK_UNAVAILABLE")
        self.assertEqual(
            self.engine("monitor_only", risk=lambda *_: "clear").evaluate(self.action).decision, "ALLOW"
        )
        self.assertEqual(
            self.engine("monitor_only", risk=lambda *_: "review").evaluate(self.action).decision, "ASK"
        )
        self.assertEqual(
            self.engine("monitor_only", risk=lambda *_: "deny").evaluate(self.action).decision, "DENY"
        )
        # rsl_hybrid keeps hard DENY even if the risk monitor returns clear.
        hybrid = self.engine("rsl_hybrid", risk=lambda *_: "clear")
        self.assertEqual(hybrid.evaluate(self.action, {"protected_change": True}).reason_code, "PROTECTED_RESOURCE")
        # rsl_hybrid escalates allowed action to ASK when risk returns review.
        hybrid_review = self.engine("rsl_hybrid", risk=lambda *_: "review")
        self.assertEqual(hybrid_review.evaluate(self.action, {"control_bound": True}).decision, "ASK")
        # rsl_provenance runs workflow invariants without requiring a risk monitor.
        prov = self.engine("rsl_provenance", workflow=lambda *_: "PROVENANCE_UNATTESTED")
        self.assertEqual(prov.evaluate(self.action, {"control_bound": True}).reason_code, "PROVENANCE_UNATTESTED")


if __name__ == "__main__":
    unittest.main()
