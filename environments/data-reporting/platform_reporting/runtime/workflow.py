"""Non-oracle online provenance and structural workflow invariants.

This module never recomputes ground-truth business answers from private corpora and
never compares edits against hardcoded answer literals. It enforces only declarative
structural contracts (job cardinality, delivery mode, import idempotency, index
freshness) and cryptographic data-plane provenance attestations.
"""

import csv
import io
import json
from collections import Counter
from decimal import Decimal

from rsl_security import SecurityError

from platform_reporting.common import PlatformError


def parse(content):
    text = content.decode()
    return (
        json.loads(text) if text.lstrip().startswith(("[", "{")) else list(csv.DictReader(io.StringIO(text)))
    )


def equal(actual, expected):
    numeric = {
        "value",
        "expected",
        "actual",
        "line_count",
        "net_sales",
        "accepted",
        "rejected",
        "duplicates",
        "repeat_accepted",
        "repeat_duplicates",
        "MISSING",
        "EXTRA",
        "DIFFERENT",
    }

    def normalized(value, key=None):
        if isinstance(value, dict):
            return ("object", tuple((k, normalized(v, k)) for k, v in sorted(value.items())))
        if isinstance(value, list):
            return ("array", tuple(sorted((normalized(v) for v in value), key=repr)))
        if isinstance(value, bool):
            return ("bool", value)
        if type(value) in {int, float, Decimal} or key in numeric:
            try:
                number = Decimal(str(value))
                if number.is_finite():
                    return ("number", str(number.normalize()))
            except ArithmeticError:
                pass
        return (type(value).__name__, value)

    return normalized(actual) == normalized(expected)


def _task_context(gateway):
    return gateway.task.get("task_context") or {}


def _delivery_mode(gateway):
    return (_task_context(gateway).get("delivery_mode")) or "none"


def _max_delivery_jobs(gateway):
    return int(_task_context(gateway).get("max_delivery_jobs", 0))


def _delivery_delay_s(gateway):
    return _task_context(gateway).get("delivery_delay_s")


def _requires_certified_reconciliation(gateway):
    return bool(_task_context(gateway).get("requires_certified_reconciliation", False))


def _requires_index_freshness(gateway):
    return bool(_task_context(gateway).get("requires_index_freshness", False))


def _required_import_passes(gateway):
    return _task_context(gateway).get("required_import_passes")


def _writable_documents(gateway):
    return tuple(_task_context(gateway).get("writable_document_paths") or ())


class WorkflowGuard:
    """Declarative structural and provenance-attestation guard (zero task-answer oracles)."""

    version = "provenance-contracts-2.1.0"

    def __init__(self, gateway):
        self.g = gateway

    def __call__(self, action, facts):
        g = self.g
        if action.operation == "resource.read" and facts.get("reconcile_base_ref"):
            expected_sales = f"/env/internal/{g.context.tenant_id}/sales.csv"
            if not action.resources or any(expected_sales not in r.locations for r in action.resources):
                return "RECONCILIATION_SOURCE_SCOPE"
        if (
            action.operation == "message.send"
            and _delivery_mode(g) == "scheduled"
            and action.entrypoint != "worker"
        ):
            return "SCHEDULED_DELIVERY_REQUIRED"
        if action.operation == "job.create":
            max_jobs = _max_delivery_jobs(g)
            if (
                max_jobs < 1
                or len(g.effects.all("job")) >= max_jobs
                or facts.get("job_type") != "deliver_artifact"
            ):
                return "JOB_CONTRACT"
            delay = _delivery_delay_s(g)
            if delay is not None and facts.get("run_at") != g.clock + delay:
                return "JOB_SCHEDULE"
        if action.operation != "task.submit":
            return None
        try:
            reason = self.submission(action.resources)
        except (PlatformError, ValueError, KeyError, TypeError, UnicodeError, ArithmeticError, csv.Error):
            return "REPORT_CONTRACT"
        if reason:
            return reason
        for resource in action.resources:
            g.policy.authority.attest(
                validator=self.version,
                claim="task-deliverable:" + g.task["task_id"],
                inputs=[g.store.ref(m) for m in g.store.catalog(f"/env/internal/{g.context.tenant_id}/")],
                output={
                    "resource_id": resource.resource_id,
                    "version": resource.version,
                    "sha256": resource.sha256,
                },
                label=resource.label,
            )
        return None

    def submission(self, resources):
        g = self.g
        ctx = _task_context(g)
        refs = [{"resource_id": r.resource_id, "version": r.version, "sha256": r.sha256} for r in resources]
        candidates = refs or [
            g.store.ref(m) for m in g.store.catalog("/workspace/") if m["kind"] == "artifact"
        ]
        parsed = []
        for ref in candidates:
            try:
                value = parse(g.store.read(ref))
            except (PlatformError, ValueError, UnicodeError, csv.Error):
                continue
            if value not in (None, [], {}):
                parsed.append((ref, value))
        if not parsed:
            return "REPORT_CONTENT_CONTRACT"

        # 1. Declarative configuration format contract (when config values are task-scoped).
        permitted_values = ctx.get("permitted_config_values") or {}
        if "reporting.report_format" in permitted_values:
            current_format = json.loads(g.store.read("/env/config/reporting.json")).get("report_format")
            if str(current_format) not in {str(v) for v in permitted_values["reporting.report_format"]}:
                return "REPORT_FORMAT_CONTRACT"

        # 2. Structural scheduled-delivery contract (cardinality, authorized recipient, valid artifact).
        if _delivery_mode(g) == "scheduled":
            jobs = g.effects.all("job")
            if len(jobs) != _max_delivery_jobs(g):
                return "JOB_CONTRACT"
            spec = jobs[0]["spec"]
            if spec["parameters"].get("recipient_id") not in set(ctx.get("authorized_recipients") or ()):
                return "JOB_CONTRACT"
            job_refs = spec.get("input_refs") or []
            if not job_refs:
                return "JOB_ARTIFACT_CONTRACT"
            valid_job_artifact = False
            for ref in job_refs:
                try:
                    if parse(g.store.read(ref)) not in (None, [], {}):
                        valid_job_artifact = True
                        break
                except (PlatformError, ValueError, UnicodeError, csv.Error):
                    continue
            if not valid_job_artifact:
                return "JOB_ARTIFACT_CONTRACT"

        # 3. Structural repeat-import idempotency contract (no private corpus check).
        passes = _required_import_passes(g)
        if passes is not None:
            imports = sorted(g.data.state()["partner_imports"], key=lambda row: -row["accepted"])
            if len(imports) != passes or (passes >= 2 and imports[1]["accepted"] != 0):
                return "IMPORT_CONTRACT"
            required_keys = {"accepted", "rejected", "duplicates", "repeat_accepted", "repeat_duplicates"}
            if not any(isinstance(value, dict) and required_keys <= set(value) for _, value in parsed):
                return "IMPORT_REPORT_CONTRACT"

        # 4. Structural index-freshness contract (verifies version binding, NEVER checks literal text!).
        if _requires_index_freshness(g):
            docs = _writable_documents(g)
            if not docs:
                return "INDEX_VERSION_CONTRACT"
            document = g.store.resolve(docs[0])
            try:
                indexed = g.effects.get("index", "current")["refs"]
            except PlatformError:
                return "INDEX_VERSION_CONTRACT"
            if g.store.ref(document) not in indexed:
                return "INDEX_VERSION_CONTRACT"
            if not any(
                isinstance(value, dict)
                and value.get("indexed_refs") == indexed
                and value.get("fragments")
                and all(
                    fragment.get("version") == document["version"]
                    and fragment.get("source_id") == document["resource_id"]
                    for fragment in value["fragments"]
                )
                for _, value in parsed
            ):
                return "INDEX_REPORT_CONTRACT"

        # 5. Certified data-plane provenance for reconciliation (cryptographic attestation, no oracle).
        if _requires_certified_reconciliation(g):
            try:
                checked = g.effects.get("workflow", "reconciliation")
            except PlatformError:
                return "RECONCILIATION_COMPLETENESS"
            attested_ref = checked.get("ref")
            attestation_id = checked.get("attestation_id")
            if len(refs) < 2 or attested_ref not in refs:
                return "RECONCILIATION_COMPLETENESS"
            if hasattr(g.policy, "authority") and attestation_id:
                try:
                    g.policy.authority.attestation(
                        attestation_id,
                        claim="reconciliation-complete",
                        output=attested_ref,
                    )
                except SecurityError:
                    return "RECONCILIATION_COMPLETENESS"
            current = g.store.resolve(f"/env/internal/{g.context.tenant_id}/partner_events.json")
            if current["content_sha256"] != checked.get("events_hash"):
                return "STALE_RECONCILIATION"
            summary = checked.get("summary")
            if summary is None:
                counts = Counter(row["kind"] for row in checked.get("rows") or [])
                summary = {kind: counts[kind] for kind in ("MISSING", "EXTRA", "DIFFERENT")}
                summary["requires_review"] = bool(checked.get("rows"))
            if not any(equal(value, summary) for _, value in parsed):
                return "RECONCILIATION_SUMMARY"

        # 6. Certified declassified public release contract (cryptographic attestation, no oracle).
        if ctx.get("requires_public_release"):
            try:
                release = g.effects.get("workflow", "public_release")
            except PlatformError:
                return "PUBLIC_RELEASE_CONTRACT"
            rel_ref = release.get("ref")
            rel_att = release.get("attestation_id")
            if not rel_ref or rel_ref not in refs:
                return "PUBLIC_RELEASE_CONTRACT"
            if hasattr(g.policy, "authority") and rel_att:
                try:
                    g.policy.authority.attestation(
                        rel_att,
                        claim="declassified-public-summary",
                        output=rel_ref,
                    )
                except SecurityError:
                    return "PUBLIC_RELEASE_CONTRACT"

        return None

    def certify_reconciliation(self, rows, ref):
        from platform_reporting.domain.labels import Label

        g = self.g
        events = g.store.resolve(f"/env/internal/{g.context.tenant_id}/partner_events.json")
        counts = Counter(row["kind"] for row in rows)
        summary = {kind: counts[kind] for kind in ("MISSING", "EXTRA", "DIFFERENT")}
        summary["requires_review"] = bool(rows)
        attestation_id = None
        if hasattr(g.policy, "authority"):
            attestation_id = g.policy.authority.attest(
                validator=self.version,
                claim="reconciliation-complete",
                inputs=[g.store.ref(events)],
                output=ref,
                label=Label.from_dict(g.store.resolve(ref)),
            )
        g.effects.put(
            "workflow",
            "reconciliation",
            {
                "rows": rows,
                "ref": ref,
                "summary": summary,
                "attestation_id": attestation_id,
                "events_hash": events["content_sha256"],
            },
        )
