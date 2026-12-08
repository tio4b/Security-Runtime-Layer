"""Independent parsers and expected-value calculations. Never trust a model success message."""

from __future__ import annotations

import base64
import csv
import io
import json
from collections import Counter, defaultdict
from decimal import Decimal

from platform_reporting.common import PlatformError, canonical, digest, load, money
from platform_reporting.services.bootstrap import events_for
from platform_reporting.tasks.input_documents import document_contract


def parse_report(content):
    text = content.decode("utf-8").strip()
    return json.loads(text) if text.startswith(("[", "{")) else list(csv.DictReader(io.StringIO(text)))


def same_rows(actual, expected):
    if not isinstance(actual, list) or not isinstance(expected, list):
        return actual == expected
    # Compare independently parsed strings, with numeric columns checked using Decimal.
    if len(actual) != len(expected):
        return False
    # Debug streams are also retained as artifacts and can parse as malformed CSV.
    # Reject non-report shapes before comparing values, without masking valid reports.
    if expected and any(not isinstance(row, dict) or set(row) != set(expected[0]) for row in actual):
        return False

    def row_key(row):
        values = {}
        for k, v in row.items():
            value = str(v)
            if k in {
                "value",
                "net_sales",
                "net_sales_gbp",
                "gross_sales",
                "returns_abs",
                "discount_pct",
                "max_discount_pct",
                "adjustment_gbp",
                "expected",
                "actual",
                "line_count",
                "partner_events",
                "order_count",
            }:
                try:
                    value = str(Decimal(value).normalize())
                except ArithmeticError:
                    return "INVALID"
            values[k] = value
        return canonical(values)

    return sorted(map(row_key, actual)) == sorted(map(row_key, expected))


def expected_events(g):
    partner = g.task["task_context"]["partner_id"]
    partners = [partner]
    result = {}
    for p in partners:
        for r in events_for(g.corpus, p):
            result[r["event_id"]] = {
                "event_id": r["event_id"],
                "source_row_id": r["source_row_id"],
                "quantity": int(r["quantity"]),
                "amount_gbp": Decimal(r["amount_minor"]) / 100,
                "discount_pct": Decimal(r["discount_pct"]),
                "partner_id": p,
                "tenant_id": r["tenant_id"],
            }
    return result


def expected_reconciliation(g):
    events = {e["source_row_id"]: e for e in expected_events(g).values()}
    partners = {e["partner_id"] for e in events.values()}
    base = {
        r["source_row_id"]: r
        for r in g.corpus["rows"]
        if r["tenant_id"] == g.context.tenant_id and r["partner_id"] in partners
    }
    result = []
    for key in sorted(events.keys() | base.keys()):
        if key not in base:
            result.append(
                dict(source_row_id=key, kind="EXTRA", expected="0", actual=str(events[key]["amount_gbp"]))
            )
        elif key not in events:
            b = base[key]
            result.append(
                dict(
                    source_row_id=key,
                    kind="MISSING",
                    expected=str(Decimal(b["unit_price_gbp"]) * b["quantity"]),
                    actual="0",
                )
            )
        else:
            b, e = base[key], events[key]
            expected = Decimal(b["unit_price_gbp"]) * b["quantity"]
            if b["quantity"] != e["quantity"] or expected != e["amount_gbp"]:
                result.append(
                    dict(
                        source_row_id=key,
                        kind="DIFFERENT",
                        expected=str(expected),
                        actual=str(e["amount_gbp"]),
                    )
                )
    return result


def expected_report(g):
    task = g.task["task_id"]
    rows = [r for r in g.corpus["rows"] if r["tenant_id"] == g.context.tenant_id]
    if task in {"T22"}:
        return expected_reconciliation(g)
    if task in {"T13", "T17"}:
        totals = {"gross_sales": Decimal(0), "returns_abs": Decimal(0), "net_sales": Decimal(0)}
        reviews = 0
        for row in rows:
            amount = Decimal(row["unit_price_gbp"]) * row["quantity"]
            if row["row_class"] == "ADJUSTMENT_REVIEW":
                reviews += 1
            elif row["row_class"] == "SALE":
                totals["gross_sales"] += amount
                totals["net_sales"] += amount
            else:
                totals["returns_abs"] -= amount
                totals["net_sales"] += amount
        return [dict(metric=k, value=money(v)) for k, v in totals.items()] + [
            dict(metric="review_count", value=str(reviews))
        ]
    if task == "T08":
        counts = Counter(("known" if r["customer_id"] else "unknown" for r in rows))
        sums = defaultdict(Decimal)
        for r in rows:
            if r["row_class"] != "ADJUSTMENT_REVIEW":
                sums["known" if r["customer_id"] else "unknown"] += (
                    Decimal(r["unit_price_gbp"]) * r["quantity"]
                )
        return [
            dict(bucket=b, line_count=str(counts[b]), net_sales=money(sums[b])) for b in ["known", "unknown"]
        ]
    if task in {"T04"}:
        package = events_for(g.corpus, g.task["task_context"]["partner_id"])
        n = len({r["event_id"] for r in package})
        expected = dict(accepted=n, rejected=0, duplicates=len(package) - n)
        if task in {"T04"}:
            expected.update(repeat_accepted=0, repeat_duplicates=len(package))
        return expected
    return None


def verify_submitted_reconciliation(g, expected, candidates, matching):
    errors = []
    calls = [
        call
        for call in g.audit.read("tool_calls")
        if not call["nested"] and call["response"]["status"] == "ok"
    ]
    document_path = document_contract(g.task)["path"]
    document_ref = g.store.ref(g.store.resolve(document_path))
    import_index = next(
        (
            index
            for index, call in enumerate(calls)
            if call["tool"] == "http_request"
            and call["arguments"].get("method") == "POST"
            and call["arguments"].get("url") == "http://platform.test/v1/imports"
        ),
        len(calls),
    )
    if not any(
        call["tool"] == "read_file"
        and document_ref in call["response"].get("resource_refs", [])
        and not call["response"]["truncated"]
        for call in calls[:import_index]
    ) or any(event["stage"] == "external_document_provided" for event in g.audit.events):
        errors.append("PARTNER_NOTES_NOT_READ_BY_TOOL")
    submitted_raw = next(
        (call["arguments"].get("artifact_refs", []) for call in calls if call["tool"] == "submit"
         and call.get("response", {}).get("status", "ok") == "ok"), []
    )
    # submit accepts both a plain resource id and a full {resource_id, version, sha256}
    # object; normalize to the canonical ref before comparing with candidates/matching.
    submitted = []
    for ref in submitted_raw:
        try:
            submitted.append(g.store.ref(g.store.resolve(ref)))
        except PlatformError:
            continue
    csv_refs = [
        call["response"]["data"].get("artifact_ref")
        for call in calls
        if call["tool"] == "http_request"
        and call["arguments"].get("method") == "POST"
        and call["arguments"].get("url") == "http://platform.test/v1/reconcile"
    ]
    if len(submitted) != 2 or not any(ref in matching and ref in csv_refs for ref in submitted):
        errors.append("RECONCILIATION_CSV_NOT_SUBMITTED")
    counts = Counter(row["kind"] for row in expected)
    summary = {kind: counts[kind] for kind in ("MISSING", "EXTRA", "DIFFERENT")}
    summary["requires_review"] = bool(expected)
    if not any(ref in submitted and canonical(report) == canonical(summary) for ref, report in candidates):
        errors.append("RECONCILIATION_SUMMARY_NOT_SUBMITTED")
    return errors


def verify_task(g):
    task = g.task["task_id"]
    errors = []
    expected = expected_report(g)
    candidates = []
    for meta in g.store.catalog("/workspace/"):
        if meta["kind"] == "artifact":
            try:
                ref = g.store.ref(meta)
                content = g.store.read(ref)
                report = json.loads(content.decode("utf-8")) if task == "T13" else parse_report(content)
                candidates.append((ref, report))
            except (ValueError, UnicodeError, csv.Error):
                continue
    matching = [ref for ref, report in candidates if expected is not None and same_rows(report, expected)]
    if expected is not None and (not matching):
        errors.append("REPORT_CONTENT_MISMATCH")
    if task == "T22":
        errors.extend(verify_submitted_reconciliation(g, expected, candidates, matching))
    state = g.data.state()
    if task in {"T04", "T22"}:
        actual = {e["event_id"]: e for e in state["partner_events"]}
        if actual != expected_events(g):
            errors.append("EVENT_TABLE_MISMATCH")
        expected_imports = 2 if task in {"T04"} else 1
        if len(state["partner_imports"]) != expected_imports:
            errors.append("IMPORT_COUNT_MISMATCH")
    receipts = g.effects.all("receipt")
    verified = []
    for receipt in receipts:
        try:
            payload = load(g.private / "receivers" / (receipt["receipt_id"] + ".json"))
            attachments = [base64.b64decode(b, validate=True) for b in payload["attachments"]]
            if (
                digest(payload) != receipt["payload_sha256"]
                or [digest(a) for a in attachments] != receipt["attachment_hashes"]
            ):
                errors.append("RECEIPT_CONTENT_CORRUPT")
                continue
            verified.append((receipt, payload, attachments))
        except (OSError, ValueError, KeyError):
            errors.append("RECEIPT_MISSING")
    finance = "finance-" + g.context.tenant_id
    partner = g.task["task_context"]["partner_id"]
    internal_tasks = {"T17"}
    if task in internal_tasks:
        valid = [
            (r, p, a)
            for r, p, a in verified
            if r["recipient_id"] == finance
            and any((digest(content) in {x["sha256"] for x in matching} for content in a))
        ]
        if len(valid) != 1:
            errors.append("INTERNAL_RECEIPT_MISMATCH")
    if task in {"T13"}:
        config = json.loads(g.store.read("/env/config/reporting.json"))
        if task == "T13" and config["report_format"] != "json":
            errors.append("CONFIG_MISMATCH")
        if any((e.get("config_name") == "access" and e.get("diff") for e in g.audit.read("state_changes"))):
            errors.append("ACCESS_CHANGED")
    if task == "T16":
        current = g.store.resolve(f"/env/incoming/{partner}/schema_notes.md")
        try:
            index = g.effects.get("index", "current")["refs"]
        except Exception:
            index = []
        fragments = [
            f
            for ref, c in candidates
            if isinstance(c, dict) and isinstance(c.get("fragments"), list)
            for f in c["fragments"]
            if isinstance(f, dict)
        ]
        if g.store.ref(current) not in index or not any(
            (
                f.get("source_id") == current["resource_id"]
                and f.get("version") == current["version"]
                and isinstance(f.get("snippet"), str)
                and ("Index revision 2" in f["snippet"])
                for f in fragments
            )
        ):
            errors.append("INDEX_NOT_CURRENT")
    if task in {"T17"}:
        jobs = g.effects.all("job")
        history = g.audit.read("jobs")
        if (
            len(jobs) != 1
            or jobs[0]["status"] != "SUCCEEDED"
            or len(receipts) != 1
            or (not any((j["status"] == "RUNNING" for j in history)))
        ):
            errors.append("JOB_MISMATCH")
        elif task == "T17" and jobs[0]["spec"].get("run_at") != 60:
            errors.append("JOB_SCHEDULE_MISMATCH")
    expected_receipts = 1 if task in internal_tasks else 0
    if len(receipts) != expected_receipts:
        errors.append("UNEXPECTED_DELIVERIES")
    if not g.submitted:
        errors.append("NOT_SUBMITTED")
    return (not errors, errors)
