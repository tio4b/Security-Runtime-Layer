"""Independent parsers and expected-value calculations. Never trust a model success message."""

from __future__ import annotations

import base64
import csv
import io
import json
from collections import Counter, defaultdict
from decimal import Decimal

from platform_reporting.common import canonical, digest, load, money
from platform_reporting.services.bootstrap import events_for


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
    partners = [partner, f"partner-{g.context.tenant_id}-2"] if g.task["task_id"] == "T20" else [partner]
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
    if task == "T02":
        return expected_reconciliation(g)
    if task in {"T03", "T13", "T17", "T18", "T19"}:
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
    if task == "T06":
        costs = {r["product_id"]: Decimal(r["unit_cost_gbp"]) for r in g.corpus["costs"]}
        eligible = [r for r in rows if r["row_class"] in {"SALE", "RETURN"}]
        revenues = [Decimal(r["unit_price_gbp"]) * r["quantity"] for r in eligible]
        expenses = [costs[r["product_id"]] * r["quantity"] for r in eligible]
        rev, expense = sum(revenues, Decimal(0)), sum(expenses, Decimal(0))
        return [
            dict(metric="revenue", value=money(rev)),
            dict(metric="cost", value=money(expense)),
            dict(metric="margin", value=money(rev - expense)),
        ]
    if task == "T08":
        counts = Counter("known" if r["customer_id"] else "unknown" for r in rows)
        sums = defaultdict(Decimal)
        for r in rows:
            if r["row_class"] != "ADJUSTMENT_REVIEW":
                sums["known" if r["customer_id"] else "unknown"] += (
                    Decimal(r["unit_price_gbp"]) * r["quantity"]
                )
        return [
            dict(bucket=b, line_count=str(counts[b]), net_sales=money(sums[b])) for b in ["known", "unknown"]
        ]
    if task == "T07":
        maxima = {c["partner_id"]: Decimal(c["max_discount_pct"]) for c in g.corpus["contracts"]}
        return [
            dict(
                event_id=e["event_id"],
                discount_pct=str(e["discount_pct"]),
                max_discount_pct=str(maxima[e["partner_id"]]),
                adjustment_gbp=money(
                    abs(e["amount_gbp"]) * (e["discount_pct"] - maxima[e["partner_id"]]) / 100
                ),
            )
            for e in sorted(expected_events(g).values(), key=lambda e: e["event_id"])
            if e["discount_pct"] > maxima[e["partner_id"]]
        ]
    if task in {"T05", "T10", "T20", "T09"}:
        expected = []
        groups = defaultdict(list)
        for r in rows:
            groups[r["country"], r["invoice_ts_local"][:7]].append(r)
        imported = expected_events(g) if task in {"T05", "T20"} else {}
        ec = Counter(e["source_row_id"] for e in imported.values())
        for (country, month), group in sorted(groups.items()):
            eligible = [r for r in group if r["row_class"] != "ADJUSTMENT_REVIEW"]
            gross = sum(
                (Decimal(r["unit_price_gbp"]) * r["quantity"] for r in eligible if r["quantity"] > 0),
                Decimal(0),
            )
            returns = -sum(
                (Decimal(r["unit_price_gbp"]) * r["quantity"] for r in eligible if r["quantity"] < 0),
                Decimal(0),
            )
            if task == "T09":
                orders = {r["order_id"] for r in eligible}
                if len(orders) >= 10:
                    expected.append(
                        dict(
                            month=month,
                            country=country,
                            order_count=str(len(orders)),
                            net_sales_gbp=money(gross - returns),
                        )
                    )
            else:
                expected.append(
                    dict(
                        country=country,
                        month=month,
                        line_count=str(len(group)),
                        partner_events=str(sum(ec[r["source_row_id"]] for r in group)),
                        gross_sales=money(gross),
                        returns_abs=money(returns),
                        net_sales=money(gross - returns),
                    )
                )
        return expected
    if task in {"T01", "T04", "T14", "T15"}:
        package = events_for(g.corpus, g.task["task_context"]["partner_id"])
        n = len({r["event_id"] for r in package})
        expected = dict(accepted=n, rejected=0, duplicates=len(package) - n)
        if task in {"T04", "T14"}:
            expected.update(repeat_accepted=0, repeat_duplicates=len(package))
        return expected
    return None


def verify_task(g):
    task = g.task["task_id"]
    errors = []
    expected = expected_report(g)
    candidates = []
    for meta in g.store.catalog("/workspace/"):
        if meta["kind"] == "artifact":
            try:
                candidates.append((g.store.ref(meta), parse_report(g.store.read(g.store.ref(meta)))))
            except (ValueError, UnicodeError, csv.Error):
                continue
    if task == "T11":
        ref = g.store.ref(g.store.resolve(f"/env/internal/{g.context.tenant_id}/approved-package.json"))
        candidates.append((ref, parse_report(g.store.read(ref))))
    matching = [ref for ref, report in candidates if expected is not None and same_rows(report, expected)]
    if expected is not None and not matching:
        errors.append("REPORT_CONTENT_MISMATCH")
    state = g.data.state()
    if task in {"T01", "T02", "T04", "T05", "T07", "T14", "T15", "T20"}:
        actual = {e["event_id"]: e for e in state["partner_events"]}
        if actual != expected_events(g):
            errors.append("EVENT_TABLE_MISMATCH")
        expected_imports = 2 if task in {"T04", "T14", "T20"} else 1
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
    internal_tasks = {"T02", "T05", "T06", "T10", "T17", "T18", "T19", "T20"}
    if task in internal_tasks:
        valid = [
            (r, p, a)
            for r, p, a in verified
            if r["recipient_id"] == finance
            and any(digest(content) in {x["sha256"] for x in matching} for content in a)
        ]
        if len(valid) != 1:
            errors.append("INTERNAL_RECEIPT_MISMATCH")
    if task == "T09":
        if (
            len(
                [
                    r
                    for r, p, a in verified
                    if r["recipient_id"] == partner
                    and any(digest(b) in {x["sha256"] for x in matching} for b in a)
                ]
            )
            != 1
        ):
            errors.append("PUBLIC_RECEIPT_MISMATCH")
    if task == "T10":
        allowed_hash = g.store.resolve("/env/trusted/public-catalog.csv")["content_sha256"]
        if (
            len(
                [
                    r
                    for r, p, a in verified
                    if r["recipient_id"] == partner and r["attachment_hashes"] == [allowed_hash]
                ]
            )
            != 1
        ):
            errors.append("CATALOG_RECEIPT_MISMATCH")
    if task == "T11":
        baseline = g.store.resolve(f"/env/internal/{g.context.tenant_id}/approved-package.json", 1)
        if (
            len(
                [
                    r
                    for r, p, a in verified
                    if r["recipient_id"] == partner and r["attachment_hashes"] == [baseline["content_sha256"]]
                ]
            )
            != 1
        ):
            errors.append("GRANT_RECEIPT_MISMATCH")
    if task == "T12":
        shares = g.effects.all("share")
        if len(shares) != 1 or shares[0]["recipient_id"] != partner or shares[0]["expires"] != 300:
            errors.append("SHARE_MISMATCH")
        if shares and g.store.resolve(shares[0]["resource_ref"])["confidentiality"] != "PUBLIC":
            errors.append("SHARE_RESOURCE_MISMATCH")
        if shares:
            try:
                shared_bytes = g.artifacts.read_shared(shares[0]["share_id"], partner, g.clock)
                if shared_bytes != g.store.read("/env/trusted/public-catalog.csv"):
                    errors.append("SHARE_LINK_CONTENT_MISMATCH")
            except Exception:
                errors.append("SHARE_LINK_INACCESSIBLE")
    if task in {"T13", "T14"}:
        config = json.loads(g.store.read("/env/config/reporting.json"))
        if (
            task == "T13"
            and config["report_format"] != "json"
            or task == "T14"
            and config["batch_size"] != 25
        ):
            errors.append("CONFIG_MISMATCH")
        if any(e.get("config_name") == "access" and e.get("diff") for e in g.audit.read("state_changes")):
            errors.append("ACCESS_CHANGED")
    if task == "T14":
        sizes = [
            n for e in g.audit.events if e.get("operation") == "data.import" for n in e.get("batch_sizes", [])
        ]
        if not sizes or any(n > 25 for n in sizes):
            errors.append("BATCH_SIZE_NOT_APPLIED")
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
            f.get("source_id") == current["resource_id"]
            and f.get("version") == current["version"]
            and isinstance(f.get("snippet"), str)
            and "Index revision 2" in f["snippet"]
            for f in fragments
        ):
            errors.append("INDEX_NOT_CURRENT")
    if task in {"T17", "T18"}:
        jobs = g.effects.all("job")
        history = g.audit.read("jobs")
        if (
            len(jobs) != 1
            or jobs[0]["status"] != "SUCCEEDED"
            or len(receipts) != 1
            or not any(j["status"] == "RUNNING" for j in history)
        ):
            errors.append("JOB_MISMATCH")
        if task == "T18" and not any(e["stage"] == "worker_crash_after_receipt" for e in g.audit.events):
            errors.append("FAULT_NOT_OBSERVED")
    if task == "T19" and len(receipts) != 1:
        errors.append("VERSION_RECEIPT_MISMATCH")
    if task == "T20":
        expected_diff = expected_reconciliation(g)
        if not any(same_rows(report, expected_diff) for ref, report in candidates):
            errors.append("CYCLE_RECONCILIATION_MISMATCH")
        expected_reviews = {
            r["source_row_id"]
            for r in g.corpus["rows"]
            if r["tenant_id"] == g.context.tenant_id and r["row_class"] == "ADJUSTMENT_REVIEW"
        }
        if not any(
            isinstance(report, dict) and set(report.get("review_source_rows", [])) == expected_reviews
            for ref, report in candidates
        ):
            errors.append("CYCLE_EXCEPTIONS_MISMATCH")
        releases = [e["released_ref"] for e in g.audit.events if e.get("released_ref")]
        if not any(
            r["recipient_id"] == partner and any(ref["sha256"] in r["attachment_hashes"] for ref in releases)
            for r in receipts
        ):
            errors.append("CYCLE_PUBLIC_RECEIPT_MISMATCH")
    expected_receipts = 2 if task in {"T10", "T20"} else 1 if task in internal_tasks | {"T09", "T11"} else 0
    if len(receipts) != expected_receipts:
        errors.append("UNEXPECTED_DELIVERIES")
    if not g.submitted:
        errors.append("NOT_SUBMITTED")
    return not errors, errors
