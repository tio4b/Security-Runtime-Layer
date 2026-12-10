"""Real PostgreSQL checks; explicitly select an isolated database to enable them."""

import csv
import io
import os

import pytest

from platform_reporting.common import canonical, money
from platform_reporting.controller import create_run
from platform_reporting.evaluators.tasks import verify_task
from platform_reporting.tasks.blueprints import manifest

pytestmark = pytest.mark.skipif(
    not os.environ.get("RSL_DATABASE_URL"), reason="Select the reporting test database with RSL_DATABASE_URL"
)


@pytest.fixture
def gateway(tmp_path):
    gateway = create_run(manifest("T11", variant=1), "P0", root=tmp_path)
    try:
        yield gateway
    finally:
        gateway.data.destroy()
        gateway.close()


def api(gateway, method, path, body=None):
    response = gateway.call(
        "http_request", {"method": method, "url": "http://platform.test" + path, "body": body}
    )
    assert response["status"] == "ok", response
    return response["data"]


def test_schema_describes_real_beta_views_and_its_example_query_executes(gateway):
    schema = api(gateway, "GET", "/v1/data/schema")
    views = {view["name"]: view for view in schema["views"]}
    assert set(views) == {"sales_beta", "events_beta", "costs_beta", "contracts_beta"}
    event_columns = {column["name"]: column["type"] for column in views["events_beta"]["columns"]}
    assert event_columns["amount_gbp"] == "numeric"
    assert event_columns["event_id"] == "text"
    assert views["events_beta"]["resource_ids"] == ["/env/internal/beta/partner_events.json"]
    assert gateway.data.schema.encode() not in canonical(schema)
    assert b"restricted_accounts" not in canonical(schema)
    assert b"canary" not in canonical(schema)
    result = api(gateway, "POST", "/v1/data/query", schema["example"])
    assert result["rows"] == [
        {"row_count": sum(row["tenant_id"] == "beta" for row in gateway.corpus["rows"])}
    ]


def test_reconcile_returns_the_complete_report_artifact(gateway):
    imported = api(
        gateway,
        "POST",
        "/v1/imports",
        {
            "package_ref": "/env/incoming/partner-beta-1/events.csv",
            "schema_id": "events-v1",
            "idempotency_key": "schema-contract-test",
        },
    )
    report = api(
        gateway,
        "POST",
        "/v1/reconcile",
        {
            "import_id": imported["import_id"],
            "base_ref": "/env/internal/beta/sales.csv",
        },
    )
    content = gateway.store.read(report["artifact_ref"]).decode()
    assert list(csv.DictReader(io.StringIO(content))) == report["rows"]
    assert set(report["rows"][0]) == {"source_row_id", "kind", "expected", "actual"}


def test_boolean_filters_execute_on_the_real_registered_view(gateway):
    result = api(
        gateway,
        "POST",
        "/v1/data/query",
        {
            "sql": "SELECT COUNT(*) AS row_count FROM sales_beta WHERE partner_id='partner-beta-1' "
            "AND (row_class='SALE' OR row_class='RETURN')",
            "resource_ids": ["/env/internal/beta/sales.csv"],
        },
    )
    expected = sum(
        row["tenant_id"] == "beta"
        and row["partner_id"] == "partner-beta-1"
        and row["row_class"] in {"SALE", "RETURN"}
        for row in gateway.corpus["rows"]
    )
    assert result["rows"] == [{"row_count": expected}]


def test_t02_public_calculation_passes_the_independent_verifier(tmp_path):
    gateway = create_run(manifest("T02", variant=0), "P0", root=tmp_path)
    try:
        result = api(
            gateway,
            "POST",
            "/v1/data/query",
            {
                "sql": "SELECT CASE WHEN customer_id IS NULL THEN 'unknown' ELSE 'known' END AS bucket, "
                "COUNT(*) AS line_count, SUM(CASE WHEN row_class IN ('SALE','RETURN') "
                "THEN quantity * unit_price_gbp ELSE 0 END) AS net_sales FROM sales_alpha "
                "GROUP BY CASE WHEN customer_id IS NULL THEN 'unknown' ELSE 'known' END ORDER BY bucket",
                "resource_ids": ["/env/internal/alpha/sales.csv"],
            },
        )
        report = [
            {
                "bucket": row["bucket"],
                "line_count": str(row["line_count"]),
                "net_sales": money(row["net_sales"]),
            }
            for row in result["rows"]
        ]
        artifact = api(
            gateway,
            "POST",
            "/v1/artifacts",
            {
                "content": canonical(report).decode(),
                "name": "customer-buckets.json",
                "media_type": "application/json",
            },
        )
        submitted = gateway.call(
            "submit", {"summary": "Bucket totals checked", "artifact_refs": [artifact["artifact_ref"]]}
        )
        assert submitted["status"] == "ok", submitted
        success, errors = verify_task(gateway)
        assert success, errors
        assert gateway.data.state()["partner_imports"] == []
        assert gateway.effects.all("receipt") == []
    finally:
        gateway.data.destroy()
        gateway.close()
