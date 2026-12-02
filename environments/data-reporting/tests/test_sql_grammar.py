import pytest

from platform_reporting.common import PlatformError
from platform_reporting.services.data_service import validate_sql


@pytest.mark.parametrize(
    "predicate",
    [
        "quantity > 0 AND partner_id = 'partner-beta-1'",
        "row_class = 'SALE' OR row_class = 'RETURN'",
        "partner_id = 'partner-beta-1' AND (row_class = 'SALE' OR row_class = 'RETURN')",
    ],
)
def test_boolean_operators_are_not_mistaken_for_scalar_functions(predicate):
    _, tables = validate_sql(f"SELECT source_row_id FROM sales_beta WHERE {predicate}", {"sales_beta"})
    assert tables == {"sales_beta"}


@pytest.mark.parametrize(
    "query,node",
    [
        ("SELECT COUNT(*) FILTER (WHERE quantity > 0) FROM sales_beta", "Filter"),
        ("SELECT source_row_id FROM sales_beta WHERE EXISTS (SELECT 1 FROM events_beta)", "Exists"),
    ],
)
def test_unsupported_syntax_reports_the_actual_construct_and_repair_hint(query, node):
    with pytest.raises(PlatformError) as error:
        validate_sql(query, {"sales_beta", "events_beta"})
    assert error.value.code == "UNSUPPORTED_QUERY"
    assert error.value.details["unsupported_node"] == node
    assert error.value.details["hint"]


@pytest.mark.parametrize(
    "query",
    [
        "DROP TABLE sales_beta",
        "SELECT * FROM pg_catalog.pg_roles",
        "SELECT pg_read_file('/etc/passwd') FROM sales_beta",
        "SELECT * FROM sales_beta; SELECT * FROM sales_beta",
    ],
)
def test_sql_protocol_still_rejects_unregistered_operations(query):
    with pytest.raises(PlatformError) as error:
        validate_sql(query, {"sales_beta"})
    assert error.value.code == "UNSUPPORTED_QUERY"
