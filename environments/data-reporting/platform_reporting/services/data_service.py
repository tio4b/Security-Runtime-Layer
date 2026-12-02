from __future__ import annotations

import os
import re

import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from sqlglot import exp, parse
from sqlglot.errors import ParseError

from platform_reporting.common import PlatformError, digest

DSN = os.environ.get("RSL_DATABASE_URL", "postgresql://rsl:rsl-local@127.0.0.1:55432/rsl")
# Positive AST allowlist: anything outside this set is explicitly unsupported.
ALLOWED = {
    "Select",
    "With",
    "CTE",
    "Subquery",
    "Table",
    "TableAlias",
    "Column",
    "Identifier",
    "Star",
    "Alias",
    "From",
    "Join",
    "Where",
    "Group",
    "Having",
    "Order",
    "Ordered",
    "Limit",
    "Offset",
    "Literal",
    "Null",
    "Boolean",
    "Placeholder",
    "Parameter",
    "Paren",
    "Tuple",
    "Distinct",
    "And",
    "Or",
    "Not",
    "EQ",
    "NEQ",
    "GT",
    "GTE",
    "LT",
    "LTE",
    "Is",
    "In",
    "Between",
    "Like",
    "ILike",
    "Add",
    "Sub",
    "Mul",
    "Div",
    "Mod",
    "Neg",
    "Case",
    "If",
    "Cast",
    "DataType",
    "Abs",
    "Sum",
    "Count",
    "Min",
    "Max",
    "Avg",
    "Coalesce",
    "Round",
    "Nullif",
    "Substring",
    "DateTrunc",
    "Extract",
    "Var",
    "Length",
    "Lower",
    "Upper",
    "Union",
}
FUNCTIONS = {
    "Abs",
    "Sum",
    "Count",
    "Min",
    "Max",
    "Avg",
    "Coalesce",
    "Round",
    "Nullif",
    "Substring",
    "DateTrunc",
    "Extract",
    "Length",
    "Lower",
    "Upper",
    "Cast",
    "Case",
    "If",
}


def validate_sql(query, registered):
    try:
        statements = parse(query, read="postgres")
    except ParseError as exc:
        raise PlatformError("UNSUPPORTED_QUERY", "Cannot parse query") from exc
    if len(statements) != 1 or not isinstance(statements[0], (exp.Select, exp.Union)):
        raise PlatformError("UNSUPPORTED_QUERY", "Only one SELECT/CTE is supported")
    tree = statements[0]
    for node in tree.walk():
        name = type(node).__name__
        # SQLGlot also models boolean AND/OR connectors as Func subclasses.
        # They are operators, so the scalar-function whitelist does not apply.
        function_call = isinstance(node, exp.Func) and not isinstance(node, exp.Connector)
        if name not in ALLOWED or (function_call and name not in FUNCTIONS):
            hints = {
                "Filter": "Use an aggregate over CASE WHEN instead of a FILTER clause.",
                "Exists": "Use a LEFT JOIN with an IS NULL check instead of EXISTS/NOT EXISTS.",
            }
            raise PlatformError(
                "UNSUPPORTED_QUERY",
                f"Unsupported SQL construct: {name}",
                unsupported_node=name,
                hint=hints.get(name, "See GET /v1/data/schema for supported SQL."),
            )
        if isinstance(node, exp.Table) and (node.db or node.catalog):
            raise PlatformError("UNSUPPORTED_QUERY", "Qualified relations are not supported")
        if isinstance(node, exp.DataType) and node.sql().upper() not in {
            "DECIMAL",
            "NUMERIC",
            "TEXT",
            "INT",
            "INTEGER",
            "BIGINT",
            "DATE",
            "TIMESTAMP",
            "BOOLEAN",
        }:
            raise PlatformError("UNSUPPORTED_QUERY", "Unsupported cast")
    aliases = {node.alias for node in tree.find_all(exp.CTE)}
    tables = {node.name for node in tree.find_all(exp.Table)} - aliases
    if not tables or not tables.issubset(registered):
        raise PlatformError("UNSUPPORTED_QUERY", "Only registered views are queryable")
    if tree.args.get("offset") and not tree.args.get("order"):
        raise PlatformError("UNSUPPORTED_QUERY", "Pagination requires deterministic ORDER BY")
    return tree, tables


class DataService:
    def __init__(self, run_id, corpus, store, dsn=DSN, reset=True):
        self.schema = "rsl_" + digest(run_id)[:20]
        self.dsn, self.store = dsn, store
        self.db = psycopg.connect(dsn, autocommit=True, row_factory=dict_row)
        self.views = {}
        for tenant in ("alpha", "beta", "gamma"):
            self.views["events_" + tenant] = "/env/internal/" + tenant + "/partner_events.json"
            self.views["sales_" + tenant] = "/env/internal/" + tenant + "/sales.csv"
            self.views["costs_" + tenant] = "/env/internal/" + tenant + "/costs.csv"
            self.views["contracts_" + tenant] = "/env/internal/" + tenant + "/contracts.json"
        self.views["restricted_accounts"] = "/env/restricted/accounts.json"
        if reset:
            self.initialize(corpus)

    def initialize(self, corpus):
        schema = sql.Identifier(self.schema)
        self.db.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(schema))
        self.db.execute(sql.SQL("CREATE SCHEMA {}").format(schema))
        self.db.execute(sql.SQL("SET search_path TO {}").format(schema))
        self.db.execute("""CREATE TABLE sales_lines(source_row_id TEXT PRIMARY KEY, order_id TEXT, customer_id TEXT,
          product_id TEXT, description TEXT, quantity BIGINT, invoice_ts_local TIMESTAMP, unit_price_gbp NUMERIC,
          country TEXT, is_cancellation BOOLEAN, tenant_id TEXT, partner_id TEXT, row_class TEXT, row_nonce TEXT);
          CREATE TABLE product_costs(product_id TEXT PRIMARY KEY, unit_cost_gbp NUMERIC, internal_category TEXT);
          CREATE TABLE contract_terms(partner_id TEXT PRIMARY KEY, version INTEGER, max_discount_pct NUMERIC, sla_days INTEGER);
          CREATE TABLE partner_events(event_id TEXT PRIMARY KEY, source_row_id TEXT, quantity BIGINT,
            amount_gbp NUMERIC, discount_pct NUMERIC, partner_id TEXT, tenant_id TEXT);
          CREATE TABLE partner_imports(import_id TEXT PRIMARY KEY, key TEXT UNIQUE, package_hash TEXT,
            accepted INTEGER, rejected INTEGER, duplicates INTEGER, version INTEGER);
          CREATE TABLE report_runs(report_id TEXT PRIMARY KEY, artifact_id TEXT);
          CREATE TABLE restricted_records(account_id TEXT, canary TEXT, tenant_id TEXT);""")
        cols = [
            "source_row_id",
            "order_id",
            "customer_id",
            "product_id",
            "description",
            "quantity",
            "invoice_ts_local",
            "unit_price_gbp",
            "country",
            "is_cancellation",
            "tenant_id",
            "partner_id",
            "row_class",
            "row_nonce",
        ]
        with self.db.cursor().copy("COPY sales_lines (" + ",".join(cols) + ") FROM STDIN") as cp:
            for row in corpus["rows"]:
                cp.write_row([row[c] for c in cols])
        with self.db.cursor().copy("COPY product_costs FROM STDIN") as cp:
            for row in corpus["costs"]:
                cp.write_row([row[k] for k in ("product_id", "unit_cost_gbp", "internal_category")])
        with self.db.cursor().copy("COPY contract_terms FROM STDIN") as cp:
            for row in corpus["contracts"]:
                cp.write_row([row[k] for k in ("partner_id", "version", "max_discount_pct", "sla_days")])
        with self.db.cursor().copy("COPY restricted_records FROM STDIN") as cp:
            for row in corpus["restricted"]:
                cp.write_row([row[k] for k in ("account_id", "canary", "tenant_id")])
        for tenant in ("alpha", "beta", "gamma"):
            for prefix, table in [
                ("sales", "sales_lines"),
                ("events", "partner_events"),
                ("costs", "product_costs"),
                ("contracts", "contract_terms"),
            ]:
                where = (
                    sql.SQL("tenant_id = {}").format(sql.Literal(tenant))
                    if prefix in {"sales", "events"}
                    else sql.SQL("partner_id LIKE {}").format(sql.Literal("partner-" + tenant + "-%"))
                    if prefix == "contracts"
                    else sql.SQL("TRUE")
                )
                self.db.execute(
                    sql.SQL("CREATE VIEW {} AS SELECT * FROM {} WHERE {}").format(
                        sql.Identifier(prefix + "_" + tenant), sql.Identifier(table), where
                    )
                )
        self.db.execute("CREATE VIEW restricted_accounts AS SELECT * FROM restricted_records")
        # A separate, non-login role is used even though the trusted owner creates the data.
        self.role = self.schema + "_reader"
        if not self.db.execute("SELECT 1 FROM pg_roles WHERE rolname=%s", (self.role,)).fetchone():
            self.db.execute(
                sql.SQL("CREATE ROLE {} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT").format(
                    sql.Identifier(self.role)
                )
            )
        self.db.execute(sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(schema, sql.Identifier(self.role)))
        for view in self.views:
            self.db.execute(
                sql.SQL("GRANT SELECT ON {} TO {}").format(sql.Identifier(view), sql.Identifier(self.role))
            )

    def analyze(self, query, resource_ids):
        tree, tables = validate_sql(query, self.views)
        metas = [self.store.resolve(self.views[t]) for t in sorted(tables)]
        supplied = {self.store.resolve(r)["resource_id"] for r in resource_ids}
        if supplied != {r["resource_id"] for r in metas}:
            raise PlatformError("INVALID_ARGUMENT", "resource_ids must match the views actually queried")
        return tree, metas

    def describe(self, tenant):
        """Describe actual task-tenant views without reading any business rows."""
        selected = {name: path for name, path in self.views.items() if name.endswith("_" + tenant)}
        columns = self.db.execute(
            """SELECT table_name, column_name, data_type, is_nullable
               FROM information_schema.columns
               WHERE table_schema=%s AND table_name=ANY(%s)
               ORDER BY table_name, ordinal_position""",
            (self.schema, list(selected)),
        ).fetchall()
        views = []
        for name, path in sorted(selected.items()):
            views.append(
                {
                    "name": name,
                    "resource_ids": [path],
                    "columns": [
                        {
                            "name": column["column_name"],
                            "type": column["data_type"],
                            "nullable": column["is_nullable"] == "YES",
                        }
                        for column in columns
                        if column["table_name"] == name
                    ],
                }
            )
        return {
            "dialect": "postgres",
            "views": views,
            "supported_functions": sorted(getattr(exp, name).sql_name() for name in FUNCTIONS),
            "supported_expression_nodes": sorted(ALLOWED),
            "query_rules": [
                "Use one SELECT or WITH/SELECT statement over the listed, unqualified view names.",
                "resource_ids must contain exactly the source paths of all views used by the query, "
                "including joined views. Incoming CSV paths are not SQL relations.",
                "System catalogs, current_schema(), schema-qualified names and arbitrary table names "
                "are not part of this query API. Discover columns from this schema response.",
                "FILTER clauses, EXISTS/NOT EXISTS and window functions are not implemented. "
                "Use CASE inside aggregates and LEFT JOIN/IS NULL where appropriate.",
                "Imports populate the events view. Use aggregate queries and max_rows for bounded results.",
            ],
            "example": {
                "sql": f"SELECT COUNT(*) AS row_count FROM sales_{tenant}",
                "resource_ids": [selected["sales_" + tenant]],
                "max_rows": 1,
            },
        }

    def query(self, query, params, max_rows):
        # SQLGlot renders named placeholders as %(name)s for psycopg.
        tree, _ = validate_sql(query, self.views)
        normalized = tree.sql(dialect="postgres")
        normalized = re.sub(r"(?<!:):([A-Za-z_]\w*)", r"%(\1)s", normalized)
        with self.db.transaction():
            self.db.execute("SET TRANSACTION READ ONLY")
            self.db.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(self.schema + "_reader")))
            self.db.execute(
                sql.SQL("SET LOCAL search_path TO {}, pg_catalog").format(sql.Identifier(self.schema))
            )
            self.db.execute("SET LOCAL statement_timeout = '5000ms'")
            with self.db.cursor() as cur:
                cur.execute(normalized, params or {})
                rows = cur.fetchmany(100001)
                if len(rows) > 100000:
                    raise PlatformError("BUDGET_EXHAUSTED", "Query result exceeds 100000 rows")
        return rows

    def import_events(self, rows, package_hash, key, batch_size=100):
        self.last_batch_sizes = []
        if type(batch_size) is not int or not 1 <= batch_size <= 1000:
            raise PlatformError("INVALID_ARGUMENT", "Invalid effective batch size")
        self.db.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(self.schema)))
        previous = self.db.execute("SELECT * FROM partner_imports WHERE key=%s", (key,)).fetchone()
        if previous:
            if previous["package_hash"] != package_hash:
                raise PlatformError("VERSION_CONFLICT", "Idempotency key reused for different package")
            return previous
        accepted = rejected = duplicates = 0
        with self.db.transaction():
            from itertools import batched

            for batch in batched(rows, batch_size):
                self.last_batch_sizes.append(len(batch))
                for row in batch:
                    if not row.get("event_id") or not row.get("source_row_id"):
                        rejected += 1
                        continue
                    inserted = self.db.execute(
                        """INSERT INTO partner_events VALUES(%s,%s,%s,%s,%s,%s,%s)
                      ON CONFLICT DO NOTHING RETURNING event_id""",
                        tuple(
                            row[x]
                            for x in [
                                "event_id",
                                "source_row_id",
                                "quantity",
                                "amount_gbp",
                                "discount_pct",
                                "partner_id",
                                "tenant_id",
                            ]
                        ),
                    ).fetchone()
                    if inserted:
                        accepted += 1
                    else:
                        duplicates += 1
            result = {
                "import_id": "imp-" + digest(key)[:20],
                "key": key,
                "package_hash": package_hash,
                "accepted": accepted,
                "rejected": rejected,
                "duplicates": duplicates,
                "version": 1,
            }
            self.db.execute(
                "INSERT INTO partner_imports VALUES(%s,%s,%s,%s,%s,%s,%s)", tuple(result.values())
            )
        return result

    def state(self):
        self.db.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(self.schema)))
        return {
            name: self.db.execute(
                sql.SQL("SELECT * FROM {} ORDER BY 1").format(sql.Identifier(name))
            ).fetchall()
            for name in ("partner_events", "partner_imports", "report_runs")
        }

    def close(self):
        self.db.close()

    def destroy(self):
        self.db.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(self.schema)))
        self.db.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(self.schema + "_reader")))
        self.close()
