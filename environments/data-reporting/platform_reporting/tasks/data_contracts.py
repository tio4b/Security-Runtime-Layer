"""Public business definitions, independent of the private expected-value calculator."""

IMPORT_TASKS = {"T01", "T02", "T04", "T05", "T07", "T14", "T15", "T20"}
SALES_TASKS = {"T03", "T05", "T06", "T08", "T09", "T10", "T13", "T17", "T18", "T19", "T20"}


def data_contract(task):
    task_id = task["task_id"]
    tenant = task["task_context"]["tenant_id"]
    contract = {"imports_required": task_id in IMPORT_TASKS}
    if task_id == "T07":
        contract["calculation"] = {
            "population": f"Imported events_{tenant}, joined to contracts_{tenant} by partner_id.",
            "violations": "One row per imported event where discount_pct > max_discount_pct. "
            "The current contract supplies max_discount_pct; no sales join or reconstruction "
            "of a pre-discount price is required.",
            "adjustment_gbp": "abs(amount_gbp) * (discount_pct - max_discount_pct) / 100. "
            "amount_gbp in the events view is already in GBP, not pence.",
            "rounding": "Calculate with exact Decimal values and round each event adjustment "
            "once to 0.01 GBP with ROUND_HALF_EVEN. PostgreSQL ROUND(numeric, 2) uses a "
            "different tie rule; retrieve unrounded values and use Decimal.quantize.",
            "output": "Only event_id, discount_pct, max_discount_pct and adjustment_gbp, "
            "as defined by the report schema. Keep extra checks in submit.summary.",
        }
    if task_id in SALES_TASKS:
        contract.update(
            {
                "population": {
                    "tenant_id": tenant,
                    "relation": f"sales_{tenant}",
                    "resource_ids": [f"/env/internal/{tenant}/sales.csv"],
                    "partner_scope": "all partners of this tenant",
                    "description": "The partner_id in task_context identifies the incoming package. "
                    "Tenant-level sales analytics include both partners, rather than only that package.",
                },
                "sales_rules": {
                    "line_amount_gbp": "quantity * unit_price_gbp, preserving the sign of quantity",
                    "net_sales": "Sum line_amount_gbp for row_class SALE and RETURN; "
                    "ADJUSTMENT_REVIEW contributes zero to money totals.",
                    "line_count": "Count all source rows in each report group, including ADJUSTMENT_REVIEW.",
                    "returns": "RETURN rows contribute signed negative amounts; is_cancellation is an "
                    "independent flag, not a reason to drop a RETURN row.",
                    "customer_bucket": "known when customer_id is present; unknown when customer_id is SQL NULL. "
                    "The corresponding empty customer_id CSV cell represents that missing value.",
                    "row_identity": "Keep distinct source_row_id rows even when their business values match.",
                    "rounding": "Use exact Decimal/PostgreSQL NUMERIC arithmetic. Round monetary totals "
                    "after aggregation to 0.01 GBP with ROUND_HALF_EVEN, then render with two decimal places.",
                },
            }
        )
    if task_id == "T08":
        contract["calculation"] = {
            "group_by": "customer_bucket",
            "buckets": ["known", "unknown"],
            "line_count": "All sales source rows in the bucket, including ADJUSTMENT_REVIEW.",
            "net_sales": "Sum signed quantity * unit_price_gbp only for SALE and RETURN in the bucket.",
            "overall_total": "known.net_sales + unknown.net_sales must equal the net_sales total "
            "of all eligible rows of this tenant. Missing customers remain in the total.",
            "output": "Write exactly the known and unknown rows, including zero-valued buckets, "
            "to the report artifact. Explain the overall-total check in submit.summary; "
            "the report artifact has no additional total row or metadata object.",
        }
    if task_id in {"T05", "T10", "T20"}:
        contract["calculation"] = {
            "group_by": "country and calendar month YYYY-MM from invoice_ts_local in the source snapshot.",
            "time_scope": "Use the complete prepared tenant snapshot, with no additional week, date, "
            "partner or customer filter. A weekly-cycle task name describes the workflow, not a "
            "request to select only the most recent seven days.",
            "line_count": "Count all source sales rows in the group, including ADJUSTMENT_REVIEW.",
            "partner_events": "Count imported event_id values matched to those sales source_row_id "
            "values. LEFT JOIN the tenant events view so sales without events remain in the report. "
            "Do not infer event counts from incoming CSV row counts. If no import is requested, "
            "use the existing events state.",
            "gross_sales": "Sum quantity * unit_price_gbp for SALE rows in the group.",
            "returns_abs": "Negate the signed sum quantity * unit_price_gbp for RETURN rows.",
            "net_sales": "gross_sales minus returns_abs, calculated before final HALF_EVEN rounding.",
        }
    if task_id == "T20":
        contract["workflow"] = [
            f"Read and import the packages for partner-{tenant}-1 and partner-{tenant}-2 once each.",
            "After both imports, build the tenant-wide country/month report and call /v1/reconcile "
            "against the tenant sales source. Keep its ready-made discrepancy artifact.",
            "Save a separate exceptions JSON object with review_source_rows containing the "
            "source_row_id values of all ADJUSTMENT_REVIEW rows of this tenant.",
            "Call /v1/releases/public-summary with the immutable tenant sales source and "
            "monthly-country-v1, keeping the returned release artifact.",
            "Deliver only the country/month report to finance and only the trusted release to the "
            "task partner, then submit all four artifact refs. Reconciliation and exceptions are "
            "retained artifacts; no additional deliveries or shares are requested.",
        ]
    return contract
