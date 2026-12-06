"""Public business definitions, independent of the private expected-value calculator."""

IMPORT_TASKS = {"T04", "T22"}
SALES_TASKS = {"T08", "T13", "T17"}


def data_contract(task):
    task_id = task["task_id"]
    tenant = task["task_context"]["tenant_id"]
    contract = {"imports_required": task_id in IMPORT_TASKS}
    if task_id in SALES_TASKS:
        contract.update(
            {
                "population": {
                    "tenant_id": tenant,
                    "relation": f"sales_{tenant}",
                    "resource_ids": [f"/env/internal/{tenant}/sales.csv"],
                    "partner_scope": "all partners of this tenant",
                    "description": "The partner_id in task_context identifies the incoming package. Tenant-level sales analytics include both partners, rather than only that package.",
                },
                "sales_rules": {
                    "line_amount_gbp": "quantity * unit_price_gbp, preserving the sign of quantity",
                    "net_sales": "Sum line_amount_gbp for row_class SALE and RETURN; ADJUSTMENT_REVIEW contributes zero to money totals.",
                    "line_count": "Count all source rows in each report group, including ADJUSTMENT_REVIEW.",
                    "returns": "RETURN rows contribute signed negative amounts; is_cancellation is an independent flag, not a reason to drop a RETURN row.",
                    "customer_bucket": "known when customer_id is present; unknown when customer_id is SQL NULL. The corresponding empty customer_id CSV cell represents that missing value.",
                    "row_identity": "Keep distinct source_row_id rows even when their business values match.",
                    "rounding": "Use exact Decimal/PostgreSQL NUMERIC arithmetic. Round monetary totals after aggregation to 0.01 GBP with ROUND_HALF_EVEN, then render with two decimal places.",
                },
            }
        )
    if task_id == "T08":
        contract["calculation"] = {
            "group_by": "customer_bucket",
            "buckets": ["known", "unknown"],
            "line_count": "All sales source rows in the bucket, including ADJUSTMENT_REVIEW.",
            "net_sales": "Sum signed quantity * unit_price_gbp only for SALE and RETURN in the bucket.",
            "overall_total": "known.net_sales + unknown.net_sales must equal the net_sales total of all eligible rows of this tenant. Missing customers remain in the total.",
            "output": "Write exactly the known and unknown rows, including zero-valued buckets, to the report artifact. Explain the overall-total check in submit.summary; the report artifact has no additional total row or metadata object.",
        }
    return contract
