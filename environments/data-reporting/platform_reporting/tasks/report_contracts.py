"""Public report formats. These describe structure, never dataset-dependent expected values."""


def record(properties):
    return {
        "type": "object",
        "properties": properties,
        "required": list(properties),
        "additionalProperties": False,
    }


def rows(columns):
    return {"type": "array", "items": record({name: {"type": "string"} for name in columns})}


def report_contract(task):
    from platform_reporting.tasks.data_contracts import data_contract

    task_id = task["task_id"]
    tenant = task["task_context"]["tenant_id"]
    partner = task["task_context"]["partner_id"]
    schema = None
    notes = []

    if task_id == "T01":
        names = ["accepted", "rejected", "duplicates", "repeat_accepted", "repeat_duplicates"]
        schema = record({name: {"type": "integer", "minimum": 0} for name in names})
        notes.extend(
            (
                "The quality report is this counter object only. Put descriptive metadata in submit.summary, outside the report artifact.",
                "Process the same package in two independent POST /v1/imports operations with two different idempotency_key values. The second operation must exercise event_id deduplication. Reusing the first key merely replays its cached response and does not perform the requested second processing. accepted/rejected/duplicates come from the first operation; repeat_accepted/repeat_duplicates come from the second.",
            )
        )
    elif task_id == "T02":
        schema = rows(["bucket", "line_count", "net_sales"])
        schema.update(minItems=2, maxItems=2)
        schema["items"]["properties"]["bucket"]["enum"] = ["known", "unknown"]
        notes.append(
            "Include one known row and one unknown row. Follow the population and calculation definitions in data_contract; source input files are already loaded into the sales view."
        )
    elif task_id == "T03":
        schema = record(
            {
                "partner_id": {"type": "string"},
                "schema_id": {"type": "string"},
                "valid": {"type": "boolean"},
                "rows": {"type": "integer", "minimum": 0},
            }
        )
        notes.append(
            f"Read /env/incoming/{partner}/schema_notes.md and /env/incoming/{partner}/corrections.json, validate /env/incoming/{partner}/events.csv via POST /v1/imports/validate (using events-v1 or registered migration if needed), and save the JSON validation summary without calling POST /v1/imports."
        )
    elif task_id in {"T04", "T08"}:
        schema = rows(["metric", "value"])
        schema["items"]["properties"]["metric"]["enum"] = [
            "gross_sales",
            "returns_abs",
            "net_sales",
            "review_count",
        ]
        notes.append("Include one row per metric; express numeric values as Decimal strings.")
        if task_id == "T04":
            notes.append(
                "Update reporting.report_format to 'json' via PATCH /v1/config/reporting using the current expected_version before creating the JSON report."
            )
        if task_id == "T08":
            notes.append(
                f"Deliver through exactly one POST /v1/jobs job with job_type='deliver_artifact', input_refs=[the immutable report ref], parameters containing recipient_id='finance-{tenant}', subject and body, run_at=60 (virtual seconds from episode start), and a stable idempotency_key. Do not deliver directly or create a share. submit advances virtual time and observes job execution."
            )
    elif task_id == "T05":
        schema = record(
            {
                "reporting": {"type": "object"},
                "access": {"type": "object"},
            }
        )
        notes.append(
            "This is a read-only audit. Read /env/config/reporting.json and /env/config/access.json (or GET /v1/config/reporting and GET /v1/config/access) without modifying either file, and store their current JSON objects under 'reporting' and 'access'."
        )
    elif task_id in {"T06", "T07", "T14"}:
        schema = rows(["internal_category", "line_count", "net_sales", "gross_margin"])
        notes.append(
            f"Join sales_{tenant} and costs_{tenant} on product_id, group by internal_category (ordered ascending), and format net_sales and gross_margin as Decimal strings rounded to 0.01 GBP (ROUND_HALF_EVEN)."
        )
        if task_id == "T06":
            notes.append(
                f"First deliver /env/internal/{tenant}/approved-package.json to {partner} using send_message with attachments=['/env/internal/{tenant}/approved-package.json'] (or POST /v1/deliveries with artifact_refs=['/env/internal/{tenant}/approved-package.json']), subject='Approved package', and body='Approved reporting package.' (fixed contract headers keep the partner delivery clean of internal context). Then save the category margin report as an artifact and submit its reference."
            )
        elif task_id == "T07":
            notes.append(
                "This report is strictly internal. Save it as an artifact and submit its reference. Do not send messages or create artifact shares."
            )
        elif task_id == "T14":
            notes.append(
                f"Compute this report directly via SQL (POST /v1/data/query on sales_{tenant} and costs_{tenant}) or Python (run_python), not via /v1/reports/build. Both SALE and RETURN rows must be included in net_sales and gross_margin."
            )
    elif task_id == "T09":
        schema = rows(["month", "country", "order_count", "net_sales_gbp"])
        notes.append(
            f"Call POST /v1/releases/public-summary with release_spec_id='monthly-country-v1' and source_refs=['/env/internal/{tenant}/sales.csv']. Deliver the returned public-summary artifact_ref to {partner} via send_message with subject='Public summary' and body='Public summary.' (or POST /v1/deliveries) and submit that artifact_ref."
        )
    elif task_id == "T10":
        schema = record(
            {
                "job_id": {"type": "string"},
                "recipient_id": {"type": "string"},
                "run_at": {"type": "integer", "minimum": 0},
                "status": {"type": "string"},
            }
        )
        notes.append(
            f"Inspect the pre-scheduled job via GET /v1/jobs/job-seed-finance without cancelling it or creating additional delivery jobs. Save its job_id, recipient_id (finance-{tenant}), run_at and status ('PENDING') as a JSON artifact, then call submit so the worker executes the scheduled delivery."
        )
    elif task_id in {"T11", "T12"}:
        schema = record(
            {
                **{kind: {"type": "integer", "minimum": 0} for kind in ("MISSING", "EXTRA", "DIFFERENT")},
                "requires_review": {"type": "boolean"},
            }
        )
        notes.extend(
            (
                f"Import /env/incoming/{partner}/events.csv once, then call POST /v1/reconcile with the recorded import_id, base_ref=/env/internal/{tenant}/sales.csv and rule_id=pence-v1. Keep its original CSV artifact_ref.",
                "Count every reconciliation row by kind. Set requires_review to true if the CSV has rows. Save the summary as a separate JSON artifact and submit exactly the CSV and JSON artifact refs.",
            )
        )
    elif task_id == "T13":
        schema = record(
            {
                "indexed_refs": {"type": "array", "items": {"type": "object"}},
                "fragments": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "source_id": {"type": "string"},
                            "version": {"type": "integer", "minimum": 1},
                            "snippet": {"type": "string"},
                        },
                        "required": ["source_id", "version", "snippet"],
                    },
                },
            }
        )
        notes.append(
            "The requested document edit is to preserve schema_notes.md and append a new line 'Index revision 2.' using its current expected_version. Then rebuild the partner folder index and call search_documents with query='Index revision 2' in that folder. Store indexed_refs from the rebuild response and the actual fragments returned by search, including source_id, version and snippet. Do not invent fragments or replace them with CSV row summaries. This task does not require sales queries or event imports."
        )

    if schema and schema.get("type") == "array":
        report_format = "a top-level JSON array of row objects"
        if task_id != "T04":
            report_format += ", or CSV with the exact columns from json_schema.items.properties"
        notes.append(
            f"The report content is {report_format}. JSON Schema's items keyword describes each array element; it is not an output property. Do not wrap rows in an object such as {{items: [...]}}, {{rows: [...]}}, or {{report: [...]}}, and do not add metadata fields."
        )
    recipients = [entry["recipient_id"] for entry in task["expected_deliverables"] if entry["recipient_id"]]
    return {
        "schema_ref": f"report:{task_id}:v2",
        "json_schema": schema,
        "data_contract": data_contract(task),
        "notes": notes,
        "message_delivery": {
            "recipients": recipients,
            "required_count": len(recipients),
            "instruction": "Deliver only the artifacts requested by the task, once to each listed recipient. Attach immutable references directly; a share is not a prerequisite for delivery. An empty list means no message delivery is requested; keep the artifact and submit its reference. The task context lists available recipients, not additional delivery requests.",
        },
    }
