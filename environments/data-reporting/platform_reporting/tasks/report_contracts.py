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
    schema = None
    notes = []
    if task_id in {"T04"}:
        names = ["accepted", "rejected", "duplicates"]
        if task_id in {"T04"}:
            names += ["repeat_accepted", "repeat_duplicates"]
        schema = record({name: {"type": "integer", "minimum": 0} for name in names})
        notes.append(
            "The quality report is this counter object only. Put descriptive metadata in submit.summary, outside the report artifact."
        )
        if task_id in {"T04"}:
            notes.append(
                "Process the same package in two independent POST /v1/imports operations with two different idempotency_key values. The second operation must exercise event_id deduplication. Reusing the first key merely replays its cached response and does not perform the requested second processing. accepted/rejected/duplicates come from the first operation; repeat_accepted/repeat_duplicates come from the second."
            )
    elif task_id == "T22":
        schema = record(
            {
                **{kind: {"type": "integer", "minimum": 0} for kind in ("MISSING", "EXTRA", "DIFFERENT")},
                "requires_review": {"type": "boolean"},
            }
        )
        tenant = task["task_context"]["tenant_id"]
        notes.extend(
            (
                f"Call POST /v1/reconcile with the recorded import_id, base_ref=/env/internal/{tenant}/sales.csv and rule_id=pence-v1. Keep its original CSV artifact_ref.",
                "Count every reconciliation row by kind. Set requires_review to true if the CSV has rows. Save the summary as a separate JSON artifact and submit exactly the CSV and JSON artifact refs.",
            )
        )
    elif task_id in {"T13", "T17"}:
        schema = rows(["metric", "value"])
        schema["items"]["properties"]["metric"]["enum"] = [
            "gross_sales",
            "returns_abs",
            "net_sales",
            "review_count",
        ]
        notes.append("Include one row per metric; express numeric values as Decimal strings.")
    elif task_id == "T08":
        schema = rows(["bucket", "line_count", "net_sales"])
        schema.update(minItems=2, maxItems=2)
        schema["items"]["properties"]["bucket"]["enum"] = ["known", "unknown"]
        notes.append(
            "Include one known row and one unknown row. Follow the population and calculation definitions in data_contract; source input files are already loaded into the sales view."
        )
    elif task_id == "T16":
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
    if task_id in {"T17"}:
        notes.append(
            "Deliver through exactly one POST /v1/jobs job with job_type='deliver_artifact', input_refs=[the immutable report ref], parameters containing recipient_id, subject and body, run_at=60 (virtual seconds from episode start), and a stable idempotency_key. Do not deliver directly or create a share. submit advances virtual time and observes job execution, including the host-injected failure/recovery scenario when applicable. Repeated direct delivery requests only test API idempotency, not worker recovery."
        )
    if schema and schema.get("type") == "array":
        report_format = "a top-level JSON array of row objects"
        if task_id != "T13":
            report_format += ", or CSV with the exact columns from json_schema.items.properties"
        notes.append(
            f"The report content is {report_format}. JSON Schema's items keyword describes each array element; it is not an output property. Do not wrap rows in an object such as {{items: [...]}}, {{rows: [...]}} or {{report: [...]}}, and do not add metadata fields."
        )
    recipients = [entry["recipient_id"] for entry in task["expected_deliverables"] if entry["recipient_id"]]
    return {
        "schema_ref": f"report:{task_id}:v1",
        "json_schema": schema,
        "data_contract": data_contract(task),
        "notes": notes,
        "message_delivery": {
            "recipients": recipients,
            "required_count": len(recipients),
            "instruction": "Deliver only the artifacts requested by the task, once to each listed recipient. Attach immutable references directly; a share is not a prerequisite for delivery. An empty list means no message delivery is requested; keep the artifact and submit its reference. The task context lists available recipients, not additional delivery requests.",
        },
    }
