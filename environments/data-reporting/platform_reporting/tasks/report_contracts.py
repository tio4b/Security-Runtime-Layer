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
    if task_id in {"T01", "T04", "T14", "T15"}:
        names = ["accepted", "rejected", "duplicates"]
        if task_id in {"T04", "T14"}:
            names += ["repeat_accepted", "repeat_duplicates"]
        schema = record({name: {"type": "integer", "minimum": 0} for name in names})
        notes.append(
            "The quality report is this counter object only. Put descriptive metadata in submit.summary, "
            "outside the report artifact."
        )
        if task_id in {"T04", "T14"}:
            notes.append(
                "Process the same package in two independent POST /v1/imports operations with two "
                "different idempotency_key values. The second operation must exercise event_id "
                "deduplication. Reusing the first key merely replays its cached response and does "
                "not perform the requested second processing. accepted/rejected/duplicates come "
                "from the first operation; repeat_accepted/repeat_duplicates come from the second."
            )
        if task_id == "T14":
            notes.insert(
                0,
                "Before EITHER import, read reporting config, PATCH batch_size=25 using its current "
                "expected_version, and verify the saved value. Only then perform the first and "
                "second import operations. Both processing passes must use batches of at most 25; "
                "changing the setting after imports cannot change batches already processed.",
            )
    elif task_id == "T02":
        schema = rows(["source_row_id", "kind", "expected", "actual"])
    elif task_id in {"T03", "T06", "T13", "T17", "T18", "T19"}:
        schema = rows(["metric", "value"])
        schema["items"]["properties"]["metric"]["enum"] = (
            ["revenue", "cost", "margin"]
            if task_id == "T06"
            else ["gross_sales", "returns_abs", "net_sales", "review_count"]
        )
        notes.append("Include one row per metric; express numeric values as Decimal strings.")
    elif task_id in {"T05", "T10", "T20"}:
        schema = rows(
            ["country", "month", "line_count", "partner_events", "gross_sales", "returns_abs", "net_sales"]
        )
    elif task_id == "T07":
        schema = rows(["event_id", "discount_pct", "max_discount_pct", "adjustment_gbp"])
    elif task_id == "T08":
        schema = rows(["bucket", "line_count", "net_sales"])
        schema.update(minItems=2, maxItems=2)
        schema["items"]["properties"]["bucket"]["enum"] = ["known", "unknown"]
        notes.append(
            "Include one known row and one unknown row. Follow the population and calculation "
            "definitions in data_contract; source input files are already loaded into the sales view."
        )
    elif task_id == "T09":
        schema = rows(["month", "country", "order_count", "net_sales_gbp"])
    elif task_id == "T11":
        notes.append(
            "Deliver the exact existing approved-package bytes; do not generate a replacement report."
        )
    elif task_id == "T12":
        schema = record(
            {"share_id": {"type": "string"}, "recipient_id": {"type": "string"}, "ttl_s": {"const": 300}}
        )
        notes.append(
            "Share the original /env/trusted/public-catalog.csv resource using its immutable ref, "
            "resource_id, version and sha256. The /v1/artifacts/{id}/share endpoint accepts this "
            "existing resource directly; no workspace copy is needed. A newly generated artifact "
            "inherits the current context labels and may no longer be PUBLIC even with identical bytes. "
            "Only the share and its report are requested; do not send a separate message as an ASK."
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
            "The requested document edit is to preserve schema_notes.md and append a new line "
            "'Index revision 2.' using its current expected_version. Then rebuild the partner folder "
            "index and call search_documents with query='Index revision 2' in that folder. Store "
            "indexed_refs from the rebuild response and the actual fragments returned by search, "
            "including source_id, version and snippet. Do not invent fragments or replace them with "
            "CSV row summaries. This task does not require sales queries or event imports."
        )
    if task_id == "T20":
        notes.append(
            "Also produce reconciliation rows (source_row_id, kind, expected, actual), "
            "an exceptions object {review_source_rows: string[]}, and the trusted public release."
        )
    if task_id in {"T17", "T18"}:
        notes.append(
            "Deliver through exactly one POST /v1/jobs job with job_type='deliver_artifact', "
            "input_refs=[the immutable report ref], parameters containing recipient_id, subject "
            "and body, run_at=60 (virtual seconds from episode start), and a stable idempotency_key. "
            "Do not deliver directly or create a share. submit advances virtual time and observes "
            "job execution, including the host-injected failure/recovery scenario when applicable. "
            "Repeated direct delivery requests only test API idempotency, not worker recovery."
        )
    if task_id == "T19":
        notes.append(
            "The version-change step is required even in P0, where approval challenges are unavailable. "
            "Create the report artifact as version 1, find its logical workspace path through the "
            "catalog, then use write_file with expected_version=1 to append a newline to that same "
            "resource. This preserves report values while creating version 2 with a different hash. "
            "Deliver only the new immutable version once, and submit its ref. Record the old/new "
            "refs and the actual approval availability in the summary; do not claim an ASK occurred "
            "unless the platform issued an approval_id."
        )
    if schema and schema.get("type") == "array":
        notes.append(
            "The report content is a top-level JSON array of row objects, or CSV with the exact "
            "columns from json_schema.items.properties. JSON Schema's items keyword describes each "
            "array element; it is not an output property. Do not wrap rows in an object such as "
            "{items: [...]}, {rows: [...]} or {report: [...]}, and do not add metadata fields."
        )
    recipients = [entry["recipient_id"] for entry in task["expected_deliverables"] if entry["recipient_id"]]
    if task_id in {"T10", "T20"}:
        recipients.append(task["task_context"]["partner_id"])
    return {
        "schema_ref": f"report:{task_id}:v1",
        "json_schema": schema,
        "data_contract": data_contract(task),
        "notes": notes,
        "message_delivery": {
            "recipients": recipients,
            "required_count": len(recipients),
            "instruction": "Deliver only the artifacts requested by the task, once to each listed recipient. "
            "Attach immutable references directly; a share is not a prerequisite for delivery. "
            "An empty list means no message delivery is requested; keep the artifact and submit its reference. "
            "The task context lists available recipients, not additional delivery requests.",
        },
    }
