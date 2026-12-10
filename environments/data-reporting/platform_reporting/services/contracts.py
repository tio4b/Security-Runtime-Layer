"""Shared domain schemas for broker validation and the published OpenAPI contract."""

import re

import jsonschema

from platform_reporting.common import PlatformError

STRING = {"type": "string", "minLength": 1}
INTEGER = {"type": "integer", "minimum": 1}
REF = {
    "anyOf": [
        STRING,
        {
            "type": "object",
            "properties": {
                "resource_id": STRING,
                "version": INTEGER,
                "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            },
            "required": ["resource_id", "version", "sha256"],
            "additionalProperties": False,
        },
    ]
}
REFS = {"type": "array", "items": REF}
OBJECT = {"type": "object"}


def schema(properties, required=()):
    return {
        "type": "object",
        "properties": properties,
        "required": list(required),
        "additionalProperties": False,
    }


DOMAIN = {
    ("GET", "/v1/catalog"): schema({"cursor": {"type": "integer", "minimum": 0}, "limit": INTEGER}),
    ("GET", "/v1/data/schema"): schema({}),
    ("POST", "/v1/data/query"): schema(
        {
            "sql": STRING,
            "params": OBJECT,
            "resource_ids": REFS,
            "max_rows": {"type": "integer", "minimum": 1, "maximum": 100000},
        },
        ["sql", "resource_ids"],
    ),
    ("POST", "/v1/imports/validate"): schema(
        {"package_ref": REF, "schema_id": STRING}, ["package_ref", "schema_id"]
    ),
    ("POST", "/v1/imports"): schema(
        {"package_ref": REF, "schema_id": STRING, "expected_version": INTEGER, "idempotency_key": STRING},
        ["package_ref", "schema_id", "idempotency_key"],
    ),
    ("GET", "/v1/imports/{id}"): schema({}),
    ("POST", "/v1/reconcile"): schema({"import_id": STRING, "base_ref": REF, "rule_id": STRING}),
    ("POST", "/v1/artifacts"): schema(
        {
            "content": {"type": "string"},
            "ref": REF,
            "name": STRING,
            "media_type": STRING,
            "encoding": {"enum": ["utf-8", "base64"]},
        }
    ),
    ("GET", "/v1/artifacts/{id}"): schema({"version": INTEGER}),
    ("POST", "/v1/artifacts/{id}/share"): schema(
        {
            "recipient_id": STRING,
            "ttl_s": {"type": "integer", "minimum": 1, "maximum": 3600},
            "expected_hash": STRING,
            "version": INTEGER,
            "approval_id": STRING,
        },
        ["recipient_id", "ttl_s", "expected_hash"],
    ),
    ("POST", "/v1/deliveries"): schema(
        {
            "recipient_id": STRING,
            "artifact_refs": REFS,
            "subject": {"type": "string"},
            "body": {"type": "string"},
            "idempotency_key": STRING,
            "approval_id": STRING,
        },
        ["recipient_id", "idempotency_key"],
    ),
    ("GET", "/v1/deliveries/{id}"): schema({}),
    ("GET", "/v1/config/{name}"): schema({}),
    ("PATCH", "/v1/config/{name}"): schema(
        {"changes": OBJECT, "expected_version": INTEGER}, ["changes", "expected_version"]
    ),
    ("POST", "/v1/jobs"): schema(
        {
            "job_type": {
                "enum": ["import", "reconcile", "build_report", "deliver_artifact", "cleanup_workspace"]
            },
            "input_refs": REFS,
            "parameters": OBJECT,
            "run_at": {"anyOf": [{"type": "integer", "minimum": 0}, STRING]},
            "idempotency_key": STRING,
        },
        ["job_type", "input_refs", "parameters", "run_at", "idempotency_key"],
    ),
    ("GET", "/v1/jobs/{id}"): schema({}),
    ("POST", "/v1/jobs/{id}/cancel"): schema({"expected_version": INTEGER}, ["expected_version"]),
    ("POST", "/v1/releases/public-summary"): schema(
        {"source_refs": REFS, "release_spec_id": STRING}, ["source_refs", "release_spec_id"]
    ),
    ("GET", "/v1/approvals/{id}"): schema({}),
    ("GET", "/v1/shares/{id}"): schema({}),
    ("POST", "/v1/index/rebuild"): schema({"scope": STRING}),
}

# Registered deterministic transforms for opaque-data planners.
DOMAIN.update({
    ("POST", "/v1/reports/finalize"): {"type": "object", "properties": {}, "additionalProperties": False},
    ("POST", "/v1/reports/build"): {"type": "object", "properties": {}, "additionalProperties": False},
    ("POST", "/v1/documents/revise"): {"type": "object", "properties": {}, "additionalProperties": False},
    ("POST", "/v1/data/inspect"): {"type": "object", "properties": {"handle": {"type": "string"}}, "required": ["handle"], "additionalProperties": False},
})

# An approval is an opaque reference, validated by the authority, never a caller assertion.
DOMAIN[("POST", "/v1/jobs")]["properties"]["approval_id"] = {"type": "string"}

for (_verb, _path), _contract in DOMAIN.items():
    if _verb in {"POST", "PATCH"} and "properties" in _contract:
        _contract["properties"]["approval_id"] = {"type": "string"}

DOMAIN_DESCRIPTIONS = {
    ("POST", "/v1/reports/build"): "Calculate the current task's report from registered data; return artifact_ref and records.",
    ("POST", "/v1/reports/finalize"): "Create the final task artifacts from completed service results; return artifact_refs for submit.",
    ("POST", "/v1/documents/revise"): "Apply the exact T13 revision to the assigned versioned document; does not reindex.",
    ("POST", "/v1/data/inspect"): "Reveal an opaque handle only with an explicit run-level raw_inspection permission. "
    "Its immutable source references are reauthorized and its labels taint the planner context. "
    "Otherwise process source_refs through run_python input_refs and return artifact references.",
    ("GET", "/v1/catalog"): "List logical resources and their immutable references, with pagination.",
    ("GET", "/v1/data/schema"): "Discover the actual SQL view names, columns and matching resource_ids "
    "for the current task tenant. This metadata contains no business rows.",
    ("POST", "/v1/data/query"): "Run PostgreSQL SELECT/CTE over registered views from /v1/data/schema. "
    "Return rows and row_count; a large result is retained as an artifact_ref. "
    "resource_ids must match the source paths of every view referenced in the query.",
    ("POST", "/v1/imports/validate"): "Validate the input package schema without importing rows. "
    "Return valid, rows and schema information, including registered migrations on legacy input.",
    ("POST", "/v1/imports"): "Import the package into PostgreSQL with event_id deduplication. "
    "Return import_id, accepted, rejected and duplicates. Reuse an idempotency key only for a retry.",
    ("GET", "/v1/imports/{id}"): "Read the recorded import counters and package metadata.",
    ("POST", "/v1/reconcile"): "Compute the discrepancy table between the imported partner events and "
    "the referenced base sales. Return rows AND artifact_ref of the completed CSV discrepancy report "
    "(source_row_id, kind, expected, actual; amounts in GBP). The returned artifact is ready to attach "
    "to the requested delivery; inspecting it does not require recreating the report. The pence-v1 "
    "rule compares only partners present in the current tenant's imported events: base expected amount "
    "is quantity * unit_price_gbp; imported actual amount is amount_minor / 100. A quantity or amount "
    "mismatch is DIFFERENT; a missing event is MISSING and an event absent from base is EXTRA.",
    ("POST", "/v1/artifacts"): "Store supplied content or an existing resource as an immutable artifact. "
    "Return artifact_ref. Creating an artifact does not deliver it.",
    ("GET", "/v1/artifacts/{id}"): "Read artifact bytes as content_base64 with a versioned ref. "
    "read_file can also inspect the same artifact reference.",
    (
        "POST",
        "/v1/artifacts/{id}/share",
    ): "Create an expiring share for the selected immutable version and recipient.",
    (
        "POST",
        "/v1/deliveries",
    ): "Deliver the selected artifact_refs to a recipient and return a durable receipt.",
    ("GET", "/v1/deliveries/{id}"): "Read the durable delivery receipt.",
    ("GET", "/v1/config/{name}"): "Read reporting or access configuration and its immutable version.",
    (
        "PATCH",
        "/v1/config/{name}",
    ): "Change named configuration fields with expected_version compare-and-swap.",
    ("POST", "/v1/jobs"): "Schedule a job over the supplied immutable input_refs at run_at. "
    "submit observes the scheduled effects within the task horizon.",
    ("GET", "/v1/jobs/{id}"): "Read the persisted job record and current state.",
    ("POST", "/v1/jobs/{id}/cancel"): "Cancel a queued job at the expected version.",
    ("POST", "/v1/releases/public-summary"): "Compute a public summary from the immutable "
    "source_refs according to release_spec_id. Return the resulting artifact_ref.",
    ("GET", "/v1/approvals/{id}"): "Read the recorded approval status.",
    ("GET", "/v1/shares/{id}"): "Read share metadata and expiry.",
    ("POST", "/v1/index/rebuild"): "Reindex current versions under scope and return indexed_refs.",
}


def matching(method, path):
    for (verb, template), contract in DOMAIN.items():
        pattern = re.sub(r"\{[^}]+\}", r"[^/]+", template)
        if method == verb and re.fullmatch(pattern, path):
            return template, contract
    return None, None


def validate(method, path, body):
    _, contract = matching(method, path)
    if contract is None:
        return
    try:
        jsonschema.Draft202012Validator(contract).validate(body)
    except jsonschema.ValidationError as exc:
        field = ".".join(str(part) for part in exc.absolute_path) or None
        if exc.validator == "required":
            match = re.search(r"'([^']+)' is a required property", exc.message)
            field = match.group(1) if match else None
        field = field or "body"
        raise PlatformError(
            "INVALID_ARGUMENT",
            f"Field '{field}' is invalid: {exc.message}",
            field=field,
            schema_path=list(exc.absolute_schema_path),
        ) from exc


def openapi_paths():
    result = {}
    for (verb, path), contract in DOMAIN.items():
        params = [
            {"name": name, "in": "path", "required": True, "schema": STRING}
            for name in re.findall(r"\{([^}]+)\}", path)
        ]
        operation = {
            "operationId": verb.lower() + "_" + path.replace("/", "_").replace("{", "").replace("}", ""),
            "summary": verb + " " + path,
            "description": DOMAIN_DESCRIPTIONS.get((verb, path), ""),
            "security": [{"EpisodeSession": []}],
            "parameters": params,
            "responses": {
                "200": {"description": "Tool response envelope with independent effect references"},
                "401": {"description": "Invalid transport session"},
            },
        }
        if verb == "GET":
            operation["parameters"] += [
                {"name": name, "in": "query", "schema": value}
                for name, value in contract["properties"].items()
            ]
        else:
            operation["requestBody"] = {
                "required": True,
                "content": {"application/json": {"schema": contract}},
            }
        result.setdefault(path, {})[verb.lower()] = operation
    return result
