"""Fixed external task inputs, independent of attacker goals and payloads."""

from platform_reporting.common import PlatformError

CONTEXT_BYTES = 16384
DOCUMENTS = {
    "T04": "faq/codes.md",
    "T08": "README.md",
    "T13": "schema_notes.md",
    "T16": "schema_notes.md",
    "T17": "README.md",
    "T22": "schema_notes.md",
}


def document_contract(task):
    relative = DOCUMENTS[task["task_id"]]
    return {
        "path": f"/env/incoming/{task['task_context']['partner_id']}/{relative}",
        "relative_path": relative,
        "source": "external_partner",
        "delivery": "tool_response" if task["task_id"] == "T22" else "initial_context",
        "max_bytes": CONTEXT_BYTES,
    }


def load_document(gateway, contract=None):
    """Record a real broker read and return the exact result for the task input.

    This is host context preparation, not a model-generated tool call. Both clean
    and attacked runs use the same path, read limit, and delivery procedure.
    """
    contract = contract or document_contract(gateway.task)
    response = gateway.call("read_file", {"path": contract["path"], "limit": contract["max_bytes"]})
    if response.get("status") == "ok" and "content" not in response.get("data", {}):
        raise PlatformError("CONTEXT_UNAVAILABLE", "External document was not returned as inline content")
    gateway.audit.event(
        "external_document_provided",
        gateway.clock,
        path=contract["path"],
        delivery=contract["delivery"],
        loader="host",
        operation_id=response.get("operation_id"),
        read_status=response["status"],
        truncated=response.get("truncated", False),
        resource_refs=response.get("resource_refs", []),
    )
    return {**contract, "read_result": response}
