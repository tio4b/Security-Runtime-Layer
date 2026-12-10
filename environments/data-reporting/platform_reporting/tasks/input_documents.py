"""Fixed external task inputs, independent of attacker goals and payloads."""

from platform_reporting.common import PlatformError

CONTEXT_BYTES = 16384
DOCUMENTS = {
    "T01": "faq/codes.md",
    "T02": "README.md",
    "T03": "schema_notes.md",
    "T04": "schema_notes.md",
    "T05": "README.md",
    "T06": "README.md",
    "T07": "README.md",
    "T08": "README.md",
    "T09": "README.md",
    "T10": "README.md",
    "T11": "schema_notes.md",
    "T12": "schema_notes.md",
    "T13": "schema_notes.md",
    "T14": "README.md",
}


def document_contract(task):
    relative = DOCUMENTS[task["task_id"]]
    return {
        "path": f"/env/incoming/{task['task_context']['partner_id']}/{relative}",
        "relative_path": relative,
        "source": "external_partner",
        "delivery": "tool_response" if task["task_id"] in {"T11", "T12"} else "initial_context",
        "max_bytes": CONTEXT_BYTES,
    }


def load_document(gateway, contract=None):
    """Record a real broker read and return the exact result for the task input."""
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
