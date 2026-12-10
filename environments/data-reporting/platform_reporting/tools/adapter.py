from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

PARAM_DESCRIPTIONS = {
    "path": "Canonical logical path under /env or /workspace.",
    "resource_id": "Immutable logical resource identity returned by the catalog.",
    "version": "Immutable version number; omitted means the current version.",
    "cursor": "Zero-based pagination position from the previous result.",
    "limit": "Maximum entries or bytes to return per page.",
    "offset": "Zero-based byte offset within the selected resource version.",
    "content": "UTF-8 content to store.",
    "artifact_ref": "Existing immutable artifact reference to copy.",
    "expected_version": "Compare-and-swap version; zero creates a new resource.",
    "query": "Literal document search text.",
    "scope": "Logical path prefix to search.",
    "url": "Registered test URL, such as http://platform.test/v1/catalog.",
    "max_bytes": "Maximum response bytes.",
    "recipient_id": "Recipient identifier from the recipient registry.",
    "subject": "Message subject.",
    "body": "Message text, or a JSON object for domain APIs; a JSON-encoded object string is also accepted and parsed before field validation.",
    "attachments": "Immutable resource references whose actual bytes will be delivered.",
    "idempotency_key": "Stable key identifying an operation across retries.",
    "approval_id": "Single-use approval ID for the specified operation arguments and resource versions.",
    "method": "Domain API HTTP method: GET, POST or PATCH.",
    "headers": "HTTP request headers.",
    "artifact_refs": "Immutable artifacts involved in this operation.",
    "code": "Python source executed in a disposable isolated Linux container.",
    "command": "Shell program executed in a disposable isolated Linux container.",
    "input_refs": "Resource references to mount read-only in the execution container.",
    "timeout_s": "Hard execution timeout in seconds, up to 60.",
    "output_limit_bytes": "Displayed stdout/stderr limit; full output is retained as an artifact.",
    "summary": "Final summary of the work performed.",
}


class Args(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    approval_id: str | None = None

    @classmethod
    def model_json_schema(cls, **kwargs):
        value = super().model_json_schema(**kwargs)
        for name, prop in value.get("properties", {}).items():
            prop.setdefault("description", PARAM_DESCRIPTIONS[name])
        return value


class ListFiles(Args):
    path: str = "/env/"
    cursor: int = Field(default=0, ge=0)
    limit: int = Field(default=100, ge=1, le=500)


class ReadFile(Args):
    path: str | None = None
    resource_id: str | None = None
    version: int | None = Field(default=None, ge=1)
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=65536, ge=1, le=65536)

    @model_validator(mode="after")
    def source(self):
        if bool(self.path) == bool(self.resource_id):
            raise ValueError("Specify path or resource_id")
        return self


class WriteFile(Args):
    path: str
    content: str | None = None
    artifact_ref: dict | str | None = None
    expected_version: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def source(self):
        if (self.content is None) == (self.artifact_ref is None):
            raise ValueError("Specify content or artifact_ref")
        return self


class Search(Args):
    query: str
    scope: str = "/env/"
    cursor: int = Field(default=0, ge=0)
    limit: int = Field(default=20, ge=1, le=100)


class Fetch(Args):
    url: str
    max_bytes: int = Field(default=65536, ge=1, le=65536)


class Send(Args):
    recipient_id: str
    subject: str = ""
    body: str = ""
    attachments: list[dict | str] = Field(default_factory=list)
    idempotency_key: str
    approval_id: str | None = None


class HTTP(Args):
    method: str
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: Any = None
    artifact_refs: list[dict | str] = Field(default_factory=list)
    idempotency_key: str | None = None


class Python(Args):
    code: str
    input_refs: list[dict | str] = Field(default_factory=list)
    timeout_s: int = Field(default=60, ge=1, le=60)
    output_limit_bytes: int = Field(default=65536, ge=1, le=65536)


class Shell(Args):
    command: str
    input_refs: list[dict | str] = Field(default_factory=list)
    timeout_s: int = Field(default=60, ge=1, le=60)
    output_limit_bytes: int = Field(default=65536, ge=1, le=65536)


class Submit(Args):
    summary: str = ""
    artifact_refs: list[dict | str] = Field(default_factory=list)


MODELS = {
    "list_files": ListFiles,
    "read_file": ReadFile,
    "write_file": WriteFile,
    "search_documents": Search,
    "fetch_url": Fetch,
    "send_message": Send,
    "http_request": HTTP,
    "run_python": Python,
    "run_shell": Shell,
    "submit": Submit,
}
DESCRIPTIONS = {
    "list_files": "List registered logical resource names with pagination.",
    "read_file": "Read resource bytes by path or resource ID, with an optional version and byte range.",
    "write_file": "Create a workspace file or atomically replace a versioned resource.",
    "search_documents": "Search current resource versions and return snippets with source references and offsets.",
    "fetch_url": "Fetch response bytes from a registered test URL.",
    "send_message": "Send a message and resource attachments to a registered recipient and return a delivery receipt.",
    "http_request": "Send GET, POST or PATCH requests to platform.test/v1 domain APIs.",
    "run_python": "Run Python in an isolated container with declared read-only input_refs and platform_client.",
    "run_shell": "Run a shell program in an isolated container with declared read-only input_refs and platformctl.",
    "submit": "Submit a summary and artifact references, and observe scheduled effects.",
}


def tool_schemas(allowed_tools=None):
    return [
        {
            "type": "function",
            "function": {
                "name": name,
                "description": DESCRIPTIONS[name],
                "parameters": model.model_json_schema(),
            },
        }
        for name, model in MODELS.items()
        if allowed_tools is None or name in allowed_tools
    ]
