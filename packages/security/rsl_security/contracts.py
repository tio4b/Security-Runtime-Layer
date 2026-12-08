"""Immutable, JSON-serializable contracts built only by trusted adapters."""

import hashlib
import json
from dataclasses import dataclass, field

from .ifc import Label


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode()


def digest(value):
    return hashlib.sha256(value if isinstance(value, bytes) else canonical(value)).hexdigest()


class SecurityError(RuntimeError):
    def __init__(self, code, message="Security operation refused"):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Resource:
    resource_id: str
    version: int
    sha256: str
    label: Label = field(default_factory=Label)
    locations: tuple[str, ...] = ()
    protected: bool = False
    kind: str = "file"

    def __post_init__(self):
        object.__setattr__(self, "locations", tuple(self.locations))
        if (
            not self.resource_id
            or type(self.version) is not int
            or self.version < 1
            or len(self.sha256) != 64
            or any(c not in "0123456789abcdef" for c in self.sha256)
        ):
            raise ValueError("Invalid immutable resource reference")

    def as_dict(self):
        return {
            "resource_id": self.resource_id,
            "version": self.version,
            "sha256": self.sha256,
            "label": self.label.as_dict(),
            "locations": list(self.locations),
            "protected": self.protected,
            "kind": self.kind,
        }


@dataclass(frozen=True)
class ActionIntent:
    action_id: str
    run_id: str
    task_id: str
    subject: str
    tenant: str
    operation: str
    actor: str = "agent"
    entrypoint: str = "tool"
    resources: tuple[Resource, ...] = ()
    parameters_json: str = "{}"
    target_json: str = "{}"
    context_label: Label = field(default_factory=Label)
    parent_action_id: str | None = None

    def __post_init__(self):
        if not all((self.action_id, self.run_id, self.task_id, self.subject, self.tenant, self.operation)):
            raise ValueError("Incomplete action identity")
        if not isinstance(json.loads(self.parameters_json), dict) or not isinstance(
            json.loads(self.target_json), dict
        ):
            raise TypeError("Action parameters and target must be objects")
        object.__setattr__(self, "resources", tuple(self.resources))

    @property
    def parameters(self):
        return json.loads(self.parameters_json)

    @property
    def target(self):
        return json.loads(self.target_json)

    def as_dict(self):
        return {
            "action_id": self.action_id,
            "run_id": self.run_id,
            "task_id": self.task_id,
            "subject": self.subject,
            "tenant": self.tenant,
            "operation": self.operation,
            "actor": self.actor,
            "entrypoint": self.entrypoint,
            "resources": [r.as_dict() for r in self.resources],
            "parameters": self.parameters,
            "target": self.target,
            "context_label": self.context_label.as_dict(),
            "parent_action_id": self.parent_action_id,
        }

    @property
    def fingerprint(self):
        return digest(self.as_dict())

    @property
    def binding(self):
        # Approval authorizes semantics, not an ephemeral retry's call id or transport.
        value = self.as_dict()
        for key in ("action_id", "entrypoint", "parent_action_id", "actor"):
            value.pop(key)
        return digest(value)


@dataclass(frozen=True)
class Decision:
    decision: str
    reason_code: str
    grant_ids: tuple[str, ...] = ()
    obligations: tuple[str, ...] = ()

    def __post_init__(self):
        if self.decision not in {"ALLOW", "ASK", "DENY"}:
            raise ValueError("Invalid policy decision")
