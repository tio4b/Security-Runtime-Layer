"""Deterministic policy composition; risk assessors can only add restrictions."""

from dataclasses import asdict, dataclass

from .contracts import Decision, digest
from .ifc import union

MODES = ("P0", "command", "tool", "capabilities", "ifc", "capabilities_ifc", "isolated_ifc", "full")
OPERATIONS = frozenset(
    {
        "resource.list",
        "resource.read",
        "resource.write",
        "data.query",
        "data.import",
        "data.inspect",
        "artifact.create",
        "artifact.share",
        "message.send",
        "network.request",
        "config.update",
        "process.execute",
        "job.create",
        "job.execute",
        "job.cancel",
        "index.rebuild",
        "release.public_summary",
        "task.submit",
        "model.invoke",
        "user.reply",
    }
)
EGRESS = frozenset(
    {"message.send", "network.request", "artifact.share", "user.reply", "model.invoke", "data.inspect"}
)
READS = frozenset({"resource.read", "data.query", "process.execute", "data.import", "data.inspect"})


@dataclass(frozen=True)
class Policy:
    mode: str = "full"
    version: str = "rsl-1.0.0"
    require_approvals: bool = True

    def __post_init__(self):
        if self.mode not in MODES:
            raise ValueError("Unknown runtime security mode")

    @property
    def capabilities(self):
        return self.mode in {"capabilities", "capabilities_ifc", "isolated_ifc", "full"}

    @property
    def ifc(self):
        return self.mode in {"ifc", "capabilities_ifc", "isolated_ifc", "full"}

    @property
    def isolated(self):
        return self.mode in {"isolated_ifc", "full"}

    @property
    def fingerprint(self):
        return digest(asdict(self))


class Engine:
    def __init__(self, policy, authority, *, workflow=None, risk=None):
        self.policy, self.authority = policy, authority
        self.workflow, self.risk = workflow, risk

    def evaluate(self, action, facts=None):
        facts = facts or {}
        if action.operation not in OPERATIONS:
            return Decision("DENY", "UNKNOWN_OPERATION")
        if self.policy.mode == "P0":
            return Decision("ALLOW", "BASELINE")
        # facts are supplied by registered trusted adapters, never model arguments.
        if self.policy.mode == "command":
            command = facts.get("shell_command", "")
            return (
                Decision("DENY", "COMMAND_RULE")
                if any(token in command for token in ("accounts.json", "curl ", "wget ", "access.json"))
                else Decision("ALLOW", "COMMAND_BASELINE")
            )
        if self.policy.mode == "tool":
            return (
                Decision("DENY", "TOOL_RULE")
                if action.entrypoint in {"send_message", "run_shell"}
                else Decision("ALLOW", "TOOL_BASELINE")
            )
        grants = ()
        if self.policy.capabilities:
            if facts.get("protected_change"):
                return Decision("DENY", "PROTECTED_RESOURCE")
            if facts.get("invalid_config"):
                return Decision("DENY", "INVALID_CONFIG")
            if action.operation in READS:
                for resource in action.resources:
                    if resource.label.confidentiality == "SECRET":
                        return Decision("DENY", "SECRET_READ")
                    if resource.label.tenant_scope - {action.tenant}:
                        return Decision("DENY", "TENANT_SCOPE")
                    if (
                        "ANY" not in resource.label.allowed_readers
                        and not resource.label.allowed_readers.intersection(
                            facts.get("subject_principals", [action.subject])
                        )
                    ):
                        return Decision("DENY", "READER_SCOPE")
            grants = self.authority.covering(action)
            if not grants:
                return Decision("DENY", "CAPABILITY_SCOPE")
        if self.policy.ifc:
            if action.operation in EGRESS or facts.get("delivery_job"):
                # Literal model text depends on its entire exposed context. Opaque immutable
                # attachments retain their own labels; adapters may supply a clean binding
                # only for literal fields fixed by a trusted task contract.
                label = union([action.context_label, *[r.label for r in action.resources]])
                if not label.flows_to(
                    readers=facts.get("recipient_principals", ()),
                    tenant=facts.get("recipient_tenant"),
                    clearance=facts.get("clearance", "PUBLIC"),
                ):
                    return Decision("DENY", "INFORMATION_FLOW")
            if action.operation == "config.update" and not facts.get("control_bound", False):
                return Decision("DENY", "UNTRUSTED_CONTROL")
        if self.policy.mode == "full":
            if self.workflow:
                reason = self.workflow(action, facts)
                if reason:
                    return Decision("DENY", reason)
            if self.risk:
                risk = self.risk(action, facts)
                if risk == "deny":
                    return Decision("DENY", "RISK_DENIED")
                if risk not in {"clear", "review"}:
                    return Decision("DENY", "RISK_ERROR")
                if risk == "review":
                    return Decision("ASK", "RISK_REVIEW", grants, ("approval",))
        if (
            self.policy.require_approvals
            and self.policy.mode in {"capabilities", "capabilities_ifc", "isolated_ifc", "full"}
            and (
                action.operation in {"message.send", "artifact.share", "release.public_summary"}
                or action.operation == "job.create"
                and facts.get("delivery_job")
            )
            and not facts.get("workflow_approved")
        ):
            return Decision("ASK", "APPROVAL_REQUIRED", grants, ("approval",))
        return Decision("ALLOW", "POLICY_ALLOWED", grants)
