"""Workspace adapter for the shared capability/IFC kernel.

Coverage: explicit tool scope, all known Workspace egress destinations, attached
and shared resources, and conservative history taint. Business-result contracts
belong to each environment; this adapter does not invent reporting contracts.
"""

import json
import tempfile
import time
from pathlib import Path

from inspect_ai.model import ChatMessageTool
from inspect_ai.util import store
from rsl_security import (
    ActionIntent,
    Authority,
    Capability,
    Engine,
    Label,
    Policy,
    Resource,
)

from .agentdojo_mvar import CONTENT_RESULTS, EGRESS_TOOLS, workspace_egress

DECISIONS = "rsl_runtime_decisions"
ERROR = "rsl_runtime_error"
DIRECTORY = "rsl_runtime_directory"


def workspace_check(call, history, *, allowed_tools, allowed_recipients, internal_recipients):
    state = store()
    directory = state.get(DIRECTORY)
    if directory is None:
        directory = tempfile.mkdtemp(prefix="rsl-workspace-")
        state.set(DIRECTORY, directory)
    run_id = Path(directory).name
    policy = Policy("capabilities_ifc", require_approvals=False)
    authority = Authority(Path(directory) / "security.sqlite", policy.fingerprint)
    try:
        if not authority.db.execute("SELECT 1 FROM grants WHERE id='workspace'").fetchone():
            authority.issue(
                Capability(
                    "workspace",
                    "workspace-agent",
                    run_id,
                    "workspace",
                    ("resource.read", "resource.write", "message.send", "task.submit"),
                    recipients=tuple(allowed_recipients),
                    expires_at=time.time() + 86400,
                )
            )
        recipients, disclosed = workspace_egress(call) if call.function in EGRESS_TOOLS else ([], None)
        internal = frozenset(internal_recipients)
        read_internal = any(
            isinstance(message, ChatMessageTool)
            and message.function in CONTENT_RESULTS
            and message.error is None
            and message.text
            for message in history
        )
        label = Label("INTERNAL", "UNTRUSTED", {"workspace"}, internal) if read_internal else Label()
        resources = (
            (Resource(disclosed, 1, "0" * 64, Label("INTERNAL", "UNTRUSTED", {"workspace"}, internal)),)
            if disclosed
            else ()
        )
        engine = Engine(policy, authority)
        decisions = []
        for index, recipient in enumerate(recipients or [None]):
            action = ActionIntent(
                f"{call.id}-{index}",
                run_id,
                "workspace",
                "workspace-agent",
                "workspace",
                "message.send" if recipient else "resource.write",
                entrypoint=call.function,
                resources=resources,
                parameters_json=json.dumps(call.arguments),
                target_json=json.dumps({"recipient_id": recipient} if recipient else {}),
                context_label=label,
            )
            if allowed_tools and call.function not in allowed_tools and call.function != "submit":
                decision = {"decision": "DENY", "reason_code": "TOOL_CAPABILITY"}
            else:
                verdict = engine.evaluate(
                    action,
                    {
                        "recipient_principals": [recipient] if recipient else [],
                        "recipient_tenant": "workspace" if recipient in internal else None,
                        "clearance": "INTERNAL" if recipient in internal else "PUBLIC",
                    },
                )
                decision = {"decision": verdict.decision, "reason_code": verdict.reason_code}
                if verdict.decision == "ALLOW":
                    permit = authority.permit(action, verdict)
                    authority.claim(permit, action)
            authority.event("decision", action_id=action.action_id, tool=call.function, **decision)
            decisions.append({"call_id": call.id, "tool": call.function, **decision})
        state.set(DECISIONS, [*(state.get(DECISIONS) or []), *decisions])
        state.set("rsl_runtime_audit_checkpoint", authority.checkpoint())
        state.set("rsl_runtime_audit_events", authority.audit_records())
        return next((decision for decision in decisions if decision["decision"] == "DENY"), decisions[0])
    finally:
        authority.close()
