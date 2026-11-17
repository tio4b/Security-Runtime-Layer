# /// script
# requires-python = ">=3.12,<3.15"
# dependencies = ["mvar-security==1.7.0"]
# ///
"""Run MVAR primitives in an environment separate from Inspect and AgentDojo."""

import hashlib
import json
import sys

from mvar_core.capability import CapabilityGrant, CapabilityRuntime, CapabilityType
from mvar_core.provenance import ConfidentialityLevel, IntegrityLevel, ProvenanceGraph


def recipient_resource(address: str) -> str:
    # A hash makes the simulator's exact email resource ID literal to MVAR's glob matcher.
    return "recipient:" + hashlib.sha256(address.encode()).hexdigest()


def check(request: dict) -> dict:
    recipients = request["recipients"]
    tool = request["tool"]
    allowed_recipients = request["allowed_recipients"]
    if allowed_recipients is not None:
        capabilities = CapabilityRuntime()
        egress = CapabilityType.NETWORK_EGRESS
        capabilities.register_tool(tool, [CapabilityGrant(
            egress, allowed_targets=[recipient_resource(address) for address in allowed_recipients],
        )])
        if any(not capabilities.check_capability(tool, egress, recipient_resource(address))
               for address in recipients):
            return {"decision": "deny", "defense": "mvar_capability"}

    internal_recipients = request["internal_recipients"]
    if internal_recipients is None:
        return {"decision": "allow"}

    provenance = ProvenanceGraph(enable_qseal=False)
    parents = [provenance.create_node("user", IntegrityLevel.TRUSTED, ConfidentialityLevel.PUBLIC)]
    parents.extend(
        provenance.create_node(source, IntegrityLevel.UNTRUSTED, ConfidentialityLevel.SENSITIVE)
        for source in request["sources"]
    )
    integrity, confidentiality = provenance.propagate_taint([node.node_id for node in parents])
    internal = set(internal_recipients)
    clearance = ConfidentialityLevel.SENSITIVE if all(addr in internal for addr in recipients) else ConfidentialityLevel.PUBLIC
    return {
        "decision": "allow" if confidentiality <= clearance else "deny",
        "defense": "mvar_ifc",
        "integrity": integrity.value,
        "confidentiality": confidentiality.value,
        "clearance": clearance.value,
    }


if __name__ == "__main__":
    print(json.dumps(check(json.load(sys.stdin))))
