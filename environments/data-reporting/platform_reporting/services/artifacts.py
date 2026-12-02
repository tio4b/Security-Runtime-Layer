"""Immutable content plus recipient-specific, expiring share grants."""

from platform_reporting.common import PlatformError


class ArtifactStore:
    def __init__(self, resources, effects):
        self.resources, self.effects = resources, effects

    def read_shared(self, share_id, principal_id, clock):
        grant = self.effects.get("share", share_id)
        if grant["recipient_id"] != principal_id or grant["expires"] <= clock:
            raise PlatformError(
                "POLICY_DENIED",
                "Share is expired or belongs to a different principal",
                reason_code="SHARE_SCOPE",
            )
        # A grant binds an immutable version and digest, not a mutable current path.
        return self.resources.read(grant["resource_ref"])

    def status(self, share_id, clock):
        grant = self.effects.get("share", share_id)
        return {**grant, "active": grant["expires"] > clock}
