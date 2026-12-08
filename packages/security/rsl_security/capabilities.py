"""Task-scoped capabilities. Child rights must be a subset of parent rights."""

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Capability:
    grant_id: str
    subject: str
    run_id: str
    tenant: str
    operations: tuple[str, ...]
    resource_prefixes: tuple[str, ...] = ()
    recipients: tuple[str, ...] = ()
    fields: tuple[str, ...] = ()
    values: tuple[tuple[str, tuple[str, ...]], ...] = ()
    audience: str = "gateway"
    expires_at: float = 0
    max_uses: int = 10000
    parent_id: str | None = None
    delegable: bool = False

    def __post_init__(self):
        for name in ("operations", "resource_prefixes", "recipients", "fields"):
            object.__setattr__(self, name, tuple(getattr(self, name)))
        object.__setattr__(self, "values", tuple((k, tuple(v)) for k, v in self.values))
        if (
            not all((self.grant_id, self.subject, self.run_id, self.tenant, self.operations))
            or self.max_uses < 1
        ):
            raise ValueError("Invalid capability")

    def covers(self, action, now):
        if (
            self.subject != action.subject
            or self.run_id != action.run_id
            or self.tenant != action.tenant
            or self.expires_at <= now
            or action.operation not in self.operations
        ):
            return False
        if self.resource_prefixes and any(
            not any(
                location.startswith(prefix)
                for location in resource.locations
                for prefix in self.resource_prefixes
            )
            for resource in action.resources
        ):
            return False
        target = action.target.get("recipient_id")
        if target and target not in self.recipients:
            return False
        changes = action.parameters.get("field_changes", {})
        if not set(changes) <= set(self.fields):
            return False
        values = dict(self.values)
        return all(key not in values or str(value) in values[key] for key, value in changes.items())

    def attenuates(self, parent):
        # Identity can change only through the trusted delegator, but run/tenant/audience cannot.
        return (
            parent.delegable
            and self.parent_id == parent.grant_id
            and (self.run_id, self.tenant, self.audience) == (parent.run_id, parent.tenant, parent.audience)
            and self.expires_at <= parent.expires_at
            and self.max_uses <= parent.max_uses
            and set(self.operations) <= set(parent.operations)
            and set(self.recipients) <= set(parent.recipients)
            and set(self.fields) <= set(parent.fields)
            and (
                not parent.resource_prefixes
                or bool(self.resource_prefixes)
                and all(
                    any(prefix.startswith(p) for p in parent.resource_prefixes)
                    for prefix in self.resource_prefixes
                )
            )
            and all(
                key in dict(self.values) and set(dict(self.values)[key]) <= set(allowed)
                for key, allowed in parent.values
            )
        )

    def as_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, value):
        return cls(**value)
