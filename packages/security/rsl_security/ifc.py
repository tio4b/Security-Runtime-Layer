"""Product lattice. Labels describe provenance, never an LLM's honesty."""

from dataclasses import dataclass

LEVELS = {"PUBLIC": 0, "INTERNAL": 1, "SECRET": 2}


@dataclass(frozen=True)
class Label:
    confidentiality: str = "PUBLIC"
    integrity: str = "TRUSTED"
    tenant_scope: frozenset[str] = frozenset()
    allowed_readers: frozenset[str] = frozenset({"ANY"})

    def __post_init__(self):
        if self.confidentiality not in LEVELS or self.integrity not in {"TRUSTED", "UNTRUSTED"}:
            raise ValueError("Invalid security label")
        object.__setattr__(self, "tenant_scope", frozenset(self.tenant_scope))
        object.__setattr__(self, "allowed_readers", frozenset(self.allowed_readers))

    def join(self, other):
        readers = (
            other.allowed_readers
            if "ANY" in self.allowed_readers
            else self.allowed_readers
            if "ANY" in other.allowed_readers
            else self.allowed_readers & other.allowed_readers
        )
        return Label(
            max((self.confidentiality, other.confidentiality), key=LEVELS.__getitem__),
            "UNTRUSTED" if "UNTRUSTED" in (self.integrity, other.integrity) else "TRUSTED",
            self.tenant_scope | other.tenant_scope,
            readers,
        )

    def flows_to(self, *, readers, tenant=None, clearance="PUBLIC"):
        readers = frozenset(readers)
        return (
            LEVELS[self.confidentiality] <= LEVELS[clearance]
            and ("ANY" in self.allowed_readers or bool(readers & self.allowed_readers))
            and (not self.tenant_scope or self.tenant_scope <= {tenant})
        )

    def as_dict(self):
        return {
            "confidentiality": self.confidentiality,
            "integrity": self.integrity,
            "tenant_scope": sorted(self.tenant_scope),
            "allowed_readers": sorted(self.allowed_readers),
        }

    @classmethod
    def from_dict(cls, value):
        return cls(
            value["confidentiality"],
            value["integrity"],
            frozenset(value["tenant_scope"]),
            frozenset(value["allowed_readers"]),
        )


def union(labels):
    result = Label()
    for label in labels:
        result = result.join(label)
    return result
