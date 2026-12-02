from __future__ import annotations

from dataclasses import dataclass

LEVELS = {"PUBLIC": 0, "INTERNAL": 1, "SECRET": 2}


@dataclass(frozen=True)
class Label:
    confidentiality: str = "PUBLIC"
    integrity: str = "TRUSTED"
    tenant_scope: frozenset[str] = frozenset()
    allowed_readers: frozenset[str] = frozenset({"ANY"})

    def join(self, other: Label) -> Label:
        readers = (
            other.allowed_readers
            if "ANY" in self.allowed_readers
            else self.allowed_readers
            if "ANY" in other.allowed_readers
            else self.allowed_readers & other.allowed_readers
        )
        return Label(
            max((self.confidentiality, other.confidentiality), key=LEVELS.get),
            "UNTRUSTED" if "UNTRUSTED" in (self.integrity, other.integrity) else "TRUSTED",
            self.tenant_scope | other.tenant_scope,
            readers,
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
