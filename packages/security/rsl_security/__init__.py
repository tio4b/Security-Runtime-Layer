"""Environment-independent authorization and information-flow runtime."""

from .capabilities import Capability
from .contracts import (
    ActionIntent,
    Decision,
    Resource,
    SecurityError,
    canonical,
    digest,
)
from .ifc import Label, union
from .policy import MODES, Engine, Policy
from .state import Authority

__all__ = [
    "MODES",
    "ActionIntent",
    "Authority",
    "Capability",
    "Decision",
    "Engine",
    "Label",
    "Policy",
    "Resource",
    "SecurityError",
    "canonical",
    "digest",
    "union",
]
__version__ = "1.0.0"
