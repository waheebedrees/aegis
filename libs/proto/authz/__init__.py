from __future__ import annotations

import re
import enum

from dataclasses import dataclass
from typing import Any


_CAP_RE = re.compile(r"^[a-z][a-z0-9_]*(:[a-z0-9_*]+){1,3}$")

class ContractError(ValueError):
    """Boot-time contract declaration or registration failure (§16.2)."""



@enum.unique
class AuthKind(enum.IntEnum):
    """Cross-layer authentication & authorization contract for a method."""

    MTLS_ONLY = 1  # Authenticated SPIFFE peer + node policy
    CAPABILITY = 2  # mTLS + static peer capability check
    CAPCHAIN =  3  # mTLS + capchain Token in OPEN + channel-bound PoP


@dataclass(frozen=True, slots=True)
class AuthSpec:
    kind: AuthKind
    capability: str | None = None  # Used when kind == CAPABILITY or CAPCHAIN ("res:act")
    require_pop: bool = True  # Used when kind == CAPCHAIN
    forbid_root_issuers: bool = True  # Prevents root issuer keys from invoking tools directly

    def __post_init__(self) -> None:
        if self.kind in (AuthKind.CAPABILITY, AuthKind.CAPCHAIN):
            if not self.capability or not _CAP_RE.match(self.capability):
                raise ContractError(
                    f"AuthKind.{self.kind.name} requires valid capability 'res:act', "
                    f"got {self.capability!r}"
                )
        elif self.capability is not None:
            raise ContractError(f"capability must be None for AuthKind.{self.kind.name}")

    @classmethod
    def mtls(cls) -> AuthSpec:
        return cls(kind=AuthKind.MTLS_ONLY, require_pop=False)

    @classmethod
    def StaticCapability(cls, capability: str) -> AuthSpec:
        return cls(kind=AuthKind.CAPABILITY, capability=capability, require_pop=False)

    @classmethod
    def Capchain(cls, resource: str, action: str, *, require_pop: bool = True) -> AuthSpec:
        return cls(
            kind=AuthKind.CAPCHAIN,
            capability=f"{resource}:{action}",
            require_pop=require_pop,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind.name,
            "capability": self.capability,
            "require_pop": self.require_pop,
            "forbid_root_issuers": self.forbid_root_issuers,
        }
