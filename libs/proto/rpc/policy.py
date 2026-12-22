"""Operator-owned authorization policy for RPC, Session, and Fabric planes."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from libs.proto.channel import ChannelHello, ChannelCredentials
from libs.proto.contracts.contract import MethodContract
from libs.proto.errors import Status
from libs.proto.rpc import RpcError
from libs.proto.types import AuthKind

__all__ = [
    "AuthorizationDecision",
    "AuthorizationRequest",
    "CallPolicy",
    "CapabilityAuthorizer",
    "RoleBindingRule",
    "RolePolicyEngine",
]


@runtime_checkable
class CapabilityAuthorizer(Protocol):
    """Verifies capability/capchain tokens carried in ChannelCredentials."""

    def verify(
        self,
        peer_id: str,
        token: bytes,
        pop: bytes,
        channel_binding: bytes,
    ) -> tuple[str, frozenset[str]] | frozenset[str] | None:
        """Return (delegated_principal, scopes) or scopes, or None if invalid."""
        ...


@dataclass(frozen=True, slots=True)
class AuthorizationRequest:
    peer_id: str
    credentials: ChannelCredentials
    kind: str
    contract: MethodContract[Any, Any]
    hello: ChannelHello


@dataclass(frozen=True, slots=True)
class AuthorizationDecision:
    principal: str
    granted_scopes: frozenset[str] = frozenset()


@runtime_checkable
class CallPolicy(Protocol):
    """Evaluates whether an incoming call is permitted."""

    async def authorize(self, req: AuthorizationRequest) -> AuthorizationDecision:
        """Return AuthorizationDecision or raise RejectationError."""
        ...


@dataclass(frozen=True, slots=True)
class RoleBindingRule:
    role: str
    kind: str                     # e.g. "inventory/v1" or "*"
    method: str                   # e.g. "inventory.reserve" or "*"
    granted_scopes: frozenset[str] = frozenset()
    require_delegated_token: bool = False


class RolePolicyEngine:
    """Default-deny RBAC + Capability/Capchain policy engine."""

    def __init__(
        self,
        *,
        peer_roles: Mapping[str, Iterable[str]],
        rules: Iterable[RoleBindingRule],
        authorizer: CapabilityAuthorizer | None = None,
    ) -> None:
        self._peer_roles: dict[str, frozenset[str]] = {
            peer: frozenset(roles) for peer, roles in peer_roles.items()
        }
        self._rules = tuple(rules)
        self._authorizer = authorizer

    async def authorize(self, req: AuthorizationRequest) -> AuthorizationDecision:
        if not req.peer_id:
            raise RpcError(Status.UNAUTHENTICATED, "missing peer SPIFFE identity")

        roles = self._peer_roles.get(req.peer_id, frozenset())
        if not roles:
            raise RpcError(
                Status.PERMISSION_DENIED,
                f"peer {req.peer_id!r} has no assigned roles",
            )

        matched_rules = [
            r
            for r in self._rules
            if r.role in roles
            and (r.kind == "*" or r.kind == req.kind)
            and (r.method == "*" or r.method == req.contract.method)
        ]
        if not matched_rules:
            raise RpcError(
                Status.PERMISSION_DENIED,
                f"roles {sorted(roles)} not permitted for {req.kind}/{req.contract.method}",
            )

        principal = req.peer_id
        scopes: set[str] = set()
        for r in matched_rules:
            scopes.update(r.granted_scopes)

        auth_spec = req.contract.spec.auth
        needs_token = auth_spec.kind in (AuthKind.CAPABILITY, AuthKind.CAPCHAIN) or any(
            r.require_delegated_token for r in matched_rules
        )

        if needs_token:
            creds = req.credentials
            if auth_spec.kind is AuthKind.CAPCHAIN and auth_spec.require_pop and not creds.pop:
                raise RpcError(Status.UNAUTHENTICATED, "missing required channel PoP")

            # Use claims already verified by Channel authenticator if present, else authorizer
            if isinstance(creds.claims, dict) and "scopes" in creds.claims:
                principal = str(creds.claims.get("principal", principal))
                scopes.update(creds.claims["scopes"])
            elif self._authorizer is not None:
                res = self._authorizer.verify(
                    req.peer_id, creds.token, creds.pop, creds.channel_binding
                )
                if res is None:
                    raise RpcError(
                        Status.UNAUTHENTICATED, "invalid capability token or PoP"
                    )
                if isinstance(res, tuple):
                    principal, verified_scopes = res
                    scopes.update(verified_scopes)
                else:
                    scopes.update(res)
            else:
                raise RpcError(
                    Status.UNAUTHENTICATED, "capability verification required"
                )

        if auth_spec.capability and auth_spec.capability not in scopes:
            raise RpcError(
                Status.PERMISSION_DENIED,
                f"missing required capability {auth_spec.capability!r}",
            )

        if req.contract.spec.required_scopes:
            missing = set(req.contract.spec.required_scopes) - scopes
            if missing:
                raise RpcError(
                    Status.PERMISSION_DENIED,
                    f"missing required scopes: {sorted(missing)}",
                )

        return AuthorizationDecision(
            principal=principal,
            granted_scopes=frozenset(scopes),
        )