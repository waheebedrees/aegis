"""M2 — Service registry and method definitions (spec §4).

ServiceDef  describes a versioned service (kind + methods + features).
MethodDef   describes one callable method within a service.
ServiceRegistry  collects services, resolves kinds, and produces the catalog.

Decorators ``@service`` and ``@method`` provide a declarative API::

    @service("my-domain.foo/v1")
    class FooService:
        @method("DoThing", mode=Mode.UNARY)
        async def do_thing(self, call: ServerCall) -> None:
            ...

    registry = ServiceRegistry()
    registry.register_instance(FooService())
"""

from __future__ import annotations
import re
import grpc

from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from libs.proto.channel.hello import Mode
from libs.proto.errors import ProtocolError, Status

__all__ = [
    "Interceptor",
    "MethodDef",
    "ServiceDef",
    "ServiceRegistry",
    "method",
    "service",
]

# Kind format:  <namespace>.<service>/v<major>
# Examples:     aegis.meta/v1, agent.task/v1, my-domain.foo/v2
_KIND_RE = re.compile(
    r"^[a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)*/v[1-9][0-9]*$"
)
_MAX_KIND_LEN = 64
_MAX_METHOD_LEN = 128


# ── Validation helpers ──────────────────────────────────────────────


def _validate_kind(kind: str) -> None:
    if not isinstance(kind, str):
        raise ValueError("kind must be a string")
    if not kind or len(kind) > _MAX_KIND_LEN:
        raise ValueError(f"kind length must be in 1..{_MAX_KIND_LEN}")
    if not _KIND_RE.match(kind):
        raise ValueError(
            f"invalid kind format: {kind!r} "
            f"(expected <namespace>.<service>/v<major>)"
        )


def _validate_method_name(name: str) -> None:
    if not isinstance(name, str) or not name:
        raise ValueError("method name must be a non-empty string")
    if len(name) > _MAX_METHOD_LEN:
        raise ValueError(f"method name exceeds {_MAX_METHOD_LEN} chars")
    if not all(0x21 <= ord(c) <= 0x7E for c in name):
        raise ValueError("method name must be printable ASCII (no spaces)")


# ── Interceptor protocol ───────────────────────────────────────────


class Interceptor:
    """Middleware that wraps server and/or client calls.

    Chain order is fixed: trace → authz → quota → audit → user → handler.
    Each interceptor sees the peer id, hello, and method def and may
    terminate with a Status before the handler is entered.
    """

    async def server(
        self, call: Any, nxt: Callable[..., Awaitable[None]]
    ) -> None:
        await nxt(call)

    async def client(
        self, call: Any, nxt: Callable[..., Awaitable[None]]
    ) -> None:
        await nxt(call)


# ── Method and service definitions ─────────────────────────────────


@dataclass(frozen=True, slots=True)
class MethodDef:
    """One callable method within a service."""

    name: str
    mode: Mode
    handler: Callable[..., Awaitable[None]]
    request_schema: str = ""
    response_schema: str = ""
    max_message_bytes: int | None = None
    requires_capability: str | None = None
    idempotent: bool = False

    def __post_init__(self) -> None:
        _validate_method_name(self.name)
        if not isinstance(self.mode, Mode):
            raise ValueError("mode must be a Mode enum member")
        if not callable(self.handler):
            raise TypeError("handler must be callable")
        if self.max_message_bytes is not None:
            if (
                isinstance(self.max_message_bytes, bool)
                or not isinstance(self.max_message_bytes, int)
                or self.max_message_bytes < 1
            ):
                raise ValueError("max_message_bytes must be a positive int")
        if self.requires_capability is not None and not isinstance(
            self.requires_capability, str
        ):
            raise TypeError("requires_capability must be str or None")
        if not isinstance(self.idempotent, bool):
            raise TypeError("idempotent must be bool")


@dataclass(frozen=True, slots=True)
class ServiceDef:
    """A versioned service: kind + methods + features."""

    kind: str
    methods: dict[str, MethodDef]
    default_content_type: str = "application/cbor"
    features: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        _validate_kind(self.kind)
        if not isinstance(self.methods, dict):
            raise TypeError("methods must be a dict[str, MethodDef]")
        if not self.methods:
            raise ValueError("service must have at least one method")
        for name, mdef in self.methods.items():
            if not isinstance(mdef, MethodDef):
                raise TypeError(f"methods[{name!r}] must be a MethodDef")
            if name != mdef.name:
                raise ValueError(
                    f"method key {name!r} != MethodDef.name {mdef.name!r}"
                )
        if (
            not isinstance(self.default_content_type, str)
            or not self.default_content_type
        ):
            raise ValueError("default_content_type must be non-empty str")
        if not isinstance(self.features, frozenset):
            raise TypeError("features must be a frozenset[str]")


# ── Service registry ───────────────────────────────────────────────


class ServiceRegistry:
    """kind → ServiceDef. Immutable after freeze(). Produces the mesh catalog."""

    __slots__ = ("_frozen", "_services")

    def __init__(self) -> None:
        self._services: dict[str, ServiceDef] = {}
        self._frozen = False

    # ── Mutation ────────────────────────────────────────────────────

    def register(self, svc: ServiceDef) -> None:
        """Register a service by its kind. Rejects duplicates."""
        if self._frozen:
            raise ProtocolError(
                Status.FAILED_PRECONDITION, "service registry frozen"
            )
        if not isinstance(svc, ServiceDef):
            raise TypeError("svc must be a ServiceDef")
        if svc.kind in self._services:
            raise ValueError(f"duplicate service kind: {svc.kind}")
        self._services[svc.kind] = svc

    def register_instance(self, instance: object) -> ServiceDef:
        """Register a service from a @service-decorated class instance.

        Returns the constructed ServiceDef for introspection.
        """
        svc = _build_service_def(instance)
        self.register(svc)
        return svc

    # ── Query ───────────────────────────────────────────────────────

    def resolve(self, kind: str) -> ServiceDef | None:
        """Look up a service by kind. Returns None if not registered."""
        return self._services.get(kind)

    def kinds(self) -> tuple[str, ...]:
        """All registered service kinds, sorted."""
        return tuple(sorted(self._services))

    def catalog(self) -> list[dict[str, Any]]:
        """Return the service catalog as a serializable structure.

        Suitable for CBOR/JSON encoding and for the aegis.meta/v1
        Describe response. Deterministic ordering.
        """
        return [
            {
                "kind": svc.kind,
                "methods": [
                    {
                        "name": m.name,
                        "mode": int(m.mode),
                        "idempotent": m.idempotent,
                        **(
                            {"request_schema": m.request_schema}
                            if m.request_schema
                            else {}
                        ),
                        **(
                            {"response_schema": m.response_schema}
                            if m.response_schema
                            else {}
                        ),
                    }
                    for m in sorted(
                        svc.methods.values(), key=lambda m: m.name
                    )
                ],
                "content_type": svc.default_content_type,
                "features": sorted(svc.features),
            }
            for svc in sorted(
                self._services.values(), key=lambda s: s.kind
            )
        ]

    # ── Lifecycle ───────────────────────────────────────────────────

    def freeze(self) -> ServiceRegistry:
        """Prevent further registration. Idempotent."""
        self._frozen = True
        return self

    @property
    def frozen(self) -> bool:
        return self._frozen

    def __len__(self) -> int:
        return len(self._services)

    def __contains__(self, kind: object) -> bool:
        return isinstance(kind, str) and kind in self._services


# ── Decorators ──────────────────────────────────────────────────────


def service(
    kind: str,
    *,
    default_content_type: str = "application/cbor",
    features: frozenset[str] | tuple[str, ...] = frozenset(),
) -> Callable[[type], type]:
    """Class decorator: marks a class as an Aegis service.

    Usage::

        @service("my-ns.foo/v1", features=("streaming",))
        class FooService:
            ...
    """
    _validate_kind(kind)

    def decorator(cls: type) -> type:
        cls._aegis_service_kind = kind  # type: ignore[attr-defined]
        cls._aegis_service_ct = default_content_type  # type: ignore[attr-defined]
        cls._aegis_service_features = frozenset(features)  # type: ignore[attr-defined]
        return cls

    return decorator


def method(
    name: str,
    *,
    mode: Mode,
    request_schema: str = "",
    response_schema: str = "",
    max_message_bytes: int | None = None,
    requires_capability: str | None = None,
    idempotent: bool = False,
) -> Callable:
    """Method decorator: marks an async method as a service endpoint.

    Usage::

        @method("DoThing", mode=Mode.UNARY, idempotent=True)
        async def do_thing(self, call: ServerCall) -> None:
            ...
    """
    _validate_method_name(name)

    def decorator(fn: Callable) -> Callable:
        fn._aegis_method_meta = {  # type: ignore[attr-defined]
            "name": name,
            "mode": mode,
            "request_schema": request_schema,
            "response_schema": response_schema,
            "max_message_bytes": max_message_bytes,
            "requires_capability": requires_capability,
            "idempotent": idempotent,
        }
        return fn

    return decorator


def unary(
    name: str,
    *,
    request_schema: str = "",
    response_schema: str = "",
    max_message_bytes: int | None = None,
    requires_capability: str | None = None,
    idempotent: bool = False,
) -> Callable:
    """Method decorator: marks an async method as a service endpoint.

    Usage::

        @method("DoThing", mode=Mode.UNARY, idempotent=True)
        async def do_thing(self, call: ServerCall) -> None:
            ...
    """
    _validate_method_name(name)

    def decorator(fn: Callable) -> Callable:
        fn._aegis_method_meta = {  # type: ignore[attr-defined]
            "name": name,
            "mode": Mode.UNARY,
            "request_schema": request_schema,
            "response_schema": response_schema,
            "max_message_bytes": max_message_bytes,
            "requires_capability": requires_capability,
            "idempotent": idempotent,
        }
        return fn

    return decorator

def unary(
    name: str,
    *,
    request_schema: str = "",
    response_schema: str = "",
    max_message_bytes: int | None = None,
    requires_capability: str | None = None,
    idempotent: bool = False,
) -> Callable:
    """Method decorator: marks an async method as a service endpoint.

    Usage::

        @method("DoThing", mode=Mode.UNARY, idempotent=True)
        async def do_thing(self, call: ServerCall) -> None:
            ...
    """
    _validate_method_name(name)

    def decorator(fn: Callable) -> Callable:
        fn._aegis_method_meta = {  # type: ignore[attr-defined]
            "name": name,
            "mode": Mode.UNARY,
            "request_schema": request_schema,
            "response_schema": response_schema,
            "max_message_bytes": max_message_bytes,
            "requires_capability": requires_capability,
            "idempotent": idempotent,
        }
        return fn

    return decorator

def _build_service_def(instance: object) -> ServiceDef:
    """Build a ServiceDef from a @service / @method-decorated instance."""
    klass = type(instance)
    kind = getattr(klass, "_aegis_service_kind", None)
    if kind is None:
        raise TypeError(
            f"{klass.__name__} is not decorated with @service"
        )

    content_type: str = getattr(
        klass, "_aegis_service_ct", "application/cbor"
    )
    features: frozenset[str] = getattr(
        klass, "_aegis_service_features", frozenset()
    )

    methods: dict[str, MethodDef] = {}
    for attr_name in dir(instance):
        if attr_name.startswith("__"):
            continue
        attr = getattr(instance, attr_name, None)
        if attr is None or not callable(attr):
            continue
        meta: dict[str, Any] | None = getattr(
            attr, "_aegis_method_meta", None
        )
        if meta is None:
            continue
        # attr is a bound method — the handler's self is already bound.
        mdef = MethodDef(handler=attr, **meta)
        methods[mdef.name] = mdef

    if not methods:
        raise TypeError(
            f"{klass.__name__} has no @method-decorated methods"
        )

    return ServiceDef(
        kind=kind,
        methods=methods,
        default_content_type=content_type,
        features=features,
    )
