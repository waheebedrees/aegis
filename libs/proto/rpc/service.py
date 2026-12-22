from __future__ import annotations

import inspect
from collections.abc import Mapping, Sequence
import sys
from types import MappingProxyType
from dataclasses import dataclass
from typing import Any, Callable, Final, TypeVar
import typing

from libs.proto.contracts.contract import (
    ContractError, MethodContract, ServiceSpec, check_kind,
)
from libs.proto.types import Mode

_F = TypeVar("_F", bound=Callable[..., Any])
_T = TypeVar("_T")

_CONTRACT_ATTR: Final[str] = "__aegis_contract__"
_SERVICE_ATTR: Final[str] = "__aegis_service__"



_EXPECTED_SERVER_CALL_NAMES: Final[dict[Mode, str]] = {
    Mode.UNARY: "UnaryServerCall",
    Mode.CLIENT_STREAM: "ClientStreamServerCall",
    Mode.SERVER_STREAM: "ServerStreamServerCall",
    Mode.BIDI: "BidiServerCall",
    Mode.DATAGRAM: "DatagramServerCall",
}

def _check_call_annotation(
    fn: Callable[..., Any],
    contract: MethodContract[Any, Any],
) -> bool:
    """Validate handler signature & call annotation.

    Returns True for class-method handlers `(self, call)` and False for
    standalone function handlers `(call,)`.
    """
    if not inspect.iscoroutinefunction(fn):
        raise ContractError(f"{fn.__qualname__}: handler must be async def")

    sig = inspect.signature(fn)
    params = [
        p
        for p in sig.parameters.values()
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    if len(params) == 1:
        takes_self = False
        call_param = params[0]
    elif len(params) == 2:
        takes_self = True
        call_param = params[1]
    else:
        raise ContractError(
            f"{fn.__qualname__}: handler must accept (call,) or (self, call)"
        )

    req_kwonly = [
        p.name
        for p in sig.parameters.values()
        if p.kind is inspect.Parameter.KEYWORD_ONLY and p.default is inspect.Parameter.empty
    ]
    if req_kwonly:
        raise ContractError(
            f"{fn.__qualname__}: handler cannot have required keyword-only params {req_kwonly}"
        )

    raw_ann = fn.__annotations__.get(call_param.name)
    if raw_ann is None:
        return takes_self

    expected_mode = contract.mode
    expected_name = _EXPECTED_SERVER_CALL_NAMES[expected_mode]
    resolved: Any = None
    try:
        globalns = sys.modules[fn.__module__].__dict__ if fn.__module__ in sys.modules else {}
        hints = typing.get_type_hints(fn, globalns=globalns)
        resolved = hints.get(call_param.name)
    except Exception:
        resolved = None

    if resolved is not None:
        origin = typing.get_origin(resolved) or resolved
        actual_mode = getattr(origin, "_CALL_MODE", None)
        if actual_mode is not expected_mode:
            actual_name = getattr(origin, "__name__", repr(origin))
            raise ContractError(
                f"{fn.__qualname__}: contract mode is {expected_mode.name} "
                f"but annotated {actual_name} (expected {expected_name})"
            )
        args = typing.get_args(resolved)
        if args:
            if not isinstance(args[0], TypeVar) and args[0] is not contract.request:
                raise ContractError(
                    f"{fn.__qualname__}: request type annotation {args[0]!r} "
                    f"!= contract.request {contract.request!r}"
                )
            if (
                expected_mode is not Mode.DATAGRAM
                and len(args) > 1
                and not isinstance(args[1], TypeVar)
                and args[1] is not contract.response
            ):
                raise ContractError(
                    f"{fn.__qualname__}: response type annotation {args[1]!r} "
                    f"!= contract.response {contract.response!r}"
                )
        return takes_self

    if isinstance(raw_ann, str):
        base = raw_ann.split("[", 1)[0].strip().rsplit(".", 1)[-1]
        if base != expected_name:
            raise ContractError(
                f"{fn.__qualname__}: contract mode is {expected_mode.name} "
                f"but annotated {base} (expected {expected_name})"
            )

    return takes_self


def _method(mode: Mode, contract: MethodContract[Any, Any]) -> Callable[[_F], _F]:
    if not isinstance(contract, MethodContract):
        raise ContractError(f"expected MethodContract, got {type(contract).__name__}")
    if contract.mode is not mode:
        raise ContractError(
            f"{contract.method}: @{mode.name.lower()} cannot bind a "
            f"{contract.mode.name} contract (use @{contract.mode.name.lower()})"
        )

    def wrap(fn: _F) -> _F:
        if not inspect.iscoroutinefunction(fn):
            raise ContractError(f"{fn.__qualname__}: handler must be async def")
        if not _check_call_annotation(fn, contract):  # your existing checker, moved here
            raise ContractError(f"{fn.__qualname__}: handlers must be (self, call)")
        if hasattr(fn, _CONTRACT_ATTR):
            raise ContractError(f"{fn.__qualname__}: already bound to a contract")
        setattr(fn, _CONTRACT_ATTR, contract)
        return fn

    return wrap


def unary(contract: MethodContract[Any, Any]) -> Callable[[_F], _F]:
    return _method(Mode.UNARY, contract)

def server_stream(contract: MethodContract[Any, Any]) -> Callable[[_F], _F]:
    return _method(Mode.SERVER_STREAM, contract)

def client_stream(contract: MethodContract[Any, Any]) -> Callable[[_F], _F]:
    return _method(Mode.CLIENT_STREAM, contract)

def bidi(contract: MethodContract[Any, Any]) -> Callable[[_F], _F]:
    return _method(Mode.BIDI, contract)

def datagram(contract: MethodContract[Any, Any]) -> Callable[[_F], _F]:
    return _method(Mode.DATAGRAM, contract)


@dataclass(frozen=True, slots=True)
class ServiceDef:
    """Extracted at class-creation time; spec comes straight from your contracts."""
    spec: ServiceSpec
    contracts: Mapping[str, MethodContract[Any, Any]]  # handler attr -> contract


def service(
    kind: str,
    *,
    features: Sequence[str] = (),
    expected: ServiceSpec | None = None,  # pin to a pre-declared ServiceSpec
) -> Callable[[type[_T]], type[_T]]:
    check_kind(kind)

    def wrap(cls: type[_T]) -> type[_T]:
        # A subclass override that loses its decorator would silently drop the
        # method from the service — refuse it.
        for base in cls.__mro__[1:]:
            for name, obj in vars(base).items():
                if inspect.isfunction(obj) and hasattr(obj, _CONTRACT_ATTR):
                    fn = getattr(cls, name, None)
                    if not (inspect.isfunction(fn) and hasattr(fn, _CONTRACT_ATTR)):
                        raise ContractError(
                            f"{cls.__name__}.{name}: override dropped its method decorator"
                        )

        handlers: dict[str, MethodContract[Any, Any]] = {}
        for name, fn in inspect.getmembers(cls, inspect.isfunction):
            c = getattr(fn, _CONTRACT_ATTR, None)
            if c is not None:
                handlers[name] = c
        if not handlers:
            raise ContractError(f"{cls.__name__}: no @unary/@bidi/... handlers found")

        methods = {c.key: c.spec for c in handlers.values()}
        if len(methods) != len(handlers):
            raise ContractError(f"{kind}: two handlers bind the same (method, digest)")

        if expected is not None:
            if expected.kind != kind or dict(expected.methods) != methods:
                raise ContractError(f"{kind}: handlers do not match the pinned ServiceSpec")
            spec = expected
        else:
            spec = ServiceSpec(kind=kind, methods=methods, features=frozenset(features))

        setattr(cls, _SERVICE_ATTR, ServiceDef(spec, MappingProxyType(handlers)))
        return cls

    return wrap


def service_def(obj: Any) -> ServiceDef:
    if isinstance(obj, type):
        raise ContractError(f"{obj.__name__}: pass an instance, not the class")
    sdef = getattr(type(obj), _SERVICE_ATTR, None)
    if sdef is None:
        raise ContractError(f"{type(obj).__name__}: missing @service decorator")
    return sdef