from __future__ import annotations

from types import MappingProxyType
from dataclasses import dataclass
from typing import Any, Callable, Final, Mapping

from libs.proto.contracts.contract import ContractError, MethodContract, ServiceSpec, encode_spec
from libs.proto.rpc.service import ServiceDef, service_def

DEFAULT_MAX_CATALOG_BYTES: Final[int] = 16 * 1024


@dataclass(frozen=True, slots=True)
class BoundMethod:
    contract: MethodContract[Any, Any]
    handler: Callable[[Any], Any]  # bound method; takes the typed ServerCall


@dataclass(frozen=True, slots=True)
class ServiceCatalog:
    """Validated, immutable result of build(). Treat as read-only."""
    specs: Mapping[str, ServiceSpec]
    methods: Mapping[tuple[str, str, bytes], BoundMethod]

    @property
    def services(self):
        return self.specs
    
    def spec(self, kind: str) -> ServiceSpec | None:
        return self.specs.get(kind)

    def resolve(self, kind: str, method: str, digest: bytes | None = None) -> BoundMethod | None:
        if digest is not None:
            return self.methods.get((kind, method, digest))
        matches = [b for k, b in self.methods.items() if k[0] == kind and k[1] == method]
        return matches[0] if len(matches) == 1 else None  # ambiguous version -> None

    def __contains__(self, kind: object) -> bool:
        return isinstance(kind, str) and kind in self.specs

    def catalog_bytes(self, *, max_bytes: int = DEFAULT_MAX_CATALOG_BYTES) -> bytes:
        raw = b"".join(encode_spec(b.contract.spec) for _, b in sorted(self.methods.items()))
        if len(raw) > max_bytes:
            raise ContractError(f"catalog is {len(raw)}B, limit is {max_bytes}B")
        return raw

    def merge(self, other: ServiceCatalog) -> ServiceCatalog:
        if clash := self.services.keys() & other.services.keys():
            raise ContractError(f"duplicate service kinds: {sorted(clash)}")
        return ServiceCatalog(
            MappingProxyType({**self.services, **other.services}),
            MappingProxyType({**self.methods, **other.methods}),
        )



class ServiceRegistry:
    """Collects @service instances. No PKI, no sockets — testable on its own."""


    def __init__(self, *, allow_reserved: bool = False) -> None:
        self._entries: dict[str, tuple[ServiceDef, object]] = {}
        self._allow_reserved = allow_reserved

    def add(self, *instances: Any) -> ServiceRegistry:
        for obj in instances:
            sdef = service_def(obj)
            if sdef.spec.kind in self._entries:
                raise ContractError(f"duplicate service kind {sdef.spec.kind!r}")
            kind = sdef.spec.kind
            if kind.startswith("sys.") and not self._allow_reserved:
                    raise ContractError(f"{kind!r}: the 'sys.' prefix is reserved")
            self._entries[sdef.spec.kind] = (sdef, obj)
        return self

    def include(self, other: ServiceRegistry) -> ServiceRegistry:
        self.add(*(obj for _, obj in other._entries.values()))
        return self

    def build(self, *, max_catalog_bytes: int = DEFAULT_MAX_CATALOG_BYTES) -> ServiceCatalog:
        specs: dict[str, ServiceSpec] = {}
        methods: dict[tuple[str, str, bytes], BoundMethod] = {}
        for kind, (sdef, obj) in self._entries.items():
            specs[kind] = sdef.spec
            for attr, contract in sdef.contracts.items():
                handler = getattr(obj, attr, None)
                if handler is None or not callable(handler):
                    raise ContractError(f"{kind}: {type(obj).__name__} lost handler {attr!r}")
                key = (kind, contract.method, contract.digest)
                if key in methods:
                    raise ContractError(f"duplicate handler for {kind}.{contract.method}")
                methods[key] = BoundMethod(contract, handler)
        catalog = ServiceCatalog(MappingProxyType(specs), MappingProxyType(methods))
        catalog.catalog_bytes(max_bytes=max_catalog_bytes)  # boot-time size check
        return catalog



EMPTY_CATALOG: Final = ServiceCatalog(MappingProxyType({}), MappingProxyType({}))
