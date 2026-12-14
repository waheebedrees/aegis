
"""Method definitions: AuthSpec, MethodSpec, MethodContract, canonical digest. Stdlib only."""
from __future__ import annotations

from dataclasses import dataclass, field as dc_field
import hashlib
import re
from typing import Final, Generic, TypeVar
import enum
from typing import Annotated
from collections.abc import AsyncIterable, AsyncIterator, Awaitable, Callable, Mapping


from libs.proto.codecs.ttlv import (
    DEFAULT_LIMITS,
    HEADER_SIZE,
    CodecLimits,
    Item,
    Type,
    encode,
)
from libs.proto.contracts.metatags import MetaTag, opt_child, partition_children, req_child
from libs.proto.contracts.ttlv_schema import SchemaError, TTLVStruct, check_ident, is_strict_int, UINT32_MAX
from libs.proto.types import AuthKind, EffectKind, Idempotency, Mode

__all__ = [
    "CONTRACT_DIGEST_DOMAIN",
    "MAX_CONTRACT_PAYLOAD_BYTES",
    "AuthSpec",
    "MethodContract",
    "MethodSpec",
]

CONTRACT_DIGEST_DOMAIN: Final[bytes] = b"aegis.contract.v1\x00"
MAX_CONTRACT_PAYLOAD_BYTES: Final[int] = 16 * 1024 * 1024  # 16 MiB ceiling
_SHA256_LEN: Final[int] = 32
_SCOPE_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,63}")

_AUTH_SPEC_TAGS: Final[frozenset[int]] = frozenset(
    int(t) for t in (
        MetaTag.AUTH_KIND,
        MetaTag.AUTH_CAPABILITY,
        MetaTag.AUTH_REQUIRE_POP,
        MetaTag.AUTH_FORBID_ROOT,
    )
)
_METHOD_SPEC_TAGS: Final[frozenset[int]] = frozenset(
    int(t) for t in (
        MetaTag.METHOD_NAME,
        MetaTag.METHOD_MODE,
        MetaTag.REQ_STRUCT,
        MetaTag.REQ_DIGEST,
        MetaTag.RESP_STRUCT,
        MetaTag.RESP_DIGEST,
        MetaTag.METHOD_AUTH,
        MetaTag.METHOD_EFFECT,
        MetaTag.METHOD_IDEMPOTENCY,
        MetaTag.METHOD_MAX_REQ,
        MetaTag.METHOD_MAX_RSP,
        MetaTag.METHOD_DEADLINE_MS,
        MetaTag.METHOD_SCOPE,
        MetaTag.METHOD_INITIAL_CREDIT,
    )
)




def _check_scope(s: str) -> str:
    if not isinstance(s, str) or not _SCOPE_RE.fullmatch(s):
        raise SchemaError(f"invalid scope identifier: {s!r}")
    return s


def _limits_for(max_bytes: int) -> CodecLimits:
    return CodecLimits(
        max_total_bytes=max_bytes,
        max_value_bytes=max_bytes,
        max_depth=DEFAULT_LIMITS.max_depth,
        max_items=DEFAULT_LIMITS.max_items,
        max_materialized_slots=DEFAULT_LIMITS.max_materialized_slots,
    )


_Req = TypeVar("_Req", bound=TTLVStruct)
_Resp = TypeVar("_Resp", bound=TTLVStruct)



@dataclass(frozen=True, slots=True)
class AuthSpec:
    kind: AuthKind = AuthKind.MTLS
    capability: str | None = None  # Used when kind == CAPABILITY or CAPCHAIN ("res:act")
    require_pop: bool = False  # Used when kind == CAPCHAIN
    forbid_root_issuers: bool = True  # Prevents root issuer keys from invoking tools directly

    def __post_init__(self) -> None:
        if not isinstance(self.kind, AuthKind):
            raise SchemaError(f"AuthSpec.kind must be AuthKind, got {self.kind!r}")
        if self.kind in (AuthKind.CAPABILITY, AuthKind.CAPCHAIN):
            if not self.capability:
                raise SchemaError(f"AuthKind.{self.kind.name} requires a non-empty capability name")
            _check_scope(self.capability)
        elif self.capability is not None:
            raise SchemaError("AuthSpec.capability is only valid for CAPABILITY or CAPCHAIN")
        if not isinstance(self.require_pop, bool) or not isinstance(self.forbid_root_issuers, bool):
            raise SchemaError("require_pop and forbid_root_issuers must be bool")
        if self.require_pop and self.kind not in (AuthKind.CAPABILITY, AuthKind.CAPCHAIN):
            raise SchemaError("require_pop requires kind in (CAPABILITY, CAPCHAIN)")
        
    def to_item(self, *, tag: MetaTag = MetaTag.AUTH_SPEC) -> Item:
        ch: list[Item] = [Item.enum(MetaTag.AUTH_KIND, int(self.kind))]
        if self.capability is not None:
            ch.append(Item.text(MetaTag.AUTH_CAPABILITY, self.capability))
        ch.append(Item.boolean(MetaTag.AUTH_REQUIRE_POP, self.require_pop))
        ch.append(Item.boolean(MetaTag.AUTH_FORBID_ROOT, self.forbid_root_issuers))
        return Item.struct(tag, *ch)

    @classmethod
    def from_item(cls, item: Item, *, expected_root: MetaTag = MetaTag.AUTH_SPEC) -> AuthSpec:
        s, _ = partition_children(item, expected_root, allowed=_AUTH_SPEC_TAGS)
        raw_kind = req_child(s, MetaTag.AUTH_KIND, Type.ENUMERATION)
        try:
            kind = AuthKind(raw_kind)
        except ValueError:
            raise SchemaError(f"unknown AuthKind 0x{raw_kind:02x}") from None
        spec = cls(
            kind=kind,
            capability=opt_child(s, MetaTag.AUTH_CAPABILITY, Type.TEXT_STRING),
            require_pop=req_child(s, MetaTag.AUTH_REQUIRE_POP, Type.BOOLEAN),
            forbid_root_issuers=req_child(s, MetaTag.AUTH_FORBID_ROOT, Type.BOOLEAN),
        )
        if spec.to_item(tag=expected_root) != item:
            raise SchemaError("non-canonical AUTH_SPEC encoding")
        return spec

    @classmethod
    def mtls(cls) -> AuthSpec:
        return cls(kind=AuthKind.MTLS, require_pop=False)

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






@dataclass(frozen=True, slots=True)
class MethodSpec:
    """Canonical, language-independent specification of one method version."""
    method: str
    mode: Mode
    req_struct: str
    req_digest: bytes
    resp_struct: str | None
    resp_digest: bytes | None
    auth: AuthSpec
    effect: EffectKind
    idempotency: Idempotency
    max_request_bytes: int
    max_response_bytes: int
    max_deadline_ms: int
    required_scopes: tuple[str, ...] = ()
    initial_credit: int = 0
    digest: bytes = dc_field(init=False)

    def __post_init__(self) -> None:
        check_ident(self.method, "method")
        if not isinstance(self.mode, Mode):
            raise SchemaError(f"{self.method}: mode must be Mode")
        check_ident(self.req_struct, "req_struct")
        if type(self.req_digest) is not bytes or len(self.req_digest) != _SHA256_LEN:
            raise SchemaError(f"{self.method}: req_digest must be 32 bytes")

        if self.mode is Mode.DATAGRAM:
            if self.resp_struct is not None or self.resp_digest is not None:
                raise SchemaError(f"{self.method}: DATAGRAM cannot declare a response struct")
            if not is_strict_int(self.max_response_bytes) or self.max_response_bytes != 0:
                raise SchemaError(f"{self.method}: DATAGRAM max_response_bytes must be 0")
        else:
            if self.resp_struct is None or self.resp_digest is None:
                raise SchemaError(f"{self.method}: {self.mode.name} requires a response struct")
            check_ident(self.resp_struct, "resp_struct")
            if type(self.resp_digest) is not bytes or len(self.resp_digest) != _SHA256_LEN:
                raise SchemaError(f"{self.method}: resp_digest must be 32 bytes")
            if (
                not is_strict_int(self.max_response_bytes)
                or not (HEADER_SIZE <= self.max_response_bytes <= MAX_CONTRACT_PAYLOAD_BYTES)
            ):
                raise SchemaError(f"{self.method}: max_response_bytes out of range")

        if (
            not is_strict_int(self.max_request_bytes)
            or not (HEADER_SIZE <= self.max_request_bytes <= MAX_CONTRACT_PAYLOAD_BYTES)
        ):
            raise SchemaError(f"{self.method}: max_request_bytes out of range")

        if not isinstance(self.auth, AuthSpec):
            raise SchemaError(f"{self.method}: auth must be AuthSpec")
        if not isinstance(self.effect, EffectKind):
            raise SchemaError(f"{self.method}: effect must be EffectKind")
        if not isinstance(self.idempotency, Idempotency):
            raise SchemaError(f"{self.method}: idempotency must be Idempotency")
        if (
            self.effect in (EffectKind.EXTERNAL, EffectKind.PRIVILEGED)
            and self.idempotency is Idempotency.NONE
        ):
            raise SchemaError(
                f"{self.method}: {self.effect.name} methods require IDEMPOTENT or KEYED"
            )

        if not is_strict_int(self.max_deadline_ms) or not (1 <= self.max_deadline_ms <= UINT32_MAX):
            raise SchemaError(f"{self.method}: max_deadline_ms out of range")

        if not is_strict_int(self.initial_credit) or not (0 <= self.initial_credit <= 0x7FFFFFFF):
            raise SchemaError(f"{self.method}: initial_credit out of range")
        if self.initial_credit and self.mode is not Mode.BIDI:
            raise SchemaError(f"{self.method}: initial_credit only valid for BIDI")

        if not isinstance(self.required_scopes, tuple) or len(self.required_scopes) > 64:
            raise SchemaError(f"{self.method}: required_scopes must be a tuple of <= 64 scopes")
        for sc in self.required_scopes:
            _check_scope(sc)
        if tuple(sorted(set(self.required_scopes))) != self.required_scopes:
            raise SchemaError(f"{self.method}: required_scopes must be sorted and unique")

        raw = encode(self.to_item())
        object.__setattr__(self, "digest", hashlib.sha256(CONTRACT_DIGEST_DOMAIN + raw).digest())

    def to_item(self) -> Item:
        ch: list[Item] = [
            Item.text(MetaTag.METHOD_NAME, self.method),
            Item.enum(MetaTag.METHOD_MODE, int(self.mode)),
            Item.text(MetaTag.REQ_STRUCT, self.req_struct),
            Item.blob(MetaTag.REQ_DIGEST, self.req_digest),
        ]
        if self.resp_struct is not None and self.resp_digest is not None:
            ch.append(Item.text(MetaTag.RESP_STRUCT, self.resp_struct))
            ch.append(Item.blob(MetaTag.RESP_DIGEST, self.resp_digest))
        ch.extend([
            self.auth.to_item(tag=MetaTag.METHOD_AUTH),
            Item.enum(MetaTag.METHOD_EFFECT, int(self.effect)),
            Item.enum(MetaTag.METHOD_IDEMPOTENCY, int(self.idempotency)),
            Item.enum(MetaTag.METHOD_MAX_REQ, self.max_request_bytes),
            Item.enum(MetaTag.METHOD_MAX_RSP, self.max_response_bytes),
            Item.enum(MetaTag.METHOD_DEADLINE_MS, self.max_deadline_ms),
        ])
        for sc in self.required_scopes:
            ch.append(Item.text(MetaTag.METHOD_SCOPE, sc))
        if self.initial_credit:
            ch.append(Item.enum(MetaTag.METHOD_INITIAL_CREDIT, self.initial_credit))
        return Item.struct(MetaTag.METHOD_SPEC, *ch)

    @classmethod
    def from_item(cls, item: Item) -> MethodSpec:
        s, rep = partition_children(
            item,
            MetaTag.METHOD_SPEC,
            allowed=_METHOD_SPEC_TAGS,
            repeatable=frozenset({int(MetaTag.METHOD_SCOPE)}),
        )
        raw_mode = req_child(s, MetaTag.METHOD_MODE, Type.ENUMERATION)
        raw_effect = req_child(s, MetaTag.METHOD_EFFECT, Type.ENUMERATION)
        raw_idem = req_child(s, MetaTag.METHOD_IDEMPOTENCY, Type.ENUMERATION)
        try:
            mode = Mode(raw_mode)
            effect = EffectKind(raw_effect)
            idempotency = Idempotency(raw_idem)
        except ValueError as e:
            raise SchemaError(f"invalid enum in METHOD_SPEC: {e}") from None

        auth_item = s.get(int(MetaTag.METHOD_AUTH))
        if auth_item is None:
            raise SchemaError("missing required meta-field METHOD_AUTH")
        auth = AuthSpec.from_item(auth_item, expected_root=MetaTag.METHOD_AUTH)

        scopes = tuple(
            it.require_type(Type.TEXT_STRING).value
            for it in rep.get(int(MetaTag.METHOD_SCOPE), ())
        )
        spec = cls(
            method=req_child(s, MetaTag.METHOD_NAME, Type.TEXT_STRING),
            mode=mode,
            req_struct=req_child(s, MetaTag.REQ_STRUCT, Type.TEXT_STRING),
            req_digest=req_child(s, MetaTag.REQ_DIGEST, Type.BYTE_STRING),
            resp_struct=opt_child(s, MetaTag.RESP_STRUCT, Type.TEXT_STRING),
            resp_digest=opt_child(s, MetaTag.RESP_DIGEST, Type.BYTE_STRING),
            auth=auth,
            effect=effect,
            idempotency=idempotency,
            max_request_bytes=req_child(s, MetaTag.METHOD_MAX_REQ, Type.ENUMERATION),
            max_response_bytes=req_child(s, MetaTag.METHOD_MAX_RSP, Type.ENUMERATION),
            max_deadline_ms=req_child(s, MetaTag.METHOD_DEADLINE_MS, Type.ENUMERATION),
            required_scopes=scopes,
            initial_credit=opt_child(s, MetaTag.METHOD_INITIAL_CREDIT, Type.ENUMERATION, 0),
        )
        if spec.to_item() != item:
            raise SchemaError(f"{spec.method}: non-canonical METHOD_SPEC encoding")
        return spec





@dataclass(frozen=True, slots=True)
class MethodContract(Generic[_Req, _Resp]):
    """Compiled-in method definition binding Python TTLVStructs to a canonical MethodSpec."""
    method: str
    mode: Mode
    request: type[_Req]
    response: type[_Resp] | None = None
    idempotency: Idempotency = Idempotency.NONE
    effect: EffectKind = EffectKind.READ
    max_deadline_ms: int = 30_000
    max_request_bytes: int = 64 * 1024
    max_response_bytes: int = 64 * 1024
    auth: AuthSpec = dc_field(default_factory=AuthSpec)
    required_scopes: tuple[str, ...] = ()
    initial_credit: int = 0

    spec: MethodSpec = dc_field(init=False)
    digest: bytes = dc_field(init=False)
    request_limits: CodecLimits = dc_field(init=False)
    response_limits: CodecLimits | None = dc_field(init=False)


    def __post_init__(self) -> None:
        if not (isinstance(self.request, type) and issubclass(self.request, TTLVStruct) and not self.request._ttlv_abstract):
            raise SchemaError(f"{self.method}: request must be a concrete TTLVStruct subclass")

        if self.mode is Mode.DATAGRAM:
            if self.response is not None:
                raise SchemaError(f"{self.method}: DATAGRAM must set response=None")
            resp_name: str | None = None
            resp_digest: bytes | None = None
            eff_max_rsp = 0
        else:
            if not (isinstance(self.response, type) and issubclass(self.response, TTLVStruct) and not self.response._ttlv_abstract):
                raise SchemaError(f"{self.method}: {self.mode.name} requires a concrete TTLVStruct response")
            resp_name = self.response.struct_spec().name
            resp_digest = self.response.schema_digest()
            eff_max_rsp = self.max_response_bytes

        # Normalize caller-supplied scopes into sorted unique tuple
        if not isinstance(self.required_scopes, tuple):
            raise SchemaError(f"{self.method}: required_scopes must be a tuple")
        norm_scopes = tuple(sorted(set(self.required_scopes)))
        object.__setattr__(self, "required_scopes", norm_scopes)
        object.__setattr__(self, "max_response_bytes", eff_max_rsp)

        mspec = MethodSpec(
            method=self.method,
            mode=self.mode,
            req_struct=self.request.struct_spec().name,
            req_digest=self.request.schema_digest(),
            resp_struct=resp_name,
            resp_digest=resp_digest,
            auth=self.auth,
            effect=self.effect,
            idempotency=self.idempotency,
            max_request_bytes=self.max_request_bytes,
            max_response_bytes=eff_max_rsp,
            max_deadline_ms=self.max_deadline_ms,
            required_scopes=norm_scopes,
            initial_credit=self.initial_credit,
        )
        object.__setattr__(self, "spec", mspec)
        object.__setattr__(self, "digest", mspec.digest)
        object.__setattr__(self, "request_limits", _limits_for(mspec.max_request_bytes))
        object.__setattr__(
            self,
            "response_limits",
            None if eff_max_rsp == 0 else _limits_for(eff_max_rsp),
        )

    @property
    def key(self) -> tuple[str, bytes]:
        """Registry lookup key: (method, digest)."""
        return (self.method, self.digest)

    def encode_request(self, req: _Req) -> bytes:
        if not isinstance(req, self.request):
            raise SchemaError(
                f"{self.method}: expected {self.request.__name__}, got {type(req).__name__}"
            )
        return req.encode(limits=self.request_limits)

    def decode_request(self, raw: bytes | bytearray | memoryview) -> _Req:
        return self.request.decode(raw, limits=self.request_limits)

    def encode_response(self, resp: _Resp) -> bytes:
        if self.response is None or self.response_limits is None:
            raise SchemaError(f"{self.method}: DATAGRAM method has no response")
        if not isinstance(resp, self.response):
            raise SchemaError(
                f"{self.method}: expected {self.response.__name__}, got {type(resp).__name__}"
            )
        return resp.encode(limits=self.response_limits)

    def decode_response(self, raw: bytes | bytearray | memoryview) -> _Resp:
        if self.response is None or self.response_limits is None:
            raise SchemaError(f"{self.method}: DATAGRAM method has no response")
        return self.response.decode(raw, limits=self.response_limits)






from libs.proto.contracts.ttlv_schema import DateTimeUs, Int32, Len, TTLVStruct, field



Sku = Annotated[str, Len(1, 64)]


class ReserveStatus(enum.IntEnum):
    CONFIRMED = 1
    BACKORDERED = 2


class LineItem(TTLVStruct, tag=0x020100, name="inventory.line_item.v1"):
    sku: Sku = field(0x0001)
    qty: Int32 = field(0x0002, min_int=1, max_int=10_000)


class ReserveReq(TTLVStruct, tag=0x020101, name="inventory.reserve.req.v1"):
    items: tuple[LineItem, ...] = field(0x0001, min_items=1, max_items=32)
    expires_at_us: DateTimeUs | None = field(0x0002, default=None)


class ReserveResp(TTLVStruct, tag=0x020102, name="inventory.reserve.resp.v1"):
    reservation_id: str = field(0x0001, min_len=1, max_len=128)
    status: ReserveStatus = field(0x0002)


RESERVE_V1: MethodContract[ReserveReq, ReserveResp] = MethodContract(
    method="inventory.reserve",
    mode=Mode.UNARY,
    request=ReserveReq,
    response=ReserveResp,
    idempotency=Idempotency.KEYED,
    effect=EffectKind.EXTERNAL,
    max_deadline_ms=5_000,
    max_request_bytes=16 * 1024,
    max_response_bytes=4 * 1024,
    auth=AuthSpec(kind=AuthKind.CAPABILITY, capability="inventory:reserve"),
    required_scopes=("inventory:write",),
)


RESERVE_V2: MethodContract[ReserveReq, ReserveResp] = MethodContract(
    method="inventory.reserve",
    mode=Mode.UNARY,
    request=ReserveReq,
    response=ReserveResp,
    idempotency=Idempotency.KEYED,
    effect=EffectKind.EXTERNAL,
    max_deadline_ms=5_000,
    max_request_bytes=16 * 1024,
    max_response_bytes=4 * 1024,
    auth=AuthSpec(kind=AuthKind.CAPABILITY, capability="inventory:reserve"),
    required_scopes=("inventory:write",),
)






@dataclass(frozen=True, slots=True)
class CallContext:
    """Immutable per-call facts handed to every handler."""


Req = TypeVar("Req")
Res = TypeVar("Res")
Iitem  = TypeVar("Iitem")
Event = TypeVar("Event")
Nxt = Callable[[], Awaitable[None]]

UnaryHandler = Callable[[CallContext, Req], Awaitable[Res]]
ServerStreamHandler = Callable[[CallContext, Req], AsyncIterable[Event]]
ClientStreamHandler = Callable[[CallContext, AsyncIterator[Iitem]], Awaitable[Res]]
BidiHandler = Callable[[CallContext, AsyncIterator[Iitem]], AsyncIterable[Event]]
DatagramHandler = Callable[[CallContext, AsyncIterator[Iitem]], Awaitable[None]]
