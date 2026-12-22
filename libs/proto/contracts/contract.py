
"""Method definitions: AuthSpec, MethodSpec, MethodContract, canonical digest. Stdlib only."""
from __future__ import annotations

import hashlib
import re
from types import MappingProxyType
from typing import Any, Final, Generic, Mapping, Sequence
from dataclasses import dataclass, field 

from libs.proto.types import AuthKind, EffectKind, Idempotency, Mode
from libs.proto.codecs import CodecLimits, limits_for
from libs.proto.codecs.cbor import encode as cbor_encode
from libs.proto.codecs.ttlv import Item, Type, encode as ttlv_encode
from libs.proto.codecs.codecs import OCTET_STREAM, CBOR, JSON, TTLV
from libs.proto.contracts.types import Req, Res, PayloadStruct
from libs.proto.contracts.metatags import MetaTag, opt_child, partition_children, req_child
from libs.proto.contracts.ttlv_schema import SchemaError, UINT32_MAX


_KIND_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)+/v[1-9][0-9]*$")
_FEATURE_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")

CONTRACT_DIGEST_DOMAIN: Final[bytes] = b"aegis.contract.v1\x00"  
MIN_PAYLOAD_BYTES: Final[int] = 1                  # an empty CBOR map is one byte (0xa0)
MAX_CONTRACT_BYTES: Final[int] = 16 * 1024 * 1024
# These keys are part of every contract digest. Never renumber them.
_MK_METHOD, _MK_MODE, _MK_CONTENT_TYPE,_MK_REQ, _MK_REQ_DIGEST = 1, 2, 3, 4, 5
_MK_RESP, _MK_RESP_DIGEST, _MK_AUTH, _MK_EFFECT = 6, 7, 8, 9
_MK_IDEMP, _MK_MAX_REQ, _MK_MAX_RSP, _MK_DEADLINE = 10, 11, 12, 13
_MK_SCOPES, _MK_CREDIT = 14, 15
_AK_KIND, _AK_CAPABILITY, _AK_REQUIRE_POP, _AK_FORBID_ROOT = 1, 2, 3, 4



_MAX_SCOPES: Final[int] = 64
_MAX_CREDIT: Final[int] = 0x7FFF_FFFF
_METHOD_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)?")
_SCOPE_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]{0,63}")
_STRUCT_NAME_RE: Final[re.Pattern[str]] = re.compile(r"[a-z][a-z0-9_]*(?:[./][a-z0-9_]+)+")



class ContractError(ValueError):
    """Boot-time contract declaration or registration failure (§16.2)."""


def check_struct_name(name: str) -> str:
    if type(name) is not str or len(name) > 128 or not _STRUCT_NAME_RE.fullmatch(name):
        raise SchemaError(f"invalid struct name {name!r}")
    return name

def _check_method(name: str) -> str:
    if type(name) is not str or len(name) > 128 or not _METHOD_RE.fullmatch(name):
        raise SchemaError(f"invalid method name {name!r}")
    return name


def _check_scope(s: str) -> str:
    if type(s) is not str or not _SCOPE_RE.fullmatch(s):
        raise SchemaError(f"invalid scope identifier {s!r}")
    return s


def _check_digest(label: str, value: Any) -> None:
    if type(value) is not bytes or len(value) != 32:
        raise SchemaError(f"{label} must be 32 bytes")


def _check_size(label: str, value: Any) -> None:
    if type(value) is not int or not MIN_PAYLOAD_BYTES <= value <= MAX_CONTRACT_BYTES:
        raise SchemaError(
            f"{label} must be an int in {MIN_PAYLOAD_BYTES}..{MAX_CONTRACT_BYTES}"
        )



def check_kind(kind: str) -> str:
    if not isinstance(kind, str) or not (1 <= len(kind) <= 64) or not _KIND_RE.match(kind):
        raise ContractError(
            f"invalid kind {kind!r}; expected '<namespace>(.<segment>)+/v<major>' (<=64B)"
        )
    return kind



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
    method: str
    mode: Mode
    content_type: str                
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
    digest: bytes = field(init=False)

    def __post_init__(self) -> None:
        name = _check_method(self.method)
        if not isinstance(self.mode, Mode):
            raise SchemaError(f"{name}: mode must be a Mode")
        check_struct_name(self.req_struct)
        _check_digest(f"{name}: req_digest", self.req_digest)

        if self.mode is Mode.DATAGRAM:
            if self.resp_struct is not None or self.resp_digest is not None:
                raise SchemaError(f"{name}: DATAGRAM cannot declare a response")
            if type(self.max_response_bytes) is not int or self.max_response_bytes != 0:
                raise SchemaError(f"{name}: DATAGRAM max_response_bytes must be 0")
        else:
            if self.resp_struct is None or self.resp_digest is None:
                raise SchemaError(f"{name}: {self.mode.name} requires a response")
            check_struct_name(self.resp_struct)
            _check_digest(f"{name}: resp_digest", self.resp_digest)
            _check_size(f"{name}: max_response_bytes", self.max_response_bytes)
        _check_size(f"{name}: max_request_bytes", self.max_request_bytes)

        if not isinstance(self.auth, AuthSpec):
            raise SchemaError(f"{name}: auth must be AuthSpec")
        if not isinstance(self.effect, EffectKind):
            raise SchemaError(f"{name}: effect must be EffectKind")
        if not isinstance(self.idempotency, Idempotency):
            raise SchemaError(f"{name}: idempotency must be Idempotency")
        if (
            self.effect in (EffectKind.EXTERNAL, EffectKind.PRIVILEGED)
            and self.idempotency is Idempotency.NONE
        ):
            raise SchemaError(
                f"{name}: {self.effect.name} methods require IDEMPOTENT or KEYED"
            )

        if type(self.max_deadline_ms) is not int or not 1 <= self.max_deadline_ms <= UINT32_MAX:
            raise SchemaError(f"{name}: max_deadline_ms out of range")
        if type(self.initial_credit) is not int or not 0 <= self.initial_credit <= _MAX_CREDIT:
            raise SchemaError(f"{name}: initial_credit out of range")
        if self.initial_credit and self.mode is not Mode.BIDI:
            raise SchemaError(f"{name}: initial_credit is only valid for BIDI")

        if type(self.required_scopes) is not tuple or len(self.required_scopes) > _MAX_SCOPES:
            raise SchemaError(f"{name}: required_scopes must be a tuple of <= {_MAX_SCOPES}")
        for scope in self.required_scopes:
            _check_scope(scope)
        if tuple(sorted(set(self.required_scopes))) != self.required_scopes:
            raise SchemaError(f"{name}: required_scopes must be sorted and unique")

        if not self.content_type:
            raise SchemaError(f"{self.method}: content_type is required")
        raw = encode_spec(self)
        object.__setattr__(
            self, "digest",
            hashlib.sha256(CONTRACT_DIGEST_DOMAIN + raw).digest(),
        )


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


def _auth_to_item(auth:AuthSpec, *, tag: MetaTag = MetaTag.AUTH_SPEC) -> Item:
    ch: list[Item] = [Item.enum(MetaTag.AUTH_KIND, int(auth.kind))]
    if auth.capability is not None:
        ch.append(Item.text(MetaTag.AUTH_CAPABILITY, auth.capability))
    ch.append(Item.boolean(MetaTag.AUTH_REQUIRE_POP, auth.require_pop))
    ch.append(Item.boolean(MetaTag.AUTH_FORBID_ROOT, auth.forbid_root_issuers))
    return Item.struct(tag, *ch)

def _auth_from_item(item: Item, *, expected_root: MetaTag = MetaTag.AUTH_SPEC) -> AuthSpec:
    s, _ = partition_children(item, expected_root, allowed=_AUTH_SPEC_TAGS)
    raw_kind = req_child(s, MetaTag.AUTH_KIND, Type.ENUMERATION)
    try:
        kind = AuthKind(raw_kind)
    except ValueError:
        raise SchemaError(f"unknown AuthKind 0x{raw_kind:02x}") from None
    spec = AuthSpec(
        kind=kind,
        capability=opt_child(s, MetaTag.AUTH_CAPABILITY, Type.TEXT_STRING),
        require_pop=req_child(s, MetaTag.AUTH_REQUIRE_POP, Type.BOOLEAN),
        forbid_root_issuers=req_child(s, MetaTag.AUTH_FORBID_ROOT, Type.BOOLEAN),
    )
    if _auth_to_item(spec, tag=expected_root) != item:
        raise SchemaError("non-canonical AUTH_SPEC encoding")
    return spec




def to_item(spec:MethodSpec) -> Item:
    ch: list[Item] = [
        Item.text(MetaTag.METHOD_NAME, spec.method),
        Item.enum(MetaTag.METHOD_MODE, int(spec.mode)),
        Item.text(MetaTag.REQ_STRUCT, spec.req_struct),
        Item.blob(MetaTag.REQ_DIGEST, spec.req_digest),
    ]
    if spec.resp_struct is not None and spec.resp_digest is not None:
        ch.append(Item.text(MetaTag.RESP_STRUCT, spec.resp_struct))
        ch.append(Item.blob(MetaTag.RESP_DIGEST, spec.resp_digest))
    ch.extend([
        _auth_to_item(spec.auth, tag=MetaTag.METHOD_AUTH),
        Item.enum(MetaTag.METHOD_EFFECT, int(spec.effect)),
        Item.enum(MetaTag.METHOD_IDEMPOTENCY, int(spec.idempotency)),
        Item.enum(MetaTag.METHOD_MAX_REQ, spec.max_request_bytes),
        Item.enum(MetaTag.METHOD_MAX_RSP, spec.max_response_bytes),
        Item.enum(MetaTag.METHOD_DEADLINE_MS, spec.max_deadline_ms),
    ])
    for sc in spec.required_scopes:
        ch.append(Item.text(MetaTag.METHOD_SCOPE, sc))
    if spec.initial_credit:
        ch.append(Item.enum(MetaTag.METHOD_INITIAL_CREDIT, spec.initial_credit))
    return Item.struct(MetaTag.METHOD_SPEC, *ch)

def from_item(item: Item) -> MethodSpec:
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
    auth = _auth_from_item(auth_item, expected_root=MetaTag.METHOD_AUTH)

    scopes = tuple(
        it.require_type(Type.TEXT_STRING).value
        for it in rep.get(int(MetaTag.METHOD_SCOPE), ())
    )
    spec = MethodSpec(
        content_type=TTLV,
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
    if to_item(spec)!= item:
        raise SchemaError(f"{spec.method}: non-canonical METHOD_SPEC encoding")
    return spec




def encode_spec(spec:MethodSpec) -> bytes:

    if not spec.content_type == CBOR:
        return ttlv_encode(to_item(spec))

    def _auht_cbor(auth_spec: AuthSpec) -> dict[int, Any]:
        out: dict[int, Any] = {
            _AK_KIND: int(auth_spec.kind),
            _AK_REQUIRE_POP: auth_spec.require_pop,
            _AK_FORBID_ROOT: auth_spec.forbid_root_issuers,
        }
        if auth_spec.capability is not None:
            out[_AK_CAPABILITY] = auth_spec.capability
        return out
    out: dict[int, Any] = {
        _MK_METHOD: spec.method,
        _MK_MODE: int(spec.mode),
        _MK_CONTENT_TYPE: spec.content_type,
        _MK_REQ: spec.req_struct,
        _MK_REQ_DIGEST: spec.req_digest,
        _MK_AUTH: _auht_cbor(spec.auth),
        
        _MK_EFFECT: int(spec.effect),
        _MK_IDEMP: int(spec.idempotency),
        _MK_MAX_REQ: spec.max_request_bytes,
        _MK_MAX_RSP: spec.max_response_bytes,
        _MK_DEADLINE: spec.max_deadline_ms,
    }
    if spec.resp_struct is not None:
        out[_MK_RESP] = spec.resp_struct
        out[_MK_RESP_DIGEST] = spec.resp_digest
    if spec.required_scopes:
        out[_MK_SCOPES] = spec.required_scopes
    if spec.initial_credit:
        out[_MK_CREDIT] = spec.initial_credit
    return  cbor_encode(out)




@dataclass(frozen=True, slots=True)
class MethodContract(Generic[Req, Res]):
    method: str
    mode: Mode
    request: type[Req]
    response: type[Res] | None = None
    idempotency: Idempotency = Idempotency.NONE
    effect: EffectKind = EffectKind.READ
    max_deadline_ms: int = 30_000
    max_request_bytes: int = 64 * 1024
    max_response_bytes: int = 64 * 1024
    auth: AuthSpec = field(default_factory=AuthSpec)
    required_scopes: tuple[str, ...] = ()
    initial_credit: int = 0
    spec: MethodSpec = field(init=False)
    content_type: str = field(init=False)
    request_limits: CodecLimits = field(init=False)
    response_limits: CodecLimits | None = field(init=False)

    def __post_init__(self) -> None:
        # ── 1. request must be a concrete PayloadStruct ──
        if not (isinstance(self.request, type) and issubclass(self.request, PayloadStruct)):
            raise SchemaError(
                f"{self.method}: request must be a TTLVStruct or Struct subclass"
            )
        if getattr(self.request, "_ttlv_abstract", False) or getattr(self.request, "_struct_name", "") is None:
            raise SchemaError(f"{self.method}: request {self.request.__name__} is abstract")

        ct = self.request.content_type()
        if not ct:
            raise SchemaError(f"{self.method}: request {self.request.__name__} has no content_type")

        # ── 2. response: DATAGRAM has none; else must match content_type ──
        if self.mode is Mode.DATAGRAM:
            if self.response is not None:
                raise SchemaError(f"{self.method}: DATAGRAM must not set response")
            resp_name: str | None = None
            resp_digest: bytes | None = None
            max_rsp = 0
        else:
            if self.response is None:
                raise SchemaError(f"{self.method}: {self.mode.name} requires response")
            if not (isinstance(self.response, type) and issubclass(self.response, PayloadStruct)):
                raise SchemaError(f"{self.method}: response must be TTLVStruct or Struct")
            resp_ct = self.response.content_type()
            if resp_ct != ct:
                raise SchemaError(
                    f"{self.method}: request content_type {ct!r} != "
                    f"response content_type {resp_ct!r} — cannot mix formats"
                )
            resp_name = self.response.struct_spec().name
            resp_digest = self.response.schema_digest()
            max_rsp = self.max_response_bytes

        # ── 3. build the canonical MethodSpec ──
        spec = MethodSpec(
            method=self.method,
            mode=self.mode,
            content_type=ct,                          
            req_struct=self.request.struct_spec().name,
            req_digest=self.request.schema_digest(),
            resp_struct=resp_name,
            resp_digest=resp_digest,
            auth=self.auth,
            effect=self.effect,
            idempotency=self.idempotency,
            max_request_bytes=self.max_request_bytes,
            max_response_bytes=max_rsp,
            max_deadline_ms=self.max_deadline_ms,
            required_scopes=tuple(sorted(set(self.required_scopes))),
            initial_credit=self.initial_credit,
        )

        object.__setattr__(self, "spec", spec)
        object.__setattr__(self, "content_type", ct)
        object.__setattr__(self, "max_response_bytes", max_rsp)
        object.__setattr__(self, "request_limits", limits_for(spec.max_request_bytes))
        object.__setattr__(
            self, "response_limits",
            limits_for(max_rsp) if max_rsp else None,
        )

    # ── wire path — format handled by the struct type ──
    def encode_request(self, req: Req) -> bytes:
        if not isinstance(req, self.request):
            raise SchemaError(
                f"{self.method}: expected {self.request.__name__}, got {type(req).__name__}"
            )
        return req.encode(limits=self.request_limits)      # TTLVStruct → TTLV; Struct → CBOR

    def decode_request(self, raw: bytes | bytearray | memoryview) -> Req:
        return self.request.decode(raw, limits=self.request_limits)

    def encode_response(self, resp: Res) -> bytes:        
        if self.response is None or self.response_limits is None:
            raise SchemaError(f"{self.method}: DATAGRAM has no response")
        if not isinstance(resp, self.response):
            raise SchemaError(
                f"{self.method}: expected {self.response.__name__}, got {type(resp).__name__}"
            )
        return resp.encode(limits=self.response_limits)

    def decode_response(self, raw: bytes | bytearray | memoryview) -> Res:
        if self.response is None or self.response_limits is None:
            raise SchemaError(f"{self.method}: DATAGRAM has no response")
        return self.response.decode(raw, limits=self.response_limits)

    @property
    def digest(self) -> bytes:
        return self.spec.digest

    @property
    def key(self) -> tuple[str, bytes]:
        return (self.method, self.digest)

    


@dataclass(frozen=True, slots=True)
class ServiceSpec:
    """Immutable service contract grouping canonical MethodSpecs under a service kind."""
    kind: str
    methods: Mapping[tuple[str, bytes], MethodSpec]
    features: frozenset[str] = frozenset()
    digest: bytes = field(init=False)

    def __post_init__(self) -> None:
        check_kind(self.kind)
        if not self.methods:
            raise ContractError(f"service {self.kind} must declare at least one method")

        for feat in self.features:
            if not isinstance(feat, str) or not _FEATURE_RE.match(feat):
                raise ContractError(f"invalid feature {feat!r} in {self.kind}")

        normalized: dict[tuple[str, bytes], MethodSpec] = {}
        for key, mspec in self.methods.items():
            if not isinstance(mspec, MethodSpec):
                raise ContractError(f"expected MethodSpec in {self.kind}, got {mspec!r}")
            expected_key = (mspec.method, mspec.digest)
            if key != expected_key:
                raise ContractError(
                    f"method key {key!r} != (MethodSpec.method, MethodSpec.digest) in {self.kind}"
                )
            normalized[expected_key] = mspec

        sorted_methods = dict(sorted(normalized.items(), key=lambda kv: (kv[0][0], kv[0][1])))
        object.__setattr__(self, "methods", MappingProxyType(sorted_methods))
        object.__setattr__(self, "features", frozenset(self.features))

        h = hashlib.sha256(CONTRACT_DIGEST_DOMAIN)
        h.update(self.kind.encode("ascii"))
        for feat in sorted(self.features):
            h.update(feat.encode("ascii"))
        for (_, mdigest), mspec in sorted_methods.items():
            h.update(mdigest)
            h.update(encode_spec(mspec))
        object.__setattr__(self, "digest", h.digest())
