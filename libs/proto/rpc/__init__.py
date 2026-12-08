



from __future__ import annotations

import asyncio
import re
import re
from collections.abc import (
    Callable,
    Mapping,
    AsyncIterator,
    AsyncIterator,

)

import contextlib

from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any, ClassVar, Generic, TypeVar, NoReturn, Protocol, runtime_checkable

from libs.proto.codecs.codecs import Codec
from libs.proto.channel.hello import ChannelHello, Mode
from libs.proto.channel.channel import Channel, EOF
from libs.proto.channel.envelope import HeaderTag, MAX_DETAIL_BYTES
from libs.proto.channel.tlv import TLVEntry
from libs.proto.errors import (
    ProtocolError,
    Status,
    ChannelError,
)
from libs.proto.tls.tls import TlsConnection

_EXPECTED_SERVER_CALL_NAMES: dict[Mode, str] = {
    Mode.UNARY: "UnaryServerCall",
    Mode.CLIENT_STREAM: "ClientStreamServerCall",
    Mode.SERVER_STREAM: "ServerStreamServerCall",
    Mode.BIDI: "BidiServerCall",
    Mode.DATAGRAM: "DatagramServerCall",
}


# ---------------------------------------------------------------------------
# Grammars & Bounds (Spec A §2.1, §22)
# ---------------------------------------------------------------------------
_KIND_RE = re.compile(r"^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)+/v[1-9][0-9]*$")
_METHOD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)?$")
_SCHEMA_RE = re.compile(r"^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)+/v[1-9][0-9]*$")
_CAP_RE = re.compile(r"^[a-z][a-z0-9_]*(:[a-z0-9_*]+){1,3}$")
_MEDIA_RE = re.compile(r"^[a-z0-9!#$&-^_]+/[a-z0-9!#$&-^_.+]+$")

MAX_CHANNEL_MESSAGE_BYTES = 64 * 1024 * 1024  # 64 MiB hard cap
DEFAULT_MAX_MESSAGE_BYTES = 4 * 1024 * 1024  # 4 MiB default
MAX_CATALOG_BYTES = 16 * 1024  # 16 KiB default
OPEN_MAX_TOKEN_BYTES = 4096  # Transport v4 OPEN_STREAM limit
OPEN_MAX_POP_BYTES = 1024  # Transport v4 OPEN_STREAM limit
RESERVED_HEADER_TAG_MAX = 0x0FFF


_RCR_MODES = frozenset({Mode.UNARY, Mode.CLIENT_STREAM, Mode.DATAGRAM})
_CT_TAG = int(HeaderTag.CONTENT_TYPE)
_SCHEMA_TAG = int(HeaderTag.SCHEMA_ID)



class ContractError(ValueError):
    """Boot-time contract declaration or registration failure (§16.2)."""


class CallError(ProtocolError):
    """Local RPC API misuse or pre-I/O failure (§17.4)."""


class _HandlerFault(Exception):
    """In-handler protocol/validation failure mapped directly to ch.fail (no NOT_EXECUTED)."""

    def __init__(self, status: Status, message: str) -> None:
        self.status = status
        self.message = message
        super().__init__(message)

class Idempotency(str, Enum):
    NONE = "none"
    IDEMPOTENT = "idempotent"
    KEYED = "keyed"


class AuthKind(str, Enum):
    """Cross-layer authentication & authorization contract for a method."""

    MTLS_ONLY = "mtls_only"  # Authenticated SPIFFE peer + node policy
    CAPABILITY = "capability"  # mTLS + static peer capability check
    CAPCHAIN = "capchain"  # mTLS + capchain Token in OPEN + channel-bound PoP


async def _fail(
    ch: Channel,
    status: Status,
    message: str = "",
    retry_after_ms: int = 0,
    detail: bytes = b"",
    not_executed: bool = False,
    timeout: float | None = None,
) -> None:
    with contextlib.suppress(TimeoutError, ChannelError):
        async with asyncio.timeout(2.0):
            await ch.fail(
                status,
                message,
                detail=detail,
                retry_after_ms=retry_after_ms,
                not_executed=not_executed,
                timeout=timeout,
            )




def _validate_trailers(
    trailers: Mapping[int, bytes] | None,
    *,
    max_fields: int,
) -> dict[int, bytes] | None:
    if not trailers:
        return None
    if len(trailers) > max_fields:
        raise CallError(Status.RESOURCE_EXHAUSTED, "too many trailers")
    out: dict[int, bytes] = {}
    for tag, value in trailers.items():
        itag = int(tag)
        if itag <= RESERVED_HEADER_TAG_MAX or itag > 0xFFFF:
            raise CallError(
                Status.INVALID_ARGUMENT,
                f"trailer tag 0x{itag:04x} must be 0x1000..0xFFFF",
            )
        if type(value) is not bytes:
            raise CallError(Status.INVALID_ARGUMENT, "trailer value must be bytes")
        out[itag] = value
    return out

def _identity(obj: Any) -> Any:
    return obj


@dataclass(frozen=True, slots=True)
class SchemaBinding:
    schema_id: str
    content_type: str
    to_wire: Callable[[Any], Any] = _identity
    from_wire: Callable[[Any], Any] = _identity



@runtime_checkable
class SchemaRegistry(Protocol):
    """Maps (schema_id, content_type) -> SchemaBinding.

    May also register wildcard content_type="" bindings that adapt plain Python
    objects (e.g., dicts <-> dataclasses) regardless of whether CBOR or JSON was
    negotiated.
    """

    def register(
        self,
        schema_id: str,
        *,
        content_type: str = "",
        to_wire: Callable[[Any], Any] ,
        from_wire: Callable[[Any], Any] ,
    ) -> None: ... 


    def binding(self, schema_id: str, content_type: str) -> SchemaBinding: ...




# ---------------------------------------------------------------------------
# Cross-Layer Authorization Spec
# ---------------------------------------------------------------------------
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
            "kind": self.kind.value,
            "capability": self.capability,
            "require_pop": self.require_pop,
            "forbid_root_issuers": self.forbid_root_issuers,
        }



@dataclass(frozen=True, slots=True)
class MethodSpec:
    name: str
    mode: Mode
    auth: AuthSpec
    request_schemas: frozenset[str] = frozenset()
    response_schema: str = ""
    error_schema: str = "aegis.error/v1"
    idempotency: Idempotency = Idempotency.NONE
    max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES

    def __post_init__(self) -> None:
        if not (1 <= len(self.name) <= 128) or not _METHOD_RE.match(self.name):
            raise ContractError(f"invalid method name: {self.name!r}")
        if not isinstance(self.mode, Mode):
            raise ContractError(f"invalid mode on {self.name}: {self.mode!r}")
        if not isinstance(self.auth, AuthSpec):
            raise ContractError(f"missing AuthSpec on {self.name}")

        for s in self.request_schemas:
            if not (1 <= len(s) <= 128) or not _SCHEMA_RE.match(s):
                raise ContractError(f"invalid request_schema on {self.name}: {s!r}")

        if self.mode == Mode.DATAGRAM:
            if self.response_schema:
                raise ContractError(f"DATAGRAM method {self.name} cannot have response_schema")
        else:
            if self.response_schema and (
                not (1 <= len(self.response_schema) <= 128)
                or not _SCHEMA_RE.match(self.response_schema)
            ):
                raise ContractError(
                    f"invalid response_schema on {self.name}: {self.response_schema!r}"
                )

        if self.idempotency == Idempotency.KEYED and self.mode not in (
            Mode.UNARY,
            Mode.CLIENT_STREAM,
        ):
            raise ContractError(f"KEYED idempotency not allowed on {self.mode.name} ({self.name})")

        if not (1 <= self.max_message_bytes <= MAX_CHANNEL_MESSAGE_BYTES):
            raise ContractError(
                f"max_message_bytes out of bounds on {self.name}: {self.max_message_bytes}"
            )


    @property
    def requires_capability(self) -> str | None:
        return self.auth.capability

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "mode": self.mode.name,
            "request_schemas": sorted(self.request_schemas),
            "response_schema": self.response_schema,
            "error_schema": self.error_schema,
            "idempotency": self.idempotency.value,
            "requires_capability": self.requires_capability,
            "auth": self.auth.to_dict(),
            "max_message_bytes": self.max_message_bytes,
        }


@dataclass(frozen=True, slots=True)
class ServiceSpec:
    kind: str
    methods: Mapping[str, MethodSpec]
    default_content_type: str = "application/cbor"
    features: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not (1 <= len(self.kind) <= 64) or not _KIND_RE.match(self.kind):
            raise ContractError(f"invalid service kind: {self.kind!r}")
        if not (1 <= len(self.default_content_type) <= 64) or not _MEDIA_RE.match(
            self.default_content_type
        ):
            raise ContractError(f"invalid content_type: {self.default_content_type!r}")
        if not self.methods:
            raise ContractError(f"service {self.kind} must declare at least one method")

        for key, m in self.methods.items():
            if key != m.name:
                raise ContractError(
                    f"method key {key!r} != MethodSpec.name {m.name!r} in {self.kind}"
                )

        # Freeze the mapping
        object.__setattr__(self, "methods", dict(sorted(self.methods.items())))




class _CallCore:
    __slots__ = (
        "ch",
        "codec",
        "got_response",
        "metadata",
        "method",
        "peer_done",
        "responded",
        "schemas",
        "sent_first",
        "server",
        "service",
        "max_app_headers",
    )

    def __init__(
        self,
        ch: Channel,
        service: ServiceSpec,
        method: MethodSpec,
        codec: Codec,
        schemas: SchemaRegistry,
        *,
        server: bool,
        metadata: dict[str, Any] | None = None,
        max_app_headers: int = 16,
    ) -> None:

        self.ch = ch
        self.service = service
        self.method = method
        self.codec = codec
        self.schemas = schemas
        self.server = server
        self.metadata: dict[str, Any] = {} if metadata is None else metadata
        self.peer_done: bool = False
        self.responded: bool = False
        self.sent_first: bool = False
        self.got_response: bool = False  # §12.1 retry-safety tracking
        self.max_app_headers = max_app_headers

    def _effective_max_message_bytes(self) -> int:
        ch_max = self.ch.protocol.config.max_message_bytes
        if self.method.max_message_bytes is not None:
            return min(ch_max, self.method.max_message_bytes)
        return ch_max

    def _select_outbound_schema(self, schema_id: str | None) -> str:
        if self.server:
            return self.method.response_schema
        if schema_id is not None:
            if schema_id not in self.method.request_schemas:
                raise CallError(Status.INVALID_ARGUMENT, f"unknown request schema {schema_id}")
            return schema_id
        if self.ch.hello.schema_id:
            return self.ch.hello.schema_id
        if len(self.method.request_schemas) == 1:
            return next(iter(self.method.request_schemas))
        if len(self.method.request_schemas) > 1:
            raise CallError(Status.INVALID_ARGUMENT, "schema_id required for multi-schema method")
        return ""

    def _select_inbound_schema(self, msg_headers: tuple[TLVEntry, ...]) -> str:
        msg_ct: bytes | None = None
        msg_schema: bytes | None = None
        for entry in msg_headers:
            if entry.tag == _CT_TAG:
                msg_ct = entry.value
            elif entry.tag == _SCHEMA_TAG:
                msg_schema = entry.value

        # §7.4 per-message CONTENT_TYPE must match channel codec
        if msg_ct is not None and msg_ct.decode("ascii", "replace") != self.codec.content_type:
            if self.server:
                raise _HandlerFault(
                    Status.UNSUPPORTED_MEDIA,
                    f"per-message CONTENT_TYPE != {self.codec.content_type}",
                )
            self.ch.cancel("content_type_mismatch")
            raise CallError(Status.INTERNAL, "response CONTENT_TYPE mismatch")

        if self.server:
            if msg_schema is not None:
                schema = msg_schema.decode("ascii", "replace")
                if schema not in self.method.request_schemas:
                    raise _HandlerFault(
                        Status.UNSUPPORTED_MEDIA, f"unsupported message schema_id {schema}"
                    )
                return schema
            if self.ch.hello.schema_id:
                return self.ch.hello.schema_id
            if len(self.method.request_schemas) == 1:
                return next(iter(self.method.request_schemas))
            if len(self.method.request_schemas) > 1:
                raise _HandlerFault(Status.INVALID_ARGUMENT, "schema_id required")
            return ""
        else:
            if msg_schema is not None:
                schema = msg_schema.decode("ascii", "replace")
                if self.method.response_schema and schema != self.method.response_schema:
                    self.ch.cancel("schema_mismatch")
                    raise CallError(Status.INTERNAL, f"unexpected response schema {schema}")
                return schema
            return self.method.response_schema

    async def send_obj(
        self,
        obj: Any,
        *,
        end: bool = False,
        trailers: Mapping[int, bytes] | None = None,
        schema_id: str | None = None,
        timeout: float | None = None,
    ) -> None:
        if self.ch.send_closed:
            raise CallError(Status.FAILED_PRECONDITION, "send half is closed")

        clean_trailers = _validate_trailers(trailers, max_fields=self.max_app_headers)
        schema = self._select_outbound_schema(schema_id)
        try:
            binding = self.schemas.binding(schema, self.codec.content_type)
            raw = self.codec.encode(binding.to_wire(obj))
        except CallError:
            raise
        except Exception as exc:
            raise CallError(Status.INVALID_ARGUMENT, f"encode failed: {exc}") from None

        limit = self._effective_max_message_bytes()
        if len(raw) > limit:
            raise CallError(
                Status.RESOURCE_EXHAUSTED,
                f"encoded message {len(raw)}B exceeds limit {limit}B",
            )

        headers: tuple[TLVEntry, ...] = ()
        if not self.sent_first and schema:
            headers = (TLVEntry(_SCHEMA_TAG, schema.encode("ascii")),)

        if clean_trailers:
            await self.ch.send(raw, headers=headers, end=False, timeout=timeout)
            self.sent_first = True
            if end:
                await self.ch.end(Status.OK, trailers=clean_trailers, timeout=timeout)
        else:
            await self.ch.send(raw, headers=headers, end=end, timeout=timeout)
            self.sent_first = True

    async def recv_obj(self, *, timeout: float | None = None) -> Any:
        if self.peer_done:
            return EOF
        msg = await self.ch.recv_message(timeout=timeout)
        if msg is None:
            self.peer_done = True
            return EOF

        if not self.server:
            self.got_response = True
        limit = self._effective_max_message_bytes()
        if len(msg.data) > limit:
            if self.server:
                raise _HandlerFault(
                    Status.RESOURCE_EXHAUSTED,
                    f"message {len(msg.data)}B exceeds limit {limit}B",
                )
            self.ch.cancel("message_too_large")
            raise CallError(Status.RESOURCE_EXHAUSTED, "response exceeds max_message_bytes")
        schema = self._select_inbound_schema(msg.headers)
        try:
            wire_obj = self.codec.decode(msg.data)
            return self.schemas.binding(schema, self.codec.content_type).from_wire(wire_obj)
        except Exception:
            if self.server:
                raise _HandlerFault(Status.INVALID_ARGUMENT, "invalid request payload") from None
            self.ch.cancel("decode_error")
            raise CallError(Status.INTERNAL, "response decode failed") from None

    async def expect_eof(self, *, timeout: float | None = None) -> None:
        if self.peer_done:
            return
        item = await self.recv_obj(timeout=timeout)
        if item is not EOF:
            if self.server:
                raise _HandlerFault(Status.MALFORMED, "unexpected extra request message")
            self.ch.cancel("unexpected_extra_message")
            raise CallError(Status.MALFORMED, "unexpected extra response message")

    def require_peer_done(self) -> None:
        """Enforce §3.2.3 Response Completion Rule."""
        if self.server and self.method.mode in _RCR_MODES and not self.peer_done:
            raise CallError(
                Status.FAILED_PRECONDITION,
                f"cannot complete {self.method.mode.name} response before client END",
            )

    def encode_detail(self, detail: Any) -> bytes:
        if detail is None or detail == b"":
            return b""
        if isinstance(detail, bytes):
            raw = detail
        else:
            raw = self.codec.encode(detail)
        if len(raw) > MAX_DETAIL_BYTES:
            raise CallError(Status.INVALID_ARGUMENT, f"detail exceeds {MAX_DETAIL_BYTES}B")
        return raw

    async def fail_wire(
        self,
        status: Status,
        message: str = "",
        *,
        detail: Any = b"",
        retry_after_ms: int = 0,
    ) -> None:
        if status is Status.OK:
            raise CallError(Status.INVALID_ARGUMENT, "fail() requires non-OK status")
        encoded = self.encode_detail(detail)
        await _fail(
            self.ch,
            status,
            message,
            detail=encoded,
            retry_after_ms=retry_after_ms,
            not_executed=False,
        )


Req = TypeVar("Req")
Res = TypeVar("Res")


class _BaseServerCall:
    __slots__ = ("_core",)

    def __init__(self, core: _CallCore) -> None:
        self._core = core

    @property
    def peer_id(self) -> str:
        return self._core.ch.peer_id

    @property
    def remaining_s(self) -> float | None:
        return self._core.ch.remaining_s()

    @property
    def hello(self) -> ChannelHello:
        return self._core.ch.hello

    @property
    def contract(self) -> ServiceSpec:
        return self._core.service

    @property
    def method(self) -> MethodSpec:
        return self._core.method

    @property
    def metadata(self) -> dict[str, Any]:
        return self._core.metadata

    async def fail(
        self,
        status: Status,
        message: str = "",
        *,
        detail: Any = b"",
        retry_after_ms: int = 0,
    ) -> None:
        await self._core.fail_wire(
            status,
            message,
            detail=detail,
            retry_after_ms=retry_after_ms,
        )


class _BaseClientCall:
    __slots__ = ("_core", "_on_close")

    def __init__(self, core: _CallCore, *, on_close: Any = None) -> None:
        self._core = core
        self._on_close = on_close

    @property
    def remaining_s(self) -> float | None:
        return self._core.ch.remaining_s()

    @property
    def trailers(self) -> dict[int, bytes]:
        return self._core.ch.peer_trailers

    def cancel(self, reason: str = "cancelled") -> None:
        self._core.ch.cancel(reason)

    async def __aenter__(self) -> Any:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            if exc_type is not None:
                self.cancel("aborted")
            else:
                await self._graceful_exit()
        finally:
            if self._on_close is not None:
                cb = self._on_close
                self._on_close = None
                cb()

    async def _graceful_exit(self) -> None:
        with contextlib.suppress(TimeoutError, ChannelError):
            async with asyncio.timeout(5.0):
                await self._core.ch.aclose()
        with contextlib.suppress(TimeoutError, ChannelError):
            async with asyncio.timeout(5.0):
                await self._core.ch.wait_closed()


class UnaryServerCall(_BaseServerCall, Generic[Req, Res]):
    _CALL_MODE: ClassVar[Mode] = Mode.UNARY
    __slots__ = ("_req_read",)

    def __init__(self, core: _CallCore) -> None:
        super().__init__(core)
        self._req_read = False

    async def request(self) -> Req:
        if self._req_read:
            raise CallError(Status.FAILED_PRECONDITION, "request() already called")
        self._req_read = True
        item = await self._core.recv_obj()
        if item is EOF:
            raise CallError(Status.MALFORMED, "unary channel ended without request")
        await self._core.expect_eof()
        return item  # type: ignore[no-any-return]

    async def respond(self, response: Res, *, trailers: Mapping[int, bytes] | None = None) -> None:
        if self._core.responded:
            raise CallError(Status.FAILED_PRECONDITION, "respond() already called")
        self._core.require_peer_done()
        self._core.responded = True
        await self._core.send_obj(response, end=True, trailers=trailers)


class BidiServerCall(_BaseServerCall, Generic[Req, Res]):
    _CALL_MODE: ClassVar[Mode] = Mode.BIDI
    __slots__ = ()

    async def requests(self) -> AsyncIterator[Req]:
        while True:
            item = await self._core.recv_obj()
            if item is EOF:
                return
            yield item  # type: ignore[misc]

    async def send(self, response: Res) -> None:
        await self._core.send_obj(response, end=False)

    async def close_send(self, *, trailers: Mapping[int, bytes] | None = None) -> None:
        if self._core.ch.send_closed:
            return
        await self._core.ch.end(Status.OK, trailers=None if trailers is None else dict(trailers))


class ClientStreamServerCall(_BaseServerCall, Generic[Req, Res]):
    _CALL_MODE: ClassVar[Mode] = Mode.CLIENT_STREAM
    __slots__ = ()

    async def requests(self) -> AsyncIterator[Req]:
        while True:
            item = await self._core.recv_obj()
            if item is EOF:
                return
            yield item

    async def respond(self, response: Res, *, trailers: Mapping[int, bytes] | None = None) -> None:
        if self._core.responded:
            raise CallError(Status.FAILED_PRECONDITION, "respond() already called")
        self._core.require_peer_done()
        self._core.responded = True
        await self._core.send_obj(response, end=True, trailers=trailers)


class ServerStreamServerCall(_BaseServerCall, Generic[Req, Res]):
    _CALL_MODE: ClassVar[Mode] = Mode.SERVER_STREAM
    __slots__ = ("_req_read",)

    def __init__(self, core: _CallCore) -> None:
        super().__init__(core)
        self._req_read = False

    async def request(self) -> Req:
        if self._req_read:
            raise CallError(Status.FAILED_PRECONDITION, "request() already called")
        self._req_read = True
        item = await self._core.recv_obj()
        if item is EOF:
            raise CallError(Status.MALFORMED, "server_stream ended without request")
        await self._core.expect_eof()
        return item

    async def send(self, response: Res) -> None:
        await self._core.send_obj(response, end=False)


class DatagramServerCall(_BaseServerCall, Generic[Req]):
    _CALL_MODE: ClassVar[Mode] = Mode.DATAGRAM
    __slots__ = ()

    async def events(self) -> AsyncIterator[Req]:
        while True:
            item = await self._core.recv_obj()
            if item is EOF:
                return
            yield item  


SERVER_CALLS: dict[Mode, type[_BaseServerCall]] = {
    Mode.UNARY: UnaryServerCall,
    Mode.CLIENT_STREAM: ClientStreamServerCall,
    Mode.SERVER_STREAM: ServerStreamServerCall,
    Mode.BIDI: BidiServerCall,
    Mode.DATAGRAM: DatagramServerCall,
}


class UnaryClientCall(_BaseClientCall, Generic[Req, Res]):
    _CALL_MODE: ClassVar[Mode] = Mode.UNARY
    __slots__ = ("_used",)

    def __init__(self, core: _CallCore, *, on_close: Any = None) -> None:
        super().__init__(core, on_close=on_close)
        self._used = False

    async def __call__(
        self, req: Req, *, schema_id: str | None = None, timeout: float | None = None
    ) -> Res:
        if self._used:
            raise CallError(Status.FAILED_PRECONDITION, "UnaryClientCall already called")
        self._used = True
        await self._core.send_obj(req, end=True, schema_id=schema_id, timeout=timeout)
        res = await self._core.recv_obj(timeout=timeout)
        if res is EOF:
            raise CallError(Status.INTERNAL, "server ended unary call without response")
        await self._core.expect_eof(timeout=timeout)
        return res  

    async def __aexit__(self, exc_type, exc, tb) -> None:
        try:
            if exc_type is not None:
                self.cancel("aborted")
                with contextlib.suppress(TimeoutError, ChannelError):
                    async with asyncio.timeout(2.0):
                        await self._core.ch.aclose()
            else:
                await self._graceful_exit()
        finally:
            if self._on_close is not None:
                cb = self._on_close
                self._on_close = None
                cb()


class ClientStreamClientCall(_BaseClientCall, Generic[Req, Res]):
    _CALL_MODE: ClassVar[Mode] = Mode.CLIENT_STREAM
    __slots__ = ("_finished",)

    def __init__(self, core: _CallCore, *, on_close: Any = None) -> None:
        super().__init__(core, on_close=on_close)
        self._finished = False

    async def send(
        self, req: Req, *, schema_id: str | None = None, timeout: float | None = None
    ) -> None:
        if self._finished:
            raise CallError(Status.FAILED_PRECONDITION, "send() after finish()")
        await self._core.send_obj(req, end=False, schema_id=schema_id, timeout=timeout)

    async def finish(self, *, timeout: float | None = None) -> Res:
        if self._finished:
            raise CallError(Status.FAILED_PRECONDITION, "finish() already called")
        self._finished = True
        if not self._core.ch.send_closed:
            await self._core.ch.end(Status.OK, timeout=timeout)
        res = await self._core.recv_obj(timeout=timeout)
        if res is EOF:
            raise CallError(Status.INTERNAL, "server ended client_stream without response")
        await self._core.expect_eof(timeout=timeout)
        return res  


class ServerStreamClientCall(_BaseClientCall, Generic[Req, Res]):
    _CALL_MODE: ClassVar[Mode] = Mode.SERVER_STREAM
    __slots__ = ("_started",)

    def __init__(self, core: _CallCore, *, on_close: Any = None) -> None:
        super().__init__(core, on_close=on_close)
        self._started = False

    def stream(
        self, req: Req, *, schema_id: str | None = None, timeout: float | None = None
    ) -> AsyncIterator[Res]:
        if self._started:
            raise CallError(Status.FAILED_PRECONDITION, "stream() already started")
        self._started = True

        async def _iter() -> AsyncIterator[Res]:
            await self._core.send_obj(req, end=True, schema_id=schema_id, timeout=timeout)
            while True:
                item = await self._core.recv_obj(timeout=timeout)
                if item is EOF:
                    return
                yield item  # type: ignore[misc]

        return _iter()


class BidiClientCall(_BaseClientCall, Generic[Req, Res]):
    _CALL_MODE: ClassVar[Mode] = Mode.BIDI
    __slots__ = ()

    async def send(
        self, req: Req, *, schema_id: str | None = None, timeout: float | None = None
    ) -> None:
        await self._core.send_obj(req, end=False, schema_id=schema_id, timeout=timeout)

    async def responses(self, *, timeout: float | None = None) -> AsyncIterator[Res]:
        while True:
            item = await self._core.recv_obj(timeout=timeout)
            if item is EOF:
                return
            yield item  # type: ignore[misc]

    async def close_send(self, *, timeout: float | None = None) -> None:
        if not self._core.ch.send_closed:
            await self._core.ch.end(Status.OK, timeout=timeout)


class DatagramClientCall(_BaseClientCall, Generic[Req]):
    _CALL_MODE: ClassVar[Mode] = Mode.DATAGRAM
    __slots__ = ("_closed",)

    def __init__(self, core: _CallCore, *, on_close: Any = None) -> None:
        super().__init__(core, on_close=on_close)
        self._closed = False

    async def send(
        self, req: Req, *, schema_id: str | None = None, timeout: float | None = None
    ) -> None:
        if self._closed:
            raise CallError(Status.FAILED_PRECONDITION, "send() after close()")
        await self._core.send_obj(req, end=False, schema_id=schema_id, timeout=timeout)

    async def close(self, *, wait: bool = True, timeout: float | None = None) -> None:
        if self._closed:
            return
        self._closed = True
        if not self._core.ch.send_closed:
            await self._core.ch.end(Status.OK, timeout=timeout)
        if not wait:
            # §3.4: caller explicitly opts out of delivery confirmation
            self._core.ch.cancel("datagram_no_wait")
            return
        fin_timeout = self._core.ch.protocol.config.terminal_fin_timeout
        eff = fin_timeout if timeout is None else min(fin_timeout, timeout)
        if self._core.ch.remaining_s() is not None:
            rem = self._core.ch.remaining_s()
            assert rem is not None
            eff = min(eff, rem)
        try:
            while not self._core.ch.recv_closed:
                msg = await self._core.ch.recv_message(timeout=eff)
                if msg is None:
                    self._core.peer_done = True
                    break
        except (ChannelError, TimeoutError):
            self._core.ch.cancel("datagram_close_timeout")

    async def _graceful_exit(self) -> None:
        await self.close(wait=True)


CLIENT_CALLS: dict[Mode, type[_BaseClientCall]] = {
    Mode.UNARY: UnaryClientCall,
    Mode.CLIENT_STREAM: ClientStreamClientCall,
    Mode.SERVER_STREAM: ServerStreamClientCall,
    Mode.BIDI: BidiClientCall,
    Mode.DATAGRAM: DatagramClientCall,
}
