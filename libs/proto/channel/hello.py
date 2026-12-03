"""ChannelHello — bounded TLV payload carried in L4 OPEN (spec §2.2)."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum, StrEnum

from libs.proto.channel.headers import HeaderRegistry, HeaderSpec, HeaderScope
from libs.proto.channel.tlv import TLVEntry
from libs.proto.errors import ProtocolError, Status, malformed

__all__ = [
    "HELLO_REGISTRY",
    "MAX_HELLO_BYTES",
    "ChannelHello",
    "HelloTag",
    "Mode",
]

_U32 = struct.Struct(">I")

MAX_HELLO_BYTES = 3584


class Mode(IntEnum):
    UNARY = 1
    CLIENT_STREAM = 2
    SERVER_STREAM = 3
    BIDI = 4
    DATAGRAM = 5

    @property
    def has_response_data(self) -> bool:
        """DATAGRAM acceptors send a terminal but never DATA."""
        return self is not Mode.DATAGRAM

    @property
    def request_is_replayable(self) -> bool:
        """The full request exists before the reply starts: UNARY, CLIENT_STREAM."""
        return self in (Mode.UNARY, Mode.CLIENT_STREAM)




class Idempotency(StrEnum):
    NONE = "NONE"              # re-execution may duplicate effects
    IDEMPOTENT = "IDEMPOTENT"  # inherently safe to re-execute
    KEYED = "KEYED"            # server deduplicates on IDEMPOTENCY_KEY

class HelloTag(IntEnum):
    MODE = 0x0001
    CONTENT_TYPE = 0x0002
    METHOD = 0x0003
    DEADLINE_MS = 0x0004
    CORRELATION_ID = 0x0005
    TRACE_PARENT = 0x0006
    IDEMPOTENCY_KEY = 0x0007
    ACCEPT_TYPES = 0x0008
    SCHEMA_ID = 0x0009
    PRIORITY = 0x000A
    INITIAL_CREDIT = 0x000B


_KNOWN = frozenset(int(t) for t in HelloTag)

HELLO_REGISTRY = HeaderRegistry(
    (
        HeaderSpec(HelloTag.MODE, 1, 1, must_be_critical=True),
        HeaderSpec(HelloTag.CONTENT_TYPE, 1, 64, must_be_critical=True),
        HeaderSpec(HelloTag.METHOD, 1, 128, must_be_critical=True),
        HeaderSpec(HelloTag.DEADLINE_MS, 4, 4),
        HeaderSpec(HelloTag.CORRELATION_ID, 16, 16),
        HeaderSpec(HelloTag.TRACE_PARENT, 1, 64),
        HeaderSpec(HelloTag.IDEMPOTENCY_KEY, 1, 32),
        HeaderSpec(HelloTag.ACCEPT_TYPES, 1, 256),
        HeaderSpec(HelloTag.SCHEMA_ID, 1, 128),
        HeaderSpec(HelloTag.PRIORITY, 1, 1),
        HeaderSpec(HelloTag.INITIAL_CREDIT, 4, 4),
    )
)


def _ascii(text: object, name: str, lo: int, hi: int) -> bytes:
    if not isinstance(text, str):
        raise malformed(f"{name} must be str")
    try:
        raw = text.encode("ascii")
    except UnicodeEncodeError:
        raise malformed(f"{name} must be ascii") from None
    if not lo <= len(raw) <= hi or any(b < 0x21 or b > 0x7E for b in raw):
        raise malformed(f"{name} invalid")
    return raw


def _decode_ascii(raw: bytes, name: str) -> str:
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:
        raise malformed(f"{name} must be ascii") from None


@dataclass(frozen=True, slots=True)
class ChannelHello:
    mode: Mode
    method: str = ""
    content_type: str = "application/cbor"
    deadline_ms: int = 0
    correlation_id: bytes = b""
    traceparent: str = ""
    idempotency_key: bytes = b""
    accept_types: tuple[str, ...] = ()
    schema_id: str = ""
    priority: int = 0
    initial_credit: int = 0
    extensions: tuple[TLVEntry, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.mode, Mode):
            raise malformed("mode")
        if not self.method:
            raise malformed("method required")
        _ascii(self.method, "method", 1, 128)
        _ascii(self.content_type, "content_type", 1, 64)
        if type(self.deadline_ms) is not int or not 0 <= self.deadline_ms <= 0xFFFFFFFF:
            raise malformed("deadline_ms")
        if self.correlation_id and (
            type(self.correlation_id) is not bytes or len(self.correlation_id) != 16
        ):
            raise malformed("correlation_id")
        if self.traceparent:
            _ascii(self.traceparent, "traceparent", 1, 64)
        if type(self.idempotency_key) is not bytes or len(self.idempotency_key) > 32:
            raise malformed("idempotency_key")
        if not isinstance(self.accept_types, tuple):
            raise malformed("accept_types")
        if self.accept_types:
            for accept in self.accept_types:
                if "," in accept:
                    raise malformed("accept_type cannot contain comma")
                _ascii(accept, "accept_type", 1, 64)
            _ascii(",".join(self.accept_types), "accept_types", 1, 256)
        if self.schema_id:
            _ascii(self.schema_id, "schema_id", 1, 128)
        if type(self.priority) is not int or not 0 <= self.priority <= 7:
            raise malformed("priority")
        if not isinstance(self.extensions, tuple):
            raise malformed("extensions must be tuple")
        for ext in self.extensions:
            if not isinstance(ext, TLVEntry) or ext.tag < 0x1000:
                raise malformed("extension tag must be >= 0x1000")
        if type(self.initial_credit) is not int or not 0 <= self.initial_credit <= 0x7FFFFFFF:
            raise ProtocolError(Status.MALFORMED, "initial_credit out of range")
        if self.initial_credit and self.mode is not Mode.BIDI:
            raise ProtocolError(Status.MALFORMED, "INITIAL_CREDIT only valid for BIDI")

    def extension(self, tag: int) -> bytes | None:
        for ext in self.extensions:
            if ext.tag == tag:
                return ext.value
        return None

    def encode(self, registry: HeaderRegistry = HELLO_REGISTRY) -> bytes:

        fields: list[TLVEntry] = [
            TLVEntry(HelloTag.MODE, bytes((self.mode,)), True),
            TLVEntry(
                HelloTag.CONTENT_TYPE,
                _ascii(self.content_type, "content_type", 1, 64),
                True,
            ),
        ]
        if self.method:
            fields.append(TLVEntry(HelloTag.METHOD, _ascii(self.method, "method", 1, 128), True))
        if self.deadline_ms:
            fields.append(TLVEntry(HelloTag.DEADLINE_MS, _U32.pack(self.deadline_ms)))
        if self.correlation_id:
            fields.append(TLVEntry(HelloTag.CORRELATION_ID, self.correlation_id))
        if self.traceparent:
            fields.append(
                TLVEntry(
                    HelloTag.TRACE_PARENT,
                    _ascii(self.traceparent, "traceparent", 1, 64),
                )
            )
        if self.idempotency_key:
            fields.append(TLVEntry(HelloTag.IDEMPOTENCY_KEY, self.idempotency_key))
        if self.accept_types:
            fields.append(
                TLVEntry(
                    HelloTag.ACCEPT_TYPES,
                    _ascii(",".join(self.accept_types), "accept_types", 1, 256),
                )
            )
        if self.schema_id:
            fields.append(
                TLVEntry(
                    HelloTag.SCHEMA_ID,
                    _ascii(self.schema_id, "schema_id", 1, 128),
                )
            )
        if self.priority:
            fields.append(TLVEntry(HelloTag.PRIORITY, bytes((self.priority,))))
        if self.initial_credit:
            fields.append(TLVEntry(HelloTag.INITIAL_CREDIT, _U32.pack(self.initial_credit)))

        fields.extend(self.extensions)
        return registry.encode(
            fields, max_bytes=MAX_HELLO_BYTES, max_fields=32, scope=HeaderScope.HELLO
        )

    @classmethod
    def decode(
        cls,
        raw: bytes,
        registry: HeaderRegistry = HELLO_REGISTRY,
    ) -> ChannelHello:
        if type(raw) is not bytes or not raw:
            raise malformed("empty hello")
        fields = registry.decode(
            raw, max_bytes=MAX_HELLO_BYTES, max_fields=32, scope=HeaderScope.HELLO
        )
        by_tag: dict[int, bytes] = {}
        ext: list[TLVEntry] = []
        for entry in fields:
            if int(entry.tag) in _KNOWN:
                by_tag[int(entry.tag)] = entry.value
            else:
                ext.append(entry)

        for required in (HelloTag.MODE, HelloTag.CONTENT_TYPE, HelloTag.METHOD):
            if int(required) not in by_tag:
                raise malformed(f"missing hello field {required.name}")

        try:
            mode = Mode(by_tag[int(HelloTag.MODE)][0])
        except (ValueError, IndexError):
            raise malformed("invalid mode") from None

        content_type = _decode_ascii(by_tag[int(HelloTag.CONTENT_TYPE)], "content_type")
        method = (
            _decode_ascii(by_tag[int(HelloTag.METHOD)], "method")
            if int(HelloTag.METHOD) in by_tag
            else ""
        )
        deadline_ms = (
            _U32.unpack(by_tag[int(HelloTag.DEADLINE_MS)])[0]
            if int(HelloTag.DEADLINE_MS) in by_tag
            else 0
        )
        correlation_id = by_tag.get(int(HelloTag.CORRELATION_ID), b"")
        traceparent = (
            _decode_ascii(by_tag[int(HelloTag.TRACE_PARENT)], "traceparent")
            if int(HelloTag.TRACE_PARENT) in by_tag
            else ""
        )
        idempotency_key = by_tag.get(int(HelloTag.IDEMPOTENCY_KEY), b"")
        accept_raw = by_tag.get(int(HelloTag.ACCEPT_TYPES), b"")
        accept = tuple(_decode_ascii(accept_raw, "accept_types").split(",")) if accept_raw else ()
        schema_id = (
            _decode_ascii(by_tag[int(HelloTag.SCHEMA_ID)], "schema_id")
            if int(HelloTag.SCHEMA_ID) in by_tag
            else ""
        )
        priority = by_tag[int(HelloTag.PRIORITY)][0] if int(HelloTag.PRIORITY) in by_tag else 0
        initial_credit = (
            _U32.unpack(by_tag[int(HelloTag.INITIAL_CREDIT)])[0]
            if int(HelloTag.INITIAL_CREDIT) in by_tag
            else 0
        )

        hello = cls(
            mode=mode,
            method=method,
            content_type=content_type,
            deadline_ms=deadline_ms,
            correlation_id=correlation_id,
            traceparent=traceparent,
            idempotency_key=idempotency_key,
            accept_types=accept,
            schema_id=schema_id,
            priority=priority,
            initial_credit=initial_credit,
            extensions=tuple(ext),
        )
        if hello.encode(registry) != raw:
            raise malformed("non-canonical ChannelHello")
        return hello
