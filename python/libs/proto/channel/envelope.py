"""Authoritative envelope codec and wire rule table (spec §3.1).

Layout:
    0       1       2       4       6
    +-------+-------+-------+-------+
    | ver=1 | type  | flags | hlen  |   6-byte prefix
    +-------+-------+-------+-------+
    | headers (hlen bytes, TLV)     |
    +-------------------------------+
    | payload                       |
    +-------------------------------+
"""

from __future__ import annotations

import enum
import struct
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import IntEnum
from types import MappingProxyType

from libs.proto.channel.headers import APP_TAG_MIN, HeaderRegistry, HeaderSpec, HeaderScope as Scope
from libs.proto.channel.tlv import TLVEntry
from libs.proto.errors import ProtocolError, Status, malformed, status_from_wire

__all__ = [
    "APP_TAG_MIN",
    "ENVELOPE_VERSION",
    "MAX_CREDIT",
    "MAX_DETAIL_BYTES",
    "MAX_ENVELOPE_BYTES",
    "MAX_ERROR_MSG_LEN",
    "MAX_HDR_BYTES",
    "MAX_WIRE_HDR_BYTES",
    "MESSAGE_REGISTRY",
    "PREFIX_LEN",
    "ControlFrame",
    "Envelope",
    "HeaderRegistry",
    "HeaderTag",
    "MsgFlag",
    "MsgType",
    "Terminal",
    "decode_envelope",
    "encode_envelope",
    "make_control_headers",
    "make_credit_envelope",
    "make_end_headers",
    "parse_credit",
]

_PREFIX = struct.Struct(">BBHH")
_U16 = struct.Struct(">H")
_U32 = struct.Struct(">I")
_U64 = struct.Struct(">Q")

MAX_DETAIL_BYTES = 1024
PREFIX_LEN = _PREFIX.size  # 6
ENVELOPE_VERSION = 1
MAX_ENVELOPE_BYTES = 60 * 1024
MAX_WIRE_HDR_BYTES = MAX_ENVELOPE_BYTES - PREFIX_LEN
MAX_HDR_BYTES = 4096
MAX_ERROR_MSG_LEN = 256
MAX_CREDIT = 0x7FFFFFFF


class MsgType(enum.IntEnum):
    DATA = 1
    END = 2
    ERROR = 3
    CONTROL = 4
    CREDIT = 5


class MsgFlag:
    NONE = 0x0000
    FRAG_MORE = 0x0001
    COMPRESSED = 0x0002  # reserved, rejected in v1
    CRITICAL = 0x0004
    ALL = FRAG_MORE | COMPRESSED | CRITICAL


class HeaderTag(IntEnum):
    STATUS = 0x0001  # u16, critical, required on END/ERROR
    MESSAGE = 0x0002  # printable ASCII 1..256, END/ERROR
    SCHEMA_ID = 0x0003  # printable ASCII 1..128, DATA
    CONTENT_CODING = 0x0004  # reserved
    SEQ = 0x0005  # u64, DATA
    RETRY_AFTER_MS = 0x0006  # u32 (>= 1), ERROR only
    DETAIL = 0x0007  # opaque 1..1024, ERROR only
    E2E_SEALED = 0x0008  # reserved
    CONTENT_TYPE = 0x0009  # printable ASCII 1..64, DATA
    CREDIT = 0x000A  # u32 (1..0x7FFFFFFF), critical, CREDIT only
    CREDENTIAL_TOKEN = 0x000B  # opaque 1..8192, critical, CONTROL
    CREDENTIAL_POP = 0x000C  # opaque 1..1024, critical, CONTROL
    CONTROL_SEQ = 0x000D  # u64 (>= 1), critical, CONTROL
    DRAIN = 0x000E  # printable ASCII 0..256, critical, CONTROL
    NOT_EXECUTED = 0x000F  # 0 bytes, ERROR only


_RESERVED_HEADER_TAGS = frozenset(
    (
        int(HeaderTag.CONTENT_CODING),
        int(HeaderTag.E2E_SEALED),
    )
)


@dataclass(frozen=True, slots=True)
class _WireTypeSpec:
    scope: Scope
    allow_payload: bool
    allowed_flags: int


_WIRE_SPECS: Mapping[MsgType, _WireTypeSpec] = MappingProxyType(
    {
        MsgType.DATA: _WireTypeSpec(
            scope=Scope.MESSAGE,
            allow_payload=True,
            allowed_flags=MsgFlag.FRAG_MORE | MsgFlag.CRITICAL,
        ),
        MsgType.END: _WireTypeSpec(
            scope=Scope.TRAILER,
            allow_payload=False,
            allowed_flags=MsgFlag.CRITICAL,
        ),
        MsgType.ERROR: _WireTypeSpec(
            scope=Scope.TRAILER,
            allow_payload=False,
            allowed_flags=MsgFlag.CRITICAL,
        ),
        MsgType.CONTROL: _WireTypeSpec(
            scope=Scope.CONTROL,
            allow_payload=False,
            allowed_flags=MsgFlag.CRITICAL,
        ),
        MsgType.CREDIT: _WireTypeSpec(
            scope=Scope.CONTROL,
            allow_payload=False,
            allowed_flags=MsgFlag.CRITICAL,
        ),
    }
)


def _bad(inbound: bool, detail: str) -> ProtocolError:
    return ProtocolError(
        Status.MALFORMED if inbound else Status.INVALID_ARGUMENT,
        detail,
    )


def _unsupported(inbound: bool, detail: str) -> ProtocolError:
    return ProtocolError(
        Status.UNIMPLEMENTED if inbound else Status.INVALID_ARGUMENT,
        detail,
    )


def _validate_u16(value: bytes) -> None:
    if len(value) != 2:
        raise ValueError("u16 length")


def _validate_u32_nonzero(value: bytes) -> None:
    if len(value) != 4 or _U32.unpack(value)[0] == 0:
        raise ValueError("u32 nonzero")


def _validate_u64_nonzero(value: bytes) -> None:
    if len(value) != 8 or _U64.unpack(value)[0] == 0:
        raise ValueError("u64 nonzero")


def _validate_credit(value: bytes) -> None:
    if len(value) != 4 or not 1 <= _U32.unpack(value)[0] <= MAX_CREDIT:
        raise ValueError("credit out of bounds")


def _validate_printable_ascii(min_len: int, max_len: int) -> Callable[[bytes], None]:
    def _v(value: bytes) -> None:
        if not min_len <= len(value) <= max_len:
            raise ValueError("invalid length")
        if any(b < 0x20 or b > 0x7E for b in value):
            raise ValueError("non-printable ASCII")

    return _v


MESSAGE_REGISTRY = HeaderRegistry(
    (
        HeaderSpec(
            HeaderTag.STATUS,
            2,
            2,
            must_be_critical=True,
            scope=Scope.TRAILER,
            contexts=frozenset((int(MsgType.END), int(MsgType.ERROR))),
            validate=_validate_u16,
            name="STATUS",
        ),
        HeaderSpec(
            HeaderTag.MESSAGE,
            1,
            MAX_ERROR_MSG_LEN,
            scope=Scope.TRAILER,
            contexts=frozenset((int(MsgType.END), int(MsgType.ERROR))),
            validate=_validate_printable_ascii(1, MAX_ERROR_MSG_LEN),
            name="MESSAGE",
        ),
        HeaderSpec(
            HeaderTag.SCHEMA_ID,
            1,
            128,
            scope=Scope.MESSAGE,
            contexts=frozenset((int(MsgType.DATA),)),
            validate=_validate_printable_ascii(1, 128),
            name="SCHEMA_ID",
        ),
        HeaderSpec(
            HeaderTag.SEQ,
            8,
            8,
            scope=Scope.MESSAGE,
            contexts=frozenset((int(MsgType.DATA),)),
            name="SEQ",
        ),
        HeaderSpec(
            HeaderTag.RETRY_AFTER_MS,
            4,
            4,
            scope=Scope.TRAILER,
            contexts=frozenset((int(MsgType.ERROR),)),
            validate=_validate_u32_nonzero,
            name="RETRY_AFTER_MS",
        ),
        HeaderSpec(
            HeaderTag.DETAIL,
            1,
            MAX_DETAIL_BYTES,
            scope=Scope.TRAILER,
            contexts=frozenset((int(MsgType.ERROR),)),
            name="DETAIL",
        ),
        HeaderSpec(
            HeaderTag.CONTENT_TYPE,
            1,
            64,
            scope=Scope.MESSAGE,
            contexts=frozenset((int(MsgType.DATA),)),
            validate=_validate_printable_ascii(1, 64),
            name="CONTENT_TYPE",
        ),
        HeaderSpec(
            HeaderTag.CREDIT,
            4,
            4,
            must_be_critical=True,
            scope=Scope.CONTROL,
            contexts=frozenset((int(MsgType.CREDIT),)),
            validate=_validate_credit,
            name="CREDIT",
        ),
        HeaderSpec(
            HeaderTag.CREDENTIAL_TOKEN,
            1,
            8192,
            must_be_critical=True,
            scope=Scope.CONTROL,
            contexts=frozenset((int(MsgType.CONTROL),)),
            name="CREDENTIAL_TOKEN",
        ),
        HeaderSpec(
            HeaderTag.CREDENTIAL_POP,
            1,
            1024,
            must_be_critical=True,
            scope=Scope.CONTROL,
            contexts=frozenset((int(MsgType.CONTROL),)),
            name="CREDENTIAL_POP",
        ),
        HeaderSpec(
            HeaderTag.CONTROL_SEQ,
            8,
            8,
            must_be_critical=True,
            scope=Scope.CONTROL,
            contexts=frozenset((int(MsgType.CONTROL),)),
            validate=_validate_u64_nonzero,
            name="CONTROL_SEQ",
        ),
        HeaderSpec(
            HeaderTag.DRAIN,
            0,
            MAX_ERROR_MSG_LEN,
            must_be_critical=True,
            scope=Scope.CONTROL,
            contexts=frozenset((int(MsgType.CONTROL),)),
            validate=_validate_printable_ascii(0, MAX_ERROR_MSG_LEN),
            name="DRAIN",
        ),
        HeaderSpec(
            HeaderTag.NOT_EXECUTED,
            0,
            0,
            scope=Scope.TRAILER,
            contexts=frozenset((int(MsgType.ERROR),)),
            name="NOT_EXECUTED",
        ),
    )
)


def _validate_prefix(
    msg_type: MsgType,
    flags: int,
    *,
    inbound: bool,
) -> _WireTypeSpec:
    if not isinstance(msg_type, MsgType):
        raise _bad(inbound, "type must be MsgType")
    if not isinstance(flags, int) or isinstance(flags, bool) or not 0 <= flags <= 0xFFFF:
        raise _bad(inbound, "flags must be a u16 integer")
    if flags & ~MsgFlag.ALL:
        raise _bad(inbound, f"unknown envelope flags 0x{flags:04x}")
    if flags & MsgFlag.COMPRESSED:
        raise _unsupported(inbound, "COMPRESSED unsupported in v1")
    spec = _WIRE_SPECS[msg_type]
    if flags & ~spec.allowed_flags:
        raise _bad(inbound, f"flags 0x{flags:04x} not allowed on {msg_type.name}")
    return spec


def _validate_limits(max_hdr_bytes: int, max_hdr_fields: int) -> None:
    if type(max_hdr_bytes) is not int or not 1 <= max_hdr_bytes <= MAX_WIRE_HDR_BYTES:
        raise ValueError("max_hdr_bytes out of bounds")
    if type(max_hdr_fields) is not int or not 1 <= max_hdr_fields <= 256:
        raise ValueError("max_hdr_fields out of bounds")


def _validate_semantic(
    env: Envelope,
    *,
    registry: HeaderRegistry,
    inbound: bool,
) -> None:
    spec = _validate_prefix(env.type, env.flags, inbound=inbound)
    if type(env.payload) is not bytes:
        raise _bad(inbound, "payload must be bytes")
    if type(env.headers) is not tuple:
        raise _bad(inbound, "headers must be a tuple")

    if not spec.allow_payload and env.payload:
        raise _bad(inbound, f"{env.type.name} cannot carry payload")

    for entry in env.headers:
        if not isinstance(entry, TLVEntry):
            raise _bad(inbound, "TLVEntry required")
        if int(entry.tag) in _RESERVED_HEADER_TAGS:
            raise _unsupported(inbound, f"reserved header 0x{int(entry.tag):04x}")
        if (env.flags & MsgFlag.CRITICAL) and int(entry.tag) not in registry:
            raise _unsupported(
                inbound,
                f"unknown header 0x{int(entry.tag):04x} in CRITICAL envelope",
            )

    if env.type in (MsgType.END, MsgType.ERROR):
        Terminal.parse(env.type is MsgType.ERROR, env.headers, inbound=inbound)
    elif env.type is MsgType.CREDIT:
        parse_credit(env, inbound=inbound)
    elif env.type is MsgType.CONTROL:
        ControlFrame.parse(env.headers, inbound=inbound)


@dataclass(frozen=True, slots=True)
class Envelope:
    type: MsgType
    flags: int = MsgFlag.NONE
    headers: tuple[TLVEntry, ...] = ()
    payload: bytes = b""

    @property
    def is_frag_more(self) -> bool:
        return bool(self.flags & MsgFlag.FRAG_MORE)

    @property
    def is_compressed(self) -> bool:
        return bool(self.flags & MsgFlag.COMPRESSED)

    @property
    def is_critical(self) -> bool:
        return bool(self.flags & MsgFlag.CRITICAL)

    @property
    def terminal(self) -> bool:
        return self.type in (MsgType.END, MsgType.ERROR)

    def header(self, tag: int) -> bytes | None:
        for h in self.headers:
            if h.tag == tag:
                return h.value
        return None

    def status(self) -> tuple[Status, int]:
        if not self.terminal:
            raise malformed("STATUS requested on non-terminal envelope")
        term = Terminal.parse(self.type is MsgType.ERROR, self.headers, inbound=True)
        return term.status, int(term.status)

    def encode(
        self,
        registry: HeaderRegistry = MESSAGE_REGISTRY,
        *,
        max_hdr_bytes: int = MAX_HDR_BYTES,
        max_hdr_fields: int = 32,
    ) -> bytes:
        return encode_envelope(
            self,
            registry=registry,
            max_hdr_bytes=max_hdr_bytes,
            max_hdr_fields=max_hdr_fields,
        )

    @classmethod
    def decode(
        cls,
        raw: bytes,
        registry: HeaderRegistry = MESSAGE_REGISTRY,
        *,
        max_hdr_bytes: int = MAX_HDR_BYTES,
        max_hdr_fields: int = 32,
    ) -> Envelope:
        return decode_envelope(
            raw,
            registry=registry,
            max_hdr_bytes=max_hdr_bytes,
            max_hdr_fields=max_hdr_fields,
        )


def encode_envelope(
    env: Envelope,
    registry: HeaderRegistry = MESSAGE_REGISTRY,
    *,
    max_hdr_bytes: int = MAX_HDR_BYTES,
    max_hdr_fields: int = 32,
) -> bytes:
    if not isinstance(env, Envelope):
        raise ProtocolError(Status.INVALID_ARGUMENT, "Envelope required")
    if not isinstance(registry, HeaderRegistry):
        raise TypeError("registry must be a HeaderRegistry")
    _validate_limits(max_hdr_bytes, max_hdr_fields)

    spec = _validate_prefix(env.type, env.flags, inbound=False)
    if type(env.payload) is not bytes:
        raise ProtocolError(Status.INVALID_ARGUMENT, "payload must be bytes")
    if type(env.headers) is not tuple:
        raise ProtocolError(Status.INVALID_ARGUMENT, "headers must be a tuple")
    if len(env.payload) > MAX_ENVELOPE_BYTES - PREFIX_LEN:
        raise ProtocolError(Status.OUT_OF_RANGE, "payload too large")

    _validate_semantic(env, registry=registry, inbound=False)

    hdr = (
        registry.encode(
            env.headers,
            max_bytes=max_hdr_bytes,
            max_fields=max_hdr_fields,
            context=int(env.type),
            scope=spec.scope,
            inbound=False,
        )
        if env.headers
        else b""
    )

    total = PREFIX_LEN + len(hdr) + len(env.payload)
    if total > MAX_ENVELOPE_BYTES:
        raise ProtocolError(Status.OUT_OF_RANGE, f"envelope {total}B exceeds limit")
    return _PREFIX.pack(ENVELOPE_VERSION, int(env.type), env.flags, len(hdr)) + hdr + env.payload


def decode_envelope(
    raw: bytes,
    registry: HeaderRegistry = MESSAGE_REGISTRY,
    *,
    max_hdr_bytes: int = MAX_HDR_BYTES,
    max_hdr_fields: int = 32,
) -> Envelope:
    if not isinstance(registry, HeaderRegistry):
        raise TypeError("registry must be a HeaderRegistry")
    _validate_limits(max_hdr_bytes, max_hdr_fields)

    if type(raw) is not bytes or len(raw) < PREFIX_LEN:
        raise malformed("truncated envelope prefix")
    if len(raw) > MAX_ENVELOPE_BYTES:
        raise ProtocolError(Status.OUT_OF_RANGE, "envelope too large")

    version, kind, flags, hlen = _PREFIX.unpack_from(raw, 0)
    if version != ENVELOPE_VERSION:
        raise malformed(f"unsupported envelope version {version}")
    try:
        msg_type = MsgType(kind)
    except ValueError:
        raise malformed(f"unknown MsgType {kind}") from None

    spec = _validate_prefix(msg_type, flags, inbound=True)

    if PREFIX_LEN + hlen > len(raw):
        raise malformed("truncated envelope headers")
    if hlen > max_hdr_bytes:
        raise ProtocolError(Status.OUT_OF_RANGE, "headers section too large")

    hdr_bytes = raw[PREFIX_LEN : PREFIX_LEN + hlen]
    payload = raw[PREFIX_LEN + hlen :]
    headers = (
        registry.decode(
            hdr_bytes,
            max_bytes=max_hdr_bytes,
            max_fields=max_hdr_fields,
            context=int(msg_type),
            scope=spec.scope,
        )
        if hlen
        else ()
    )
    env = Envelope(type=msg_type, headers=headers, payload=payload, flags=flags)
    _validate_semantic(env, registry=registry, inbound=True)
    return env


def make_end_headers(
    status: Status,
    message: str = "",
    *,
    detail: bytes = b"",
    retry_after_ms: int = 0,
    not_executed: bool = False,
    trailers: Mapping[int, bytes] | None = None,
) -> tuple[TLVEntry, ...]:
    fields: list[TLVEntry] = []
    if not isinstance(message, str):
        raise ProtocolError(Status.INVALID_ARGUMENT, "message must be str")
    if type(detail) is not bytes:
        raise ProtocolError(Status.INVALID_ARGUMENT, "detail must be bytes")
    if len(detail) > MAX_DETAIL_BYTES:
        raise ProtocolError(Status.INVALID_ARGUMENT, "detail too long")
    raw_status = int(status)
    if not Status.valid(raw_status):
        raise ProtocolError(Status.INVALID_ARGUMENT, "invalid status")
    if status is Status.OK and (detail or retry_after_ms or not_executed):
        raise ProtocolError(
            Status.INVALID_ARGUMENT,
            "Status.OK cannot carry detail, retry_after_ms, or NOT_EXECUTED",
        )
    if trailers:
        for tag, value in trailers.items():
            if isinstance(tag, bool) or not isinstance(tag, int):
                raise ProtocolError(Status.INVALID_ARGUMENT, "bad trailer tag")
            tag_i = int(tag)
            if not APP_TAG_MIN <= tag_i <= 0xFFFF:
                raise ProtocolError(
                    Status.INVALID_ARGUMENT,
                    "trailers must use app tags >= 0x1000",
                )
            if type(value) is not bytes or len(value) > 0xFFFF:
                raise ProtocolError(Status.INVALID_ARGUMENT, "bad trailer value")
            fields.append(TLVEntry(tag_i, value))
    fields.append(TLVEntry(int(HeaderTag.STATUS), _U16.pack(raw_status), True))
    if message:
        safe = "".join(c if 0x20 <= ord(c) <= 0x7E else "_" for c in message[:MAX_ERROR_MSG_LEN])
        fields.append(TLVEntry(int(HeaderTag.MESSAGE), safe.encode("ascii")))
    if retry_after_ms:
        if type(retry_after_ms) is not int or not 1 <= retry_after_ms <= 0xFFFFFFFF:
            raise ProtocolError(Status.INVALID_ARGUMENT, "retry_after_ms")
        fields.append(TLVEntry(int(HeaderTag.RETRY_AFTER_MS), _U32.pack(retry_after_ms)))
    if detail:
        fields.append(TLVEntry(int(HeaderTag.DETAIL), detail))
    if not_executed:
        fields.append(TLVEntry(int(HeaderTag.NOT_EXECUTED), b""))
    return tuple(sorted(fields, key=lambda e: int(e.tag)))


def make_credit_envelope(credits: int) -> Envelope:
    if type(credits) is not int or not 1 <= credits <= MAX_CREDIT:
        raise ProtocolError(Status.INVALID_ARGUMENT, f"credits must be in 1..{MAX_CREDIT}")
    return Envelope(
        MsgType.CREDIT,
        headers=(TLVEntry(int(HeaderTag.CREDIT), _U32.pack(credits), True),),
    )


def parse_credit(env: Envelope, *, inbound: bool = True) -> int:
    if env.type is not MsgType.CREDIT:
        raise _bad(inbound, "expected CREDIT envelope")
    if len(env.headers) != 1:
        raise _bad(inbound, "CREDIT requires exactly 1 header")
    entry = env.headers[0]
    if int(entry.tag) != int(HeaderTag.CREDIT) or not entry.critical or len(entry.value) != 4:
        raise _bad(inbound, "invalid CREDIT header")
    credits = _U32.unpack(entry.value)[0]
    if not 1 <= credits <= MAX_CREDIT:
        raise _bad(inbound, "CREDIT out of range")
    return credits


def make_control_headers(
    *,
    seq: int | None = None,
    credential_token: bytes = b"",
    credential_pop: bytes = b"",
    drain_reason: str | None = None,
    extensions: tuple[TLVEntry, ...] = (),
) -> tuple[TLVEntry, ...]:
    fields: list[TLVEntry] = []
    if credential_token or credential_pop:
        if not credential_token or type(credential_token) is not bytes:
            raise ProtocolError(Status.INVALID_ARGUMENT, "credential_token required")
        if type(credential_pop) is not bytes:
            raise ProtocolError(Status.INVALID_ARGUMENT, "credential_pop must be bytes")
        if seq is None or type(seq) is not int or not 1 <= seq <= 0xFFFFFFFFFFFFFFFF:
            raise ProtocolError(
                Status.INVALID_ARGUMENT,
                "positive seq required for credential update",
            )
        fields.append(TLVEntry(int(HeaderTag.CREDENTIAL_TOKEN), credential_token, True))
        if credential_pop:
            fields.append(TLVEntry(int(HeaderTag.CREDENTIAL_POP), credential_pop, True))
    if seq is not None:
        if type(seq) is not int or not 1 <= seq <= 0xFFFFFFFFFFFFFFFF:
            raise ProtocolError(Status.INVALID_ARGUMENT, "invalid control seq")
        fields.append(TLVEntry(int(HeaderTag.CONTROL_SEQ), _U64.pack(seq), True))
    if drain_reason is not None:
        if not isinstance(drain_reason, str):
            raise ProtocolError(Status.INVALID_ARGUMENT, "drain_reason must be str")
        safe = "".join(
            c if 0x20 <= ord(c) <= 0x7E else "_" for c in drain_reason[:MAX_ERROR_MSG_LEN]
        )
        fields.append(TLVEntry(int(HeaderTag.DRAIN), safe.encode("ascii"), True))
    for ext in extensions:
        if not isinstance(ext, TLVEntry) or int(ext.tag) < APP_TAG_MIN:
            raise ProtocolError(
                Status.INVALID_ARGUMENT,
                "control extension tags must be >= 0x1000",
            )
        fields.append(ext)
    if not fields:
        raise ProtocolError(Status.INVALID_ARGUMENT, "CONTROL requires at least 1 header")
    return tuple(sorted(fields, key=lambda e: int(e.tag)))


@dataclass(frozen=True, slots=True)
class ControlFrame:
    seq: int | None = None
    credential_token: bytes = b""
    credential_pop: bytes = b""
    drain: bool = False
    drain_reason: str = ""
    extensions: Mapping[int, bytes] = field(default_factory=dict)

    @classmethod
    def parse(
        cls,
        headers: tuple[TLVEntry, ...],
        *,
        inbound: bool = True,
    ) -> ControlFrame:
        if not headers:
            raise _bad(inbound, "empty CONTROL envelope")
        by_tag: dict[int, TLVEntry] = {}
        for entry in headers:
            if not isinstance(entry, TLVEntry):
                raise _bad(inbound, "TLVEntry required")
            tag = int(entry.tag)
            if tag in by_tag:
                raise _bad(inbound, f"duplicate header 0x{tag:04x}")
            if tag in _RESERVED_HEADER_TAGS:
                raise _unsupported(inbound, f"reserved header 0x{tag:04x}")
            by_tag[tag] = entry

        token_entry = by_tag.get(int(HeaderTag.CREDENTIAL_TOKEN))
        pop_entry = by_tag.get(int(HeaderTag.CREDENTIAL_POP))
        seq_entry = by_tag.get(int(HeaderTag.CONTROL_SEQ))
        drain_entry = by_tag.get(int(HeaderTag.DRAIN))

        if pop_entry is not None and token_entry is None:
            raise _bad(inbound, "CREDENTIAL_POP without CREDENTIAL_TOKEN")
        if token_entry is not None and seq_entry is None:
            raise _bad(inbound, "CREDENTIAL_TOKEN requires CONTROL_SEQ")

        seq: int | None = None
        if seq_entry is not None:
            if len(seq_entry.value) != 8 or not seq_entry.critical:
                raise _bad(inbound, "invalid CONTROL_SEQ")
            seq = _U64.unpack(seq_entry.value)[0]
            if seq == 0:
                raise _bad(inbound, "CONTROL_SEQ must be >= 1")

        token = b""
        if token_entry is not None:
            if not token_entry.critical or not 1 <= len(token_entry.value) <= 8192:
                raise _bad(inbound, "invalid CREDENTIAL_TOKEN")
            token = token_entry.value

        pop = b""
        if pop_entry is not None:
            if not pop_entry.critical or not 1 <= len(pop_entry.value) <= 1024:
                raise _bad(inbound, "invalid CREDENTIAL_POP")
            pop = pop_entry.value

        drain = drain_entry is not None
        drain_reason = ""
        if drain_entry is not None:
            if not drain_entry.critical:
                raise _bad(inbound, "DRAIN must be critical")
            raw_reason = drain_entry.value
            if len(raw_reason) > MAX_ERROR_MSG_LEN or any(b < 0x20 or b > 0x7E for b in raw_reason):
                raise _bad(inbound, "DRAIN reason must be printable ASCII")
            drain_reason = raw_reason.decode("ascii")

        core_tags = {
            int(HeaderTag.CREDENTIAL_TOKEN),
            int(HeaderTag.CREDENTIAL_POP),
            int(HeaderTag.CONTROL_SEQ),
            int(HeaderTag.DRAIN),
        }
        ext: dict[int, bytes] = {}
        for tag, entry in by_tag.items():
            if tag in core_tags:
                continue
            if tag < APP_TAG_MIN:
                raise _bad(inbound, f"unknown core CONTROL header 0x{tag:04x}")
            ext[tag] = entry.value

        return cls(
            seq=seq,
            credential_token=token,
            credential_pop=pop,
            drain=drain,
            drain_reason=drain_reason,
            extensions=MappingProxyType(ext),
        )


@dataclass(frozen=True, slots=True)
class Terminal:
    status: Status
    message: str = ""
    retry_after_ms: int = 0
    detail: bytes = b""
    not_executed: bool = False
    raw_status: int | None = None
    trailers: Mapping[int, bytes] = field(default_factory=dict)

    @classmethod
    def parse(
        cls,
        is_error: bool,
        headers: tuple[TLVEntry, ...],
        *,
        inbound: bool = True,
    ) -> Terminal:
        if type(is_error) is not bool:
            raise ValueError("is_error must be bool")
        by_tag: dict[int, TLVEntry] = {}
        for entry in headers:
            if not isinstance(entry, TLVEntry):
                raise _bad(inbound, "TLVEntry required")
            tag = int(entry.tag)
            if tag in by_tag:
                raise _bad(inbound, f"duplicate header 0x{tag:04x}")
            if tag in _RESERVED_HEADER_TAGS:
                raise _unsupported(inbound, f"reserved header 0x{tag:04x}")
            by_tag[tag] = entry

        status_entry = by_tag.get(int(HeaderTag.STATUS))
        if status_entry is None:
            raise _bad(inbound, "terminal requires STATUS")
        if len(status_entry.value) != 2 or not status_entry.critical:
            raise _bad(inbound, "STATUS must be 2-byte critical header")
        value = _U16.unpack(status_entry.value)[0]
        status, raw_status = status_from_wire(value)
        if is_error and status is Status.OK:
            raise _bad(inbound, "ERROR cannot carry Status.OK")
        if not is_error and status is not Status.OK:
            raise _bad(inbound, "end requires  Status.OK")
        msg_entry = by_tag.get(int(HeaderTag.MESSAGE))
        message = ""
        if msg_entry is not None:
            raw_msg = msg_entry.value
            if not 1 <= len(raw_msg) <= MAX_ERROR_MSG_LEN or any(
                b < 0x20 or b > 0x7E for b in raw_msg
            ):
                raise _bad(inbound, "MESSAGE not printable ASCII")
            message = raw_msg.decode("ascii")

        retry_entry = by_tag.get(int(HeaderTag.RETRY_AFTER_MS))
        retry = 0
        if retry_entry is not None:
            if not is_error:
                raise _bad(inbound, "RETRY_AFTER_MS requires ERROR")
            if len(retry_entry.value) != 4:
                raise _bad(inbound, "RETRY_AFTER_MS must be 4 bytes")
            retry = _U32.unpack(retry_entry.value)[0]
            if retry == 0:
                raise _bad(inbound, "RETRY_AFTER_MS must be > 0")

        detail_entry = by_tag.get(int(HeaderTag.DETAIL))
        detail = b""
        if detail_entry is not None:
            if not is_error:
                raise _bad(inbound, "DETAIL requires ERROR")
            if not 1 <= len(detail_entry.value) <= MAX_DETAIL_BYTES:
                raise _bad(inbound, "DETAIL length out of bounds")
            detail = detail_entry.value

        not_exec_entry = by_tag.get(int(HeaderTag.NOT_EXECUTED))
        not_executed = False
        if not_exec_entry is not None:
            if not is_error:
                raise _bad(inbound, "NOT_EXECUTED requires ERROR")
            if not_exec_entry.value:
                raise _bad(inbound, "NOT_EXECUTED must be 0 bytes")
            not_executed = True

        core_tags = {
            int(HeaderTag.STATUS),
            int(HeaderTag.MESSAGE),
            int(HeaderTag.RETRY_AFTER_MS),
            int(HeaderTag.DETAIL),
            int(HeaderTag.NOT_EXECUTED),
        }
        trailers: dict[int, bytes] = {}
        for tag, entry in by_tag.items():
            if tag in core_tags:
                continue
            if tag < APP_TAG_MIN:
                raise _bad(inbound, f"unknown core trailer 0x{tag:04x}")
            trailers[tag] = entry.value

        return cls(
            status=status,
            message=message,
            retry_after_ms=retry,
            detail=detail,
            not_executed=not_executed,
            raw_status=raw_status,
            trailers=MappingProxyType(trailers),
        )
