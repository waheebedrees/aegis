"""Canonical error types and status codes for all Aegis layers.

Single `Status` enum. Single `AegisError` hierarchy. One code→status
table per error class, so the mapping lives next to the raise site.

Layers:
    L2 (crypto)      import this; raise DeadlineExceeded or nothing.
    L3 (transport)   raise SetupError (pre-session) or TransportError.
    L4 (stream)      raise StreamError (stream-scoped) or TransportError.
    L5 (channel)     receive ChannelError from to_channel_error().
    L6 (capchain)    translate its own codes into ChannelError too.

Do not define another Status enum. Do not define another _CODE_STATUS
table outside this file. Do not raise bare Exception() in libs/proto
or libs/transport.
"""

from __future__ import annotations

import enum
from typing import ClassVar

__all__ = [
    "IDEMPOTENT_ONLY_RETRY",
    "RETRYABLE",
    "AegisError",
    "ChannelError",
    "DeadlineExceeded",
    "ProtocolError",
    "ProtocolViolation",
    "RemoteError",
    "Scope",
    "Status",
    "StreamError",
    "TLSSetupError",
    "TransportError",
    "close_reason",
    "safe_text",
    "status_for_stream_code",
    "status_for_transport_code",
    "status_from_wire",
    "to_channel_error",
]


_MAX_WIRE = 0xFFFF


class Status(enum.IntEnum):
    """Wire status. Dense and append-only. Values are u16 on the wire."""

    OK = 0
    CANCELLED = 1
    INVALID_ARGUMENT = 2
    DEADLINE_EXCEEDED = 3
    NOT_FOUND = 4
    ALREADY_EXISTS = 5
    PERMISSION_DENIED = 6
    RESOURCE_EXHAUSTED = 7
    FAILED_PRECONDITION = 8
    ABORTED = 9
    OUT_OF_RANGE = 10
    UNIMPLEMENTED = 11
    INTERNAL = 12
    UNAVAILABLE = 13
    DATA_LOSS = 14
    UNAUTHENTICATED = 15
    UNSUPPORTED_MEDIA = 16
    MALFORMED = 17
    POLICY_DENIED = 18

    @classmethod
    def valid(cls, value: object) -> bool:
        return type(value) is int and 0 <= value <= cls.POLICY_DENIED



RETRYABLE = frozenset(
    {
        Status.UNAVAILABLE,
        Status.RESOURCE_EXHAUSTED,
        Status.ABORTED,
        Status.DEADLINE_EXCEEDED,
    }
)
IDEMPOTENT_ONLY_RETRY = frozenset({Status.INTERNAL, Status.DATA_LOSS})


class Scope(enum.Enum):
    CALLER = "caller"
    STREAM = "stream"
    CONNECTION = "connection"


def safe_text(text: object, limit: int = 128) -> str:
    """Printable ASCII, length-capped. Never raises."""
    return "".join(c if " " <= c <= "~" else "_" for c in str(text)[:limit])


def _is_retryable(status: Status) -> bool:
    return status in RETRYABLE


# base


class AegisError(Exception):
    """All Aegis-layer failures derive from this."""

    __slots__ = ("code", "detail", "notify", "retryable", "scope", "status")

    def __init__(
        self,
        status: Status,
        code: str,
        detail: str = "",
        *,
        scope: Scope,
        retryable: bool | None = None,
        notify: bool = False,
    ) -> None:
        self.status = Status(status)
        self.code = safe_text(code, 48)
        self.detail = safe_text(detail, 256)
        self.scope = scope
        self.retryable = _is_retryable(self.status) if retryable is None else bool(retryable)
        self.notify = bool(notify)
        super().__init__(str(self))

    def __str__(self) -> str:
        base = f"{self.status.name}/{self.code}"
        return f"{base}: {self.detail}" if self.detail else base

    @property
    def fatal(self) -> bool:
        return self.scope is Scope.CONNECTION
    
    @property
    def message(self):
        return self.detail

# Setup (TLS / SPIFFE / handshake pre-session)


class TLSSetupError(AegisError):
    """Connection setup failure. No session exists yet; nothing to notify."""

    _CODE_STATUS: ClassVar[dict[str, Status]] = {
        # TLS envelope
        "SOCKET_NOT_TLS": Status.INVALID_ARGUMENT,
        "NO_CIPHER": Status.FAILED_PRECONDITION,
        "FORBIDDEN_CIPHER": Status.FAILED_PRECONDITION,
        "TLS_VERSION": Status.FAILED_PRECONDITION,
        "ALPN": Status.FAILED_PRECONDITION,
        "TLS_CONTEXT": Status.FAILED_PRECONDITION,
        "VERIFY_MODE": Status.FAILED_PRECONDITION,
        "CHECK_HOSTNAME": Status.FAILED_PRECONDITION,
        # Peer certificate
        "PEER_NOT_VERIFIED": Status.UNAUTHENTICATED,
        "PEER_NO_CERT": Status.UNAUTHENTICATED,
        "CERT_PARSE": Status.UNAUTHENTICATED,
        "CERT_EMPTY_VALIDITY": Status.UNAUTHENTICATED,
        "CERT_NOT_YET_VALID": Status.UNAUTHENTICATED,
        "CERT_EXPIRED": Status.UNAUTHENTICATED,
        # SPIFFE SAN
        "SAN_MISSING": Status.UNAUTHENTICATED,
        "SAN_PARSE_FAILED": Status.UNAUTHENTICATED,
        "SPIFFE_SAN_COUNT": Status.UNAUTHENTICATED,
        "SPIFFE_SAN_INVALID": Status.UNAUTHENTICATED,
        "TRUST_DOMAIN": Status.UNAUTHENTICATED,
        "SELF_LOOP": Status.PERMISSION_DENIED,
        "TARGET_MISMATCH": Status.PERMISSION_DENIED,
        "NOT_AUTHORIZED": Status.PERMISSION_DENIED,
        # Adapter bugs (our fault, not the peer's)
        "ADAPTER": Status.INVALID_ARGUMENT,
        "BAD_PEER_ID": Status.INTERNAL,
        "AUTHORIZER_RAISED": Status.INTERNAL,
        "EXPORT_FAILED": Status.INTERNAL,
        "BAD_EXPORTER_LABEL": Status.INTERNAL,
        "BAD_EXPORTER_LENGTH": Status.INTERNAL,
    }

    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        status: Status | None = None,
        retryable: bool | None = None,
    ) -> None:
        resolved = status if status is not None else self._CODE_STATUS.get(code, Status.INTERNAL)
        super().__init__(
            resolved,
            code,
            detail,
            scope=Scope.CONNECTION,
            retryable=retryable,
            notify=False,
        )


# Transport (post-handshake connection-fatal)


class TransportError(AegisError):
    """Connection-fatal. `notify` says whether a CLOSE frame may be sent."""

    _CODE_STATUS: ClassVar[dict[str, Status]] = {
        # Handshake (post TLS, wire-level)
        "HANDSHAKE_TIMEOUT": Status.DEADLINE_EXCEEDED,
        "HANDSHAKE_EOF": Status.UNAVAILABLE,
        "HANDSHAKE_WRITE": Status.UNAVAILABLE,
        "HANDSHAKE_ABORTED": Status.ABORTED,
        "EXPECTED_HELLO": Status.FAILED_PRECONDITION,
        "DUPLICATE_HELLO": Status.MALFORMED,
        "VERSION": Status.FAILED_PRECONDITION,
        "FEATURES": Status.FAILED_PRECONDITION,
        "MAX_FRAME": Status.FAILED_PRECONDITION,
        "STREAM_WINDOW": Status.FAILED_PRECONDITION,
        "MAX_STREAMS": Status.FAILED_PRECONDITION,
        # Frame / protocol
        "BAD_HELLO": Status.MALFORMED,
        "UNEXPECTED_OPEN": Status.MALFORMED,
        "BAD_STREAM_ID": Status.MALFORMED,
        "BAD_OPEN": Status.MALFORMED,
        "BAD_CHUNK": Status.MALFORMED,
        "BAD_WINDOW_UPDATE": Status.MALFORMED,
        "BAD_CANCEL": Status.MALFORMED,
        "BAD_CLOSE": Status.MALFORMED,
        "UNHANDLED_FRAME": Status.UNIMPLEMENTED,
        "UNSOLICITED_PONG": Status.MALFORMED,
        "UNKNOWN_STREAM": Status.MALFORMED,
        "DATA_AFTER_FIN": Status.MALFORMED,
        "SEQ": Status.MALFORMED,
        "CREDIT_OVERRUN": Status.MALFORMED,
        "FLOW_CONTROL": Status.MALFORMED,
        # Resource / liveness
        "STREAM_LIMIT": Status.RESOURCE_EXHAUSTED,
        "STALE_FLOOD": Status.RESOURCE_EXHAUSTED,
        "PING_TIMEOUT": Status.DEADLINE_EXCEEDED,
        # Peer / self
        "PEER_CLOSE": Status.UNAVAILABLE,
        "PEER_ERROR": Status.INTERNAL,
        "READ_CLOSED": Status.UNAVAILABLE,
        "WRITE_CLOSED": Status.UNAVAILABLE,
        "LOCAL_CLOSE": Status.OK,
        "STOPPED": Status.INTERNAL,
        "SUPERVISOR_CANCELLED": Status.CANCELLED,
        # Bugs
        "READER_CRASH": Status.INTERNAL,
        "CONTROL_CRASH": Status.INTERNAL,
        "PING_CRASH": Status.INTERNAL,
        "EXPIRY_CRASH": Status.INTERNAL,
        "SPAWN_FAILED": Status.INTERNAL,
        "HANDLER_ERROR": Status.INTERNAL,
        "HANDLER_CRASH": Status.INTERNAL,
    }

    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        status: Status | None = None,
        notify: bool = True,
        retryable: bool | None = None,
    ) -> None:
        resolved = status if status is not None else self._CODE_STATUS.get(code, Status.INTERNAL)
        super().__init__(
            resolved,
            code,
            detail,
            scope=Scope.CONNECTION,
            retryable=retryable,
            notify=notify,
        )


class ProtocolViolation(TransportError):
    """Behaviour a compliant peer can never produce. Never retryable."""

    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        status: Status | None = None,
        notify: bool = True,
    ) -> None:
        super().__init__(
            code,
            detail,
            status=status,
            notify=notify,
            retryable=False,
        )


# Stream (stream-scoped; connection stays up)


class StreamError(AegisError):
    """Stream reset or caller misuse. Connection stays up."""

    _CODE_STATUS: ClassVar[dict[str, Status]] = {
        # Caller misuse
        "BAD_DATA": Status.INVALID_ARGUMENT,
        "BAD_FIN": Status.INVALID_ARGUMENT,
        "BAD_KIND": Status.INVALID_ARGUMENT,
        "EMPTY_CHUNK": Status.INVALID_ARGUMENT,
        "CHUNK_TOO_LARGE": Status.OUT_OF_RANGE,
        "CHUNK_EXCEEDS_WINDOW": Status.OUT_OF_RANGE,
        "FRAME_TOO_LARGE_FOR_PEER": Status.OUT_OF_RANGE,
        "NO_ROOM": Status.RESOURCE_EXHAUSTED,
        # Precondition / state
        "SEND_CLOSED": Status.FAILED_PRECONDITION,
        "ALREADY_ACTIVE": Status.FAILED_PRECONDITION,
        "ROLE": Status.PERMISSION_DENIED,
        "CONN_CLOSED": Status.UNAVAILABLE,
        # Deadlines
        "RECV_TIMEOUT": Status.DEADLINE_EXCEEDED,
        "CREDIT_TIMEOUT": Status.DEADLINE_EXCEEDED,
        "ACCEPT_TIMEOUT": Status.DEADLINE_EXCEEDED,
        "OPEN_TIMEOUT": Status.DEADLINE_EXCEEDED,
        # Peer / cancellation
        "RESET": Status.CANCELLED,
        "PEER_CLOSE": Status.UNAVAILABLE,
        "PEER_ERROR": Status.INTERNAL,
        # Security
        "MAC_MISMATCH": Status.UNAUTHENTICATED,
        "VERIFY_FAILED": Status.UNAUTHENTICATED,
        # Protocol / consistency
        "SEQ": Status.MALFORMED,
        "FLOW_CONTROL": Status.RESOURCE_EXHAUSTED,
        "STREAM_LIMIT": Status.RESOURCE_EXHAUSTED,
        "STREAM_ID_EXHAUSTED": Status.RESOURCE_EXHAUSTED,
        "BODY_TOO_LARGE": Status.RESOURCE_EXHAUSTED,
        # Local invariants (our bugs)
        "SEQ_EXHAUSTED": Status.INTERNAL,
        "SIGN_FAILED": Status.INTERNAL,
        "BAD_MAC": Status.INTERNAL,
        "BAD_SIGNER": Status.INTERNAL,
        "READ_CLOSED": Status.UNAVAILABLE,
        "WRITE_CLOSED": Status.UNAVAILABLE,
        "PEER_CLOSE": Status.UNAVAILABLE,
        "CONN_CLOSED": Status.UNAVAILABLE,
        "CONNECTION_LOST": Status.UNAVAILABLE,
    }

    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        status: Status | None = None,
        scope: Scope = Scope.STREAM,
        retryable: bool | None = None,
    ) -> None:
        if scope is Scope.CONNECTION:
            raise ValueError("StreamError cannot have CONNECTION scope; use TransportError")
        resolved = status if status is not None else self._CODE_STATUS.get(code, Status.INTERNAL)
        super().__init__(
            resolved,
            code,
            detail,
            scope=scope,
            retryable=retryable,
            notify=False,
        )


class DeadlineExceeded(AegisError):
    def __init__(self, op: str, *, scope: Scope = Scope.CALLER) -> None:
        super().__init__(
            Status.DEADLINE_EXCEEDED,
            "DEADLINE",
            op,
            scope=scope,
            retryable=True,
            notify=False,
        )


# Channel (L5+ surface; what upper layers see)


class ChannelError(AegisError):
    """Boundary surface. Upper layers catch this, not StreamError."""

    __slots__ = ()

    def __init__(
        self,
        status: Status,
        detail: str = "",
        code: str = "CHANNEL",
        *,
        retryable: bool | None = None,
    ) -> None:
        super().__init__(
            status,
            code,
            detail,
            scope=Scope.CALLER,
            retryable=retryable,
            notify=False,
        )


class ProtocolError(ChannelError):
    """Local misuse or peer contract violation, surfaced to the caller."""


class RemoteError(ChannelError):
    """Peer terminated the operation with a non-OK status."""

    __slots__ = ("error_detail", "not_executed", "raw_status", "retry_after_ms")

    def __init__(
        self,
        status: Status,
        detail: str = "",
        code: str = "REMOTE",
        *,
        retry_after_ms: int = 0,
        error_detail: bytes = b"",
        not_executed: bool = False,
        raw_status: int | None = None,
    ) -> None:
        super().__init__(status, detail, code=code)
        self.retry_after_ms = retry_after_ms
        self.error_detail = error_detail
        self.not_executed = bool(not_executed)
        self.raw_status = int(self.status) if raw_status is None else int(raw_status)


def close_reason(err: AegisError) -> str:
    """Wire-safe CLOSE body: `STATUS/code`. Value-independent — safe
    across Status renaming because both sides use the name form."""
    return safe_text(f"{err.status.name}/{err.code}", 128)


def status_from_wire(code: int) -> tuple[Status, int]:
    """Deprecated. Only kept if numeric status codes appear on the wire.

    The current CLOSE/CANCEL bodies are string `"STATUS/code"`. If
    anything still parses integer statuses, delete this only after
    confirming no peers use numeric form."""
    if type(code) is not int or not 0 <= code <= _MAX_WIRE:
        raise ValueError("status code out of range")
    try:
        return Status(code), code
    except ValueError:
        return Status.INTERNAL, code


def status_for_stream_code(code: str) -> Status:
    return StreamError._CODE_STATUS.get(code, Status.INTERNAL)


def status_for_transport_code(code: str) -> Status:
    return TransportError._CODE_STATUS.get(code, Status.INTERNAL)


# ── Boundary translator ─────────────────────────────────────────────


def to_channel_error(exc: BaseException) -> ChannelError:
    """Translate anything Aegis raised into the L5 surface.

    This is the only place a ChannelError is constructed from a non-
    ChannelError. Everything above L4 catches ChannelError.
    """
    import asyncio as _asyncio

    if isinstance(exc, ChannelError):
        return exc

    if isinstance(exc, (TimeoutError, _asyncio.TimeoutError)):
        return ProtocolError(Status.DEADLINE_EXCEEDED, "timeout")

    if isinstance(exc, DeadlineExceeded):
        return ProtocolError(Status.DEADLINE_EXCEEDED, exc.detail)

    if isinstance(exc, (TLSSetupError, TransportError)):
        return ProtocolError(exc.status, f"transport:{exc.code}")

    if isinstance(exc, StreamError):
        return ProtocolError(exc.status, f"stream:{exc.code}")

    if isinstance(exc, AegisError):
        return ProtocolError(exc.status, f"aegis:{exc.code}")

    # Never leak str(exc) to callers — can contain peer data.
    return ProtocolError(Status.INTERNAL, type(exc).__name__)


def malformed(message: str) -> ProtocolError:
    """Shorthand for the most common error path."""
    return ProtocolError(Status.MALFORMED, message)


def error(
    status: Status,
    detail: str = "",
) -> ProtocolError:
    return ProtocolError(status, detail)
