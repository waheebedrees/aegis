"""Mode-enforced, deadline-aware messaging over one L4 stream.

Concurrency model
A Channel is safe for concurrent asyncio tasks on the same event loop.
It is not thread-safe.

Protocol model

* The send lock serializes complete messages and terminal envelopes.
* The receive lock serializes reads and access to the reassembler.
* A terminal envelope must be followed by transport FIN.
* Terminal channel errors are sticky.

Timeout model
A caller timeout covers the entire operation, including time spent waiting
for a lock. The effective timeout is the earlier of the caller timeout and
the channel deadline.

This implementation conservatively aborts a channel when an operation is
cancelled or times out after transport I/O has started. Whether a timeout
can safely be retried depends on the guarantees of the underlying Stream.
"""



from __future__ import annotations

import asyncio
import contextlib
import enum
import inspect
import math
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, AsyncGenerator
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, NoReturn, Protocol, runtime_checkable


from libs.proto.channel.config import ChannelConfig
from libs.proto.channel.envelope import (
    MAX_CREDIT,
    PREFIX_LEN,
    ControlFrame,
    Envelope,
    MsgType,
    Terminal,
    decode_envelope,
    encode_envelope,
    make_control_headers,
    make_credit_envelope,
    make_end_headers,
    parse_credit,
)
from libs.proto.channel.fragment import Fragmenter, Message, Reassembler
from libs.proto.channel.hello import ChannelHello, Mode
from libs.proto.channel.limits import Role, limits_for
from libs.proto.channel.tlv import TLVEntry
from libs.proto.errors import (
    ChannelError,
    ProtocolError,
    RemoteError,
    Status,
    StreamError,
    to_channel_error,
)
from libs.proto.stream.session import Session


# ──────────────────────────────────────────────────────────────────────────
# Sentinels, validation, helpers
# ──────────────────────────────────────────────────────────────────────────
@dataclass(frozen=True, slots=True)
class ChannelCredentials:
    peer_id: str
    channel_binding: bytes = b""
    token: bytes = b""
    pop: bytes = b""
    seq: int = 0
    claims: Any = None


CredentialAuthenticator = Callable[
    [ChannelCredentials, ChannelHello],
    Any | Awaitable[Any],
]
ControlHandler = Callable[[ControlFrame], None | Awaitable[None]]
CredentialFactory = Callable[
    [bytes, str, bytes],
    tuple[bytes, bytes] | Awaitable[tuple[bytes, bytes]],
]


def extract_credentials(stream: Any, *, claims: Any = None) -> ChannelCredentials:
    peer_id = getattr(stream, "peer_id", None)
    if peer_id is None and hasattr(stream, "channel"):
        peer_id = stream.channel.peer_id
    return ChannelCredentials(
        peer_id=peer_id or "",
        channel_binding=getattr(stream, "channel_binding", b""),
        token=getattr(stream, "open_token", b""),
        pop=getattr(stream, "open_pop", b""),
        seq=0,
        claims=claims,
    )


class _EOF:
    __slots__ = ()

    def __repr__(self) -> str:
        return "EOF"


EOF: Final[Any] = _EOF()


def _validate_timeout(timeout: float | None) -> None:
    if timeout is None:
        return
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout < 0
    ):
        raise ProtocolError(
            Status.INVALID_ARGUMENT,
            "timeout must be a finite non-negative number or None",
        )


def _is_timeout_exc(exc: BaseException) -> bool:
    if isinstance(exc, TimeoutError):
        return True
    return isinstance(exc, (StreamError, ChannelError)) and exc.status is Status.DEADLINE_EXCEEDED


async def _run_maybe_async(fn: Callable[..., Any], *args: Any) -> Any:
    res = fn(*args)
    if inspect.isawaitable(res):
        return await res
    return res


def _peer_id_of(stream: Any) -> str:
    peer = getattr(stream, "peer_id", None)
    if peer is not None:
        return peer
    return stream.channel.peer_id


class _TimeoutOwner(enum.Enum):
    NONE = "none"
    CALLER = "caller"
    CHANNEL = "channel"
    FIN = "fin"


# ──────────────────────────────────────────────────────────────────────────
# Transport & extension ports
# ──────────────────────────────────────────────────────────────────────────


class _Peer(Protocol):
    @property
    def peer_id(self) -> str: ...


@runtime_checkable
class ByteStream(Protocol):
    """The part of Stream required by Channel."""

    @property
    def channel(self) -> _Peer: ...
    @property
    def kind(self) -> str: ...
    @property
    def open_payload(self) -> bytes: ...

    async def send(
        self, data: bytes, *, fin: bool = False, timeout: float | None = None
    ) -> None: ...

    async def recv(self, *, timeout: float | None = None) -> bytes | None: ...

    def cancel(self, reason: str = "cancelled") -> None: ...


class ChannelPolicy(Protocol):
    def check_send(self, payload: bytes, headers: tuple[TLVEntry, ...]) -> None: ...
    def check_inbound(self, envelope: Envelope) -> None: ...


class _OpenPolicy:
    __slots__ = ()

    def check_send(self, payload: bytes, headers: tuple[TLVEntry, ...]) -> None:
        return None

    def check_inbound(self, envelope: Envelope) -> None:
        return None


_OPEN_POLICY: Final[_OpenPolicy] = _OpenPolicy()


# ──────────────────────────────────────────────────────────────────────────
# Side state machines (pure data: no locks; locks live in Channel)
# ──────────────────────────────────────────────────────────────────────────


class SendState(enum.Enum):
    OPEN = "open"
    ENDED = "ended"
    FAILED = "failed"


class RecvState(enum.Enum):
    OPEN = "open"
    MID_MESSAGE = "mid_message"
    AWAIT_FIN = "await_fin"
    ENDED = "ended"
    FAILED = "failed"


_RECV_ALLOWED: Mapping[RecvState, frozenset[MsgType]] = MappingProxyType(
    {
        RecvState.OPEN: frozenset(
            {MsgType.DATA, MsgType.END, MsgType.ERROR, MsgType.CREDIT, MsgType.CONTROL}
        ),
        RecvState.MID_MESSAGE: frozenset({MsgType.DATA}),
        RecvState.AWAIT_FIN: frozenset(),
        RecvState.ENDED: frozenset(),
        RecvState.FAILED: frozenset(),
    }
)

_CONTROL_PLANE: Final[frozenset[MsgType]] = frozenset({MsgType.CONTROL, MsgType.CREDIT})


@dataclass(slots=True)
class SendSide:
    limit: int | None
    count: int = 0
    status: SendState = SendState.OPEN

    @property
    def closed(self) -> bool:
        return self.status in (SendState.ENDED, SendState.FAILED)

    @property
    def ended(self) -> bool:
        return self.closed

    def end(self) -> None:
        self.status = SendState.ENDED

    def fail(self) -> None:
        if not self.closed:
            self.status = SendState.FAILED

    def can_send(self) -> bool:
        return self.status is SendState.OPEN and (self.limit is None or self.count < self.limit)

    def cancel(self) -> None:
        self.fail()


@dataclass(slots=True)
class RecvSide:
    limit: int | None
    count: int = 0
    status: RecvState = RecvState.OPEN

    @property
    def closed(self) -> bool:
        return self.status in (RecvState.ENDED, RecvState.FAILED)

    @property
    def ended(self) -> bool:
        return self.closed

    def end(self) -> None:
        self.status = RecvState.ENDED

    def fail(self) -> None:
        if not self.closed:
            self.status = RecvState.FAILED

    def cancel(self) -> None:
        self.fail()


# ──────────────────────────────────────────────────────────────────────────
# Sans-I/O events
# ──────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class NeedMoreData:
    """Frame consumed; keep reading."""


@dataclass(frozen=True, slots=True)
class MessageReady:
    message: Message


@dataclass(frozen=True, slots=True)
class AwaitingFin:
    """Terminal envelope validated; caller must now read transport FIN."""


@dataclass(frozen=True, slots=True)
class ControlEvent:
    frame: ControlFrame


@dataclass(frozen=True, slots=True)
class CreditEvent:
    delta: int


@dataclass(frozen=True, slots=True)
class TerminalDone:
    trailers: dict[int, bytes]
    remote_error: RemoteError | None = None


NEED_MORE_DATA: Final[NeedMoreData] = NeedMoreData()
AWAITING_FIN: Final[AwaitingFin] = AwaitingFin()

ProtocolEvent = (
    NeedMoreData | MessageReady | AwaitingFin | ControlEvent | CreditEvent | TerminalDone
)
InboundHandler = Callable[["ChannelProtocol", Envelope], ProtocolEvent]


# ──────────────────────────────────────────────────────────────────────────
# Inbound handlers (pure, synchronous)
# ──────────────────────────────────────────────────────────────────────────


def _handle_data(proto: ChannelProtocol, env: Envelope) -> ProtocolEvent:
    side = proto.recv_side
    if side.status is RecvState.OPEN:
        # First fragment of a new message: quota and credit are checked
        # BEFORE the reassembler buffers anything.
        if side.limit is not None and side.count >= side.limit:
            raise ProtocolError(
                Status.MALFORMED,
                f"{proto.hello.mode.name} allows {side.limit} recv(s)",
            )
        if proto.credit_enabled and proto.recv_credit <= 0:
            raise ProtocolError(
                Status.RESOURCE_EXHAUSTED,
                "peer sent DATA without message credit",
            )
    message = proto.reassembler.feed(env)
    if message is None:
        side.status = RecvState.MID_MESSAGE
        return NEED_MORE_DATA
    side.status = RecvState.OPEN
    side.count += 1
    if proto.credit_enabled:
        proto.recv_credit -= 1  # one credit buys one complete message
    return MessageReady(message)


def _handle_terminal(proto: ChannelProtocol, env: Envelope) -> ProtocolEvent:
    if env.payload or env.flags:
        raise ProtocolError(
            Status.MALFORMED,
            "terminal envelope must not contain payload or flags",
        )
    proto.reassembler.check_no_partial(env.type.name)
    terminal = Terminal.parse(env.type is MsgType.ERROR, env.headers)
    side = proto.recv_side
    if terminal.status is Status.OK and side.limit == 1 and side.count != 1:
        raise ProtocolError(
            Status.MALFORMED,
            f"expected 1 message before END(OK), got {side.count}",
        )
    proto.pending_terminal = terminal
    side.status = RecvState.AWAIT_FIN
    return AWAITING_FIN


def _handle_credit(proto: ChannelProtocol, env: Envelope) -> ProtocolEvent:
    if not proto.credit_enabled:
        raise ProtocolError(
            Status.MALFORMED,
            "received CREDIT on channel without initial_credit",
        )
    delta = parse_credit(env, inbound=True)
    if proto.send_credit + delta > MAX_CREDIT:
        raise ProtocolError(
            Status.RESOURCE_EXHAUSTED,
            "peer credit grant exceeds MAX_CREDIT",
        )
    proto.send_credit += delta
    return CreditEvent(delta)


def _handle_control(proto: ChannelProtocol, env: Envelope) -> ProtocolEvent:
    frame = ControlFrame.parse(env.headers, inbound=True)
    if frame.credential_token and frame.seq is None:
        raise ProtocolError(
            Status.MALFORMED,
            "credential refresh requires CONTROL_SEQ",
        )
    if frame.seq is not None:
        expected = proto.peer_control_seq + 1
        if frame.seq != expected:
            raise ProtocolError(
                Status.MALFORMED,
                f"out-of-order CONTROL_SEQ {frame.seq} != {expected}",
            )
        proto.peer_control_seq = frame.seq
    if frame.drain:
        proto.peer_draining = True
        proto.peer_drain_reason = frame.drain_reason
    # Credential verification is async -> the adapter does it on ControlEvent.
    # A verification failure terminates the channel, so committing seq/drain
    # here (before verification) is safe.
    return ControlEvent(frame)


# ──────────────────────────────────────────────────────────────────────────
# Sans-I/O protocol core
# ──────────────────────────────────────────────────────────────────────────


class ChannelProtocol:
    """Pure protocol state machine. No async, no transport, no timers, no locks."""

    def __init__(
        self,
        hello: ChannelHello,
        *,
        role: Role,
        config: ChannelConfig,
        max_send_chunk: int | None = None,
        policy: ChannelPolicy | None = None,
    ) -> None:
        self.hello = hello
        self.role = role
        self.config = config
        self.max_send_chunk = max_send_chunk
        self.policy: ChannelPolicy = _OPEN_POLICY if policy is None else policy

        limits = limits_for(hello.mode, role)
        self.send_side = SendSide(limit=limits.send_limit)
        self.recv_side = RecvSide(limit=limits.recv_limit)

        eff_chunk = (
            config.max_chunk_bytes
            if max_send_chunk is None
            else min(config.max_chunk_bytes, max_send_chunk)
        )
        self.fragmenter = Fragmenter(
            eff_chunk,
            registry=config.registry,
            max_header_bytes=config.max_header_bytes,
            max_header_fields=config.max_header_fields,
            max_fragments=config.max_fragments,
        )
        self.reassembler = Reassembler(config.max_message_bytes, config.max_fragments)
        self.remote_error: RemoteError | None = None
        self.peer_trailers: dict[int, bytes] = {}
        self.pending_terminal: Terminal | None = None

        # credit flow control: initial_credit == 0 means disabled
        self.credit_enabled: bool = hello.initial_credit > 0
        self.send_credit: int = hello.initial_credit if self.credit_enabled else 0
        self.recv_credit: int = hello.initial_credit if self.credit_enabled else 0

        # control plane
        self.local_control_seq: int = 0
        self.peer_control_seq: int = 0
        self.peer_draining: bool = False
        self.peer_drain_reason: str = ""
        self.control_streak: int = 0

        self._inbound_handlers: dict[MsgType, InboundHandler] = {
            MsgType.DATA: _handle_data,
            MsgType.END: _handle_terminal,
            MsgType.ERROR: _handle_terminal,
            MsgType.CREDIT: _handle_credit,
            MsgType.CONTROL: _handle_control,
        }

    def register_inbound(self, msg_type: MsgType, handler: InboundHandler) -> None:
        self._inbound_handlers[msg_type] = handler

    def fail_all(self) -> None:
        self.send_side.fail()
        self.recv_side.fail()

    # ── Wire codec ───────────────────────────────────────────────────────

    def encode(self, env: Envelope) -> bytes:
        raw = encode_envelope(
            env,
            registry=self.config.registry,
            max_hdr_bytes=self.config.max_header_bytes,
            max_hdr_fields=self.config.max_header_fields,
        )
        if self.max_send_chunk is not None and len(raw) > self.max_send_chunk:
            raise ProtocolError(Status.RESOURCE_EXHAUSTED, "envelope exceeds stream max_send_chunk")
        return raw

    def decode(self, raw: bytes) -> Envelope:
        return decode_envelope(
            raw,
            registry=self.config.registry,
            max_hdr_bytes=self.config.max_header_bytes,
            max_hdr_fields=self.config.max_header_fields,
        )

    # ── Outbound: DATA / terminal ────────────────────────────────────────

    def check_send_allowed(self) -> None:
        side = self.send_side
        if side.status is not SendState.OPEN:
            raise ProtocolError(Status.FAILED_PRECONDITION, "send side closed")
        if side.limit == 0:
            raise ProtocolError(
                Status.FAILED_PRECONDITION,
                f"send not allowed in {self.hello.mode.name}",
            )
        if side.limit is not None and side.count >= side.limit:
            raise ProtocolError(
                Status.FAILED_PRECONDITION,
                f"{self.hello.mode.name} allows {side.limit} send(s)",
            )

    def prepare_send(self, payload: bytes, headers: tuple[TLVEntry, ...] = ()) -> list[bytes]:
        """Validate, fragment and encode one message. Does not mutate send state."""
        if not isinstance(payload, bytes):
            raise ProtocolError(
                Status.INVALID_ARGUMENT,
                f"payload must be bytes, got {type(payload).__name__}",
            )
        self.check_send_allowed()
        if len(payload) > self.config.max_message_bytes:
            raise ProtocolError(
                Status.RESOURCE_EXHAUSTED,
                f"message is {len(payload)} bytes; limit is {self.config.max_message_bytes}",
            )
        hdrs = tuple(headers)
        self.policy.check_send(payload, hdrs)
        frags = list(self.fragmenter.fragment(payload, hdrs))
        if len(frags) > self.config.max_fragments:
            raise ProtocolError(
                Status.RESOURCE_EXHAUSTED,
                f"message requires {len(frags)} fragments; limit is {self.config.max_fragments}",
            )
        return [self.encode(env) for env in frags]

    def prepare_terminal(
        self,
        *,
        status: Status,
        message: str,
        detail: bytes,
        trailers: dict[int, bytes] | None,
        retry_after_ms: int,
        not_executed: bool,
        is_error: bool,
        projected_count: int | None = None,
    ) -> bytes:
        count = self.send_side.count if projected_count is None else projected_count
        if (
            not is_error
            and status is Status.OK
            and self.send_side.limit is not None
            and count != self.send_side.limit
        ):
            raise ProtocolError(
                Status.FAILED_PRECONDITION,
                f"cannot end {self.hello.mode.name} with OK after "
                f"{count}/{self.send_side.limit} sends",
            )
        env = Envelope(
            MsgType.ERROR if is_error else MsgType.END,
            headers=make_end_headers(
                status,
                message,
                detail=detail,
                retry_after_ms=retry_after_ms,
                not_executed=not_executed,
                trailers=trailers,
            ),
        )
        return self.encode(env)

    def commit_send(self) -> None:
        self.send_side.count += 1

    def commit_send_end(self) -> None:
        self.send_side.end()

    # ── Outbound credit (send-side balance) ──────────────────────────────

    def take_send_credit(self) -> bool:
        """Reserve one credit for one message. Never blocks."""
        if not self.credit_enabled:
            return True
        if self.send_credit > 0:
            self.send_credit -= 1
            return True
        return False

    def refund_send_credit(self) -> None:
        if self.credit_enabled:
            self.send_credit = min(self.send_credit + 1, MAX_CREDIT)

    # ── Outbound credit (granting to the peer) ───────────────────────────

    def prepare_credit_grant(self, credits: int) -> bytes:
        if type(credits) is not int or not 1 <= credits <= MAX_CREDIT:
            raise ProtocolError(Status.INVALID_ARGUMENT, f"credits must be in 1..{MAX_CREDIT}")
        if not self.credit_enabled:
            raise ProtocolError(
                Status.FAILED_PRECONDITION,
                "credit flow control is not enabled on this channel",
            )
        if self.recv_side.closed:
            raise ProtocolError(Status.FAILED_PRECONDITION, "receive side closed")
        if self.send_side.status is not SendState.OPEN:
            raise ProtocolError(Status.FAILED_PRECONDITION, "send side closed")
        if self.recv_credit + credits > MAX_CREDIT:
            raise ProtocolError(Status.RESOURCE_EXHAUSTED, "local credit balance overflow")
        return self.encode(make_credit_envelope(credits))

    def commit_credit_grant(self, credits: int) -> None:
        self.recv_credit += credits

    def rollback_credit_grant(self, credits: int) -> None:
        self.recv_credit -= credits

    # ── Outbound control ─────────────────────────────────────────────────

    def prepare_control(self, headers: tuple[TLVEntry, ...]) -> bytes:
        if not isinstance(headers, tuple):
            raise ProtocolError(Status.INVALID_ARGUMENT, "headers must be a tuple")
        if self.send_side.status is not SendState.OPEN:
            raise ProtocolError(Status.FAILED_PRECONDITION, "send side closed")
        return self.encode(Envelope(MsgType.CONTROL, headers=headers))

    def next_control_seq(self) -> int:
        return self.local_control_seq + 1

    def commit_control_seq(self, seq: int) -> None:
        self.local_control_seq = seq

    # ── Inbound ──────────────────────────────────────────────────────────

    def receive_raw(self, raw: bytes) -> ProtocolEvent:
        if self.recv_side.status is RecvState.AWAIT_FIN:
            raise ProtocolError(Status.MALFORMED, "data after terminal envelope")
        env = self.decode(raw)
        if env.type not in _RECV_ALLOWED[self.recv_side.status]:
            raise ProtocolError(
                Status.MALFORMED,
                f"{env.type.name} not allowed in state {self.recv_side.status.value}",
            )
        # A flood of CONTROL/CREDIT frames must not starve the reader.
        # The counter lives here, so a caller timeout never resets it.
        if env.type in _CONTROL_PLANE:
            self.control_streak += 1
            if self.control_streak > self.config.max_consecutive_control:
                raise ProtocolError(
                    Status.RESOURCE_EXHAUSTED,
                    "too many consecutive control/credit frames",
                )
        else:
            self.control_streak = 0
        self.policy.check_inbound(env)
        handler = self._inbound_handlers.get(env.type)
        if handler is None:
            raise ProtocolError(Status.MALFORMED, f"unexpected envelope type {env.type.name}")
        return handler(self, env)

    def receive_fin(self) -> TerminalDone:
        if self.recv_side.status is not RecvState.AWAIT_FIN:
            raise ProtocolError(Status.MALFORMED, "transport FIN without END/ERROR")
        terminal = self.pending_terminal
        assert terminal is not None
        self.pending_terminal = None
        self.recv_side.end()
        self.peer_trailers = dict(terminal.trailers)
        if terminal.status is Status.OK:
            return TerminalDone(trailers=self.peer_trailers)
        err = RemoteError(
            terminal.status,
            terminal.message,
            retry_after_ms=terminal.retry_after_ms,
            error_detail=terminal.detail,
            not_executed=terminal.not_executed,
            raw_status=terminal.raw_status,
        )
        self.remote_error = err
        return TerminalDone(trailers=self.peer_trailers, remote_error=err)


# ──────────────────────────────────────────────────────────────────────────
# Async channel shell
# ──────────────────────────────────────────────────────────────────────────


class Channel:
    """One logical channel over one transport stream."""

    def __init__(
        self,
        stream: ByteStream,
        hello: ChannelHello,
        *,
        role: Role,
        config: ChannelConfig | None = None,
        authenticator: CredentialAuthenticator | None = None,
        credentials: ChannelCredentials | None = None,
        deadline_at: float | None = None,
        on_control: ControlHandler | None = None,
        policy: ChannelPolicy | None = None,
    ) -> None:
        if role not in ("initiator", "acceptor"):
            raise ValueError("role must be 'initiator' or 'acceptor'")
        if not isinstance(hello, ChannelHello):
            raise TypeError("hello must be a ChannelHello")
        if deadline_at is not None and (
            isinstance(deadline_at, bool)
            or not isinstance(deadline_at, (int, float))
            or not math.isfinite(deadline_at)
        ):
            raise ValueError("deadline_at must be finite or None")

        cfg = config if config is not None else ChannelConfig()
        stream_max = getattr(stream, "max_send_chunk", None)
        if isinstance(stream_max, int) and not isinstance(stream_max, bool):
            if stream_max < PREFIX_LEN + 64:
                raise ProtocolError(
                    Status.RESOURCE_EXHAUSTED,
                    "stream max_send_chunk too small for channel envelope",
                )
            max_send_chunk: int | None = stream_max
        else:
            max_send_chunk = None

        self._stream = stream
        self._authenticator = authenticator
        self._credentials = credentials if credentials is not None else extract_credentials(stream)
        self._on_control = on_control
        self._deadline = deadline_at
        self._terminal_error: ChannelError | None = None
        self._fin_deadline: float | None = None
        self._fin_fresh: bool = False

        # One write lock serialises DATA, END/ERROR, CONTROL and CREDIT frames.
        self._write_lock = asyncio.Lock()
        self._recv_lock = asyncio.Lock()
        self._credit_ev = asyncio.Event()
        self._credit_ev.set()

        self._proto = ChannelProtocol(
            hello,
            role=role,
            config=cfg,
            max_send_chunk=max_send_chunk,
            policy=policy,
        )
        if self._proto.credit_enabled and self._proto.send_credit <= 0:
            self._credit_ev.clear()

    # ── Public properties ────────────────────────────────────────────────

    @property
    def protocol(self) -> ChannelProtocol:
        return self._proto

    @property
    def stream(self) -> ByteStream:
        return self._stream

    @property
    def peer_id(self) -> str:
        return _peer_id_of(self._stream)

    @property
    def kind(self) -> str:
        return self._stream.kind

    @property
    def hello(self) -> ChannelHello:
        return self._proto.hello

    @property
    def mode(self) -> Mode:
        return self._proto.hello.mode

    @property
    def method(self) -> str:
        return self._proto.hello.method

    @property
    def role(self) -> Role:
        return self._proto.role

    @property
    def credentials(self) -> ChannelCredentials:
        return self._credentials

    @property
    def peer_trailers(self) -> dict[int, bytes]:
        return dict(self._proto.peer_trailers)

    @property
    def deadline(self) -> float | None:
        return self._deadline

    @property
    def send_state(self) -> SendState:
        return self._proto.send_side.status

    @property
    def recv_state(self) -> RecvState:
        return self._proto.recv_side.status

    @property
    def send_closed(self) -> bool:
        return self._proto.send_side.closed

    @property
    def recv_closed(self) -> bool:
        return self._proto.recv_side.closed

    @property
    def send_count(self) -> int:
        return self._proto.send_side.count

    @property
    def recv_count(self) -> int:
        return self._proto.recv_side.count

    @property
    def send_limit(self) -> int | None:
        return self._proto.send_side.limit

    @property
    def recv_limit(self) -> int | None:
        return self._proto.recv_side.limit

    @property
    def peer_draining(self) -> bool:
        return self._proto.peer_draining

    @property
    def peer_drain_reason(self) -> str:
        return self._proto.peer_drain_reason

    @property
    def credit_enabled(self) -> bool:
        return self._proto.credit_enabled

    @property
    def send_credit(self) -> int | None:
        return self._proto.send_credit if self._proto.credit_enabled else None

    @property
    def recv_credit_balance(self) -> int | None:
        return self._proto.recv_credit if self._proto.credit_enabled else None

    # ── Internal compatibility forwarders ────────────────────────────────

    @property
    def _send_side(self) -> SendSide:
        return self._proto.send_side

    @property
    def _recv_side(self) -> RecvSide:
        return self._proto.recv_side

    @property
    def _remote_error(self) -> RemoteError | None:
        return self._proto.remote_error

    @property
    def _config(self) -> ChannelConfig:
        return self._proto.config

    @_config.setter
    def _config(self, value: ChannelConfig) -> None:
        self._proto.config = value

    @property
    def _reassembler(self) -> Reassembler:
        return self._proto.reassembler

    @_reassembler.setter
    def _reassembler(self, value: Reassembler) -> None:
        self._proto.reassembler = value

    @property
    def _fragmenter(self) -> Fragmenter:
        return self._proto.fragmenter

    @_fragmenter.setter
    def _fragmenter(self, value: Fragmenter) -> None:
        self._proto.fragmenter = value

    def set_policy(self, policy: ChannelPolicy) -> None:
        self._proto.policy = policy

    # ── Lifecycle & deadlines ────────────────────────────────────────────

    def remaining_s(self) -> float | None:
        if self._deadline is None:
            return None
        return max(0.0, self._deadline - time.monotonic())

    def _channel_expired(self) -> bool:
        return self._deadline is not None and time.monotonic() >= self._deadline

    def _check_terminate(self) -> None:
        if self._terminal_error is not None:
            raise self._terminal_error

    def _wake_credit_waiters(self) -> None:
        self._credit_ev.set()

    def _terminate(self, err: ChannelError, *, stream_reason: str | None = None) -> ChannelError:
        if self._terminal_error is None:
            self._terminal_error = err
            self._proto.fail_all()
            self._wake_credit_waiters()
            reason = err.status.name.lower() if stream_reason is None else stream_reason
            with contextlib.suppress(Exception):
                self._stream.cancel(reason[:64])
        return self._terminal_error

    def _abort(self, err: ChannelError) -> NoReturn:
        raise self._terminate(err)

    def cancel(self, reason: str = "cancelled") -> None:
        if not isinstance(reason, str):
            reason = "cancelled"
        self._terminate(ProtocolError(Status.CANCELLED, reason), stream_reason=reason)

    def _resolve_timeout(
        self, caller_dl: float | None, *, fin_rem: float | None = None
    ) -> tuple[float | None, _TimeoutOwner]:
        now = time.monotonic()
        candidates: list[tuple[float, int, _TimeoutOwner]] = []

        if self._deadline is not None:
            rem = self._deadline - now
            if rem <= 0:
                self._abort(ProtocolError(Status.DEADLINE_EXCEEDED, "channel deadline"))
            candidates.append((rem, 0, _TimeoutOwner.CHANNEL))

        if fin_rem is not None:
            if fin_rem <= 0:
                self._abort(
                    ProtocolError(
                        Status.DEADLINE_EXCEEDED,
                        "peer did not send transport FIN after terminal envelope",
                    )
                )
            candidates.append((fin_rem, 1, _TimeoutOwner.FIN))

        if caller_dl is not None:
            rem = caller_dl - now
            if rem <= 0:
                raise ProtocolError(Status.DEADLINE_EXCEEDED, "operation deadline exceeded")
            candidates.append((rem, 2, _TimeoutOwner.CALLER))

        if not candidates:
            return None, _TimeoutOwner.NONE
        timeout, _, owner = min(candidates)
        return timeout, owner

    def _handle_io_error(self, exc: Exception, owner: _TimeoutOwner) -> NoReturn:
        self._check_terminate()
        if _is_timeout_exc(exc):
            if self._channel_expired() or owner is _TimeoutOwner.CHANNEL:
                self._abort(ProtocolError(Status.DEADLINE_EXCEEDED, "channel deadline"))
            if owner is _TimeoutOwner.FIN:
                self._abort(
                    ProtocolError(
                        Status.DEADLINE_EXCEEDED,
                        "peer did not send transport FIN after terminal envelope",
                    )
                )
            if owner is _TimeoutOwner.CALLER:
                raise ProtocolError(
                    Status.DEADLINE_EXCEEDED, "operation deadline exceeded"
                ) from None
        mapped = exc if isinstance(exc, ChannelError) else to_channel_error(exc)
        self._abort(mapped)

    def _arm_fin_deadline(self) -> None:
        self._fin_deadline = time.monotonic() + self._proto.config.terminal_fin_timeout
        self._fin_fresh = True

    def _next_fin_remaining(self) -> float:
        if self._fin_fresh:
            self._fin_fresh = False
            return self._proto.config.terminal_fin_timeout
        assert self._fin_deadline is not None
        return self._fin_deadline - time.monotonic()

    # ── Deadline-aware lock ──────────────────────────────────────────────

    @contextlib.asynccontextmanager
    async def _locked(self, lock: asyncio.Lock, caller_dl: float | None) -> AsyncGenerator[None]:
        """Acquire `lock` within the caller/channel deadline.

        Only acquisition is bounded; I/O inside computes its own budget.
        Cancellation while waiting does not terminate the channel.
        """
        self._check_terminate()
        timeout, owner = self._resolve_timeout(caller_dl)
        try:
            async with asyncio.timeout(timeout):
                await lock.acquire()
        except TimeoutError as exc:
            self._handle_io_error(exc, owner)
        try:
            self._check_terminate()
            yield
        finally:
            lock.release()

    # ── Transport I/O primitives ─────────────────────────────────────────

    async def _write_raw(self, raw: bytes, *, fin: bool, caller_dl: float | None) -> None:
        self._check_terminate()
        timeout, owner = self._resolve_timeout(caller_dl)
        try:
            await self._stream.send(raw, fin=fin, timeout=timeout)
        except asyncio.CancelledError:
            self.cancel("cancelled")  # unknown how much reached the wire
            raise
        except Exception as exc:
            self._handle_io_error(exc, owner)

    async def _read_raw(
        self, *, caller_dl: float | None, fin_rem: float | None = None
    ) -> bytes | None:
        self._check_terminate()
        timeout, owner = self._resolve_timeout(caller_dl, fin_rem=fin_rem)
        try:
            raw = await self._stream.recv(timeout=timeout)
        # CancelledError propagates untouched: a cancelled read leaves the
        # channel usable.
        except Exception as exc:
            self._handle_io_error(exc, owner)
        self._check_terminate()
        return raw

    # ── CONTROL handling (async part) ────────────────────────────────────

    async def _verify_refreshed_credentials(self, frame: ControlFrame) -> None:
        cur = self._credentials
        updated = ChannelCredentials(
            peer_id=cur.peer_id,
            channel_binding=cur.channel_binding,
            token=frame.credential_token,
            pop=frame.credential_pop,
            seq=frame.seq or 0,
        )
        if self._authenticator is not None:
            try:
                async with asyncio.timeout(self.remaining_s()):
                    claims = await _run_maybe_async(self._authenticator, updated, self._proto.hello)
            except ChannelError as exc:
                self._abort(exc)
            except TimeoutError:
                self._abort(ProtocolError(Status.DEADLINE_EXCEEDED, "channel deadline"))
            except Exception:
                self._abort(ProtocolError(Status.UNAUTHENTICATED, "credential refresh rejected"))
            updated = ChannelCredentials(
                peer_id=updated.peer_id,
                channel_binding=updated.channel_binding,
                token=updated.token,
                pop=updated.pop,
                seq=updated.seq,
                claims=claims,
            )
        # With no authenticator the new token is recorded but claims stay None:
        # it is never treated as verified.
        self._credentials = updated

    async def _handle_control_event(self, event: ControlEvent) -> None:
        frame = event.frame
        if frame.credential_token:
            await self._verify_refreshed_credentials(frame)
        if self._on_control is not None:
            try:
                await _run_maybe_async(self._on_control, frame)
            except ChannelError as exc:
                self._abort(exc)
            except Exception:
                self._abort(ProtocolError(Status.INTERNAL, "control handler failed"))

    # ── Credit (async part) ──────────────────────────────────────────────

    async def _await_credit(self, caller_dl: float | None) -> None:
        """Reserve one send credit. Never called while holding the write lock.

        Credit arrives via recv_message(), so a reader must be active.
        """
        if not self._proto.credit_enabled:
            return
        while True:
            self._check_terminate()
            if self._send_side.status is not SendState.OPEN:
                raise ProtocolError(Status.FAILED_PRECONDITION, "send side closed")
            if self._proto.take_send_credit():
                return
            # No await between the check above and clear(), so a grant
            # cannot be lost between them.
            self._credit_ev.clear()
            timeout, owner = self._resolve_timeout(caller_dl)
            try:
                async with asyncio.timeout(timeout):
                    await self._credit_ev.wait()
            except TimeoutError as exc:
                self._handle_io_error(exc, owner)

    def _refund_credit(self) -> None:
        self._proto.refund_send_credit()
        self._wake_credit_waiters()

    async def grant_credit(self, credits: int, *, timeout: float | None = None) -> None:
        _validate_timeout(timeout)
        self._check_terminate()
        caller_dl = None if timeout is None else time.monotonic() + timeout
        async with self._locked(self._write_lock, caller_dl):
            self._check_terminate()
            raw = self._proto.prepare_credit_grant(credits)
            # Commit BEFORE the write: the peer may answer with DATA before
            # send() returns, and our reader must already see the credit.
            self._proto.commit_credit_grant(credits)
            try:
                await self._write_raw(raw, fin=False, caller_dl=caller_dl)
            except BaseException:
                if self._terminal_error is None:  # recoverable failure
                    self._proto.rollback_credit_grant(credits)
                raise

    # ── Public async API: send side ──────────────────────────────────────

    async def send(
        self,
        payload: bytes,
        *,
        headers: tuple[TLVEntry, ...] = (),
        end: bool = False,
        timeout: float | None = None,
    ) -> None:
        _validate_timeout(timeout)
        self._check_terminate()
        caller_dl = None if timeout is None else time.monotonic() + timeout

        # Validate/fragment first (no state mutation): invalid messages must
        # not wait for credit.
        data_raws = self._proto.prepare_send(payload, headers)
        total = len(data_raws)

        await self._await_credit(caller_dl)  # reserves; outside the write lock
        written = 0
        try:
            async with self._locked(self._write_lock, caller_dl):
                self._check_terminate()
                self._proto.check_send_allowed()  # state may have changed
                end_raw = (
                    self._proto.prepare_terminal(
                        status=Status.OK,
                        message="",
                        detail=b"",
                        trailers=None,
                        retry_after_ms=0,
                        not_executed=False,
                        is_error=False,
                        projected_count=self._send_side.count + 1,
                    )
                    if end
                    else None
                )
                for raw in data_raws:
                    await self._write_raw(raw, fin=False, caller_dl=caller_dl)
                    written += 1
                self._proto.commit_send()
                if end_raw is not None:
                    await self._write_raw(end_raw, fin=True, caller_dl=caller_dl)
                    self._proto.commit_send_end()
                    self._wake_credit_waiters()
        except BaseException as exc:
            if written == 0:
                self._refund_credit()  # nothing hit the wire
            elif written < total and self._terminal_error is None and isinstance(exc, ChannelError):
                # Peer would be left with a dangling partial message.
                self._abort(ProtocolError(exc.status, "send interrupted mid-message"))
            raise

    async def end(
        self,
        status: Status = Status.OK,
        message: str = "",
        *,
        detail: bytes = b"",
        trailers: dict[int, bytes] | None = None,
        timeout: float | None = None,
    ) -> None:
        _validate_timeout(timeout)
        self._check_terminate()
        if self._send_side.closed:
            return
        caller_dl = None if timeout is None else time.monotonic() + timeout
        async with self._locked(self._write_lock, caller_dl):
            self._check_terminate()
            if self._send_side.closed:
                return
            raw = self._proto.prepare_terminal(
                status=status,
                message=message,
                detail=detail,
                trailers=trailers,
                retry_after_ms=0,
                not_executed=False,
                is_error=status is not Status.OK,
            )
            await self._write_raw(raw, fin=True, caller_dl=caller_dl)
            self._proto.commit_send_end()
            self._wake_credit_waiters()

    async def fail(
        self,
        status: Status,
        message: str = "",
        *,
        detail: bytes = b"",
        retry_after_ms: int = 0,
        not_executed: bool = False,
        timeout: float | None = None,
    ) -> None:
        if status is Status.OK:
            raise ProtocolError(Status.INVALID_ARGUMENT, "fail requires non-OK status")
        _validate_timeout(timeout)
        if self._send_side.status is not SendState.OPEN:
            return
        caller_dl = None if timeout is None else time.monotonic() + timeout
        async with self._locked(self._write_lock, caller_dl):
            if self._send_side.status is not SendState.OPEN:
                return
            self._check_terminate()
            raw = self._proto.prepare_terminal(
                status=status,
                message=message,
                detail=detail,
                trailers=None,
                retry_after_ms=retry_after_ms,
                not_executed=not_executed,
                is_error=True,
            )
            await self._write_raw(raw, fin=True, caller_dl=caller_dl)
            self._proto.commit_send_end()
            self._wake_credit_waiters()

    # ── Public async API: control plane ──────────────────────────────────

    async def send_control(
        self, *, headers: tuple[TLVEntry, ...], timeout: float | None = None
    ) -> None:
        """Send an UNSEQUENCED control frame.

        Do not put CONTROL_SEQ / credentials in `headers` here; use
        refresh_credentials(), which allocates the sequence under the lock.
        """
        _validate_timeout(timeout)
        self._check_terminate()
        caller_dl = None if timeout is None else time.monotonic() + timeout
        async with self._locked(self._write_lock, caller_dl):
            self._check_terminate()
            raw = self._proto.prepare_control(headers)
            await self._write_raw(raw, fin=False, caller_dl=caller_dl)

    async def refresh_credentials(
        self, token: bytes, pop: bytes = b"", *, timeout: float | None = None
    ) -> int:
        if type(token) is not bytes or not token:
            raise ProtocolError(Status.INVALID_ARGUMENT, "token must be non-empty bytes")
        if type(pop) is not bytes:
            raise ProtocolError(Status.INVALID_ARGUMENT, "pop must be bytes")
        _validate_timeout(timeout)
        self._check_terminate()
        caller_dl = None if timeout is None else time.monotonic() + timeout
        async with self._locked(self._write_lock, caller_dl):
            self._check_terminate()
            seq = self._proto.next_control_seq()  # allocated under the write lock
            raw = self._proto.prepare_control(
                make_control_headers(seq=seq, credential_token=token, credential_pop=pop)
            )
            await self._write_raw(raw, fin=False, caller_dl=caller_dl)
            self._proto.commit_control_seq(seq)  # only after a successful write
            return seq

    async def drain(self, reason: str = "", *, timeout: float | None = None) -> None:
        """Advisory 'please stop opening new work'. Not an end()."""
        await self.send_control(headers=make_control_headers(drain_reason=reason), timeout=timeout)

    # ── Public async API: receive side ───────────────────────────────────

    async def recv(self, *, timeout: float | None = None) -> bytes:
        msg = await self.recv_message(timeout=timeout)
        if msg is None:
            return EOF
        return msg.data

    async def recv_message(self, *, timeout: float | None = None) -> Message | None:
        _validate_timeout(timeout)
        self._check_terminate()
        if self._recv_side.status is RecvState.ENDED:
            return None
        caller_dl = None if timeout is None else time.monotonic() + timeout

        async with self._locked(self._recv_lock, caller_dl):
            while True:
                self._check_terminate()
                if self._recv_side.status is RecvState.ENDED:
                    return None

                if self._recv_side.status is RecvState.AWAIT_FIN:
                    raw = await self._read_raw(
                        caller_dl=caller_dl, fin_rem=self._next_fin_remaining()
                    )
                else:
                    raw = await self._read_raw(caller_dl=caller_dl)

                try:
                    event = (
                        self._proto.receive_fin() if raw is None else self._proto.receive_raw(raw)
                    )
                except ProtocolError as exc:
                    self._abort(exc)

                if isinstance(event, MessageReady):
                    return event.message
                if isinstance(event, AwaitingFin):
                    self._arm_fin_deadline()
                    continue
                if isinstance(event, CreditEvent):
                    self._wake_credit_waiters()
                    continue
                if isinstance(event, ControlEvent):
                    try:
                        await self._handle_control_event(event)
                    except asyncio.CancelledError:
                        # The frame is consumed but not fully handled:
                        # continuing would silently skip it.
                        self._terminate(
                            ProtocolError(Status.CANCELLED, "cancelled during control handling")
                        )
                        raise
                    continue

                if isinstance(event, TerminalDone):
                    self._fin_deadline = None
                    self._fin_fresh = False
                    if event.remote_error is not None:
                        self._wake_credit_waiters()
                        raise self._terminate(event.remote_error, stream_reason="peer_error")
                    self._wake_credit_waiters()
                    return None

    # ── Close / context manager / iteration ──────────────────────────────

    async def aclose(self) -> None:
        """Best-effort graceful close, bounded by terminal_fin_timeout."""
        if self.send_closed and self.recv_closed:
            return
        try:
            async with asyncio.timeout(self._proto.config.terminal_fin_timeout):
                if not self.send_closed:
                    await self.end(Status.OK)
                while not self.recv_closed:
                    await self.recv_message()
        except (ChannelError, TimeoutError):
            pass
        finally:
            if not (self.send_closed and self.recv_closed):
                self.cancel("closed")

    async def __aenter__(self) -> Channel:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: Any,
    ) -> None:
        if exc_type is not None:
            self.cancel("aborted")
        else:
            await self.aclose()

    def __aiter__(self) -> AsyncIterator[bytes]:
        return self

    async def __anext__(self) -> bytes:
        value = await self.recv()
        if value is EOF:
            raise StopAsyncIteration
        assert isinstance(value, bytes)
        return value

    @classmethod
    async def open_channel(
        cls,
        transport: Session,
        kind: str,
        hello: ChannelHello,
        token: bytes = b"",
        pop: bytes = b"",
        *,
        config: ChannelConfig | None = None,
        credentials: CredentialFactory | None = None,
        authenticator: CredentialAuthenticator | None = None,
        on_control: ControlHandler | None = None,
    ) -> Channel:
        cfg = config if config is not None else ChannelConfig()
        deadline = _hello_deadline(hello)
        payload = hello.encode(registry=cfg.hello_registry)
        if credentials is not None:
            # Same encoded hello bytes that open_stream() will carry.
            token, pop = await _run_maybe_async(
                credentials, transport.channel_binding, kind, payload
            )
        rem = None if deadline is None else max(0.0, deadline - time.monotonic())
        if rem is not None and rem <= 0:
            raise ProtocolError(Status.DEADLINE_EXCEEDED, "channel deadline")
        try:
            stream = await transport.open_stream(kind, payload, token=token, pop=pop, timeout=rem)
        except StreamError as exc:
            raise to_channel_error(exc) from None
        return cls(
            stream,
            hello,
            role=Role.INITIATOR,
            config=cfg,
            deadline_at=deadline,
            authenticator=authenticator,
            on_control=on_control,
        )


def _hello_deadline(hello: ChannelHello) -> float | None:
    if not hello.deadline_ms:
        return None
    return time.monotonic() + hello.deadline_ms / 1000.0


async def open_channel(
    stream: ByteStream,
    hello: ChannelHello,
    *,
    config: ChannelConfig | None = None,
    deadline_at: float | None = None,
    authenticator: CredentialAuthenticator | None = None,
    on_control: ControlHandler | None = None,
) -> Channel:
    if deadline_at is None:
        deadline_at = _hello_deadline(hello)
    return Channel(
        stream,
        hello,
        role=Role.INITIATOR,
        config=config,
        deadline_at=deadline_at,
        authenticator=authenticator,
        on_control=on_control,
    )


async def accept_channel(
    stream: ByteStream,
    *,
    config: ChannelConfig | None = None,
    deadline_at: float | None = None,
    authenticator: CredentialAuthenticator | None = None,
    on_control: ControlHandler | None = None,
) -> Channel:
    cfg = config if config is not None else ChannelConfig()
    try:
        hello = ChannelHello.decode(stream.open_payload, registry=cfg.hello_registry)
    except ProtocolError:
        with contextlib.suppress(Exception):
            stream.cancel("bad_hello")
        raise
    if deadline_at is None:
        deadline_at = _hello_deadline(hello)

    creds = extract_credentials(stream)
    if authenticator is not None:
        # Fail closed: no Channel object exists unless authentication succeeds.
        try:
            claims = await _run_maybe_async(authenticator, creds, hello)
        except Exception as exc:
            err = (
                exc
                if isinstance(exc, ProtocolError)
                else ProtocolError(Status.UNAUTHENTICATED, "authentication failed")
            )
            with contextlib.suppress(Exception):
                err_env = Envelope(MsgType.ERROR, headers=make_end_headers(err.status, err.detail))
                await stream.send(
                    encode_envelope(err_env, registry=cfg.registry),
                    fin=True,
                    timeout=1.0,
                )
            with contextlib.suppress(Exception):
                stream.cancel("unauthenticated")
            raise err from None
        creds = ChannelCredentials(
            peer_id=creds.peer_id,
            channel_binding=creds.channel_binding,
            token=creds.token,
            pop=creds.pop,
            seq=0,
            claims=claims,
        )

    return Channel(
        stream,
        hello,
        role=Role.ACCEPTOR,
        config=cfg,
        deadline_at=deadline_at,
        credentials=creds,
        authenticator=authenticator,
        on_control=on_control,
    )
