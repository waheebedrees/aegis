"""Channel: mode-enforced, deadline-aware messaging over one L4 transport stream.

Architecture
────────────
The implementation is split into two explicit layers plus factory helpers:

  1. ``ChannelProtocol`` — pure sans-I/O state machine.
     No async, no transport, no timers, no locks.
     Every method is synchronous and deterministic.

  2. ``Channel`` — async adapter that binds a ``ChannelProtocol`` to a
     ``ByteStream``.  Owns the locks, the credit event, the FIN deadline,
     and all transport I/O.

  3. ``open_channel`` / ``accept_channel`` — convenience constructors
     that wire a ``Session``/``ByteStream`` into a ``Channel``.

Concurrency model
─────────────────
A ``Channel`` is safe for concurrent ``asyncio`` tasks on the same event
loop.  It is **not** thread-safe.

  * The send lock (``_write_lock``) serialises complete messages,
    terminal envelopes, control frames, and credit grants.
  * The receive lock (``_recv_lock``) serialises reads and access to
    the reassembler.
  * There is **no background reader task**.  Inbound frames (DATA,
    CREDIT, CONTROL, END, ERROR) are consumed only inside
    ``recv_message``.  A sender blocked on credit therefore requires
    a concurrent receiver to pump inbound frames.

Timeout model
─────────────
Three independent deadlines are co-ordinated by ``_resolve_timeout``:

  * **Channel deadline** — absolute monotonic deadline for the whole
    channel (from ``hello.deadline_ms`` or the ``deadline_at`` parameter).
    When it expires the channel terminates gracefully.
  * Caller timeouts are enforced by the transport (``timeout=``), never
    by wrapping operations in ``asyncio.timeout``/``wait_for``.  External
    cancellation of a task blocked in a raw read is terminal, since the
    frame boundary state is unknown.

  * **FIN deadline** — bounded wait for the transport FIN that must
    follow a terminal envelope (``terminal_fin_timeout``).

The effective timeout for any I/O is the earliest of the applicable
deadlines.  Timeout classification is **status-based**, never
``isinstance``-based, because ``StreamError`` inherits ``TimeoutError``.

Cancellation model
──────────────────
  * Cancelling a **write** is terminal: bytes may already be on the
    wire.  The channel fails closed with a hard reset.
  * Cancelling a **control handler** is terminal: the frame was
    consumed but not fully processed.

Error model
───────────
  * ``ProtocolError``  — local violation (our bug or our policy).
  * ``RemoteError``    — the peer sent ``ERROR`` on the wire.
  * ``StreamError``    — transport-level failure, mapped via
    ``to_channel_error``.
  * Terminal errors are **sticky**: once ``_terminal_error`` is set it
    is never overwritten.
"""

from __future__ import annotations

import asyncio
import contextlib
import enum
import inspect
import math
import time
from collections.abc import AsyncGenerator, AsyncIterator, Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, NoReturn

from libs.proto.channel.config import ChannelConfig
from libs.proto.channel.envelope import (
    MAX_CREDIT,
    PREFIX_LEN,
    ControlFrame,
    Envelope,
    MsgFlag,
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
from libs.proto.channel._common import (
    ByteStream,
    ChannelCredentials,
    ChannelPolicy,
    ControlHandler,
    CredentialAuthenticator,
    CredentialFactory,
    EOF,
    OPEN_POLICY,
    _EOF,
    extract_credentials,
    validate_timeout,
)


# ═══════════════════════════════════════════════════════════════════════════
# Timeout classification
# ═══════════════════════════════════════════════════════════════════════════


def _is_timeout_exc(exc: BaseException) -> bool:
    """Return True iff *exc* represents a deadline/timeout failure.

    Classification is **status-based**, not type-based: ``StreamError``
    inherits ``TimeoutError``, so ``isinstance(exc, TimeoutError)`` would
    match every stream error, not just timeouts.
    """
    if isinstance(exc, (StreamError, ChannelError)):
        return exc.status is Status.DEADLINE_EXCEEDED
    return isinstance(exc, TimeoutError)


# ═══════════════════════════════════════════════════════════════════════════
# Small helpers
# ═══════════════════════════════════════════════════════════════════════════


async def _run_maybe_async(fn: Callable[..., Any], *args: Any) -> Any:
    """Call *fn* with *args*; await the result if it is awaitable."""
    res = fn(*args)
    if inspect.isawaitable(res):
        return await res
    return res


def _peer_id_of(stream: Any) -> str:
    """Resolve the peer identity from a stream, tolerating two shapes."""
    peer = getattr(stream, "peer_id", None)
    if peer is not None:
        return peer
    return stream.channel.peer_id


def _hello_deadline(hello: ChannelHello) -> float | None:
    """Convert ``hello.deadline_ms`` to a ``time.monotonic()`` deadline."""
    if not hello.deadline_ms:
        return None
    deadline = hello.deadline_ms
    if (
        isinstance(deadline, bool)
        or not isinstance(deadline, (int, float))
        or not math.isfinite(deadline)
    ):
        raise ValueError("deadline_at must be finite or None")
    return time.monotonic() + deadline / 1000.0


def get_stream_max(stream: ByteStream) -> int | None:
    """Return the stream's ``max_send_chunk`` or ``None`` if unlimited.

    Raises if the stream's limit is too small for a channel envelope.
    """
    stream_max = getattr(stream, "max_send_chunk", None)
    if isinstance(stream_max, int) and not isinstance(stream_max, bool):
        if stream_max < PREFIX_LEN + 64:
            raise ProtocolError(
                Status.RESOURCE_EXHAUSTED,
                "stream max_send_chunk too small for channel envelope",
            )
        return stream_max
    return None


def _to_timeout(timeout: float | None) -> float | None:
    """Convert a relative timeout to an absolute ``monotonic()`` deadline."""
    return None if timeout is None else time.monotonic() + timeout


def _consume_task_result(task: asyncio.Task) -> None:
    """Drain the task result so the event loop never logs a warning."""
    if not task.cancelled():
        task.exception()


# ═══════════════════════════════════════════════════════════════════════════
# Timeout ownership — which deadline fired first
# ═══════════════════════════════════════════════════════════════════════════


class _TimeoutOwner(enum.Enum):
    """Identifies which deadline caused a timeout, for error attribution."""

    NONE = "none"
    CALLER = "caller"
    CHANNEL = "channel"
    FIN = "fin"


# ═══════════════════════════════════════════════════════════════════════════
# Wire states
# ═══════════════════════════════════════════════════════════════════════════


class SendState(enum.Enum):
    """Lifecycle of the local send half."""

    OPEN = "open"
    ENDED = "ended"
    FAILED = "failed"


class RecvState(enum.Enum):
    """Lifecycle of the local receive half.

    ``MID_MESSAGE`` is transient: a ``DATA`` envelope with ``FRAG_MORE``
    has been accepted and the reassembler is waiting for the rest.
    ``AWAIT_FIN`` is transient: a terminal envelope has been validated
    and the transport FIN is expected next.
    """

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


# ═══════════════════════════════════════════════════════════════════════════
# Per-side state trackers
# ═══════════════════════════════════════════════════════════════════════════


@dataclass(slots=True)
class RecvSide:
    """Tracks the local receive half: quota, count, and wire state."""

    limit: int | None
    count: int = 0
    status: RecvState = RecvState.OPEN

    def check_limit(self) -> bool:
        """True when the mode quota forbids another inbound message."""
        return self.limit is not None and self.count >= self.limit

    @property
    def closed(self) -> bool:
        return self.status in (RecvState.ENDED, RecvState.FAILED)

    @property
    def ended(self) -> bool:
        return self.status is RecvState.ENDED

    @property
    def open(self) -> bool:
        return self.status is RecvState.OPEN

    @property
    def waiting(self) -> bool:
        return self.status is RecvState.AWAIT_FIN

    def mark_end(self) -> None:
        self.status = RecvState.ENDED

    def mark_fail(self) -> None:
        if not self.closed:
            self.status = RecvState.FAILED

    def mark_mid(self) -> None:
        self.status = RecvState.MID_MESSAGE

    def mark_await(self) -> None:
        self.status = RecvState.AWAIT_FIN


@dataclass(slots=True)
class SendSide:
    """Tracks the local send half: quota, count, and wire state.

    ``halted`` is set when the peer has sent ``ERROR``: only an ``ERROR``
    terminal may follow (§3.3), so normal ``send()`` is refused.
    """

    limit: int | None
    count: int = 0
    status: SendState = SendState.OPEN
    halted: bool = False

    def halt(self) -> None:
        self.halted = True

    @property
    def ended(self) -> bool:
        return self.status is SendState.ENDED

    @property
    def closed(self) -> bool:
        return self.status in (SendState.FAILED, SendState.ENDED)

    @property
    def open(self) -> bool:
        return self.status is SendState.OPEN

    def mark_end(self) -> None:
        self.status = SendState.ENDED

    def mark_fail(self) -> None:
        if not self.closed:
            self.status = SendState.FAILED

    def check_limit(self) -> bool:
        """True when the mode quota forbids another outbound message."""
        return self.limit is not None and self.count >= self.limit


# ═══════════════════════════════════════════════════════════════════════════
# Sans-I/O protocol events
# ═══════════════════════════════════════════════════════════════════════════


@dataclass(frozen=True, slots=True)
class NeedMoreData:
    """Fragment consumed; the reassembler needs the next one."""


@dataclass(frozen=True, slots=True)
class MessageReady:
    """A complete message has been reassembled."""

    message: Message


@dataclass(frozen=True, slots=True)
class AwaitingFin:
    """Terminal envelope validated; the transport FIN must arrive next."""


@dataclass(frozen=True, slots=True)
class ControlEvent:
    """An inbound CONTROL frame; credential verification is async."""

    frame: ControlFrame


@dataclass(frozen=True, slots=True)
class CreditEvent:
    """An inbound CREDIT grant has been applied to ``send_credit``."""

    delta: int


@dataclass(frozen=True, slots=True)
class TerminalDone:
    """The transport FIN arrived after a terminal envelope.

    If ``remote_error`` is not ``None`` the peer sent ``ERROR`` and the
    caller must propagate it (§3.3).
    """

    trailers: dict[int, bytes]
    remote_error: RemoteError | None = None


NEED_MORE_DATA: Final[NeedMoreData] = NeedMoreData()
AWAITING_FIN: Final[AwaitingFin] = AwaitingFin()

ProtocolEvent = (
    NeedMoreData | MessageReady | AwaitingFin | ControlEvent | CreditEvent | TerminalDone
)
InboundHandler = Callable[["ChannelProtocol", Envelope], ProtocolEvent]


# ═══════════════════════════════════════════════════════════════════════════
# Sans-I/O inbound handlers
# ═══════════════════════════════════════════════════════════════════════════


def _handle_data(proto: ChannelProtocol, env: Envelope) -> ProtocolEvent:
    """Feed a DATA envelope into the reassembler.

    Quota and credit are checked **before** the reassembler buffers
    anything, so a hostile peer cannot grow our memory by exceeding
    its allowance.
    """
    side = proto.recv_side
    if side.status is RecvState.OPEN:
        # First fragment of a new message.
        if side.limit is not None and side.count >= side.limit:
            raise ProtocolError(
                Status.MALFORMED,
                f"{proto.hello.mode.name} allows {side.limit} recv(s)",
            )
        if proto.credit_enabled and proto.recv_credit <= 0 and not proto.send_side.ended:
            raise ProtocolError(
                Status.MALFORMED, "peer sent DATA without message credit",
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
    """Validate an END or ERROR envelope.

    The transport FIN must follow (§5.2).  A partial message at this
    point is a protocol violation.
    """
    if env.payload or (env.flags & ~MsgFlag.CRITICAL):
        raise ProtocolError(
            Status.MALFORMED,
            "terminal envelope has disallowed payload or flags",
        )
    proto.reassembler.check_no_partial(env.type.name)
    terminal = Terminal.parse(env.type is MsgType.ERROR, env.headers)
    side = proto.recv_side

    if terminal.status is Status.OK and side.limit == 1 and side.count != 1:
        raise ProtocolError(
            Status.MALFORMED,
            f"expected 1 message before END(OK), got {side.count}",
        )
    if env.type is MsgType.ERROR:
        proto.send_side.halt()

    proto.pending_terminal = terminal
    side.mark_await()
    return AWAITING_FIN


def _handle_credit(proto: ChannelProtocol, env: Envelope) -> ProtocolEvent:
    """Apply an inbound CREDIT grant to the local send-credit balance."""
    if not proto.credit_enabled:
        raise ProtocolError(
            Status.MALFORMED,
            "received CREDIT on channel without initial_credit",
        )
    delta = parse_credit(env, inbound=True)
    if proto.send_credit + delta > MAX_CREDIT:
        raise ProtocolError(Status.MALFORMED, "peer credit grant exceeds MAX_CREDIT")

    proto.send_credit += delta
    return CreditEvent(delta)


def _handle_control(proto: ChannelProtocol, env: Envelope) -> ProtocolEvent:
    """Parse an inbound CONTROL frame and commit sequence/drain state.

    Credential verification is **async** and happens in the adapter
    (``Channel._handle_control_event``).  A verification failure
    terminates the channel, so committing seq/drain here (before
    verification) is safe.
    """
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
    return ControlEvent(frame)


# ═══════════════════════════════════════════════════════════════════════════
# ChannelProtocol — pure sans-I/O state machine
# ═══════════════════════════════════════════════════════════════════════════


class ChannelProtocol:
    """Pure protocol state machine.  No async, no transport, no timers, no locks.

    Every method is synchronous and deterministic.  All wire validation,
    quota enforcement, credit accounting, and fragmentation live here.

    The async ``Channel`` adapter owns the transport I/O, locks, timers,
    and credential verification.  It calls into this class to prepare
    outbound frames and to process inbound frames.

    Invariants
    ──────────
    * ``send_side.count`` is incremented exactly once per logical
      message, never per fragment.
    * ``recv_credit`` is decremented exactly once per complete message.
    * ``pending_terminal`` is set by ``_handle_terminal`` and cleared
      by ``receive_fin``.
    """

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
        self.policy: ChannelPolicy = OPEN_POLICY if policy is None else policy

        eff_chunk = (
            config.max_chunk_bytes
            if max_send_chunk is None
            else min(config.max_chunk_bytes, max_send_chunk)
        )
        self.credit_enabled = hello. credit_enabled

        limits = limits_for(hello.mode, role)
        self.send_side = SendSide(limit=limits.send_limit)
        self.recv_side = RecvSide(limit=limits.recv_limit)

        self.fragmenter = Fragmenter(
            eff_chunk,
            registry=config.registry,
            max_header_bytes=config.max_header_bytes,
            max_header_fields=config.max_header_fields,
            max_fragments=config.max_fragments,
        )
        self.reassembler = Reassembler(config.max_message_bytes, config.max_fragments)

        # Terminal / trailers state.
        self.pending_terminal: Terminal | None = None
        self.remote_error: RemoteError | None = None
        self.peer_trailers: dict[int, bytes] = {}

        # Sequenced control frames.
        self.local_control_seq: int = 0
        self.peer_control_seq: int = 0

        # Drain advisory.
        self.peer_draining: bool = False
        self.peer_drain_reason: str = ""

        # Flood protection for control-plane frames.
        self.control_streak: int = 0

        # Credit flow control.
        self.send_credit: int = hello.initial_credit if self.credit_enabled else 0
        self.recv_credit: int = hello.initial_credit if self.credit_enabled else 0

        self._inbound_handlers: dict[MsgType, InboundHandler] = {
            MsgType.DATA: _handle_data,
            MsgType.END: _handle_terminal,
            MsgType.ERROR: _handle_terminal,
            MsgType.CREDIT: _handle_credit,
            MsgType.CONTROL: _handle_control,
        }

    # ── Credit helpers ─────────────────────────────────────────────────────

    @property
    def credit_released(self) -> bool:
        """§9.7: the peer's END releases send-credit enforcement.

        A peer ERROR halts sending instead of releasing credit.
        """
        return (
            self.recv_side.status in (RecvState.AWAIT_FIN, RecvState.ENDED)
            and not self.send_side.halted
        )

    def take_send_credit(self) -> bool:
        """Reserve one credit for one message.  Never blocks."""
        if not self.credit_enabled:
            return True
        if self.send_credit > 0:
            self.send_credit -= 1
            return True
        return False

    def refund_send_credit(self) -> None:
        """Return a previously reserved credit (clamped to MAX_CREDIT)."""
        if self.credit_enabled:
            self.send_credit = min(self.send_credit + 1, MAX_CREDIT)

    def commit_credit_grant(self, credit: int) -> None:
        """Apply a grant to the local recv-credit balance (before write)."""
        self.recv_credit += credit

    def rollback_credit_grant(self, credit: int) -> None:
        """Undo a grant if the write failed."""
        self.recv_credit -= credit

    # ── Sequenced control helpers ──────────────────────────────────────────

    def next_control_seq(self) -> int:
        """Peek at the next outbound CONTROL_SEQ (committed by caller)."""
        return self.local_control_seq + 1

    def commit_control_seq(self, seq: int) -> None:
        self.local_control_seq = seq

    # ── Send-side state transitions ────────────────────────────────────────

    def commit_send(self) -> None:
        """Increment the send counter — once per MESSAGE, not per fragment."""
        self.send_side.count += 1

    def commit_send_end(self) -> None:
        self.send_side.mark_end()

    def fail_all(self) -> None:
        """Mark both halves as failed (used during termination)."""
        self.send_side.mark_fail()
        self.recv_side.mark_fail()

    # ── Inbound extension point ────────────────────────────────────────────

    def register_inbound(self, msg_type: MsgType, handler: InboundHandler) -> None:
        """Register a custom inbound handler for a message type."""
        self._inbound_handlers[msg_type] = handler

    # ── Encoding / decoding ────────────────────────────────────────────────

    def encode(self, env: Envelope) -> bytes:
        """Encode an envelope and enforce the stream's max_send_chunk."""
        raw = encode_envelope(
            env,
            registry=self.config.registry,
            max_hdr_bytes=self.config.max_header_bytes,
            max_hdr_fields=self.config.max_header_fields,
        )
        if self.max_send_chunk is not None and len(raw) > self.max_send_chunk:
            raise ProtocolError(
                Status.RESOURCE_EXHAUSTED,
                "envelope exceeds stream max_send_chunk",
            )
        return raw

    def decode(self, raw: bytes) -> Envelope:
        return decode_envelope(
            raw,
            registry=self.config.registry,
            max_hdr_bytes=self.config.max_header_bytes,
            max_hdr_fields=self.config.max_header_fields,
        )

    # ── Outbound preparation ───────────────────────────────────────────────

    def check_send_allowed(self) -> None:
        """Raise if the send half cannot legally accept another message.

        Called both before credit reservation (early rejection) and
        again after lock acquisition (state may have changed).
        """
        side = self.send_side
        if side.status is not SendState.OPEN:
            raise ProtocolError(Status.FAILED_PRECONDITION, "send side closed")
        if side.limit == 0:
            raise ProtocolError(
                Status.FAILED_PRECONDITION,
                f"send not allowed in {self.hello.mode.name}",
            )
        if side.check_limit():
            raise ProtocolError(
                Status.FAILED_PRECONDITION,
                f"{self.hello.mode.name} allows {side.limit} send(s)",
            )
        if side.halted:
            raise ProtocolError(
                Status.FAILED_PRECONDITION,
                "peer terminated the channel with ERROR",
            )

    def prepare_send(self, payload: bytes, headers: tuple[TLVEntry, ...] = ()) -> list[bytes]:
        """Fragment and encode one logical message into wire frames.

        Returns a list of encoded fragments.  Does **not** commit the
        send — the caller calls ``commit_send()`` after all fragments
        have been written.
        """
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
        """Encode an END or ERROR terminal envelope.

        ``projected_count`` lets the caller pass the post-commit send
        count when preparing the terminal *before* ``commit_send()``.
        """
        if self.send_side.halted and not is_error:
            raise ProtocolError(
                Status.FAILED_PRECONDITION,
                "peer sent ERROR; only an ERROR may follow",
            )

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

    def prepare_credit_grant(self, credits: int) -> bytes:
        """Encode a CREDIT envelope.  Validates bounds and channel state."""
        if type(credits) is not int or not 1 <= credits <= MAX_CREDIT:
            raise ProtocolError(Status.INVALID_ARGUMENT, f"credits must be in 1..{MAX_CREDIT}")
        if not self.credit_enabled:
            raise ProtocolError(
                Status.FAILED_PRECONDITION,
                "credit flow control is not enabled on this channel",
            )
        if self.recv_side.closed:
            raise ProtocolError(Status.FAILED_PRECONDITION, "receive side closed")
        if self.send_side.halted:
            raise ProtocolError(
                Status.FAILED_PRECONDITION,
                "peer terminated the channel with ERROR",
            )
        if not self.send_side.open:
            raise ProtocolError(Status.FAILED_PRECONDITION, "send side closed")
        if self.recv_credit + credits > MAX_CREDIT:
            raise ProtocolError(Status.RESOURCE_EXHAUSTED, "local credit balance overflow")
        return self.encode(make_credit_envelope(credits))

    def prepare_control(self, headers: tuple[TLVEntry, ...]) -> bytes:
        """Encode an unsequenced CONTROL envelope."""
        if not isinstance(headers, tuple):
            raise ProtocolError(Status.INVALID_ARGUMENT, "headers must be a tuple")
        if not self.send_side.open:
            raise ProtocolError(Status.FAILED_PRECONDITION, "send side closed")
        if self.send_side.halted:
            raise ProtocolError(
                Status.FAILED_PRECONDITION,
                "peer terminated the channel with ERROR",
            )
        return self.encode(Envelope(MsgType.CONTROL, headers=headers))

    # ── Inbound processing ─────────────────────────────────────────────────

    def receive_raw(self, raw: bytes) -> ProtocolEvent:
        """Process one raw inbound frame and return the resulting event.

        Raises ``ProtocolError`` for malformed or out-of-state input.
        """
        if self.recv_side.waiting:
            raise ProtocolError(Status.MALFORMED, "data after terminal envelope")
        env = self.decode(raw)
        if env.type not in _RECV_ALLOWED[self.recv_side.status]:
            raise ProtocolError(
                Status.MALFORMED,
                f"{env.type.name} envelope not allowed in state {self.recv_side.status.value}",
            )
        # Flood protection: a burst of CONTROL/CREDIT frames must not
        # starve the reader of actual data.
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
        """Process the transport FIN that follows a terminal envelope."""
        if self.recv_side.status is not RecvState.AWAIT_FIN:
            raise ProtocolError(Status.MALFORMED, "transport FIN without END/ERROR")

        terminal = self.pending_terminal
        assert terminal is not None
        self.pending_terminal = None
        self.recv_side.mark_end()
        self.peer_trailers = dict(terminal.trailers)

        if terminal.status is Status.OK:
            return TerminalDone(trailers=self.peer_trailers)

        err = RemoteError(
            terminal.status,
            terminal.message,
            retry_after_ms=terminal.retry_after_ms,
            not_executed=terminal.not_executed,
            error_detail=terminal.detail,
            raw_status=terminal.raw_status,
        )
        self.remote_error = err
        return TerminalDone(trailers=self.peer_trailers, remote_error=err)


# ═══════════════════════════════════════════════════════════════════════════
# Channel — async adapter over one ByteStream
# ═══════════════════════════════════════════════════════════════════════════


class Channel:
    """One logical channel over one transport stream.

    Binds a :class:`ChannelProtocol` to a :class:`ByteStream`, adding
    async I/O, locking, credit-event notification, FIN deadlines, and
    graceful/hard termination.

    Typical usage::

        ch = await open_channel(stream, hello, ...)
        async with ch:
            await ch.send(b"request", end=True)
            msg = await ch.recv_message()
    """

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
        if role not in (Role.INITIATOR, Role.ACCEPTOR):
            raise ValueError("role must be 'initiator' or 'acceptor'")
        if not isinstance(hello, ChannelHello):
            raise TypeError("hello must be a ChannelHello")

        if deadline_at is None:
            deadline_at = _hello_deadline(hello)

        cfg = config if config is not None else ChannelConfig()

        self._stream = stream
        self._authenticator = authenticator
        self._credentials = credentials if credentials is not None else extract_credentials(stream)
        self._on_control = on_control
        self._deadline = deadline_at

        # Terminal state (sticky — never overwritten).
        self._terminal_error: ChannelError | None = None

        # FIN deadline after a terminal envelope.
        self._fin_deadline: float | None = None
        self._fin_fresh: bool = False

        # Synchronisation primitives.
        self._write_lock = asyncio.Lock()
        self._recv_lock = asyncio.Lock()
        self._credit_ev = asyncio.Event()
        self._terminated = asyncio.Event()
        self._credit_ev.set()  # optimistic: cleared below if no credit
        self._closer: asyncio.Task[None] | None = None
        self._controls: asyncio.Queue[ControlFrame | None] = asyncio.Queue(cfg.max_consecutive_control)

        # True while a multi-fragment DATA message is only partly on the
        # wire.  A terminal sent now would reach the peer mid-message and
        # trigger MALFORMED (§5.6.2), so the graceful closer must not
        # emit one.  Guarded by _write_lock.
        self._tx_mid_message = False

        self._proto = ChannelProtocol(
            hello,
            role=role,
            config=cfg,
            max_send_chunk=get_stream_max(stream),
            policy=policy,
        )
        if self._proto.credit_enabled and self._proto.send_credit <= 0:
            self._credit_ev.clear()

    # ── Construction helpers ───────────────────────────────────────────────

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
        policy: ChannelPolicy | None = None,
    ) -> Channel:
        """Open a new channel over a transport session (initiator side).

        Encodes the hello, optionally derives credentials, opens a
        stream, and wraps it in a ``Channel``.
        """
        cfg = config or ChannelConfig()
        deadline = _hello_deadline(hello)
        payload = hello.encode(registry=cfg.hello_registry)
        if credentials is not None:
            token, pop = await _run_maybe_async(
                credentials, transport.channel_binding, kind, payload
            )
        rem = None if deadline is None else max(0.0, deadline - time.monotonic())
        try:
            stream = await transport.open_stream(
                kind=kind, payload=payload, pop=pop, token=token, timeout=rem
            )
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
            policy=policy
        )


    @classmethod
    async def accept_channel(
        cls,
        stream: ByteStream,
        *,
        config: ChannelConfig | None = None,
        deadline_at: float | None = None,
        authenticator: CredentialAuthenticator | None = None,
        on_control: ControlHandler | None = None,
        policy:ChannelPolicy |None = None
    ) -> Channel:

        cfg = config if config is not None else ChannelConfig()
        try:
            hello = ChannelHello.decode(stream.open_payload, registry=cfg.hello_registry)
        except ProtocolError:
            with contextlib.suppress(Exception):
                stream.cancel("bad_hello")
            raise

        creds = extract_credentials(stream)

        if authenticator is not None:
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
            
            except asyncio.CancelledError:
                with contextlib.suppress(Exception): 
                    stream.cancel("cancelled")
                raise

            creds = ChannelCredentials(
                peer_id=creds.peer_id,
                channel_binding=creds.channel_binding,
                token=creds.token,
                pop=creds.pop,
                seq=0,
                claims=claims,
            )

        return cls(
            stream,
            hello,
            role=Role.ACCEPTOR,
            config=cfg,
            deadline_at=deadline_at,
            credentials=creds,
            authenticator=authenticator,
            on_control=on_control,
            policy=policy
        )

    @property
    def stream(self) -> ByteStream:
        return self._stream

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
    def is_server(self):
        return self.role is Role.ACCEPTOR
    
    @property
    def peer_id(self) -> str:
        return _peer_id_of(self._stream)

    @property
    def kind(self) -> str:
        return self._stream.kind

    @property
    def deadline(self) -> float | None:
        """Absolute ``monotonic()`` deadline, or ``None`` if unlimited."""
        return self._deadline

    @property
    def credentials(self) -> ChannelCredentials:
        return self._credentials

    @property
    def peer_trailers(self) -> dict[int, bytes]:
        return dict(self._proto.peer_trailers)

    @property
    def terminal_error(self) -> ChannelError | None:
        """Sticky terminal error once the channel has terminated, else ``None``."""
        return self._terminal_error

    @property
    def terminated(self) -> bool:
        """True once a terminal error has been recorded.

        The channel is unusable; all further operations raise the
        stored error.  Note that *terminated* ≠ *closed*: a channel
        may be terminating gracefully in the background.
        """
        return self._terminal_error is not None
    
    # ── Send-side state ────────────────────────────────────────────────────

    @property
    def send_state(self) -> SendState:
        return self._proto.send_side.status

    @property
    def send_closed(self) -> bool:
        return self._proto.send_side.closed

    @property
    def send_count(self) -> int:
        return self._proto.send_side.count

    @property
    def send_limit(self) -> int | None:
        return self._proto.send_side.limit

    # ── Recv-side state ────────────────────────────────────────────────────

    @property
    def recv_state(self) -> RecvState:
        return self._proto.recv_side.status

    @property
    def recv_closed(self) -> bool:
        return self._proto.recv_side.closed

    @property
    def recv_count(self) -> int:
        return self._proto.recv_side.count

    @property
    def recv_limit(self) -> int | None:
        return self._proto.recv_side.limit

    # ── Credit state ───────────────────────────────────────────────────────

    @property
    def credit_enabled(self) -> bool:
        return self._proto.credit_enabled

    @property
    def send_credit(self) -> int | None:
        """Available send credit, or ``None`` if credit is disabled."""
        return self._proto.send_credit if self._proto.credit_enabled else None

    @property
    def recv_credit_balance(self) -> int | None:
        """Local recv-credit balance, or ``None`` if credit is disabled."""
        return self._proto.recv_credit if self._proto.credit_enabled else None

    # ── Peer state ─────────────────────────────────────────────────────────

    @property
    def peer_draining(self) -> bool:
        return self._proto.peer_draining

    @property
    def peer_drain_reason(self) -> str:
        return self._proto.peer_drain_reason

    # ── Internal state accessors (used by tests and sub-classes) ───────────

    @property
    def reassembler(self) -> Reassembler:
        return self._proto.reassembler

    @property
    def fragmenter(self) -> Fragmenter:
        return self._proto.fragmenter

    @property
    def send_side(self) -> SendSide:
        return self._proto.send_side

    @property
    def recv_side(self) -> RecvSide:
        return self._proto.recv_side

    @property
    def remote_error(self) -> RemoteError | None:
        return self._proto.remote_error

    @property
    def config(self) -> ChannelConfig:
        return self._proto.config

    # ── Utilities ──────────────────────────────────────────────────────────

    def set_policy(self, policy: ChannelPolicy) -> None:
        """Replace the channel's inbound/outbound policy."""
        self._proto.policy = policy

    def remaining_s(self) -> float | None:
        """Seconds until the channel deadline, clamped to ≥ 0."""
        if self._deadline is None:
            return None
        return max(0.0, self._deadline - time.monotonic())
    
    def tighten_deadline(self, deadline_at: float) -> None:
        """Tighten the channel's monotonic deadline (never extends it)."""
        if (
            isinstance(deadline_at, bool)
            or not isinstance(deadline_at, (int, float))
            or not math.isfinite(deadline_at)
        ):
            raise ValueError("deadline_at must be a finite float")
        if self._deadline is None or deadline_at < self._deadline:
            self._deadline = float(deadline_at)
    # ═══════════════════════════════════════════════════════════════════════
    # Send operations
    # ═══════════════════════════════════════════════════════════════════════

    async def send(
        self,
        payload: bytes,
        *,
        headers: tuple[TLVEntry, ...] = (),
        end: bool = False,
        timeout: float | None = None,
    ) -> None:
        """Send one logical message.

        The message is fragmented, encoded, and written under the send
        lock.  If *end* is ``True`` the send half is closed with an
        ``END(OK)`` terminal + transport FIN after the message.

        Raises ``ProtocolError`` if the mode quota is exhausted, the
        send half is closed, or credit cannot be obtained before
        *timeout*.  A caller timeout during transport I/O is terminal.
        """
        validate_timeout(timeout)
        self._check_terminate()
        caller_dl = _to_timeout(timeout)

        # CPU work outside the lock: validate, fragment, encode.
        raws = self._proto.prepare_send(payload, headers)
        total = len(raws)

        # Reserve credit before the lock (releases the event when granted).
        reserved = await self._await_credit(caller_dl)
        written = 0

        try:
            async with self._locked(self._write_lock, caller_dl):
                self._check_terminate()
                # Re-check: state may have changed while waiting for lock/credit.
                self._proto.check_send_allowed()
                end_raw = (
                    self._proto.prepare_terminal(
                        status=Status.OK,
                        message="",
                        detail=b"",
                        trailers=None,
                        retry_after_ms=0,
                        not_executed=False,
                        is_error=False,
                        projected_count=self.send_side.count + 1,
                    )
                    if end
                    else None
                )
                # Mark mid-message before the first write: bytes may hit
                # the wire even if the very first write fails.
                self._tx_mid_message = total > 1

                for raw in raws:
                    await self._write_raw(raw, fin=False, caller_dl=caller_dl)
                    written += 1

                self._tx_mid_message = False  # all fragments on the wire
                self._proto.commit_send()  # once per MESSAGE

                if end_raw is not None:
                    await self._write_raw(end_raw, fin=True, caller_dl=caller_dl)
                    self._proto.commit_send_end()
                    self._wake_credit_waiters()

        except BaseException as exc:
            if written == 0:
                # Nothing hit the wire: safe to clear the flag and refund.
                self._tx_mid_message = False
                if reserved:
                    self._refund_credit()
            elif self._terminal_error is None and 0 < written < total:
                # Peer has partial multi-fragment data on the wire.
                # An ERROR envelope would be MALFORMED (§5.6.2) — hard reset.
                status = exc.status if isinstance(exc, ChannelError) else Status.CANCELLED
                self._terminate(ProtocolError(status, "send interrupted mid-message"))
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
        """Close the send half with a terminal envelope + transport FIN.

        Idempotent: if the send half is already closed this is a no-op.

        For ``END(OK)`` the mode quota must be exactly satisfied
        (e.g. UNARY requires ``send_count == 1``).
        """
        validate_timeout(timeout)
        self._check_terminate()
        if self.send_side.closed:
            return

        caller_dl = _to_timeout(timeout)
        async with self._locked(self._write_lock, caller_dl):
            self._check_terminate()
            if self.send_side.closed:
                return
            raw = self._proto.prepare_terminal(
                status=status,
                message=message,
                detail=detail,
                not_executed=False,
                retry_after_ms=0,
                is_error=status is not Status.OK,
                trailers=trailers,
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
        """Close the send half with an ``ERROR`` terminal + transport FIN.

        *status* must not be ``Status.OK``.  Idempotent.
        """
        if status is Status.OK:
            raise ProtocolError(Status.INVALID_ARGUMENT, "fail requires non-OK status")

        validate_timeout(timeout)
        if not self.send_side.open:
            return
        caller_dl = _to_timeout(timeout)
        async with self._locked(self._write_lock, caller_dl):
            if self.send_side.closed:
                return
            self._check_terminate()
            raw = self._proto.prepare_terminal(
                status=status,
                message=message,
                detail=detail,
                not_executed=not_executed,
                retry_after_ms=retry_after_ms,
                is_error=True,
                trailers=None,
            )
            await self._write_raw(raw, fin=True, caller_dl=caller_dl)
            self._proto.commit_send_end()
            self._wake_credit_waiters()

    # ═══════════════════════════════════════════════════════════════════════
    # Receive operations
    # ═══════════════════════════════════════════════════════════════════════

    async def recv(self, *, timeout: float | None = None) -> bytes | _EOF:
        """Receive the next message and return its payload.

        Returns :data:`EOF` when the recv side has ended.
        """
        msg = await self.recv_message(timeout=timeout)
        if msg is None:
            return EOF
        return msg.data

    async def recv_message(self, *, timeout: float | None = None) -> Message | None:
        """Receive the next complete message.

        Returns ``None`` when the recv side has ended (peer sent END+FIN
        or the channel is terminal).  Raises ``RemoteError`` if the peer
        sent ``ERROR`` (§3.3: also acknowledges with ERROR(CANCELLED)).

        Internal control/credit/terminal frames are processed transparently.
        """
        validate_timeout(timeout)
        self._check_terminate()
        if self.recv_side.ended:
            return None

        caller_dl = _to_timeout(timeout)
        async with self._locked(self._recv_lock, caller_dl):
            while True:
                self._check_terminate()
                if self.recv_side.ended:
                    return None

                if self.recv_side.waiting:
                    raw = await self._read_raw(
                        caller_dl=caller_dl, fin_rem=self._next_fin_remaining()
                    )
                else:
                    raw = await self._read_raw(caller_dl=caller_dl)

                try:
                    event = (
                        self._proto.receive_fin() if raw is None else self._proto.receive_raw(raw)
                    )
                except ChannelError as exc:
                    # Hostile/invalid input: hard reset, no terminal envelope.
                    self._abort(exc)
                except Exception:
                    # Never leave the channel half-alive after a parser bug.
                    self._abort(ProtocolError(Status.INTERNAL, "inbound processing failed"))

                if isinstance(event, MessageReady):
                    return event.message
                if isinstance(event, AwaitingFin):
                    self._arm_fin_deadline()
                    self._wake_credit_waiters()
                    continue
                if isinstance(event, CreditEvent):
                    self._wake_credit_waiters()
                    continue
                if isinstance(event, ControlEvent):
                    try:
                        await self._handle_control_event(event)
                    except asyncio.CancelledError:
                        # The frame was consumed but not fully handled.
                        # Terminating prevents silently skipping it.
                        self._terminate(
                            ProtocolError(Status.CANCELLED, "cancelled during control handling")
                        )
                        raise
                    continue
                if isinstance(event, TerminalDone):
                    self._fin_deadline = None
                    self._fin_fresh = False
                    self._close_controls()
                    self._wake_credit_waiters()
                    if event.remote_error is not None:
                        raise self._terminate(
                            event.remote_error,
                            graceful=Status.CANCELLED,
                            stream_reason="peer_error",
                        )  # §3.3
                    return None

    # ═══════════════════════════════════════════════════════════════════════
    # Control operations
    # ═══════════════════════════════════════════════════════════════════════

    async def send_control(
        self, *, headers: tuple[TLVEntry, ...], timeout: float | None = None
    ) -> None:
        """Send an unsequenced CONTROL frame.

        Do not put ``CONTROL_SEQ`` or credentials in *headers*; use
        :meth:`refresh_credentials`, which allocates the sequence
        under the lock.
        """
        validate_timeout(timeout)
        self._check_terminate()
        caller_dl = _to_timeout(timeout)

        async with self._locked(self._write_lock, caller_dl):
            self._check_terminate()
            raw = self._proto.prepare_control(headers)
            await self._write_raw(raw, fin=False, caller_dl=caller_dl)

    async def drain(self, reason: str = "", *, timeout: float | None = None) -> None:
        """Advisory 'please stop opening new work'.  Not an ``end()``."""
        await self.send_control(headers=make_control_headers(drain_reason=reason), timeout=timeout)

    async def grant_credit(self, credits: int, *, timeout: float | None = None) -> None:
        """Grant *credits* to the peer's send side.

        The credit balance is committed **before** the write: the peer
        may respond with DATA before ``grant_credit`` returns, and the
        local reader must already see the credit.
        """
        validate_timeout(timeout)
        self._check_terminate()
        caller_dl = _to_timeout(timeout)
        async with self._locked(self._write_lock, caller_dl):
            self._check_terminate()
            raw = self._proto.prepare_credit_grant(credits)
            self._proto.commit_credit_grant(credits)
            try:
                await self._write_raw(raw, fin=False, caller_dl=caller_dl)
            except BaseException:
                if self._terminal_error is None:
                    self._proto.rollback_credit_grant(credits)
                raise

    async def refresh_credentials(
        self,
        token: bytes,
        pop: bytes = b"",
        *,
        pop_factory: Callable[[int], bytes] | None = None,
        timeout: float | None = None,
    ) -> int:
        """Send a sequenced credential-refresh CONTROL frame.

        ``pop_factory(seq)`` (sync) is called under the send lock with the
        allocated CONTROL_SEQ, so the proof can bind it.
        """
        if type(token) is not bytes or not token:
            raise ProtocolError(Status.INVALID_ARGUMENT, "token must be non-empty bytes")
        if pop_factory is not None and pop:
            raise ProtocolError(Status.INVALID_ARGUMENT, "pass pop or pop_factory, not both")
        if pop_factory is None and type(pop) is not bytes:
            raise ProtocolError(Status.INVALID_ARGUMENT, "pop must be bytes")
        validate_timeout(timeout)
        self._check_terminate()
        caller_dl = _to_timeout(timeout)
        async with self._locked(self._write_lock, caller_dl):
            self._check_terminate()
            seq = self._proto.next_control_seq()
            if pop_factory is not None:
                pop = pop_factory(seq)  # no await: nothing else can take this seq
                if type(pop) is not bytes:
                    raise ProtocolError(Status.INVALID_ARGUMENT, "pop_factory must return bytes")
            raw = self._proto.prepare_control(
                make_control_headers(seq=seq, credential_token=token, credential_pop=pop)
            )
            await self._write_raw(raw, fin=False, caller_dl=caller_dl)
            self._proto.commit_control_seq(seq)
            return seq
        
    # ═══════════════════════════════════════════════════════════════════════
    # Lifecycle
    # ═══════════════════════════════════════════════════════════════════════

    def cancel(self, reason: str = "cancelled", *, graceful: bool = False) -> None:
        """Terminate the channel.

        With ``graceful=True`` the channel attempts to send
        ``ERROR(CANCELLED)`` + FIN before resetting.  Without it the
        stream is hard-reset immediately.
        """
        if not isinstance(reason, str):
            reason = "cancelled"
        self._terminate(
            ProtocolError(Status.CANCELLED, reason),
            graceful=Status.CANCELLED if graceful else None,
            stream_reason=reason,
        )

    async def wait_terminated(self, *, timeout: float | None = None) -> ChannelError:
        """Wait until the channel enters a terminal state and return its error.

        If *timeout* is provided, raises ``ProtocolError(Status.DEADLINE_EXCEEDED, ...)``
        when the caller timeout expires before termination.
        """
        validate_timeout(timeout)
        if self._terminal_error is not None:
            return self._terminal_error

        caller_dl = _to_timeout(timeout)
        while self._terminal_error is None:
            rem = None if caller_dl is None else caller_dl - time.monotonic()
            if rem is not None and rem <= 0:
                raise ProtocolError(Status.DEADLINE_EXCEEDED, "operation deadline exceeded")
            self._terminated.clear()
            if self._terminal_error is not None:
                return self._terminal_error
            try:
                async with asyncio.timeout(rem):
                    await self._terminated.wait()
            except TimeoutError:
                raise ProtocolError(
                    Status.DEADLINE_EXCEEDED, "operation deadline exceeded"
                ) from None

        return self._terminal_error

    async def aclose(self) -> None:
        """Close the channel: ``end()`` if needed, then drain the recv side.

        Falls back to ``cancel()`` if a clean close is not possible
        within ``terminal_fin_timeout``.
        """
        if self.send_closed and self.recv_closed:
            return
        try:
            async with asyncio.timeout(self.config.terminal_fin_timeout):
                if not self.send_closed:
                    await self.end(status=Status.OK)
                while not self.recv_closed:
                    await self.recv_message()
        except (ChannelError, TimeoutError):
            pass
        finally:
            if not (self.send_closed and self.recv_closed):
                self.cancel("closed")

    async def wait_closed(self) -> None:
        """Wait for the background graceful closer to finish (if any)."""
        if self._closer is not None:
            with contextlib.suppress(Exception):
                await asyncio.shield(self._closer)
                
    async def controls(self) -> AsyncIterator[ControlFrame]:
        while (frame := await self._controls.get()) is not None:
            yield frame

    # ═══════════════════════════════════════════════════════════════════════
    # Context manager & async iterator
    # ═══════════════════════════════════════════════════════════════════════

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

    # ═══════════════════════════════════════════════════════════════════════
    # Internal: raw transport I/O
    # ═══════════════════════════════════════════════════════════════════════

    async def _write_raw(self, raw: bytes, *, fin: bool, caller_dl: float | None) -> None:
        """Write one raw frame to the transport.

        A timeout or cancellation here is **terminal**: bytes may
        already be on the wire and the peer state is unknown.  The
        channel fails closed with a hard reset.

        Timeout classification is status-based (``_is_timeout_exc``),
        never ``isinstance``, because ``StreamError`` inherits
        ``TimeoutError``.
        """
        self._check_terminate()
        timeout, owner = self._resolve_timeout(caller_dl)
        try:
            async with asyncio.timeout(timeout):
                await self._stream.send(raw, fin=fin, timeout=timeout)
        except asyncio.CancelledError:
            # Send: bytes may be on wire.  Fail closed.
            self.cancel("cancelled")
            raise
        except Exception as exc:
            self._check_terminate()
            if _is_timeout_exc(exc):
                self._abort(
                    ProtocolError(
                        Status.DEADLINE_EXCEEDED,
                        "channel deadline" if self._channel_expired() else "write timeout",
                    )
                )
            self._abort(exc if isinstance(exc, ChannelError) else to_channel_error(exc))

    async def _read_raw(
        self, *, caller_dl: float | None, fin_rem: float | None = None
    ) -> bytes | None:
        """Read one raw frame from the transport.
        """
        self._check_terminate()
        timeout, owner = self._resolve_timeout(caller_dl, fin_rem=fin_rem)
        try:
            raw = await self._stream.recv(timeout=timeout)
        except asyncio.CancelledError:
            self.cancel("cancelled")  # fail closed on interrupted stream read
            raise
        except Exception as exc:
            self._handle_io_error(exc, owner)
        self._check_terminate()
        return raw

  
    @contextlib.asynccontextmanager
    async def _locked(
        self, lock: asyncio.Lock, caller_dl: float | None = None
    ) -> AsyncGenerator[None]:
        """Acquire *lock* within the caller/channel deadline.

        Only lock **acquisition** is bounded; I/O inside the block
        computes its own budget.  Cancellation while waiting does not
        terminate the channel.

        Invariant: if acquisition succeeds, the lock is always released
        (``finally``).  If acquisition fails, the lock was never held.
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

    def _resolve_timeout(
        self, caller_dl: float | None, *, fin_rem: float | None = None
    ) -> tuple[float | None, _TimeoutOwner]:
        """Compute the effective timeout and identify which deadline applies.

        Candidates: channel deadline (priority 0), FIN deadline (1),
        caller deadline (2).  The smallest remaining time wins.

        Raises immediately if any deadline has already passed.
        """
        now = time.monotonic()
        candidates: list[tuple[float, int, _TimeoutOwner]] = []

        if self._deadline is not None:
            rem = self._deadline - now
            if rem <= 0:
                self._abort(
                    ProtocolError(Status.DEADLINE_EXCEEDED, "channel deadline"),
                    graceful=Status.DEADLINE_EXCEEDED,
                )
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
        """Classify a transport I/O error and terminate or re-raise.

        Timeout errors are attributed to the owning deadline (channel,
        FIN, or caller).  Non-timeout errors are mapped to
        ``ChannelError`` and abort the channel.
        """
        self._check_terminate()
        if _is_timeout_exc(exc):
            if self._channel_expired() or owner is _TimeoutOwner.CHANNEL:
                self._abort(
                    ProtocolError(Status.DEADLINE_EXCEEDED, "channel deadline"),
                    graceful=Status.DEADLINE_EXCEEDED,
                )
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

    # ═══════════════════════════════════════════════════════════════════════
    # Internal: channel checks
    # ═══════════════════════════════════════════════════════════════════════

    def _channel_expired(self) -> bool:
        return self._deadline is not None and time.monotonic() >= self._deadline

    def _check_terminate(self) -> None:
        """Raise the sticky terminal error if the channel is dead."""
        if self._terminal_error is not None:
            raise self._terminal_error

    # ═══════════════════════════════════════════════════════════════════════
    # Internal: credit flow
    # ═══════════════════════════════════════════════════════════════════════

    def _wake_credit_waiters(self) -> None:
        self._credit_ev.set()

    def _refund_credit(self) -> None:
        """Return a reserved credit and wake blocked senders."""
        self._proto.refund_send_credit()
        self._wake_credit_waiters()

    async def _await_credit(self, caller_dl: float | None = None) -> bool:
        """Block until one send-credit is reserved.

        Returns ``True`` iff a credit was actually reserved (and must
        be refunded if nothing is written).  Returns ``False`` when
        credit is disabled or released by the peer's half-close (§9.7).

        Note: this has no background reader.  Inbound CREDIT frames
        are processed only inside ``recv_message()``; a sender blocked
        here requires a concurrent receiver.
        """
        proto = self._proto
        if not proto.credit_enabled:
            return False
        while True:
            self._check_terminate()
            side = proto.send_side
            if not side.open:
                raise ProtocolError(Status.FAILED_PRECONDITION, "send side closed")
            if side.halted:
                raise ProtocolError(
                    Status.FAILED_PRECONDITION,
                    "peer terminated the channel with ERROR",
                )
            if proto.credit_released:
                return False  # §9.7 half-close release; nothing reserved
            if proto.take_send_credit():
                return True
            # No await between the check above and clear(): a grant
            # arriving via recv_message() cannot be lost.
            self._credit_ev.clear()
            timeout, owner = self._resolve_timeout(caller_dl)
            try:
                async with asyncio.timeout(timeout):
                    await self._credit_ev.wait()
            except TimeoutError as exc:
                self._handle_io_error(exc, owner)

    # ═══════════════════════════════════════════════════════════════════════
    # Internal: FIN deadline
    # ═══════════════════════════════════════════════════════════════════════

    def _arm_fin_deadline(self) -> None:
        """Start the bounded wait for transport FIN after a terminal envelope."""
        self._fin_deadline = time.monotonic() + self._proto.config.terminal_fin_timeout
        self._fin_fresh = True

    def _next_fin_remaining(self) -> float:
        """Remaining FIN-budget in seconds (first call returns the full budget)."""
        if self._fin_fresh:
            self._fin_fresh = False
            return self._proto.config.terminal_fin_timeout
        assert self._fin_deadline is not None
        return self._fin_deadline - time.monotonic()

    # ═══════════════════════════════════════════════════════════════════════
    # Internal: inbound control handling
    # ═══════════════════════════════════════════════════════════════════════

    async def _handle_control_event(self, event: ControlEvent) -> None:
        """Process a CONTROL event: verify credentials, then call the handler."""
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
        else:
            try:
                self._controls.put_nowait(frame)
            except asyncio.QueueFull:
                self._abort(ProtocolError(Status.RESOURCE_EXHAUSTED, "control backlog full"))


    async def _verify_refreshed_credentials(self, frame: ControlFrame) -> None:
        """Verify a refreshed credential token via the authenticator.

        Without an authenticator the token is recorded but ``claims``
        stays ``None`` — it is never treated as verified.
        """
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
                rem = self.remaining_s()
                budget = rem if rem is not None else self._proto.config.terminal_fin_timeout * 2
                async with asyncio.timeout(budget):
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
        self._credentials = updated

    # ═══════════════════════════════════════════════════════════════════════
    # Internal: termination
    # ═══════════════════════════════════════════════════════════════════════

    def _abort(self, err: ChannelError, *, graceful: Status | None = None) -> NoReturn:
        """Terminate the channel and raise *err*."""
        raise self._terminate(err, graceful=graceful)

    def _terminate(
        self,
        err: ChannelError,
        *,
        graceful: Status | None = None,
        stream_reason: str | None = None,
    ) -> ChannelError:
        """Record *err* as the sticky terminal error and shut down.

        If *graceful* is set and the send half is still OPEN (and not
        mid-message), a background task sends ``ERROR(graceful)`` + FIN
        and waits for the peer's FIN.  Otherwise the stream is
        hard-reset immediately.

        Returns *err* (or the previously recorded error if already terminal).
        """
        if self._terminal_error is not None:
            return self._terminal_error
        self._terminal_error = err  # sticky
        self._terminated.set()
        self._wake_credit_waiters()
        self._close_controls()
        proto = self._proto

        if (
            graceful is not None
            and proto.send_side.status is SendState.OPEN
            and not self._tx_mid_message
        ):
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                loop = None
            if loop is not None:
                self._closer = loop.create_task(self._close_gracefully(graceful))
                self._closer.add_done_callback(_consume_task_result)
                return err  # closer owns fail_all() / reset

        proto.fail_all()  # AFTER the graceful branch
        if not (
            proto.send_side.status is SendState.ENDED and proto.recv_side.status is RecvState.ENDED
        ):
            self._hard_close(stream_reason or err.status.name.lower())
        return err

    def _hard_close(self, reason: str) -> None:
        """Reset the transport stream (best effort)."""
        with contextlib.suppress(Exception):
            self._stream.cancel(reason[:64])


    def _close_controls(self):
        try:
            self._controls.put_nowait(None)
        except asyncio.QueueFull:
            with contextlib.suppress(asyncio.QueueEmpty):
                self._controls.get_nowait()
            with contextlib.suppress(asyncio.QueueFull):
                self._controls.put_nowait(None)

    async def _close_gracefully(self, status: Status) -> None:
        """Background task: send ``ERROR(status)`` + FIN, then drain peer FIN.

        Uses ``terminal_fin_timeout`` as the budget — not the channel
        deadline, which may already be spent.  Falls back to a hard
        reset if the peer withholds FIN.
        """
        budget = self._proto.config.terminal_fin_timeout
        clean = False
        try:
            async with asyncio.timeout(budget):
                async with self._write_lock:
                    # Re-check: the send may have died mid-message.
                    if self._tx_mid_message:
                        return  # finally -> hard reset
                    side = self._proto.send_side
                    if side.status is SendState.OPEN:
                        raw = self._proto.prepare_terminal(
                            status=status,
                            message=status.name.lower(),  # fixed: never echo detail
                            detail=b"",
                            trailers=None,
                            retry_after_ms=0,
                            not_executed=False,
                            is_error=True,
                        )
                        await self._stream.send(raw, fin=True, timeout=budget)
                        self._proto.commit_send_end()
                    elif side.status is not SendState.ENDED:
                        return

               # Our half is done. Drain (bounded) until peer FIN, else reset (§13.2).
                if self._proto.recv_side.ended:
                    clean = True
                else:
                    async with self._recv_lock:
                        if self._proto.recv_side.ended:
                            clean = True
                        else:
                            clean = await self._drain_peer_fin()

        except asyncio.CancelledError:
            raise
        except Exception:
            clean = False
        finally:
            self._proto.fail_all()
            if not clean:
                self._hard_close(status.name.lower())

    async def _drain_peer_fin(self) -> bool:
        """Raw read until transport FIN.  Nothing is parsed.

        The outer ``asyncio.timeout`` in ``_close_gracefully`` bounds
        the total wait.  Returns ``True`` iff FIN was received.
        """
        while True:
            try:
                raw = await self._stream.recv(timeout=None)
            except Exception:
                return False
            if raw is None:
                return True





async def open_channel(
    stream: ByteStream,
    hello: ChannelHello,
    *,
    config: ChannelConfig | None = None,
    deadline_at: float | None = None,
    authenticator: CredentialAuthenticator | None = None,
    on_control: ControlHandler | None = None,
    policy:ChannelPolicy |None = None
) -> Channel:
    """ module level for testing """
    return Channel(
        stream,
        hello,
        role=Role.INITIATOR,
        config=config,
        deadline_at=deadline_at,
        authenticator=authenticator,
        on_control=on_control,
        policy=policy
    )


async def accept_channel(
    stream: ByteStream,
    *,
    config: ChannelConfig | None = None,
    deadline_at: float | None = None,
    authenticator: CredentialAuthenticator | None = None,
    on_control: ControlHandler | None = None,
    policy:ChannelPolicy |None = None
) -> Channel:
    """ module level for testing """
    cfg = config if config is not None else ChannelConfig()
    try:
        hello = ChannelHello.decode(stream.open_payload, registry=cfg.hello_registry)
    except ProtocolError:
        with contextlib.suppress(Exception):
            stream.cancel("bad_hello")
        raise

    return Channel(
        stream,
        hello,
        role=Role.ACCEPTOR,
        config=cfg,
        deadline_at=deadline_at,
        authenticator=authenticator,
        on_control=on_control,
        policy=policy
    )
