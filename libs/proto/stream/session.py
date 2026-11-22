"""libs/transport/stream/session.py — multiplexed session over the v4 framing.

Role model: the client opens streams (odd ids, strictly increasing); the
server accepts them. There is no stream-id collision space.

Liveness: the reader enforces idle_timeout per frame boundary, and the ping
loop fails the connection after MAX_OUTSTANDING_PINGS unanswered pings.

Memory: every peer-influenced structure is bounded.
    live streams          <= config.max_streams          (covers pending accepts)
    buffered per stream   <= config.stream_window
    retained per stream   <= OPEN_MAX_TOKEN + OPEN_MAX_POP + OPEN_MAX_BODY
    retired tombstones    <= 8 * config.max_streams ids
    pending control       <= one pong slot + one entry per live stream
    tolerated stale bytes <= MAX_STALE_BYTES for the connection's lifetime

Fatality model: a fatal TransportError is reserved for behaviour a compliant
peer can never produce. Races that two correct peers can legitimately hit
(data crossing a CANCEL, credit for a just-retired stream) are tolerated.
"""

from __future__ import annotations

import asyncio
import contextlib
import enum
import logging
import math
import secrets
import struct
import time
from collections import deque
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from libs.proto.crypto.signer import HmacStreamSigner, StreamSigner
from libs.proto.deadline import (
    Deadline,
    effective_deadline,
)
from libs.proto.errors import (
    AegisError,
    ProtocolViolation,
    Scope,
    Status,
    StreamError,
    TransportError,
    close_reason,
    safe_text,
)
from libs.proto.stream.multiplexer import (
    ChannelInfo,
    StreamAuthorizer,
    StreamMultiplexer,
)
from libs.proto.stream.stream import MAC_LEN, Stream
from libs.transport.frame import (
    DEFAULT_REGISTRY,
    FIXED_OVERHEAD,
    MAX_CHUNK_BYTES,
    MAX_FRAME_BYTES,
    MAX_WINDOW_CREDIT,
    OPEN_MAX_BODY,
    OPEN_MAX_POP,
    OPEN_MAX_TOKEN,
    PING_NONCE_BYTES,
    Frame,
    FrameError,
    FrameRegistry,
    FrameStream,
    FrameType,
    StreamClosed,
    make_cancel,
    make_close,
    make_ping,
    make_pong,
    make_session_init,
    make_window_update,
    parse_reason,
)
from libs.transport.tls import TlsConnection

log = logging.getLogger(__name__)

# SESSION_INIT body: version, features, max_frame, stream_window, max_streams
_HELLO = struct.Struct(">HIIIH")

assert _HELLO.size == 16, _HELLO.size

MAX_OUTSTANDING_PINGS = 3
PROTOCOL_VERSION = 4
MIN_MAX_FRAME = 64 * 1024
MIN_STREAM_WINDOW = 4 * 1024
MAX_STREAM_WINDOW = 1024 * 1024
MAX_STREAMS = 256
MAX_BUFFERED = 32 * 1024 * 1024
PER_STREAM_OVERHEAD = OPEN_MAX_TOKEN + OPEN_MAX_POP + OPEN_MAX_BODY
MAX_STREAM_OVERHEAD = 4 * 1024 * 1024
HANDSHAKE_MAX_PAYLOAD = FIXED_OVERHEAD + 64
CLOSE_WRITE_TIMEOUT = 1.0
SHUTDOWN_GRACE = 0.5

MAX_STALE_BYTES = 8 * 1024 * 1024
RETIRED_RING_FACTOR = 8


class Feature(enum.IntFlag):
    STREAMS = 0x0001


class SessionState(enum.Enum):
    HANDSHAKING = "handshaking"
    OPEN = "open"
    CLOSING = "closing"
    CLOSED = "closed"


class StreamState(enum.Enum):
    OPEN = "open"
    HALF_CLOSED_LOCAL = "half_closed_local"
    HALF_CLOSED_REMOTE = "half_closed_remote"
    CLOSED = "closed"
    RESET = "reset"


_CORE_TYPES = frozenset(
    {
        FrameType.SESSION_INIT,
        FrameType.OPEN_STREAM,
        FrameType.STREAM_DATA,
        FrameType.WINDOW_UPDATE,
        FrameType.CANCEL,
        FrameType.PING,
        FrameType.PONG,
        FrameType.CLOSE,
        FrameType.ERROR,
    }
)

WriteFn = Callable[[Frame], Awaitable[bool]]
DataHandler = Callable[["Session", Frame], None]
RequestStopFn = Callable[["TransportError"], None]


def _pos(value: object, name: str) -> None:
    if (
        type(value) not in (int, float)
        or not math.isfinite(value)  # type: ignore
        or value <= 0  # type: ignore
    ):
        raise ValueError(f"{name} must be a finite positive number")


def _bounded(v: object, name: str, lo: int, hi: int) -> None:
    if type(v) is not int or not lo <= v <= hi:
        raise ValueError(f"{name} must be an int in {lo}..{hi}")


def _addr(writer: object) -> str:
    try:
        peer = writer.get_extra_info("peername")  # type: ignore[attr-defined]
    except Exception:
        return "-"
    return (
        f"{safe_text(peer[0], 64)}:{safe_text(peer[1], 8)}"
        if isinstance(peer, tuple) and len(peer) >= 2
        else "-"
    )


@dataclass(frozen=True, slots=True)
class TransportConfig:
    max_frame: int = MAX_FRAME_BYTES
    max_streams: int = 32
    stream_window: int = 256 * 1024
    handshake_timeout: float = 10.0
    write_timeout: float = 30.0
    op_timeout: float = 30.0  # default bound for send/recv/accept/open
    idle_timeout: float = 60.0
    frame_timeout: float = 30.0
    ping_interval: float = 20.0
    stream_idle_timeout: float = 300.0
    skew: float = 30.0
    features: int = int(Feature.STREAMS)
    required_features: int = int(Feature.STREAMS)
    strict_features: bool = False
    registry: FrameRegistry = DEFAULT_REGISTRY

    def __post_init__(self) -> None:
        _bounded(self.max_frame, "max_frame", MIN_MAX_FRAME, MAX_FRAME_BYTES)
        _bounded(self.max_streams, "max_streams", 1, MAX_STREAMS)
        _bounded(
            self.stream_window,
            "stream_window",
            MIN_STREAM_WINDOW,
            MAX_STREAM_WINDOW,
        )
        if self.max_streams * self.stream_window > MAX_BUFFERED:
            raise ValueError("max_streams * stream_window exceeds MAX_BUFFERED")
        if self.max_streams * PER_STREAM_OVERHEAD > MAX_STREAM_OVERHEAD:
            raise ValueError(
                "max_streams * per-stream OPEN metadata exceeds MAX_STREAM_OVERHEAD"
            )
        if (
            FIXED_OVERHEAD + MAC_LEN + 8 + min(self.stream_window, MAX_CHUNK_BYTES)
            > self.max_frame
        ):
            raise ValueError("max_frame too small for stream_window")
        for name in (
            "handshake_timeout",
            "write_timeout",
            "idle_timeout",
            "frame_timeout",
            "ping_interval",
            "stream_idle_timeout",
        ):
            _pos(getattr(self, name), name)
        if self.idle_timeout < 2 * self.ping_interval:
            raise ValueError("idle_timeout must be >= 2 * ping_interval")
        if self.frame_timeout > self.idle_timeout:
            raise ValueError("frame_timeout must be <= idle_timeout")
        if (self.features & Feature.STREAMS) == 0:
            raise ValueError("Feature.STREAMS must be enabled")


@runtime_checkable
class FrameHandler(Protocol):
    """Synchronous. Raise TransportError to close with a status; any other
    exception is INTERNAL and fatal (fail-closed)."""

    def __call__(self, session: Session, frame: Frame) -> None: ...


class ControlPlane:
    __slots__ = (
        "_cancels",
        "_credits",
        "_event",
        "_host",
        "_outstanding",
        "_pong",
        "_workers",
    )

    def __init__(self, host: Host) -> None:
        self._pong: bytes | None = None
        self._cancels: dict[int, str] = {}
        self._credits: dict[int, int] = {}
        self._outstanding: deque[bytes] = deque()
        self._event = asyncio.Event()
        self._workers: list[asyncio.Task] = []
        self._host = host

    def _has_pending_work(self) -> bool:
        return bool(self._pong is not None or self._cancels or self._credits)

    def _abort_transport(self, err: TransportError | None = None) -> None:
        if err is not None:
            self._host.request_stop(err)
        self._host.stop_event.set()
        self._event.set()

    async def drain_workers(self, timeout: float = SHUTDOWN_GRACE) -> None:
        """Signal workers to stop, then give them `timeout` seconds to exit
        cleanly; cancel any stragglers and wait for cancellation to complete.
        Safe to call with no workers. Idempotent."""
        self._abort_transport()

        if not self._workers:
            return

        _done, pending = await asyncio.wait(self._workers, timeout=timeout)
        for t in pending:
            t.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)

        self._workers.clear()

    def enqueue_pong(self, nonce: bytes) -> None:
        """Reply to a peer PING. Latest nonce overwrites any unsent pong."""
        self._pong = nonce
        self._event.set()

    def enqueue_cancel(self, stream_id: int, reason: str) -> None:
        """Abort a stream and discard any pending flow-control credits for it."""
        self._credits.pop(stream_id, None)
        self._cancels[stream_id] = reason
        self._event.set()

    def enqueue_credit(self, stream_id: int, amount: int) -> None:
        """Coalesce flow-control window credits for an active stream."""
        if amount <= 0 or stream_id in self._cancels:
            return
        current = self._credits.get(stream_id, 0)
        self._credits[stream_id] = min(current + amount, MAX_WINDOW_CREDIT)
        self._event.set()

    def drop_credits(self, stream_id: int) -> None:
        """Clear pending window credits while preserving any queued CANCEL."""
        self._credits.pop(stream_id, None)

    def drop_stream(self, stream_id: int) -> None:
        """Clean up queued control state when a stream is discarded without a CANCEL."""
        self._cancels.pop(stream_id, None)
        self._credits.pop(stream_id, None)

    def ack_pong(self, nonce: bytes) -> bool:
        """Acknowledge a PONG from the peer, clearing it and any older pings."""
        if nonce not in self._outstanding:
            return False
        while self._outstanding and self._outstanding.popleft() != nonce:
            pass
        return True

    def wake(self) -> None:
        self._event.set()

    def clear(self) -> None:
        self._pong = None
        self._credits.clear()
        self._cancels.clear()
        self._outstanding.clear()

    async def start(self) -> None:
        if self._workers:
            return
        loop = asyncio.get_running_loop()
        try:
            self._workers = [
                loop.create_task(self.run_control_loop(), name="control-loop"),
                loop.create_task(self.run_ping_loop(), name="ping-loop"),
                loop.create_task(self.expiry_loop(), name="expiry-loop"),
            ]
        except BaseException:
            await self.drain_workers()
            raise

    async def expiry_loop(self) -> None:
        if self._host.not_after <= 0:
            return
        deadline = self._host.not_after - self._host.skew
        try:
            while not self._host.is_stopping:
                rem = deadline - time.time()
                if rem <= 0:
                    self._abort_transport(
                        TransportError("CERT_EXPIRED", retryable=True)
                    )
                    return
                try:
                    await asyncio.wait_for(
                        self._host.stop_event.wait(),
                        timeout=min(rem, 30.0),
                    )
                except TimeoutError:
                    continue
                else:
                    return
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("expiry loop crashed %s", self._host.tag)
            self._abort_transport(TransportError("EXPIRY_CRASH", notify=False))

    async def _pre(self) -> None:
        while not self._has_pending_work() and not self._host.is_stopping:
            self._event.clear()
            if self._has_pending_work() or self._host.is_stopping:
                break
            await self._event.wait()

    async def run_control_loop(self) -> None:
        try:
            while True:
                await self._pre()
                if self._host.is_stopping:
                    return

                # 1. Highest priority: PONG responses
                if self._pong is not None:
                    nonce = self._pong
                    if not await self._host.write_frame(make_pong(nonce=nonce)):
                        self._abort_transport()
                        return
                    if self._pong == nonce:
                        self._pong = None

                # 2. Second priority: Stream cancellations
                while self._cancels and not self._host.is_stopping:
                    stream_id, reason = next(iter(self._cancels.items()))
                    self._credits.pop(stream_id, None)
                    if not await self._host.write_frame(
                        make_cancel(stream_id=stream_id, reason=reason)
                    ):
                        self._abort_transport()
                        return
                    self._cancels.pop(stream_id, None)

                # 3. Third priority: Batched flow-control window updates
                while self._credits and not self._host.is_stopping:
                    stream_id, credits = next(iter(self._credits.items()))
                    if stream_id in self._cancels:
                        self._credits.pop(stream_id, None)
                        continue
                    bounded = min(credits, MAX_WINDOW_CREDIT)
                    if not await self._host.write_frame(
                        make_window_update(stream_id=stream_id, credits=bounded)
                    ):
                        self._abort_transport()
                        return
                    rem = self._credits.get(stream_id, 0) - bounded
                    if rem > 0:
                        self._credits[stream_id] = rem
                    else:
                        self._credits.pop(stream_id, None)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("control loop crashed %s", self._host.tag)
            self._abort_transport(TransportError("CONTROL_CRASH", notify=False))

    async def run_ping_loop(self) -> None:
        try:
            while not self._host.is_stopping:
                try:
                    await asyncio.wait_for(
                        self._host.stop_event.wait(), self._host.ping_interval
                    )
                except TimeoutError:
                    pass
                else:
                    return
                if self._host.is_stopping:
                    return

                if self._host.sweep_idle():
                    self._abort_transport()
                    return

                if len(self._outstanding) >= MAX_OUTSTANDING_PINGS:
                    self._abort_transport(TransportError("PING_TIMEOUT", notify=False))
                    return

                nonce = secrets.token_bytes(PING_NONCE_BYTES)
                if not await self._host.write_frame(make_ping(nonce=nonce)):
                    self._abort_transport()
                    return
                self._outstanding.append(nonce)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("ping loop crashed %s", self._host.tag)
            self._abort_transport(TransportError("PING_CRASH", notify=False))


@dataclass(frozen=True, slots=True)
class HostOps:
    """Every callable here MUST be a closure or lambda, never a bound method.
    A bound method exposes its owner through `__self__`, which is exactly the
    Session back-reference `Host` exists to prevent.
    """

    peer_id: str
    channel_binding: bytes
    tag: str
    stop_event: asyncio.Event

    peer_max_frame: Callable[[], int]
    op_timeout: Callable[[], float]
    ping_interval: Callable[[], float]
    stream_idle_timeout: Callable[[], float]
    skew: Callable[[], float]
    not_after: Callable[[], float]
    close_error: Callable[[], TransportError | None]

    write_frame: Callable[[Frame], Awaitable[bool]]
    request_stop: Callable[[TransportError], None]

    grant_window: Callable[[Stream, int], None]
    on_progress: Callable[[Stream], None]

    # notify is positional here and keyword-only at Host.reset — see below.
    reset: Callable[[Stream, Status, str, bool], None]
    sweep_idle: Callable[[], bool]

    def __post_init__(self) -> None:
        # 1. Cert expiry must be a positive POSIX timestamp. A 0.0 (or
        #    anything ≤ 0) silently disables expiry_loop. Never allow that.
        na = self.not_after()
        if type(na) not in (int, float) or not (na > 0.0):
            raise ValueError(
                "HostOps.not_after() must return a positive POSIX timestamp; "
                "a session with no cert expiry will never fire CERT_EXPIRED"
            )

        # 2. Refuse bound methods. This is the security invariant.
        for name in (
            "peer_max_frame",
            "op_timeout",
            "ping_interval",
            "stream_idle_timeout",
            "skew",
            "not_after",
            "close_error",
            "write_frame",
            "request_stop",
            "grant_window",
            "on_progress",
            "reset",
            "sweep_idle",
        ):
            fn = getattr(self, name)
            if not callable(fn):
                raise TypeError(f"HostOps.{name} must be callable")
            if getattr(fn, "__self__", None) is not None:
                raise TypeError(
                    f"HostOps.{name} must be a closure/lambda, not a bound "
                    f"method — a bound method leaks its owner via __self__"
                )


class Host:
    """Host backed by Session closures. No Session reference stored.

    Invariants enforced *here*, not by the wiring:
      * not_after is positive (HostOps.__post_init__)
      * grant_window skips reset/stopping streams
      * reset notifies the peer only when notify=True
    """

    __slots__ = ("_ops",)

    def __init__(self, ops: HostOps) -> None:
        self._ops = ops

    @property
    def peer_id(self) -> str:
        return self._ops.peer_id

    @property
    def channel_binding(self) -> bytes:
        return self._ops.channel_binding

    @property
    def peer_max_frame(self) -> int:
        return self._ops.peer_max_frame()

    @property
    def op_timeout(self) -> float:
        return self._ops.op_timeout()

    @property
    def ping_interval(self) -> float:
        return self._ops.ping_interval()

    @property
    def stream_idle_timeout(self) -> float:
        return self._ops.stream_idle_timeout()

    @property
    def skew(self) -> float:
        return self._ops.skew()

    @property
    def not_after(self) -> float:
        return self._ops.not_after()

    @property
    def tag(self) -> str:
        return self._ops.tag

    @property
    def stop_event(self) -> asyncio.Event:
        return self._ops.stop_event

    @property
    def is_stopping(self) -> bool:
        return self._ops.stop_event.is_set()

    @property
    def close_error(self) -> TransportError | None:
        return self._ops.close_error()

    async def write_frame(self, frame: Frame) -> bool:
        return await self._ops.write_frame(frame)

    def request_stop(self, err: TransportError) -> None:
        self._ops.request_stop(err)

    def grant_window(self, stream: Stream, credits: int) -> None:
        if not stream.is_reset and not self.is_stopping:
            self._ops.grant_window(stream, credits)

    def on_progress(self, stream: Stream) -> None:
        self._ops.on_progress(stream)

    def reset(
        self, stream: Stream, status: Status, reason: str, *, notify: bool
    ) -> None:
        self._ops.reset(stream, status, reason, notify)

    def sweep_idle(self) -> bool:
        return self._ops.sweep_idle()


class Session:
    __slots__ = (
        "_channel",
        "_close_error",
        "_closed",
        "_config",
        "_ctl",
        "_down",
        "_features",
        "_fs",
        "_handlers",
        "_host",
        "_inbound_limit",
        "_mux",
        "_on_data",
        "_peer_max_frame",
        "_peer_max_streams",
        "_peer_window",
        "_reader",
        "_signer",
        "_state",
        "_stop_ev",
        "_stopping",
        "_supervisor",
        "_tag",
    )

    def __init__(
        self,
        tls: TlsConnection,
        config: TransportConfig,
        *,
        is_client: bool,
        handlers: Mapping[int, FrameHandler] | None = None,
        on_data: DataHandler | None = None,
        authorize_stream: StreamAuthorizer | None = None,
        signer: StreamSigner | None = None,
    ) -> None:
        if not isinstance(config, TransportConfig):
            raise TypeError("config must be a TransportConfig")
        if type(is_client) is not bool:
            raise TypeError("is_client must be bool")
        self._config = config
        cid = secrets.token_hex(6)
        self._tag = f"cid={cid} peer={safe_text(tls.peer_id)} addr={_addr(tls.writer)}"
        self._fs = FrameStream(
            tls.reader,
            tls.writer,
            registry=config.registry,
            write_timeout=config.write_timeout,
        )
        if signer is None:
            signer = HmacStreamSigner(*tls.secrets.for_role(is_client))
        self._signer = signer

        self._handlers: dict[int, FrameHandler] = {}
        for t, h in (handlers or {}).items():
            self.register_handler(t, h)
        self._on_data = on_data

        self._channel = ChannelInfo(
            peer_id=tls.peer_id,
            alpn=tls.alpn,
            tls_version=tls.tls_version,
            channel_binding=tls.channel_binding,
            is_client=is_client,
            connection_id=cid,
        )
        self._peer_max_frame = MIN_MAX_FRAME
        self._peer_window = 0
        self._peer_max_streams = 0
        self._features = 0
        self._inbound_limit = HANDSHAKE_MAX_PAYLOAD

        self._state = SessionState.HANDSHAKING
        self._stop_ev = asyncio.Event()
        self._close_error: TransportError | None = None
        self._stopping = False
        self._down = False
        self._ctl: ControlPlane = None  # type: ignore
        self._host = self._make_host(tls)
        self._mux = StreamMultiplexer(
            self._host,
            self._signer,
            is_client=is_client,
            max_streams=config.max_streams,
            local_window=config.stream_window,
            authorizer=authorize_stream,
            channel=self._channel,
        )
        self._closed = asyncio.Event()
        self._reader: asyncio.Task[None] | None = None
        self._supervisor: asyncio.Task[None] | None = None

    def _make_host(self, tls: TlsConnection) -> Host:
        return Host(
            HostOps(
                peer_id=tls.peer_id,
                channel_binding=tls.channel_binding,
                tag=self._tag,
                stop_event=self._stop_ev,
                peer_max_frame=lambda: self._peer_max_frame,
                op_timeout=lambda: self._config.op_timeout,
                ping_interval=lambda: self._config.ping_interval,
                stream_idle_timeout=lambda: self._config.stream_idle_timeout,
                skew=lambda: self._config.skew,
                not_after=lambda: tls.not_after,  # TlsConnection field,
                close_error=lambda: self._close_error,
                write_frame=lambda f: self._write(f),
                request_stop=lambda e: self._request_stop(e),
                grant_window=lambda st, n: self._ctl.enqueue_credit(st._stream_id, n),
                on_progress=lambda st: (
                    self._ctl.drop_credits(st._stream_id)
                    if self._mux.retire_if_done(st)
                    else None
                ),
                reset=lambda st, s, r, n: self._reset_stream(st, s, r, notify=n),
                sweep_idle=lambda: self._sweep_idle(),
            )
        )

    @property
    def peer_id(self) -> str:
        return self._channel.peer_id

    @property
    def channel_binding(self) -> bytes:
        return self._channel.channel_binding

    @property
    def features(self) -> int:
        return self._features

    @property
    def state(self) -> SessionState:
        return self._state

    @property
    def status(self) -> Status:
        return Status.OK if self._close_error is None else self._close_error.status

    @property
    def close_error(self) -> TransportError | None:
        return self._close_error

    @property
    def closed(self) -> bool:
        return self._closed.is_set()

    @property
    def active_streams(self) -> int:
        return self._mux.active

    async def __aenter__(self) -> Session:
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close("context_exit" if exc_type is None else "aborted")

    def _grant_window(self, stream: Stream, credits: int) -> None:
        if not stream.is_reset and not self._stop_ev.is_set() and self._ctl is not None:
            self._ctl.enqueue_credit(stream._stream_id, credits)

    def _on_stream_progress(self, stream: Stream) -> None:
        if self._mux.retire_if_done(stream) and self._ctl is not None:
            self._ctl.drop_credits(stream._stream_id)

    def _conn_closed(self) -> StreamError:
        err = self._host.close_error
        return StreamError("CONN_CLOSED", str(err or ""))

    def _require_open(self) -> None:
        if self._stopping or self._state is not SessionState.OPEN:
            raise self._conn_closed()

    def _request_stop(self, err: TransportError) -> None:
        if self._close_error is None:
            self._close_error = err
        if not self._stopping:
            self._stopping = True
            if self._state is not SessionState.CLOSED:
                self._state = SessionState.CLOSING
        self._stop_ev.set()
        if self._ctl is not None:
            self._ctl.wake()
        self._mux.wake_all()

    def _reset_stream(
        self, st: Stream, status: Status, reason: str, notify: bool
    ) -> None:
        safe = st.mark_reset(status, reason)
        if safe is None:
            return
        was_live = self._mux.forget(st)
        self._ctl.drop_stream(st._stream_id)
        if notify and was_live and not self._stopping:
            self._ctl.enqueue_cancel(
                st._stream_id, safe_text(f"{status.name}/{safe}", 128)
            )

    def register_handler(self, type_id: int, handler: FrameHandler) -> None:
        if self._config.registry.get(type_id) is None:
            raise ValueError(f"unknown frame type 0x{type_id:02x}")
        if type_id in _CORE_TYPES:
            raise ValueError("core frame types cannot be overridden")
        if not isinstance(handler, FrameHandler):
            raise TypeError("handler must implement handle()")
        self._handlers[type_id] = handler

    def _sweep_idle(self) -> bool:
        if self._stopping:
            return False
        for st in self._mux.idle(self._config.stream_idle_timeout):
            self._reset_stream(
                st, Status.DEADLINE_EXCEEDED, "idle_timeout", notify=True
            )
        return False

    def _dispatch(self, f: Frame) -> None:
        t = f.type
        match t:
            case FrameType.STREAM_DATA:
                self._mux.on_stream_data(f)
            case FrameType.WINDOW_UPDATE:
                self._mux.on_window_update(f)
            case FrameType.OPEN_STREAM:
                denied = self._mux.on_open(f, peer_window=self._peer_window)
                if denied is not None and not self._stopping:
                    sid, status, reason = denied
                    self._ctl.enqueue_cancel(
                        sid, safe_text(f"{status.name}/{reason}", 128)
                    )

            case FrameType.CANCEL:
                hit = self._mux.on_cancel(f)
                if hit is not None:
                    self._reset_stream(hit[0], Status.ABORTED, hit[1], notify=False)
            case FrameType.PING:
                self._ctl.enqueue_pong(f.body)

            case FrameType.PONG:
                if not self._ctl.ack_pong(f.body):
                    raise ProtocolViolation("UNSOLICITED_PONG", notify=False)
            case FrameType.CLOSE:
                try:
                    reason = parse_reason(f.body, field="close")
                except FrameError as exc:
                    raise ProtocolViolation(
                        "BAD_CLOSE",
                        exc.code,
                        status=Status.INVALID_ARGUMENT,
                        notify=False,
                    ) from None
                raise TransportError(
                    "PEER_CLOSE",
                    reason,
                    notify=False,
                    retryable=True,
                )
            case FrameType.ERROR:
                log.warning(
                    "peer ERROR (untrusted) %s: %s",
                    self._tag,
                    safe_text(f.body.decode("ascii", "replace"), 256),
                )
                raise TransportError("PEER_ERROR", notify=False)

            case FrameType.SESSION_INIT:
                raise ProtocolViolation("DUPLICATE_HELLO")
            case _:
                handler = self._handlers.get(t)
                if handler is None:
                    raise ProtocolViolation(
                        "UNHANDLED_FRAME",
                        f"0x{t:02x}",
                        status=Status.UNIMPLEMENTED,
                    )
                self._run_handler(lambda: handler(self, f), f"0x{t:02x}")

    def _run_handler(self, fn: Callable[[], None], what: str) -> None:
        try:
            fn()
        except TransportError:
            raise
        except AegisError as exc:  # stream/caller-scoped from a handler → fatal
            raise TransportError(
                "HANDLER_ERROR", f"{what} {exc}", notify=False
            ) from None
        except Exception as exc:
            log.exception("handler %s crashed %s", what, self._tag)
            raise TransportError(
                "HANDLER_CRASH",
                f"{what} {type(exc).__name__}",
                notify=False,
            ) from None

    async def _supervise(self) -> None:
        try:
            await self._stop_ev.wait()
        except asyncio.CancelledError:
            self._request_stop(TransportError("SUPERVISOR_CANCELLED", notify=False))
        await self._shutdown(self._close_error or TransportError("STOPPED"))

    @classmethod
    async def establish(
        cls,
        tls: TlsConnection,
        config: TransportConfig,
        *,
        is_client: bool,
        deadline: Deadline | None = None,
        **kw,
    ) -> Session:
        try:
            self = cls(tls, config, is_client=is_client, **kw)
        except BaseException:
            with contextlib.suppress(Exception):
                tls.writer.close()
            raise

        d = effective_deadline(
            deadline, None, default=config.handshake_timeout, op="handshake"
        )
        try:
            await d.run(self._handshake(), "handshake", scope=Scope.CONNECTION)
        except TransportError as exc:
            fatal = (
                exc
                if isinstance(exc, TransportError)
                else TransportError(
                    exc.code,
                    exc.detail,
                    notify=False,
                    retryable=exc.retryable,
                )
            )
            await self._shutdown(fatal)
            raise fatal from None
        except FrameError as exc:
            fatal = ProtocolViolation(
                f"frame:{exc.code}",
                exc.detail,
                status=Status.INVALID_ARGUMENT,
                notify=False,
            )
            await self._shutdown(fatal)
            raise fatal from None
        except BaseException:
            await self._shutdown(TransportError("HANDSHAKE_ABORTED", notify=False))
            raise

        self._inbound_limit = config.max_frame
        self._state = SessionState.OPEN
        loop = asyncio.get_running_loop()
        try:
            self._reader = loop.create_task(self._reader_loop())
            self._ctl = ControlPlane(self._host)
            await self._ctl.start()
            self._supervisor = loop.create_task(self._supervise())
        except BaseException:
            await self._shutdown(TransportError("SPAWN_FAILED", notify=False))
            raise
        log.info("session up %s features=0x%x", self._tag, self._features)

        return self

    async def accept(
        self,
        *,
        deadline: Deadline | float | None = None,
        timeout: float | None = None,
    ) -> Stream:
        if isinstance(deadline, (float, int)):
            deadline = Deadline.after(deadline)
        return await self._mux.accept(deadline=deadline, timeout=timeout)

    async def open_stream(
        self,
        kind: str,
        payload: bytes = b"",
        *,
        token: bytes = b"",
        pop: bytes = b"",
        deadline: Deadline | float | None = None,
        timeout: float | None = None,
    ) -> Stream:
        if isinstance(deadline, (float, int)):
            deadline = Deadline.after(deadline)
        d = effective_deadline(
            deadline, timeout, default=self._config.op_timeout, op="open_stream"
        )

        self._require_open()
        d.check("open_stream")
        st, frame = self._mux.allocate(
            kind,
            payload,
            token=token,
            pop=pop,
            peer_max_streams=self._peer_max_streams,
            peer_window=self._peer_window,
        )
        try:
            written = await self._host.write_frame(frame)
        except asyncio.CancelledError:
            self._request_stop(
                TransportError("local:cancelled_during_write", notify=False)
            )
            raise

        if not written:
            self._reset_stream(st, Status.UNAVAILABLE, "conn_closed", notify=False)
            raise self._conn_closed()

        return st

    async def _reader_loop(self) -> None:
        try:
            while not self._stopping:
                out = await self._fs.recv(
                    idle_timeout=self._config.idle_timeout,
                    frame_timeout=self._config.frame_timeout,
                    max_payload=lambda: self._inbound_limit,
                )
                if isinstance(out, StreamClosed):
                    self._request_stop(
                        TransportError(
                            "READ_CLOSED",
                            out.reason,
                            notify=False,
                        )
                    )
                    return
                self._dispatch(out.frame)
        except TransportError as exc:
            self._request_stop(exc)
        except AegisError as exc:  # non-fatal leaked here = bug → fatal
            self._request_stop(TransportError("ESCAPED_ERROR", str(exc), notify=False))
        except FrameError as exc:
            self._request_stop(
                ProtocolViolation(
                    f"frame:{exc.code}",
                    exc.detail,
                    status=Status.INVALID_ARGUMENT,
                    notify=False,
                )
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("reader crashed %s", self._tag)
            self._request_stop(TransportError("READER_CRASH", notify=False))

    async def _write(self, frame: Frame) -> bool:
        try:
            out = await self._fs.send(frame, timeout=self._config.write_timeout)
        except FrameError as exc:
            self._request_stop(
                TransportError(
                    f"encode:{exc.code}",
                    exc.detail,
                    notify=False,
                )
            )
            return False
        if isinstance(out, StreamClosed):
            status = (
                Status.DEADLINE_EXCEEDED
                if out.reason == "write_timeout"
                else Status.UNAVAILABLE
            )
            self._request_stop(
                TransportError(
                    "WRITE_CLOSED", status=status, detail=out.reason, notify=False
                )
            )
            return False
        return True

    async def _handshake(self) -> None:
        cfg = self._config
        mine = _HELLO.pack(
            PROTOCOL_VERSION,
            cfg.features,
            cfg.max_frame,
            cfg.stream_window,
            cfg.max_streams,
        )
        # Both sides send first, then read: no role ordering dependency.
        if not await self._write(make_session_init(mine)):
            raise TransportError("HANDSHAKE_WRITE", notify=False)

        out = await self._fs.recv(
            idle_timeout=cfg.handshake_timeout,
            frame_timeout=cfg.handshake_timeout,
            max_payload=HANDSHAKE_MAX_PAYLOAD,
        )
        if isinstance(out, StreamClosed):
            raise TransportError("HANDSHAKE_EOF", out.reason, notify=False)

        f = out.frame
        if f.type != FrameType.SESSION_INIT:
            raise ProtocolViolation("EXPECTED_HELLO", FrameType.name(f.type))
        if f.stream_id or f.flags or f.token or f.pop:
            raise ProtocolViolation("BAD_HELLO", status=Status.INVALID_ARGUMENT)
        if len(f.body) != _HELLO.size:
            raise ProtocolViolation("BAD_HELLO", status=Status.INVALID_ARGUMENT)

        version, peer_features, max_frame, window, max_streams = _HELLO.unpack(f.body)

        if version != PROTOCOL_VERSION:
            raise TransportError("VERSION", str(version))

        if not MIN_MAX_FRAME <= max_frame <= MAX_FRAME_BYTES:
            raise ProtocolViolation(
                "MAX_FRAME", str(max_frame), status=Status.OUT_OF_RANGE
            )
        if not MIN_STREAM_WINDOW <= window <= MAX_STREAM_WINDOW:
            raise ProtocolViolation(
                "STREAM_WINDOW", str(window), status=Status.OUT_OF_RANGE
            )
        if not 1 <= max_streams <= MAX_STREAMS:
            raise ProtocolViolation(
                "MAX_STREAMS", str(max_streams), status=Status.OUT_OF_RANGE
            )

        negotiated = cfg.features & peer_features
        if (negotiated & cfg.required_features) != cfg.required_features:
            raise TransportError(
                "FEATURES",
                f"need 0x{cfg.required_features:x}",
            )
        if cfg.strict_features and negotiated != cfg.features:
            raise TransportError("FEATURES", f"peer 0x{peer_features:x}")
        self._features = negotiated
        self._peer_max_frame = max_frame
        self._peer_window = window
        self._peer_max_streams = max_streams
        self._mux.set_bidi(bool(negotiated))

    async def close(
        self, reason: str = "local", *, deadline: Deadline | None = None
    ) -> None:
        self._request_stop(TransportError("LOCAL_CLOSE", reason, notify=True))
        d = effective_deadline(
            deadline, None, default=self._config.write_timeout, op="close"
        )
        await d.run(self._closed.wait(), "close", scope=Scope.CONNECTION)

    async def wait_closed(self, *, deadline: Deadline | None = None) -> None:
        if deadline is None:
            await self._closed.wait()
        else:
            await deadline.run(
                self._closed.wait(), "wait_closed", scope=Scope.CONNECTION
            )

    async def _shutdown(self, err: TransportError) -> None:
        if self._down:
            await self._closed.wait()
            return

        self._down = True
        try:
            self._request_stop(err)
            err = self._close_error or err
            if self._reader is not None:
                self._reader.cancel()

            if self._ctl is not None:
                await self._ctl.drain_workers()
                self._ctl.clear()

            if self._reader is not None:
                await asyncio.gather(self._reader, return_exceptions=True)
            self._mux.clear(
                err.status
                if err.status not in (Status.OK, Status.CANCELLED)
                else Status.CANCELLED,
                f"closed:{err.code}",
            )
            if err.notify and not self._fs.writer.busy and not self._fs.writer.closed:
                with contextlib.suppress(Exception):
                    await self._fs.send(
                        make_close(close_reason(err)), timeout=CLOSE_WRITE_TIMEOUT
                    )
            try:
                await self._fs.close(err.code)
            except Exception:
                self._fs.writer.abort(err.code)
            log.info("session closed %s %s", self._tag, err)
        finally:
            self._state = SessionState.CLOSED
            self._closed.set()


Transport = Session
