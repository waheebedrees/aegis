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
from collections.abc import Callable, Mapping
from typing import Protocol, runtime_checkable

from libs.proto.crypto.signer import HmacStreamSigner, StreamSigner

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
from libs.proto.stream.multiplexer import StreamMultiplexer
from libs.proto.stream.stream import Stream
from libs.proto.stream.port import setup_port, Host
from libs.transport.frame import (
    MAX_FRAME_BYTES,
    MAX_WINDOW_CREDIT,
    MAX_STREAM_ID ,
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
    parse_error_body,
)
from libs.proto.tls import TlsConnection
from libs.proto.stream.config import (
    PROTOCOL_VERSION,
    FEATURE_BIDI,
    CLOSE_WRITE_TIMEOUT,
    MAX_STREAM_WINDOW,
    MIN_STREAM_WINDOW,
    MAX_STREAM_WINDOW,
    HANDSHAKE_MAX_PAYLOAD,
    MAX_FRAME_BYTES,
    MAX_OUTSTANDING_PINGS,
    MAX_STREAMS,
    MIN_MAX_FRAME,
    CLOSE_WRITE_TIMEOUT,
    SHUTDOWN_GRACE,
    HELLO,
    TransportConfig,
    ChannelContext,
    SessionState,
)

log = logging.getLogger(__name__)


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

DataHandler = Callable[["Session", Frame], None]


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

    @property
    def pending_cancels(self) -> int:
        return len(self._cancels)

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
                    self._abort_transport(TransportError("CERT_EXPIRED", retryable=True))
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

    async def _flush_pong(self) -> bool:
        nonce = self._pong
        if nonce is None:
            return True
        if not await self._host.write_frame(make_pong(nonce=nonce)):
            return False
        if self._pong == nonce:  # a newer nonce may have arrived meanwhile
            self._pong = None
        return True

    async def run_control_loop(self) -> None:
        try:
            while True:
                await self._pre()
                if self._host.is_stopping:
                    return

                # 1. PONG first, re-checked before every other frame.
                if not await self._flush_pong():
                    self._abort_transport()
                    return

                # 2. One CANCEL.
                if self._cancels:
                    stream_id, reason = next(iter(self._cancels.items()))
                    self._credits.pop(stream_id, None)
                    if not await self._host.write_frame(
                        make_cancel(stream_id=stream_id, reason=reason)
                    ):
                        self._abort_transport()
                        return
                    self._cancels.pop(stream_id, None)
                    continue

                # 3. One WINDOW_UPDATE.
                if self._credits:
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
                    await asyncio.wait_for(self._host.stop_event.wait(), self._host.ping_interval)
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
        "_open_lock",
    )

    def __init__(
        self,
        tls: TlsConnection,
        config: TransportConfig,
        *,
        is_client: bool,
        handlers: Mapping[int, FrameHandler] | None = None,
        on_data: DataHandler | None = None,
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
        self._channel = ChannelContext(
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
        self._host = setup_port(self, tls)
        self._ctl = ControlPlane(self._host)
        self._mux = StreamMultiplexer(
            self._host,
            self._signer,
            is_client=is_client,
            max_streams=config.max_streams,
            local_window=config.stream_window,
            channel=self._channel,
        )
        self._closed = asyncio.Event()
        self._reader: asyncio.Task[None] | None = None
        self._supervisor: asyncio.Task[None] | None = None
        self._open_lock = asyncio.Lock()

        
    @property
    def not_after(self) -> float:
        return self._host.not_after

    @property
    def stopping(self):
        return self._stopping

    @property
    def is_client(self):
        return self._channel.is_client
    
    @property
    def peer_id(self) -> str:
        return self._channel.peer_id

    @property
    def close_reason(self) -> str | None:
        if self._close_error is None:
            return None
        return close_reason(self._close_error)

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

    @classmethod
    async def establish(
        cls,
        tls: TlsConnection,
        config: TransportConfig,
        *,
        is_client: bool,
        **kw,
    ) -> Session:
        try:
            self = cls(tls, config, is_client=is_client, **kw)
        except BaseException:
            with contextlib.suppress(Exception):
                tls.writer.close()
            raise
        try:
            await asyncio.wait_for(self._handshake(), config.handshake_timeout)
        except asyncio.TimeoutError:
            fatal = TransportError("HANDSHAKE_TIMEOUT", notify=False)
            await self._shutdown(fatal)
            raise fatal from None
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
        timeout: float | None = None,
    ) -> Stream:
        return await self._mux.accept(timeout=timeout)

    async def open_stream(
        self,
        kind: str,
        payload: bytes = b"",
        *,
        token: bytes = b"",
        pop: bytes = b"",
        timeout: float | None = None,
    ) -> Stream:
        """Open one stream.

        The caller deadline covers waiting to begin the OPEN commit. Once the
        OPEN write begins, connection write_timeout governs the write. A
        cancellation during that write is connection-fatal because delivery
        is uncertain.
        """
        effective_timeout = self._config.op_timeout if timeout is None else timeout
        if effective_timeout <= 0:
            raise StreamError("OPEN_TIMEOUT", "deadline")

        scope = asyncio.timeout(effective_timeout)
        try:
            async with scope:
                async with self._open_lock:
                    self._require_open()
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
                        # OPEN delivery is uncertain after entering write_frame().
                        self._reset_stream(
                            st,
                            Status.ABORTED,
                            "open_write_cancelled",
                            notify=False,
                        )
                        self._request_stop(
                            TransportError(
                                "CANCELLED_DURING_OPEN_WRITE",
                                status=Status.ABORTED,
                                notify=False,
                            )
                        )
                        raise
                    except Exception as exc:
                        err = TransportError(
                            "OPEN_WRITE_CRASH",
                            type(exc).__name__,
                            status=Status.INTERNAL,
                            notify=False,
                        )
                        self._reset_stream(
                            st,
                            Status.INTERNAL,
                            "open_write_crash",
                            notify=False,
                        )
                        self._request_stop(err)
                        raise StreamError("CONN_CLOSED", str(err)) from None

                    if not written:
                        self._reset_stream(
                            st,
                            Status.UNAVAILABLE,
                            "open_write_failed",
                            notify=False,
                        )
                        self._request_stop(
                            TransportError(
                                "OPEN_WRITE_FAILED",
                                status=Status.UNAVAILABLE,
                                notify=False,
                            )
                        )
                        raise StreamError("CONN_CLOSED", "open_write_failed")

                    return st

        except asyncio.TimeoutError:
            if scope.expired():
                raise StreamError("OPEN_TIMEOUT", "deadline") from None
            raise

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

    def _reset_stream(self, st: Stream, status: Status, reason: str, notify: bool) -> None:
        safe = st.mark_reset(status, reason)
        if safe is None:
            return
        was_live = self._mux.forget(st)
        self._ctl.drop_stream(st._stream_id)
        if notify and was_live and not self._stopping:
            self._ctl.enqueue_cancel(st._stream_id, safe_text(f"{status.name}/{safe}", 128))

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
            self._reset_stream(st, Status.DEADLINE_EXCEEDED, "idle_timeout", notify=True)
        return False

    def _dispatch(self, f: Frame) -> None:
        t = f.type
        match t:
            case FrameType.STREAM_DATA:
                self._mux.on_stream_data(f)
            case FrameType.WINDOW_UPDATE:
                self._mux.on_window_update(f)
            case FrameType.OPEN_STREAM:
                self._mux.on_open(f, peer_window=self._peer_window)
            case FrameType.CANCEL:
                hit = self._mux.on_cancel(f)
                if hit is not None:
                    self._reset_stream(hit[0], Status.UNAVAILABLE, hit[1], notify=False)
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
                try:
                    err_code, err_detail = parse_error_body(f.body)
                except Exception:
                    err_code, err_detail = "MALFORMED", "-"
                log.warning("peer ERROR %s: code=%s detail=%s", self._tag, err_code, err_detail)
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
            raise TransportError("HANDLER_ERROR", f"{what} {exc}", notify=False) from None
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

        except FrameError as exc:
            self._request_stop(
                ProtocolViolation(
                    f"frame:{exc.code}",
                    exc.detail,
                    status=Status.INVALID_ARGUMENT,
                    notify=False,
                )
            )
        except AegisError as exc:
            self._request_stop(TransportError("ESCAPED_ERROR", str(exc), notify=False))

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
                Status.DEADLINE_EXCEEDED if out.reason == "write_timeout" else Status.UNAVAILABLE
            )
            self._request_stop(
                TransportError("WRITE_CLOSED", status=status, detail=out.reason, notify=False)
            )
            return False
        return True

    async def _handshake(self) -> None:
        cfg = self._config
        mine = HELLO.pack(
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
        if len(f.body) != HELLO.size:
            raise ProtocolViolation("BAD_HELLO", status=Status.INVALID_ARGUMENT)

        version, peer_features, max_frame, window, max_streams = HELLO.unpack(f.body)

        if version != PROTOCOL_VERSION:
            raise TransportError("VERSION", str(version))

        if not MIN_MAX_FRAME <= max_frame <= MAX_FRAME_BYTES:
            raise ProtocolViolation("MAX_FRAME", str(max_frame), status=Status.OUT_OF_RANGE)
        if not MIN_STREAM_WINDOW <= window <= MAX_STREAM_WINDOW:
            raise ProtocolViolation("STREAM_WINDOW", str(window), status=Status.OUT_OF_RANGE)
        if not 1 <= max_streams <= MAX_STREAMS:
            raise ProtocolViolation("MAX_STREAMS", str(max_streams), status=Status.OUT_OF_RANGE)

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
        self._mux.set_bidi(bool(negotiated & FEATURE_BIDI))

    def refuse_stream(self, stream_id: int, reason: str) -> None:
        if self._stopping or self._ctl is None:
            return
        if type(stream_id) is not int or not 0 < stream_id <= MAX_STREAM_ID:
            return
        self._ctl.enqueue_cancel(stream_id, safe_text(reason, 128))
        
    async def close(self, reason: str = "local") -> None:
        self._request_stop(TransportError("LOCAL_CLOSE", reason, notify=True))
        await self._closed.wait()

    async def wait_closed(self) -> None:
        await self._closed.wait()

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
                err.status if err.status not in (Status.OK, Status.CANCELLED) else Status.CANCELLED,
                f"closed:{err.code}",
            )
            if err.notify and not self._fs.writer.busy and not self._fs.writer.closed:
                with contextlib.suppress(Exception):
                    await self._fs.send(make_close(close_reason(err)), timeout=CLOSE_WRITE_TIMEOUT)
            try:
                await self._fs.close(err.code)
            except Exception:
                self._fs.writer.abort(err.code)
            log.info("session closed %s %s", self._tag, err)
        finally:
            self._state = SessionState.CLOSED
            self._closed.set()


Transport = Session
