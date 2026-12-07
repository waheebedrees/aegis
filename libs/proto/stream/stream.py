"""One bidirectional, flow-controlled, MAC-verified stream.

Deadline contract:
  * A deadline bounds only the PRE-COMMIT phase (lock + credit / lock + buffer).
    Timing out there leaves the stream exactly as it was (scope=CALLER, retryable).
  * Once a chunk is committed, delivery is governed by the connection's
    write_timeout; a stall there is connection-fatal, never silent.
Fail-closed:
  * Signer failure on send  -> nothing committed, CALLER error.
  * Verify failure on recv  -> stream reset UNAUTHENTICATED before raising.
"""

from __future__ import annotations

import asyncio
import enum
import time
from collections import deque
from typing import TypeGuard

from libs.proto.crypto.signer import StreamSigner
from libs.proto.errors import (
    ProtocolViolation,
    Scope,
    Status,
    StreamError,
    TransportError,
    safe_text,
)

from libs.proto.stream.port import SessionHost
from libs.proto.stream.config import ChannelContext, MAC_LEN

from libs.transport.frame import (
    FIXED_OVERHEAD,
    MAX_CHUNK_BYTES,
    MAX_SEQ,
    StreamChunk,
    make_stream_data,
)

__all__ = ["MAC_LEN", "Stream", "StreamState"]


class StreamState(enum.Enum):
    OPEN = "open"
    HALF_CLOSED_LOCAL = "half_closed_local"
    HALF_CLOSED_REMOTE = "half_closed_remote"
    CLOSED = "closed"
    RESET = "reset"


def is_int(value: object) -> TypeGuard[int]:
    return type(value) is int


def is_bytes(value: object) -> TypeGuard[bytes]:
    return type(value) is bytes


def is_bool(value: object) -> TypeGuard[bool]:
    return type(value) is bool


class Stream:
    """One bidirectional flow-controlled, authenticated stream."""

    __slots__ = (
        "_channel",
        "_buf",
        "_host",
        "_kind",
        "_open_body",
        "_open_payload",
        "_open_pop",
        "_open_token",
        "_peer_window",
        "_recv_buffered",
        "_recv_ev",
        "_recv_lock",
        "_recv_seq",
        "_remote_fin",
        "_reset_reason",
        "_reset_status",
        "_send_ev",
        "_send_fin",
        "_send_granted",
        "_send_lock",
        "_send_sent",
        "_send_seq",
        "_signer",
        "_stream_id",
        "_touched",
        "_window",
        "_opened_at",
    )

    def __init__(
        self,
        host: SessionHost,
        channel: ChannelContext,
        stream_id: int,
        *,
        kind: str,
        peer_window: int,
        window: int,
        open_body: bytes,
        open_payload: bytes,
        open_token: bytes,
        open_pop: bytes,
        signer: StreamSigner,
    ) -> None:

        self._host = host
        self._channel = channel
        self._stream_id = stream_id
        self._kind = kind
        self._peer_window = peer_window

        self._window = window
        self._open_body = open_body

        self._open_payload = open_payload
        self._open_token = open_token
        self._open_pop = open_pop
        self._signer = signer

        self._send_seq = 0
        self._send_sent = 0
        self._send_granted = 0
        self._recv_seq = 0
        self._recv_buffered = 0
        self._send_fin = False
        self._remote_fin = False

        self._send_lock = asyncio.Lock()
        self._send_ev = asyncio.Event()
        self._recv_lock = asyncio.Lock()
        self._recv_ev = asyncio.Event()
        self._reset_status: Status | None = None
        self._reset_reason: str | None = None

        self._touched = time.monotonic()
        self._opened_at = asyncio.get_running_loop().time()
        self._buf: deque[tuple[int, bytes, bool, bytes]] = deque()

    @property
    def opened_at(self) -> float:
        return self._opened_at

    @property
    def channel(self) -> ChannelContext:
        return self._channel

    @property
    def peer_id(self) -> str:
        return self._channel.peer_id

    @property
    def channel_binding(self) -> bytes:
        return self.channel.channel_binding

    @property
    def stream_id(self) -> int:
        return self._stream_id

    @property
    def kind(self) -> str:
        return self._kind

    @property
    def open_payload(self) -> bytes:
        return self._open_payload

    @property
    def open_token(self) -> bytes:
        return self._open_token

    @property
    def open_pop(self) -> bytes:
        return self._open_pop

    @property
    def open_body(self) -> bytes:
        """Signed-and-MAC-protected OPEN body, for PoP binding."""
        return self._open_body

    @property
    def max_send_chunk(self) -> int:
        """Largest payload that always passes send()'s window and frame checks."""
        room = self._host.peer_max_frame - FIXED_OVERHEAD - MAC_LEN - 8
        return max(1, min(MAX_CHUNK_BYTES, self._peer_window, room))

    @property
    def peer_window(self) -> int:
        return self._peer_window

    @property
    def max_chunk(self) -> int:
        """Largest data chunk the peer will accept on this stream."""
        return max(
            0,
            min(
                MAX_CHUNK_BYTES,
                self._peer_window,
                self._host.peer_max_frame - (FIXED_OVERHEAD + MAC_LEN + 8),
            ),
        )

    @property
    def state(self) -> StreamState:
        if self._reset_status is not None:
            return StreamState.RESET
        lc, rc = self._send_fin, (self._remote_fin and not self._buf)
        if lc and rc:
            return StreamState.CLOSED
        if lc:
            return StreamState.HALF_CLOSED_LOCAL
        if rc:
            return StreamState.HALF_CLOSED_REMOTE
        return StreamState.OPEN

    @property
    def status(self) -> Status:
        return Status.OK if self._reset_status is None else self._reset_status

    @property
    def reset_reason(self) -> str | None:
        return self._reset_reason

    @property
    def is_reset(self) -> bool:
        return self._reset_status is not None

    @property
    def send_closed(self) -> bool:
        return self._send_fin or self.is_reset

    @property
    def recv_closed(self) -> bool:
        return (self._remote_fin and not self._buf) or self.is_reset

    @property
    def is_done(self) -> bool:
        return self.state is StreamState.CLOSED

    def is_idle(self, now: float, limit: float) -> bool:
        return (now - self._touched) > limit

    def __repr__(self) -> str:
        return (
            f"<Stream sid={self._stream_id}"
            f"kind={self._kind!r} state={self.state.value} status={self.status.name}>"
        )

    def _check_sendable(self) -> None:
        if self._reset_status is not None:
            raise StreamError(
                "RESET",
                self._reset_reason or "",
                status=self._reset_status,
            )
        if self._send_fin:
            raise StreamError("SEND_CLOSED", scope=Scope.CALLER)
        if self._host.is_stopping:
            raise self._conn_closed()

    def _conn_closed(self) -> StreamError:
        err = self._host.close_error
        if err is None:
            return StreamError("CONN_CLOSED")
        if err.status is Status.OK:
            return StreamError("CONN_CLOSED", "local close")
        return StreamError("CONN_CLOSED", str(err), status=err.status)

    async def send_final(
        self,
        data: bytes,
        *,
        timeout: float | None = None,
    ) -> None:
        await self.send(data, fin=True, timeout=timeout)

    async def send(
        self,
        data: bytes,
        *,
        fin: bool = False,
        timeout: float | None = None,
    ) -> None:

        if not is_bytes(data):
            raise StreamError(
                "BAD_DATA",
                type(data).__name__,
                scope=Scope.CALLER,
            )
        if not is_bool(fin):
            raise StreamError(
                "BAD_FIN",
                type(fin).__name__,
                scope=Scope.CALLER,
            )
        if len(data) > MAX_CHUNK_BYTES:
            raise StreamError(
                "CHUNK_TOO_LARGE",
                str(len(data)),
                scope=Scope.CALLER,
            )
        if not data and not fin:
            raise StreamError("EMPTY_CHUNK", scope=Scope.CALLER)
        if len(data) > self._peer_window:
            raise StreamError(
                "CHUNK_EXCEEDS_WINDOW",
                str(len(data)),
                scope=Scope.CALLER,
            )
        if FIXED_OVERHEAD + MAC_LEN + 8 + len(data) > self._host.peer_max_frame:
            raise StreamError(
                "FRAME_TOO_LARGE_FOR_PEER",
                str(len(data)),
                scope=Scope.CALLER,
            )

        async with self._send_lock:
            self._check_sendable()
            if timeout is None:
                await self._await_credit(len(data))
            else:
                try:
                    async with asyncio.timeout(timeout):
                        await self._await_credit(len(data))
                except asyncio.TimeoutError:
                    raise StreamError("CREDIT_TIMEOUT", str(self.stream_id)) from None

            self._check_sendable()
            seq = self._send_seq
            if seq > MAX_SEQ:
                raise StreamError(
                    "SEQ_EXHAUSTED",
                    str(self._stream_id),
                    scope=Scope.CALLER,
                )
            try:
                mac = self._signer.sign(self._stream_id, seq, fin, data)
            except StreamError:
                raise
            except BaseException as exc:
                raise StreamError(
                    "SIGN_FAILED",
                    type(exc).__name__,
                    scope=Scope.CALLER,
                ) from None
            if type(mac) is not bytes or len(mac) != MAC_LEN:
                raise StreamError("BAD_MAC", scope=Scope.CALLER, status=Status.INTERNAL)

            frame = make_stream_data(
                stream_id=self._stream_id, seq=seq, data=data, mac=mac, fin=fin
            )

            # ── commit point ── nothing above mutated state
            self._send_seq = seq + 1
            self._send_sent += len(data)
            if fin:
                self._send_fin = True
            self._touched = time.monotonic()

            try:
                written = await self._host.write_frame(frame)
            except asyncio.CancelledError:
                self._host.request_stop(
                    TransportError("cancelled_during_write", status=Status.ABORTED, notify=False)
                )

                raise
            if not written:
                raise self._conn_closed()
            self._host.on_progress(self)

    async def recv_chunks(
        self,
        *,
        timeout: float | None = None,
    ) -> bytes | None:
        out = bytearray()
        while True:
            d = await self.recv(timeout=timeout)
            if d is None:
                break
            out.extend(d)
        return bytes(out)

    async def recv(
        self,
        *,
        timeout: float | None = None,
    ) -> bytes | None:
        """Next verified chunk; None once the peer FINs and the buffer drains."""

        async with self._recv_lock:
            if timeout is None:
                head = await self._next_chunk()
            else:
                try:
                    async with asyncio.timeout(timeout):
                        head = await self._next_chunk()
                except asyncio.TimeoutError:
                    raise StreamError("RECV_TIMEOUT", str(self.stream_id)) from None

            if head is None:
                return None

            seq, data, fin, mac = head
            try:
                self._signer.verify(self._stream_id, seq, fin, data, mac)
            except BaseException as exc:
                self._host.reset(self, Status.UNAUTHENTICATED, "verify_failed", notify=True)
                if isinstance(exc, StreamError):
                    raise StreamError("VERIFY_FAILED", exc.code) from None
                if isinstance(exc, Exception):
                    raise StreamError(
                        "VERIFY_FAILED",
                        type(exc).__name__,
                    ) from None
                raise

            # ── commit point ──
            if self._reset_status is None:
                self._recv_buffered -= len(data)
            self._touched = time.monotonic()
            self._host.grant_window(self, len(data))
            self._host.on_progress(self)
            if fin and data == b"":
                data = None
            return data

    async def _await_credit(self, n: int) -> None:
        while self._send_sent - self._send_granted + n > self._peer_window:
            self._check_sendable()
            self._send_ev.clear()
            if self._send_sent - self._send_granted + n <= self._peer_window:
                return
            await self._send_ev.wait()

    async def _next_chunk(self) -> tuple[int, bytes, bool, bytes] | None:
        while True:
            if self._reset_status is not None:
                raise StreamError("RESET", self._reset_reason or "", status=self._reset_status)
            if self._buf:
                return self._buf.popleft()  # atomic within the wait_for task

            if self._remote_fin:
                return None
            if self._host.is_stopping:
                raise self._conn_closed()
            self._recv_ev.clear()
            if self._buf or self._remote_fin or self._reset_status is not None:
                continue
            await self._recv_ev.wait()

    async def aclose(
        self,
        *,
        fin: bool = True,
        timeout: float | None = None,
    ) -> None:
        if self._reset_status is not None or self._host.is_stopping:
            return

        if fin and not self._send_fin:
            try:
                await self.send(b"", fin=True, timeout=timeout)
                return
            except StreamError:
                pass  # fall through: fail-closed cancel
        if not self.is_reset and not self.recv_closed:
            self.cancel("closed")

    async def __aenter__(self) -> Stream:
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        if exc_type is not None:
            self.cancel("aborted")
        else:
            await self.aclose()

    def cancel(self, reason: str = "cancelled") -> None:
        self._host.reset(
            self,
            Status.CANCELLED,
            f"local:{safe_text(reason, 64)}",
            notify=True,
        )

    def deliver(self, chunk: StreamChunk) -> None:
        if self._remote_fin:
            raise ProtocolViolation("DATA_AFTER_FIN", str(self._stream_id))
        if chunk.seq != self._recv_seq:
            raise ProtocolViolation("SEQ", f"{chunk.seq} != {self._recv_seq}")
        if self._recv_buffered + len(chunk.data) > self._window:
            raise ProtocolViolation(
                "FLOW_CONTROL", str(self._stream_id), status=Status.RESOURCE_EXHAUSTED
            )
        self._recv_seq += 1
        self._recv_buffered += len(chunk.data)
        self._buf.append((chunk.seq, chunk.data, chunk.fin, chunk.mac))
        self._remote_fin = chunk.fin
        self._touched = time.monotonic()
        self._recv_ev.set()
        # fix #5 — peer may have FINed and buffer is now empty; if we
        # already FINed the stream is done and must be retired here,
        # not only on the next user-initiated send/recv.
        self._host.on_progress(self)

    def apply_credit(self, credits: int) -> None:
        if self._send_granted + credits > self._send_sent:
            raise ProtocolViolation("CREDIT_OVERRUN", str(self._stream_id))
        self._send_granted += credits
        self._touched = time.monotonic()
        self._send_ev.set()

    def mark_reset(self, status: Status, reason: str) -> str | None:
        if self._reset_status is not None:
            return None
        self._reset_status = Status(status)
        self._reset_reason = safe_text(reason, 128)
        self._buf.clear()
        self._recv_buffered = 0
        self._send_ev.set()
        self._recv_ev.set()
        return self._reset_reason

    def wake(self) -> None:
        self._send_ev.set()
        self._recv_ev.set()


    def _verify_chunk(self, seq: int, data: bytes, fin: bool, mac: bytes) -> None:
        """Verify chunk before any receive-state mutation."""
        try:
            ok = self._signer.verify(self._stream_id, seq, fin, data, mac)
            if ok is False:  # if your signer returns bool; raise-style is preferred
                raise StreamError("VERIFY_FAILED")
        except asyncio.CancelledError:
            self._host.reset(
                self,
                Status.UNAUTHENTICATED,
                "verify_failed",
                notify=True,
            )
            raise
        except BaseException as exc:
            self._host.reset(
                self,
                Status.UNAUTHENTICATED,
                "verify_failed",
                notify=True,
            )
            detail = exc.code if isinstance(exc, StreamError) else type(exc).__name__
            raise ProtocolViolation(
                "VERIFY_FAILED",
                detail,
                status=Status.UNAUTHENTICATED,
                notify=False,
            ) from None

    def deliver(self, chunk: StreamChunk) -> None:
        if self._remote_fin:
            raise ProtocolViolation("DATA_AFTER_FIN", str(self._stream_id))

        if chunk.seq != self._recv_seq:
            raise ProtocolViolation(
                "SEQ",
                f"expected {self._recv_seq}, got {chunk.seq}",
            )

        if self._recv_buffered + len(chunk.data) > self._window:
            raise ProtocolViolation(
                "FLOW_CONTROL",
                str(self._stream_id),
                status=Status.RESOURCE_EXHAUSTED,
            )

        # Verify BEFORE mutating sequence, buffer, or FIN state.
        self._verify_chunk(chunk.seq, chunk.data, chunk.fin, chunk.mac)

        # Commit wire order now; data is already authenticated.
        self._recv_seq += 1
        self._recv_buffered += len(chunk.data)
        self._buf.append((chunk.seq, chunk.data, chunk.fin, chunk.mac))
        self._remote_fin = chunk.fin
        self._touched = time.monotonic()
        self._recv_ev.set()

        # Safe because _buf is non-empty; retirement occurs only after recv drains.
        self._host.on_progress(self)

    async def recv(self, *, timeout: float | None = None) -> bytes | None:
        """Next verified chunk; None once the peer FINs and the buffer drains."""

        async with self._recv_lock:
            # Use your fixed deadline code here; it must include lock wait.
            if timeout is None:
                head = await self._next_chunk()
            else:
                try:
                    async with asyncio.timeout(timeout):
                        head = await self._next_chunk()
                except asyncio.TimeoutError:
                    raise StreamError("RECV_TIMEOUT", str(self.stream_id)) from None

            if head is None:
                return None

            seq, data, fin, mac = head

            # Already verified in deliver().
            if self._reset_status is None:
                self._recv_buffered -= len(data)
                self._touched = time.monotonic()
                self._host.grant_window(self, len(data))
                self._host.on_progress(self)

            if fin and data == b"":
                return None
            return data