"""Stream table, ID parity, pending accepts, tombstones. No I/O."""

from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Optional
from libs.proto.crypto.signer import StreamSigner
from libs.proto.errors import (
    ProtocolViolation,
    Scope,
    Status,
    StreamError,
    TransportError,
    safe_text,
)
from libs.proto.stream.stream import SessionHost, Stream
from libs.proto.stream.config import ChannelInfo, MAX_STALE_BYTES, RETIRED_RING_FACTOR
from libs.transport.frame import (
    MAX_STREAM_ID,
    Frame,
    FrameError,
    make_open_stream,
    parse_open_stream_body,
    parse_reason,
    parse_stream_data,
    parse_window_update,
)

log = logging.getLogger(__name__)

__all__ = ["StreamMultiplexer"]


def _resovle_deadline(timeout: Optional[float]) -> Optional[float]:
    return None if timeout is None else asyncio.get_event_loop().time() + timeout


class StreamMultiplexer:
    __slots__ = (
        "_accept_ev",
        "_bidi",
        "_channel",
        "_host",
        "_is_client",
        "_last_peer_sid",
        "_local_window",
        "_max_streams",
        "_next_sid",
        "_pending",
        "_retired",
        "_retired_cap",
        "_retired_set",
        "_signer",
        "_stale_bytes",
        "_streams",
    )

    def __init__(
        self,
        host: SessionHost,
        signer: StreamSigner,
        *,
        is_client: bool,
        max_streams: int,
        local_window: int,
        channel: ChannelInfo,
    ) -> None:

        self._host = host
        self._signer = signer
        self._is_client = is_client
        self._bidi = False
        self._max_streams = max_streams
        self._local_window = local_window
        self._channel = channel
        self._streams: dict[int, Stream] = {}
        self._pending: dict[int, Stream] = {}
        self._accept_ev = asyncio.Event()
        self._next_sid = 1 if is_client else 2  # odd = client, even = server
        self._last_peer_sid = 0
        self._retired_cap = RETIRED_RING_FACTOR * max_streams
        self._retired: deque[int] = deque()
        self._retired_set: set[int] = set()
        self._stale_bytes = 0

    def set_bidi(self, on: bool) -> None:
        self._bidi = bool(on)

    @property
    def active(self) -> int:
        return len(self._streams)

    @property
    def can_initiate(self) -> bool:
        return self._is_client or self._bidi

    @property
    def can_accept(self) -> bool:
        return (not self._is_client) or self._bidi

    @property
    def peer_id(self) -> str:
        return self._channel.peer_id

    @property
    def channel(self) -> ChannelInfo:
        return self._channel

    @property
    def channel_binding(self) -> bytes:
        return self._channel.channel_binding

    def allocate(
        self,
        kind: str,
        payload: bytes,
        *,
        token: bytes,
        pop: bytes,
        peer_max_streams: int,
        peer_window: int,
    ) -> tuple[Stream, Frame]:
        if not self.can_initiate:
            raise StreamError(
                "ROLE",
                "cannot initiate streams",
                scope=Scope.CALLER,
            )
        if len(self._streams) >= min(peer_max_streams, self._max_streams):
            raise StreamError(
                "STREAM_LIMIT",
                str(len(self._streams)),
                scope=Scope.CALLER,
            )
        sid = self._next_sid
        if sid > MAX_STREAM_ID:
            raise StreamError(
                "STREAM_ID_EXHAUSTED",
                scope=Scope.CALLER,
                retryable=False,
            )
        try:
            frame = make_open_stream(
                stream_id=sid, kind=kind, payload=payload, token=token, pop=pop
            )
        except FrameError as exc:
            raise StreamError(
                exc.code,
                exc.detail,
                scope=Scope.CALLER,
            ) from None
        if frame.payload_len > self._host.peer_max_frame:
            raise StreamError(
                "FRAME_TOO_LARGE_FOR_PEER",
                str(frame.payload_len),
                scope=Scope.CALLER,
            )

        self._next_sid = sid + 2
        st = Stream(
            self._host,
            channel=self.channel,
            stream_id=sid,
            kind=kind,
            peer_window=peer_window,
            window=self._local_window,
            open_body=frame.body,
            open_payload=payload,
            open_token=token,
            open_pop=pop,
            signer=self._signer,
        )
        self._streams[sid] = st
        return st, frame

    async def accept(
        self,
        *,
        timeout: float | None = None,
    ) -> Stream:
        if not self.can_accept:
            raise StreamError(
                "ROLE",
                "accept not negotiated",
                scope=Scope.CALLER,
            )
        deadline = _resovle_deadline(timeout)
        while True:
            while self._pending:
                sid, st = next(iter(self._pending.items()))
                del self._pending[sid]
                if not st.is_reset  and self._streams.get(sid) is st:
                    return st
                
            if self._host.is_stopping:
                raise StreamError("CONN_CLOSED")          
            self._accept_ev.clear()
            if self._pending or self._host.is_stopping:
                continue
            if deadline is None:
                await self._accept_ev.wait()
            else:
                rem = deadline - asyncio.get_running_loop().time()
                if rem <= 0:
                    raise StreamError("ACCEPT_TIMEOUT")
                try:
                    async with asyncio.timeout(rem):
                        await self._accept_ev.wait()
                except asyncio.TimeoutError:
                    raise StreamError("ACCEPT_TIMEOUT") from None

    def on_open(self, frame: Frame, *, peer_window: int) -> None:
        if not self.can_accept:
            raise ProtocolViolation("UNEXPECTED_OPEN")

        # Violations a compliant peer can never produce: fatal.
        sid = frame.stream_id
        if sid % 2 != (0 if self._is_client else 1):
            raise ProtocolViolation("BAD_STREAM_ID", f"{sid} wrong parity")
        if sid <= self._last_peer_sid:
            raise ProtocolViolation("BAD_STREAM_ID", f"{sid} not increasing")
        try:
            kind, payload = parse_open_stream_body(frame.body)
        except FrameError as exc:
            raise ProtocolViolation("BAD_OPEN", exc.code, status=Status.INVALID_ARGUMENT) from None
        self._last_peer_sid = sid

        # Benign race: the peer retires a stream once it has seen both FINs;
        # we retire only after our application drains the receive buffer.
        # The peer can therefore legitimately be ahead of us. Refuse only
        # this stream. Session bounds the refusal backlog (see OPEN_FLOOD).
        if len(self._streams) >= self._max_streams:
            self._mark_retired(sid)
            raise TransportError("STREAM_LIMIT", str(len(self._streams)))

        st = Stream(
            self._host,
            channel=self.channel,
            stream_id=sid,
            kind=kind,
            peer_window=peer_window,
            window=self._local_window,
            open_payload=payload,
            open_token=frame.token,
            open_pop=frame.pop,
            open_body=frame.body,
            signer=self._signer,
        )
        self._streams[sid] = st
        self._pending[sid] = st
        self._accept_ev.set()

    def on_stream_data(self, frame: Frame) -> None:
        st = self._lookup(frame, "STREAM_DATA")
        if st is None:
            return
        try:
            chunk = parse_stream_data(frame)
        except FrameError as exc:
            raise ProtocolViolation("BAD_CHUNK", exc.code, status=Status.INVALID_ARGUMENT) from None
        st.deliver(chunk)

    def on_window_update(self, frame: Frame) -> None:
        try:
            _, credits = parse_window_update(frame)
        except FrameError as exc:
            raise ProtocolViolation(
                "BAD_WINDOW_UPDATE", exc.code, status=Status.INVALID_ARGUMENT
            ) from None
        st = self._lookup(frame, "WINDOW_UPDATE")
        if st is not None:
            st.apply_credit(credits)

    def on_cancel(self, frame: Frame) -> tuple[Stream, str] | None:
        try:
            reason = parse_reason(frame.body, field="cancel")
        except FrameError as exc:
            raise ProtocolViolation(
                "BAD_CANCEL", exc.code, status=Status.INVALID_ARGUMENT
            ) from None
        st = self._lookup(frame, "CANCEL")
        return None if st is None else (st, f"peer:{reason}")

    def _lookup(self, frame: Frame, what: str) -> Stream | None:
        st = self._streams.get(frame.stream_id)
        if st is not None:
            return st
        if frame.stream_id in self._retired_set:
            self._stale_bytes += frame.payload_len
            if self._stale_bytes > MAX_STALE_BYTES:
                raise ProtocolViolation("STALE_FLOOD", what, status=Status.RESOURCE_EXHAUSTED)
            return None
        raise ProtocolViolation(
            "UNKNOWN_STREAM",
            f"{what} sid={frame.stream_id}",
            status=Status.NOT_FOUND,
        )

    def _mark_retired(self, sid: int) -> None:
        if sid in self._retired_set:
            return
        self._retired.append(sid)
        self._retired_set.add(sid)
        while len(self._retired) > self._retired_cap:
            self._retired_set.discard(self._retired.popleft())

    def forget(self, st: Stream) -> bool:
        sid = st._stream_id
        was_live = self._streams.get(sid) is st
        if was_live:
            del self._streams[sid]
        if self._pending.get(sid) is st:
            del self._pending[sid]
        self._mark_retired(sid)
        self._accept_ev.set()
        return was_live

    def retire_if_done(self, st: Stream) -> bool:
        if st.is_done:
            self.forget(st)
            return True
        return False

    def idle(self, limit: float) -> list[Stream]:
        now = time.monotonic()
        return [st for st in self._streams.values() if st.is_idle(now, limit)]

    def wake_all(self) -> None:
        self._accept_ev.set()
        for st in self._streams.values():
            st.wake()

    def clear(self, status: Status, reason: str) -> None:
        for st in self._streams.values():
            st.mark_reset(status, reason)
        self._streams.clear()
        self._pending.clear()
        self._accept_ev.set()
