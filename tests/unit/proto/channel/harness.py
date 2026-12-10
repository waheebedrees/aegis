"""In-memory L4 Stream double + raw frame builders for Channel tests.

The real Stream is replaced by a queue-backed pair so tests can:
  * inject byte-exact (including malformed) envelopes,
  * send FIN without a terminal envelope,
  * stall sends/recvs deterministically,
  * observe every timeout Channel propagates downward,
  * observe cancel() reasons.
"""

from __future__ import annotations

import asyncio
import struct
import types
from typing import Any, Iterable

from libs.proto.channel.channel import Channel, ChannelConfig, accept_channel, open_channel
from libs.proto.channel.envelope import (
    ENVELOPE_VERSION,
    MESSAGE_REGISTRY,
    Envelope,
    MsgFlag,
    MsgType,
    encode_envelope,
    make_end_headers,
)
from libs.proto.channel.hello import ChannelHello, Mode
from libs.proto.errors import ChannelError, Status, StreamError, to_channel_error

FRAG = ChannelConfig(
    max_chunk_bytes=128, max_fragments=8192, max_message_bytes=1 << 20, terminal_fin_timeout=0.2
)


def stream_error(status: Status, detail: str) -> Exception:
    err = StreamError(detail)
    try:
        err.status = status  # type: ignore[attr-defined]
    except Exception:
        pass
    return err


DATA, FIN, RESET = "data", "fin", "reset"

class MemoryStream:
    """Queue-backed stand-in for libs.proto.stream.stream.Stream."""

    def __init__(
        self,
        inbox: asyncio.Queue,
        outbox: asyncio.Queue,
        *,
        kind: str = "test",
        open_token: bytes = b"",
        open_payload: bytes = b"",
        peer_id: str = "peer",
    ) -> None:
        self._inbox = inbox
        self._outbox = outbox
        self.kind = kind
        self.open_payload = open_payload
        self.open_token= open_token
        self.channel = types.SimpleNamespace(peer_id=peer_id)

        # observability
        self.sent: list[tuple[bytes, bool, float | None]] = []
        self.recv_timeouts: list[float | None] = []
        self.cancels: list[str] = []

        # fault injection
        self.send_gate: asyncio.Event | None = None   # block sends until set
        self.recv_gate: asyncio.Event | None = None
        self.fail_send: Exception | None = None

        self._sent_fin = False
        self._peer_fin = False
        self._reset: str | None = None

    # ---- ByteStream surface -------------------------------------------
    async def send(self, data: bytes, *, fin: bool = False, timeout: float | None = None) -> None:
        if self._reset is not None:
            raise stream_error(Status.UNAVAILABLE, f"stream reset: {self._reset}")
        if self._sent_fin:
            raise stream_error(Status.FAILED_PRECONDITION, "send after FIN")
        if self.fail_send is not None:
            raise self.fail_send
        if self.send_gate is not None:
            await self.send_gate.wait()
        self.sent.append((data, fin, timeout))
        await self._outbox.put((DATA, data))
        if fin:
            self._sent_fin = True
            await self._outbox.put((FIN, None))

    async def recv(self, *, timeout: float | None = None) -> bytes | None:
        self.recv_timeouts.append(timeout)
        if self._reset is not None:
            raise stream_error(Status.UNAVAILABLE, f"stream reset: {self._reset}")
        if self._peer_fin:
            return None
        if self.recv_gate is not None:
            await self.recv_gate.wait()
        try:
            async with asyncio.timeout(timeout):
                kind, value = await self._inbox.get()
        except asyncio.TimeoutError:
            raise stream_error(Status.DEADLINE_EXCEEDED, "recv timeout") from None
        if kind == RESET:
            self._reset = value
            raise stream_error(Status.UNAVAILABLE, f"stream reset: {value}")
        if kind == FIN:
            self._peer_fin = True
            return None
        return value

    def cancel(self, reason: str = "cancelled") -> None:
        self.cancels.append(reason)
        if self._reset is None:
            self._reset = reason
            self._outbox.put_nowait((RESET, reason))

    # ---- adversarial peer helpers -------------------------------------

    def inject(self, raw: bytes) -> None:
        self._outbox.put_nowait((DATA, raw))

    def inject_fin(self) -> None:
        self._outbox.put_nowait((FIN, None))

    def inject_reset(self, reason: str = "peer_reset") -> None:
        self._outbox.put_nowait((RESET, reason))
        
    def frames(self) -> list[bytes]:
        return [d for d, _fin, _t in self.sent]

    @property
    def fin_sent(self) -> bool:
        return self._sent_fin




def memory_stream_pair(*, open_payload: bytes = b"", kind: str = "test"):
    a2b: asyncio.Queue = asyncio.Queue()
    b2a: asyncio.Queue = asyncio.Queue()
    a = MemoryStream(b2a, a2b, kind=kind, open_payload=open_payload, peer_id="node-b")
    b = MemoryStream(a2b, b2a, kind=kind, open_payload=open_payload, peer_id="node-a")
    return a, b



def make_hello(mode: Mode, **kw: Any) -> ChannelHello:
    kw.setdefault("method", "svc/Test")
    return ChannelHello(mode=mode, **kw)


async def channel_duo(
    mode: Mode = Mode.BIDI,
    *,
    config: ChannelConfig | None = None,
    server_config: ChannelConfig | None = None,
    hello: ChannelHello | None = None,
) -> tuple[Channel, Channel, MemoryStream, MemoryStream]:
    """Two Channels wired back-to-back over memory streams."""
    hello = hello or make_hello(mode)
    cs, ss = memory_stream_pair(open_payload=hello.encode())
    client = await open_channel(cs, hello, config=config)  # type: ignore
    server = await accept_channel(ss, config=server_config or config)  # type: ignore
    return client, server, cs, ss


async def channel_vs_raw(
    mode: Mode = Mode.UNARY,
    *,
    config: ChannelConfig | None = None,
    hello: ChannelHello | None = None,
) -> tuple[Channel, MemoryStream, MemoryStream]:
    """A real Channel on one side, a raw byte-level peer on the other."""
    hello = hello or make_hello(mode)
    cs, ss = memory_stream_pair(open_payload=hello.encode())
    client = await open_channel(cs, hello, config=config)  # type: ignore
    return client, cs, ss


# ---- raw frame builders -----------------------------------------------
def data_frame(payload: bytes, headers: Iterable = (), *, more: bool = False) -> bytes:
    return encode_envelope(
        Envelope(
            MsgType.DATA,
            MsgFlag.FRAG_MORE if more else MsgFlag.NONE,
            tuple(headers),
            payload,
        )
    )


def end_frame(status: Status = Status.OK, message: str = "", **kw: Any) -> bytes:
    return encode_envelope(Envelope(MsgType.END, headers=make_end_headers(status, message, **kw)))


def error_frame(status: Status, message: str = "", **kw: Any) -> bytes:
    return encode_envelope(Envelope(MsgType.ERROR, headers=make_end_headers(status, message, **kw)))


def hand_rolled(
    kind: int, flags: int = 0, hlen: int = 0, tail: bytes = b"", version: int = ENVELOPE_VERSION
) -> bytes:
    """Bypass every encoder guard: emit a literal prefix + tail."""
    return struct.pack(">BBHH", version, kind, flags, hlen) + tail


__all__ = [
    "ChannelError",
    "MemoryStream",
    "channel_duo",
    "channel_vs_raw",
    "data_frame",
    "end_frame",
    "error_frame",
    "hand_rolled",
    "make_hello",
    "memory_stream_pair",
    "stream_error",
    "to_channel_error",
]
