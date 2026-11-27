"""Advanced tests for the L4 stack: Session / Stream / StreamMultiplexer /
ControlPlane, plus a Channel-over-real-Session bridge.

Layers:
  1. Stream unit tests          (FakeHost, no sockets)
  2. ControlPlane unit tests    (FakeHost, no sockets)
  3. Session <-> Session        (asyncio loopback TCP, no TLS)
  4. Session <-> RawWire        (hostile / malformed peer, fatality model)
  5. Channel over real Session  (integration)
  6. Known-race tests           (xfail(strict=False) - they document real bugs)
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import hashlib
import hmac
import os
import random
import struct
import time
from types import SimpleNamespace

import pytest

from libs.proto.channel.channel import ChannelConfig, accept_channel, open_channel
from libs.proto.channel.hello import ChannelHello, Mode
from libs.proto.errors import (
    AegisError,
    ChannelError,
    ProtocolViolation,
    Scope,
    Status,
    StreamError,
    TransportError,
)
from libs.proto.stream.session import (
    HELLO,
    MAX_OUTSTANDING_PINGS,
    MIN_STREAM_WINDOW,
    PROTOCOL_VERSION,
    ControlPlane,
    Session,
    SessionState,
    TransportConfig,
)
from libs.proto.stream.stream import MAC_LEN, Stream, StreamState
from libs.transport.frame import (
    DEFAULT_REGISTRY,
    FIXED_OVERHEAD,
    MAX_CHUNK_BYTES,
    MAX_FRAME_BYTES,
    MAX_SEQ,
    MAX_WINDOW_CREDIT,
    PING_NONCE_BYTES,
    FrameStream,
    FrameType,
    StreamClosed,
    make_close,
    make_open_stream,
    make_ping,
    make_pong,
    make_session_init,
    make_stream_data,
    make_window_update,
    parse_stream_data,
    parse_window_update,
)


pytestmark = pytest.mark.asyncio


async def eventually(pred, timeout=3.0, step=0.01):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return
        await asyncio.sleep(step)
    assert pred(), "condition not reached in time"


class _Signer:
    """Symmetric keyed MAC. Both ends share the key."""

    def __init__(self, key: bytes = b"k" * 32):
        self._key = key

    def sign(self, sid, seq, fin, data) -> bytes:
        msg = struct.pack(">QQB", sid, seq, int(bool(fin))) + data
        return hashlib.blake2b(msg, digest_size=MAC_LEN, key=self._key).digest()

    def verify(self, sid, seq, fin, data, mac):
        import hmac

        if not hmac.compare_digest(self.sign(sid, seq, fin, data), mac):
            raise ValueError("bad mac")
        return mac


def cfg(**kw) -> TransportConfig:
    base = dict(handshake_timeout=5.0, op_timeout=5.0, write_timeout=5.0)
    base.update(kw)
    return TransportConfig(**base)


def fast_cfg(**kw) -> TransportConfig:
    """Short ping interval so liveness tests finish quickly."""
    base = dict(ping_interval=0.05, idle_timeout=5.0, frame_timeout=5.0)
    base.update(kw)
    return cfg(**base)


def make_tls(reader, writer, *, peer_id="peer", not_after=None):
    return SimpleNamespace(
        reader=reader,
        writer=writer,
        peer_id=peer_id,
        alpn="aegis/1",
        tls_version="TLSv1.3",
        channel_binding=b"cb" * 16,
        not_after=time.time() + 3600 if not_after is None else not_after,
        secrets=None,  # unused: we always pass signer=
    )


async def tcp_pair():
    loop = asyncio.get_running_loop()
    fut: asyncio.Future = loop.create_future()

    async def on_conn(r, w):
        if not fut.done():
            fut.set_result((r, w))

    srv = await asyncio.start_server(on_conn, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    cr, cw = await asyncio.open_connection("127.0.0.1", port)
    sr, sw = await asyncio.wait_for(fut, 5)
    return srv, (cr, cw), (sr, sw)


@contextlib.asynccontextmanager
async def session_pair(
    client_cfg=None, server_cfg=None, *, client_not_after=None, server_not_after=None
):
    srv, (cr, cw), (sr, sw) = await tcp_pair()
    c = Session.establish(
        make_tls(cr, cw, peer_id="server", not_after=client_not_after),
        client_cfg or cfg(),
        is_client=True,
        signer=_Signer(),
    )
    s = Session.establish(
        make_tls(sr, sw, peer_id="client", not_after=server_not_after),
        server_cfg or cfg(),
        is_client=False,
        signer=_Signer(),
    )
    client, server = await asyncio.wait_for(asyncio.gather(c, s), 10)
    try:
        yield client, server
    finally:
        for sess in (client, server):
            with contextlib.suppress(Exception):
                await asyncio.wait_for(sess.close("test_cleanup"), 5)
        srv.close()


def hello_body(
    *,
    version=PROTOCOL_VERSION,
    features=1,
    max_frame=MAX_FRAME_BYTES,
    window=256 * 1024,
    max_streams=32,
) -> bytes:
    return HELLO.pack(version, features, max_frame, window, max_streams)


class RawWire:
    """Speaks the v4 framing directly: the 'hostile peer'."""

    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.fs = FrameStream(reader, writer, registry=DEFAULT_REGISTRY, write_timeout=5.0)

    async def send(self, frame, *, strict=True) -> bool:
        try:
            out = await self.fs.send(frame, timeout=5.0)
        except Exception:
            if strict:
                raise
            return False
        if isinstance(out, StreamClosed):
            if strict:
                raise AssertionError(f"raw send closed: {out.reason}")
            return False
        return True

    async def recv(self, timeout=5.0):
        return await self.fs.recv(
            idle_timeout=timeout, frame_timeout=timeout, max_payload=MAX_FRAME_BYTES
        )

    async def expect(self, ftype, timeout=5.0):
        end = time.monotonic() + timeout
        while True:
            rem = end - time.monotonic()
            if rem <= 0:
                raise AssertionError(f"never saw frame type {ftype!r}")
            out = await self.recv(rem)
            if isinstance(out, StreamClosed):
                raise AssertionError(f"wire closed while waiting: {out.reason}")
            if out.frame.type == ftype:
                return out.frame

    def close(self):
        with contextlib.suppress(Exception):
            self.writer.close()


@contextlib.asynccontextmanager
async def session_vs_raw(config=None, *, is_client=True, not_after=None):
    """A real Session on one end, a RawWire on the other (handshake done)."""
    srv, (cr, cw), (sr, sw) = await tcp_pair()
    raw = RawWire(sr, sw)
    task = asyncio.ensure_future(
        Session.establish(
            make_tls(cr, cw, not_after=not_after),
            config or cfg(),
            is_client=is_client,
            signer=_Signer(),
        )
    )
    sess = None
    try:
        await raw.send(make_session_init(hello_body()))
        await raw.expect(FrameType.SESSION_INIT)
        sess = await asyncio.wait_for(task, 5)
        yield sess, raw
    finally:
        if sess is None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        else:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(sess.close("test_cleanup"), 5)
        raw.close()
        srv.close()


async def establish_vs_raw_hello(first_frame, config=None) -> TransportError:
    """Feed Session.establish a hand-crafted first frame; return its failure."""
    srv, (cr, cw), (sr, sw) = await tcp_pair()
    raw = RawWire(sr, sw)
    task = asyncio.ensure_future(
        Session.establish(make_tls(cr, cw), config or cfg(), is_client=True, signer=_Signer())
    )
    try:
        await raw.send(first_frame)
        with pytest.raises(TransportError) as ei:
            await asyncio.wait_for(task, 5)
        return ei.value
    finally:
        raw.close()
        srv.close()


async def assert_fatal(expected_code, scenario, config=None):
    async with session_vs_raw(config) as (sess, raw):
        await scenario(sess, raw)
        await asyncio.wait_for(sess.wait_closed(), 5)
        assert sess.state is SessionState.CLOSED
        assert sess.close_error is not None
        assert sess.close_error.code == expected_code, sess.close_error


async def open_pair(client, server, kind="t", payload=b""):
    cst = await client.open_stream(kind, payload, timeout=5)
    sst = await server.accept(timeout=5)
    return cst, sst


# ── FakeHost / Stream factory (no sockets) ──────────────────────────────────


class FakeHost:
    def __init__(self, peer_max_frame=MAX_FRAME_BYTES):
        self.peer_id = "p"
        self.channel_binding = b"cb"
        self.peer_max_frame = peer_max_frame
        self.op_timeout = 2.0
        self.ping_interval = 0.05
        self.stream_idle_timeout = 300.0
        self.skew = 0.0
        self.not_after = time.time() + 3600
        self.tag = "fake"
        self.stop_event = asyncio.Event()
        self.close_error = None
        self.written: list = []
        self.resets: list = []
        self.grants: list = []
        self.progress = 0
        self.stop_requests: list = []
        self.write_gate: asyncio.Event | None = None
        self.write_ok = True
        self.write_delay = 0.0

    @property
    def is_stopping(self):
        return self.stop_event.is_set()

    async def write_frame(self, frame):
        if self.write_gate is not None:
            await self.write_gate.wait()
        if self.write_delay:
            await asyncio.sleep(self.write_delay)
        self.written.append(frame)
        return self.write_ok

    def request_stop(self, err):
        self.stop_requests.append(err)
        self.close_error = err
        self.stop_event.set()

    def grant_window(self, st, n):
        self.grants.append(n)

    def on_progress(self, st):
        self.progress += 1

    def reset(self, st, status, reason, *, notify):
        st.mark_reset(status, reason)
        self.resets.append((status, reason, notify))

    def sweep_idle(self):
        return False


def make_stream(host, *, peer_window=4096, window=4096, sid=1, signer=None):
    return Stream(
        host,
        SimpleNamespace(peer_id="p"),
        sid,
        kind="k",
        peer_window=peer_window,
        window=window,
        open_body=b"",
        open_payload=b"",
        open_token=b"",
        open_pop=b"",
        signer=signer or _Signer(),
    )


def deliver(st, seq, data, *, fin=False, mac=None, signer=None):
    if mac is None:
        mac = (signer or _Signer()).sign(st.stream_id, seq, fin, data)
    st.deliver(SimpleNamespace(seq=seq, data=data, fin=fin, mac=mac))
