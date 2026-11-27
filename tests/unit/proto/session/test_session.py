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

from tests.unit.proto.session.harness import (
    make_stream,
    FakeHost,
    deliver,
    session_pair,
    session_vs_raw,
    fast_cfg,
    eventually,
    tcp_pair,
    make_tls,
    make_close,
    cfg,
    hello_body,
    establish_vs_raw_hello,
    RawWire,
    assert_fatal,
    open_pair,
    _Signer,
)


async def test_stream_deliver_rejects_seq_gap():
    st = make_stream(FakeHost())
    deliver(st, 0, b"a")
    with pytest.raises(ProtocolViolation) as ei:
        deliver(st, 2, b"b")
    assert ei.value.code == "SEQ"


async def test_stream_deliver_flow_control_overflow():
    st = make_stream(FakeHost(), window=4096)
    deliver(st, 0, bytes(4096))
    with pytest.raises(ProtocolViolation) as ei:
        deliver(st, 1, b"x")
    assert ei.value.code == "FLOW_CONTROL"
    assert ei.value.status is Status.RESOURCE_EXHAUSTED


async def test_stream_deliver_after_fin():
    st = make_stream(FakeHost())
    deliver(st, 0, b"a", fin=True)
    with pytest.raises(ProtocolViolation) as ei:
        deliver(st, 1, b"b")
    assert ei.value.code == "DATA_AFTER_FIN"


async def test_stream_recv_returns_data_then_none_and_grants_credit():
    host = FakeHost()
    st = make_stream(host)
    deliver(st, 0, b"abc")
    deliver(st, 1, b"de", fin=True)
    assert await st.recv(timeout=1) == b"abc"
    assert await st.recv(timeout=1) == b"de"
    assert await st.recv(timeout=1) is None
    assert host.grants[:2] == [3, 2]


async def test_stream_state_machine():
    host = FakeHost()
    st = make_stream(host)
    assert st.state is StreamState.OPEN
    await st.send(b"q", fin=True)
    assert st.state is StreamState.HALF_CLOSED_LOCAL
    deliver(st, 0, b"r", fin=True)
    # remote FIN is not "closed" while data is still buffered
    assert st.state is StreamState.HALF_CLOSED_LOCAL
    assert await st.recv(timeout=1) == b"r"
    assert st.state is StreamState.CLOSED
    assert await st.recv(timeout=1) is None


async def test_stream_send_validation_matrix_commits_nothing():
    host = FakeHost(peer_max_frame=FIXED_OVERHEAD + MAC_LEN + 8 + 10)
    st = make_stream(host, peer_window=4096)
    cases = [
        (dict(data=bytearray(b"x")), "BAD_DATA"),
        (dict(data=b"x", fin=1), "BAD_FIN"),
        (dict(data=b""), "EMPTY_CHUNK"),
        (dict(data=bytes(MAX_CHUNK_BYTES + 1)), "CHUNK_TOO_LARGE"),
        (dict(data=bytes(4097)), "CHUNK_EXCEEDS_WINDOW"),
        (dict(data=bytes(11)), "FRAME_TOO_LARGE_FOR_PEER"),
    ]
    for kw, code in cases:
        with pytest.raises(StreamError) as ei:
            await st.send(**kw)
        assert ei.value.code == code, (kw, ei.value)
        assert ei.value.scope is Scope.CALLER
    assert host.written == [] and st._send_seq == 0 and st._send_sent == 0


async def test_stream_send_credit_timeout_is_precommit_and_recoverable():
    """Deadline contract: timing out waiting for credit leaves state untouched."""
    host = FakeHost()
    st = make_stream(host, peer_window=4096)
    await st.send(bytes(4096))  # consume the whole window
    with pytest.raises(AegisError) as ei:
        await st.send(b"b", timeout=0.1)
    assert getattr(ei.value, "status", None) is Status.DEADLINE_EXCEEDED
    assert st._send_seq == 1 and st._send_sent == 4096
    assert not st._send_lock.locked()  # lock released
    st.apply_credit(4096)
    await st.send(b"b", timeout=1)
    assert st._send_seq == 2 and len(host.written) == 2


async def test_stream_concurrent_sends_serialize_with_contiguous_seq():
    host = FakeHost()
    host.write_delay = 0.001
    signer = _Signer()
    st = make_stream(host, peer_window=4096, signer=signer)
    payloads = [bytes([i]) * 10 for i in range(20)]
    await asyncio.gather(*(st.send(p) for p in payloads))
    chunks = [parse_stream_data(f) for f in host.written]
    assert [c.seq for c in chunks] == list(range(20))
    assert sorted(c.data for c in chunks) == sorted(payloads)
    for c in chunks:
        signer.verify(1, c.seq, c.fin, c.data, c.mac)  # every MAC is valid


async def test_stream_signer_failure_commits_nothing():
    class Boom(_Signer):
        def sign(self, *a):
            raise RuntimeError("hsm down")

    host = FakeHost()
    st = make_stream(host, signer=Boom())
    with pytest.raises(StreamError) as ei:
        await st.send(b"x")
    assert ei.value.code == "SIGN_FAILED" and ei.value.scope is Scope.CALLER
    assert st._send_seq == 0 and st._send_sent == 0 and host.written == []


async def test_stream_signer_wrong_mac_length_rejected():
    class Short(_Signer):
        def sign(self, *a):
            return b"short"

    st = make_stream(FakeHost(), signer=Short())
    with pytest.raises(StreamError) as ei:
        await st.send(b"x")
    assert ei.value.code == "BAD_MAC"
    assert st._send_seq == 0


async def test_stream_seq_exhaustion():
    st = make_stream(FakeHost())
    st._send_seq = MAX_SEQ + 1
    with pytest.raises(StreamError) as ei:
        await st.send(b"x")
    assert ei.value.code == "SEQ_EXHAUSTED"
    assert st._send_sent == 0


async def test_stream_cancel_during_write_stops_session():
    host = FakeHost()
    host.write_gate = asyncio.Event()  # write never completes
    st = make_stream(host)
    t = asyncio.create_task(st.send(b"x"))
    await asyncio.sleep(0.05)
    t.cancel()
    with pytest.raises(asyncio.CancelledError):  # not swallowed
        await t
    assert host.stop_requests
    assert host.stop_requests[0].code == "cancelled_during_write"
    assert not st._send_lock.locked()


async def test_stream_write_failure_maps_to_conn_closed():
    host = FakeHost()
    host.write_ok = False
    st = make_stream(host)
    with pytest.raises(StreamError) as ei:
        await st.send(b"x")
    assert ei.value.code == "CONN_CLOSED"


async def test_stream_verify_failure_resets_unauthenticated():
    host = FakeHost()
    st = make_stream(host)
    deliver(st, 0, b"abc", mac=bytes(MAC_LEN))  # wrong MAC
    with pytest.raises(StreamError) as ei:
        await st.recv(timeout=1)
    assert ei.value.code == "VERIFY_FAILED"
    assert host.resets == [(Status.UNAUTHENTICATED, "verify_failed", True)]
    assert st.is_reset
    with pytest.raises(StreamError):  # stays dead
        await st.recv(timeout=1)


async def test_stream_reset_wakes_blocked_recv_and_send():
    host = FakeHost()
    st = make_stream(host, peer_window=4096)
    r = asyncio.create_task(st.recv(timeout=5))
    await st.send(bytes(4096))
    s = asyncio.create_task(st.send(b"x", timeout=5))  # blocked on credit
    await asyncio.sleep(0.05)
    st.mark_reset(Status.ABORTED, "peer:x")
    for t in (r, s):
        with pytest.raises(StreamError) as ei:
            await asyncio.wait_for(t, 2)
        assert ei.value.status is Status.ABORTED


async def test_stream_mark_reset_idempotent_and_discards_buffer():
    st = make_stream(FakeHost())
    deliver(st, 0, b"abc")
    assert st.mark_reset(Status.CANCELLED, "a") is not None
    assert st.mark_reset(Status.ABORTED, "b") is None
    assert st.status is Status.CANCELLED and st._recv_buffered == 0


async def test_stream_recv_timeout_race_loses_no_chunks():
    """Aggressive tiny recv timeouts racing deliveries: nothing lost/duplicated.
    (On Python < 3.12 wait_for can drop a result that completes at the
    instant of the timeout - this is the test that would catch it.)"""
    rng = random.Random(1234)
    st = make_stream(FakeHost(), window=MIN_STREAM_WINDOW)
    N = 300
    expected = [b"%04d" % i for i in range(N)]
    got: list[bytes] = []

    async def producer():
        for i, d in enumerate(expected):
            deliver(st, i, d)
            await asyncio.sleep(rng.random() * 0.001)

    async def consumer():
        while len(got) < N:
            try:
                got.append(await st.recv(timeout=0.0007))
            except (AegisError, asyncio.TimeoutError):
                continue

    await asyncio.wait_for(asyncio.gather(producer(), consumer()), 20)
    assert got == expected


# ════════════════════════════════════════════════════════════════════════════
# 2. ControlPlane unit tests
# ════════════════════════════════════════════════════════════════════════════


def nonce(i: int) -> bytes:
    return bytes([i]) * PING_NONCE_BYTES


async def _run_loop(coro_fn, host, pred, timeout=2.0):
    task = asyncio.create_task(coro_fn())
    try:
        await eventually(pred, timeout)
    finally:
        host.stop_event.set()
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await task


async def test_control_priority_pong_then_cancel_then_credit():
    host = FakeHost()
    cp = ControlPlane(host)
    cp.enqueue_credit(3, 10)
    cp.enqueue_cancel(5, "x")
    cp.enqueue_pong(nonce(1))
    await _run_loop(cp.run_control_loop, host, lambda: len(host.written) >= 3)
    assert [f.type for f in host.written[:3]] == [
        FrameType.PONG,
        FrameType.CANCEL,
        FrameType.WINDOW_UPDATE,
    ]


async def test_control_cancel_supersedes_credit():
    host = FakeHost()
    cp = ControlPlane(host)
    cp.enqueue_credit(3, 10)
    cp.enqueue_cancel(3, "r")
    cp.enqueue_credit(3, 5)  # ignored: cancel is pending
    await _run_loop(cp.run_control_loop, host, lambda: len(host.written) >= 1)
    await asyncio.sleep(0.05)
    assert [f.type for f in host.written] == [FrameType.CANCEL]


async def test_control_credit_coalesced_and_capped():
    host = FakeHost()
    cp = ControlPlane(host)
    cp.enqueue_credit(7, MAX_WINDOW_CREDIT)
    cp.enqueue_credit(7, MAX_WINDOW_CREDIT)
    cp.enqueue_credit(7, 0)  # ignored
    await _run_loop(cp.run_control_loop, host, lambda: len(host.written) >= 1)
    await asyncio.sleep(0.05)
    assert len(host.written) == 1
    assert parse_window_update(host.written[0])[1] == MAX_WINDOW_CREDIT


async def test_control_latest_pong_wins():
    host = FakeHost()
    cp = ControlPlane(host)
    cp.enqueue_pong(nonce(1))
    cp.enqueue_pong(nonce(2))
    await _run_loop(cp.run_control_loop, host, lambda: len(host.written) >= 1)
    await asyncio.sleep(0.05)
    assert len(host.written) == 1 and host.written[0].body == nonce(2)


async def test_control_drop_helpers():
    cp = ControlPlane(FakeHost())
    cp.enqueue_credit(1, 5)
    cp.enqueue_cancel(1, "r")
    cp.drop_credits(1)

    assert 1 in cp._cancels and 1 not in cp._credits  # cancel preserved
    cp.drop_stream(1)
    assert not cp._cancels and not cp._credits


async def test_control_ack_pong_clears_older_pings():
    cp = ControlPlane(FakeHost())
    cp._outstanding.extend([nonce(1), nonce(2), nonce(3)])
    assert cp.ack_pong(nonce(2)) is True
    assert list(cp._outstanding) == [nonce(3)]
    assert cp.ack_pong(nonce(1)) is False  # already cleared
    assert cp.ack_pong(nonce(9)) is False  # never sent


async def test_control_write_failure_aborts_transport():
    host = FakeHost()
    host.write_ok = False
    cp = ControlPlane(host)
    cp.enqueue_pong(nonce(1))
    task = asyncio.create_task(cp.run_control_loop())
    await asyncio.wait_for(task, 2)  # loop exits by itself
    assert host.stop_event.is_set()


async def test_ping_loop_times_out_after_max_outstanding():
    host = FakeHost()
    host.ping_interval = 0.01
    cp = ControlPlane(host)
    await _run_loop(cp.run_ping_loop, host, lambda: host.stop_requests)
    assert host.stop_requests[0].code == "PING_TIMEOUT"
    pings = [f for f in host.written if f.type == FrameType.PING]
    assert len(pings) == MAX_OUTSTANDING_PINGS


@pytest.mark.xfail(
    strict=True,
    reason=(
        "BUG: run_ping_loop appends the nonce to _outstanding AFTER awaiting "
        "write_frame; a PONG processed while the write is in flight is rejected "
        "as UNSOLICITED_PONG (fatal). Append before writing, pop on failure."
    ),
)
async def test_ping_pong_may_arrive_before_write_returns():
    results: list[bool] = []

    class RacyHost(FakeHost):
        cp = None

        async def write_frame(self, frame):
            if frame.type == FrameType.PING:
                results.append(self.cp.ack_pong(frame.body))
            return await super().write_frame(frame)

    host = RacyHost()
    host.ping_interval = 0.01
    cp = host.cp = ControlPlane(host)
    await _run_loop(cp.run_ping_loop, host, lambda: results)
    assert results[0] is True


async def test_expiry_loop_fires_cert_expired_and_is_disabled_at_zero():
    host = FakeHost()
    host.not_after = time.time() + 0.1
    cp = ControlPlane(host)
    await _run_loop(cp.expiry_loop, host, lambda: host.stop_requests)
    assert host.stop_requests[0].code == "CERT_EXPIRED"

    host2 = FakeHost()
    host2.not_after = 0.0  # fake bypasses HostOps guard
    await asyncio.wait_for(ControlPlane(host2).expiry_loop(), 1)
    assert not host2.stop_requests


async def test_control_drain_workers_is_idempotent_and_stops_everything():
    host = FakeHost()
    cp = ControlPlane(host)
    await cp.start()
    workers = list(cp._workers)
    assert len(workers) == 3
    await cp.drain_workers(timeout=0.2)
    assert all(w.done() for w in workers) and host.stop_event.is_set()
    await cp.drain_workers(timeout=0.2)  # second call is a no-op


# ════════════════════════════════════════════════════════════════════════════
# 3. Session <-> Session
# ════════════════════════════════════════════════════════════════════════════


def test_transport_config_validation():
    TransportConfig()
    bad = [
        dict(max_frame=1024),
        dict(max_streams=0),
        dict(max_streams=257),
        dict(stream_window=1),
        dict(stream_window=2 * 1024 * 1024),
        dict(max_streams=256, stream_window=1024 * 1024),  # > MAX_BUFFERED
        dict(ping_interval=40.0, idle_timeout=60.0, frame_timeout=30.0)
        if False
        else dict(ping_interval=40.0),  # idle < 2*ping
        dict(frame_timeout=120.0),  # > idle_timeout
        dict(handshake_timeout=0),
        dict(write_timeout=float("inf")),
        dict(idle_timeout=float("nan")),
        dict(features=0),
    ]
    for kw in bad:
        with pytest.raises(ValueError):
            TransportConfig(**kw)


def test_session_ctor_type_checks():
    with pytest.raises(TypeError):
        Session(SimpleNamespace(), "not-a-config", is_client=True)
    with pytest.raises(TypeError):
        Session(SimpleNamespace(), TransportConfig(), is_client=1)


async def test_handshake_negotiates_and_exposes_peer_limits():
    cc = cfg(max_streams=4, stream_window=8192)
    sc = cfg(max_streams=8, stream_window=16384)
    async with session_pair(cc, sc) as (client, server):
        assert client.state is SessionState.OPEN and server.state is SessionState.OPEN
        assert client.features & 1 and server.features & 1
        cst, sst = await open_pair(client, server)
        assert cst.peer_window == 16384  # what the server advertised
        assert sst.peer_window == 8192


@pytest.mark.parametrize(
    "label, frame_factory, code",
    [
        ("version", lambda: make_session_init(hello_body(version=3)), "VERSION"),
        ("max_frame_low", lambda: make_session_init(hello_body(max_frame=1024)), "MAX_FRAME"),
        ("window_low", lambda: make_session_init(hello_body(window=1)), "STREAM_WINDOW"),
        (
            "window_high",
            lambda: make_session_init(hello_body(window=4 * 1024 * 1024)),
            "STREAM_WINDOW",
        ),
        ("streams_zero", lambda: make_session_init(hello_body(max_streams=0)), "MAX_STREAMS"),
        ("streams_high", lambda: make_session_init(hello_body(max_streams=257)), "MAX_STREAMS"),
        ("no_features", lambda: make_session_init(hello_body(features=0)), "FEATURES"),
        ("short_body", lambda: make_session_init(hello_body()[:-1]), "BAD_HELLO"),
        ("wrong_type", lambda: make_ping(nonce=nonce(1)), "EXPECTED_HELLO"),
    ],
)
async def test_handshake_rejections(label, frame_factory, code):
    err = await establish_vs_raw_hello(frame_factory())
    assert err.code == code, (label, err)


async def test_handshake_timeout_when_peer_is_silent():
    srv, (cr, cw), (sr, sw) = await tcp_pair()
    t0 = time.monotonic()
    try:
        with pytest.raises(Exception):
            await Session.establish(
                make_tls(cr, cw), cfg(handshake_timeout=0.3), is_client=True, signer=_Signer()
            )
        assert time.monotonic() - t0 < 3.0
    finally:
        sw.close()
        srv.close()


async def test_handshake_eof():
    srv, (cr, cw), (sr, sw) = await tcp_pair()
    sw.close()
    try:
        with pytest.raises(TransportError):
            await asyncio.wait_for(
                Session.establish(make_tls(cr, cw), cfg(), is_client=True, signer=_Signer()), 5
            )
    finally:
        srv.close()


async def test_open_accept_metadata_and_id_parity():
    async with session_pair() as (client, server):
        cst = await client.open_stream("svc/echo", b"payload", token=b"tok", pop=b"pop", timeout=5)
        sst = await server.accept(timeout=5)
        assert (sst.kind, sst.open_payload, sst.open_token, sst.open_pop) == (
            "svc/echo",
            b"payload",
            b"tok",
            b"pop",
        )
        assert sst.open_body == cst.open_body
        ids = [cst.stream_id]
        for _ in range(3):
            ids.append((await client.open_stream("x", b"", timeout=5)).stream_id)
        assert ids == [1, 3, 5, 7]


async def test_server_can_initiate_even_ids_pinned_behavior():
    """Module docstring says 'client opens, server accepts', but
    set_bidi(bool(negotiated)) is always True once STREAMS is negotiated.
    Pin the actual behavior; change this test if you make it one-way."""
    async with session_pair() as (client, server):
        sst = await server.open_stream("srv", b"", timeout=5)
        cst = await client.accept(timeout=5)
        assert sst.stream_id % 2 == 0 and cst.kind == "srv"


async def test_echo_fin_semantics_and_retirement():
    async with session_pair() as (client, server):
        cst, sst = await open_pair(client, server)
        await cst.send(b"hi", fin=True)
        assert await sst.recv(timeout=5) == b"hi"
        assert await sst.recv(timeout=5) is None
        await sst.send(b"yo", fin=True)
        assert await cst.recv(timeout=5) == b"yo"
        assert await cst.recv(timeout=5) is None
        await eventually(lambda: client.active_streams == 0 and server.active_streams == 0)


async def test_half_close_peer_can_keep_sending():
    async with session_pair() as (client, server):
        cst, sst = await open_pair(client, server)
        await cst.send(b"req", fin=True)
        assert await sst.recv(timeout=5) == b"req"
        assert await sst.recv(timeout=5) is None
        for i in range(5):
            await sst.send(b"r%d" % i)
        await sst.send(b"", fin=True)  # empty FIN is legal
        got = [await cst.recv(timeout=5) for _ in range(5)]
        assert got == [b"r%d" % i for i in range(5)]
        assert await cst.recv(timeout=5) is None
        with pytest.raises(StreamError) as ei:
            await cst.send(b"late")
        assert ei.value.code == "SEND_CLOSED"


async def test_recv_timeout_is_nonfatal():
    async with session_pair() as (client, server):
        cst, sst = await open_pair(client, server)
        with pytest.raises(AegisError):
            await sst.recv(timeout=0.1)
        assert not sst.is_reset and server.state is SessionState.OPEN
        await cst.send(b"later")
        assert await sst.recv(timeout=5) == b"later"


async def test_flow_control_backpressure_and_credit_return():
    small = cfg(stream_window=MIN_STREAM_WINDOW)
    async with session_pair(small, small) as (client, server):
        cst, sst = await open_pair(client, server)
        await cst.send(bytes(4096))  # fills peer window
        with pytest.raises(AegisError):
            await cst.send(b"x", timeout=0.2)  # blocked, pre-commit
        assert cst._send_seq == 1
        assert len(await sst.recv(timeout=2)) == 4096
        await cst.send(b"x", timeout=2)  # WINDOW_UPDATE arrived
        assert await sst.recv(timeout=2) == b"x"


async def test_bulk_transfer_through_tiny_window_is_intact():
    small = cfg(stream_window=MIN_STREAM_WINDOW)
    async with session_pair(small, small) as (client, server):
        cst, sst = await open_pair(client, server)
        total = 512 * 1024
        blob = os.urandom(total)

        async def reader():
            out = bytearray()
            while True:
                d = await sst.recv(timeout=10)
                if d is None:
                    return bytes(out)
                out += d

        r = asyncio.create_task(reader())
        step = 3000
        for i in range(0, total, step):
            await cst.send(blob[i : i + step], fin=(i + step >= total), timeout=10)
        assert await r == blob


async def test_many_concurrent_streams_are_isolated():
    n = 8
    c = cfg(max_streams=n)
    async with session_pair(c, c) as (client, server):
        CH = 16 * 1024

        async def serve():
            async def one(st):
                data = await st.recv_chunks(timeout=10)
                parts = [data[i : i + CH] for i in range(0, len(data), CH)]
                for i, p in enumerate(parts):
                    await st.send(p, fin=(i == len(parts) - 1), timeout=10)

            sts = [await server.accept(timeout=5) for _ in range(n)]
            await asyncio.gather(*(one(s) for s in sts))

        async def call(i):
            st = await client.open_stream("echo", b"", timeout=5)
            data = bytes([i]) * 50_000
            parts = [data[j : j + CH] for j in range(0, len(data), CH)]
            for j, p in enumerate(parts):
                await st.send(p, fin=(j == len(parts) - 1), timeout=10)
            return await st.recv_chunks(timeout=10) == data

        srv_task = asyncio.create_task(serve())
        results = await asyncio.gather(*(call(i) for i in range(n)))  # concurrent opens
        await srv_task
        assert all(results)


async def test_concurrent_opens_are_ordered_and_not_fatal():
    n = 8
    c = cfg(max_streams=n)
    async with session_pair(c, c) as (client, server):
        sts = await asyncio.gather(*(client.open_stream("k", b"", timeout=5) for _ in range(n)))
        accepted = [await server.accept(timeout=5) for _ in range(n)]
        assert [s.stream_id for s in accepted] == sorted(s.stream_id for s in sts)
        assert server.state is SessionState.OPEN


async def test_local_stream_limit_is_caller_scoped_not_fatal():
    c = cfg(max_streams=2)
    async with session_pair(c, c) as (client, server):
        a, sa = await open_pair(client, server)
        b, sb = await open_pair(client, server)
        with pytest.raises(StreamError) as ei:
            await client.open_stream("c", b"", timeout=5)
        assert ei.value.code == "STREAM_LIMIT" and ei.value.scope is Scope.CALLER
        assert client.state is SessionState.OPEN
        a.cancel("free")
        await eventually(lambda: sa.is_reset)  # peer has processed CANCEL
        c_st, _ = await open_pair(client, server)  # slot reusable now
        assert c_st.stream_id == 5


async def test_single_slot_sequential_reuse():
    c = cfg(max_streams=1)
    async with session_pair(c, c) as (client, server):
        for i in range(10):
            cst, sst = await open_pair(client, server)
            await cst.send(b"q%d" % i, fin=True)
            assert await sst.recv(timeout=5) == b"q%d" % i
            assert await sst.recv(timeout=5) is None
            await sst.send(b"a%d" % i, fin=True)  # server retires first
            assert await cst.recv(timeout=5) == b"a%d" % i
            assert await cst.recv(timeout=5) is None
        assert client.state is SessionState.OPEN


async def test_accept_timeout():
    async with session_pair() as (client, server):
        t0 = time.monotonic()
        with pytest.raises(Exception):
            await server.accept(timeout=0.2)
        assert time.monotonic() - t0 < 2.0
        assert server.state is SessionState.OPEN


async def test_cancel_propagates_with_correct_statuses():
    async with session_pair() as (client, server):
        cst, sst = await open_pair(client, server)
        cst.cancel("bye")
        assert cst.status is Status.CANCELLED
        with pytest.raises(StreamError):
            await cst.send(b"x")
        await eventually(lambda: sst.is_reset)
        assert sst.status is Status.UNAVAILABLE
        assert sst.reset_reason.startswith("peer:")
        with pytest.raises(StreamError):
            await sst.recv(timeout=1)
        assert client.state is SessionState.OPEN and server.state is SessionState.OPEN
        await eventually(lambda: client.active_streams == 0 and server.active_streams == 0)


async def test_cancel_wakes_blocked_peer_recv():
    async with session_pair() as (client, server):
        cst, sst = await open_pair(client, server)
        r = asyncio.create_task(sst.recv(timeout=10))
        await asyncio.sleep(0.05)
        cst.cancel("now")
        with pytest.raises(StreamError) as ei:
            await asyncio.wait_for(r, 3)
        assert ei.value.status is Status.UNAVAILABLE


async def test_data_crossing_a_cancel_is_tolerated():
    """Fatality model: data racing a CANCEL is legal for two correct peers."""
    async with session_pair() as (client, server):
        cst, sst = await open_pair(client, server)
        cst.cancel("x")  # retires locally right now
        for _ in range(5):  # server hasn't seen the CANCEL yet
            with contextlib.suppress(StreamError):
                await sst.send(b"in-flight")
        await asyncio.sleep(0.2)
        assert client.state is SessionState.OPEN
        c2, s2 = await open_pair(client, server)  # session still usable
        await c2.send(b"ok", fin=True)
        assert await s2.recv(timeout=5) == b"ok"


async def test_stream_idle_sweep_resets_both_sides():
    c = fast_cfg(stream_idle_timeout=0.3)
    async with session_pair(c, c) as (client, server):
        cst, sst = await open_pair(client, server)
        await eventually(lambda: cst.is_reset and sst.is_reset, timeout=3)
        assert Status.DEADLINE_EXCEEDED in (cst.status, sst.status)
        assert client.state is SessionState.OPEN


# ── lifecycle ───────────────────────────────────────────────────────────────


async def test_close_is_idempotent_and_concurrent_safe():
    async with session_pair() as (client, server):
        await asyncio.gather(client.close("a"), client.close("b"), client.close("c"))
        await client.close("again")
        assert client.closed and client.status is Status.OK


async def test_async_context_manager_closes():
    srv, (cr, cw), (sr, sw) = await tcp_pair()
    c, s = await asyncio.gather(
        Session.establish(make_tls(cr, cw), cfg(), is_client=True, signer=_Signer()),
        Session.establish(make_tls(sr, sw), cfg(), is_client=False, signer=_Signer()),
    )
    async with c:
        pass
    assert c.closed
    await asyncio.wait_for(s.wait_closed(), 5)
    srv.close()


async def test_abrupt_transport_drop_closes_peer():
    async with session_pair() as (client, server):
        cst, sst = await open_pair(client, server)
        r = asyncio.create_task(sst.recv(timeout=10))
        await asyncio.sleep(0.05)
        client._fs.writer.abort("test_drop")
        await asyncio.wait_for(server.wait_closed(), 5)
        assert server.close_error is not None
        with pytest.raises(AegisError):
            await asyncio.wait_for(r, 3)


async def test_healthy_ping_pong_keeps_session_alive():
    c = fast_cfg()
    async with session_pair(c, c) as (client, server):
        await asyncio.sleep(0.6)  # >10 ping rounds
        assert client.state is SessionState.OPEN and server.state is SessionState.OPEN
        cst, sst = await open_pair(client, server)
        await cst.send(b"still-fine")
        assert await sst.recv(timeout=5) == b"still-fine"


async def test_cert_expiry_closes_session():
    c = cfg(skew=0.0)
    async with session_pair(c, c, client_not_after=time.time() + 0.3) as (client, server):
        await asyncio.wait_for(client.wait_closed(), 5)
        assert client.close_error.code == "CERT_EXPIRED"
        await asyncio.wait_for(server.wait_closed(), 5)


def test_register_handler_validation():
    s = Session.__new__(Session)
    s._config = TransportConfig()
    s._handlers = {}
    with pytest.raises(ValueError):
        s.register_handler(int(FrameType.PING), lambda *_: None)  # core type
    with pytest.raises(ValueError):
        s.register_handler(0xEE, lambda *_: None)  # unknown type


# ════════════════════════════════════════════════════════════════════════════
# 4. Session <-> RawWire : hostile peer / fatality model
# ════════════════════════════════════════════════════════════════════════════
# ── fatal assertion helper ──────────────────────────────────────────────────


async def assert_fatal(expected_code, scenario, config=None):
    async with session_vs_raw(config) as (sess, raw):
        await scenario(sess, raw)
        await asyncio.wait_for(sess.wait_closed(), 5)
        assert sess.state is SessionState.CLOSED
        assert sess.close_error is not None
        assert sess.close_error.code == expected_code, sess.close_error


ZERO_MAC = bytes(MAC_LEN)


def _open(sid, kind="k"):
    return make_open_stream(stream_id=sid, kind=kind, payload=b"", token=b"", pop=b"")


def _data(sid, seq, data=b"x", fin=False, mac=ZERO_MAC):
    return make_stream_data(stream_id=sid, seq=seq, data=data, mac=mac, fin=fin)


async def test_fatal_unknown_stream_data():
    async def sc(sess, raw):
        await raw.send(_data(2, 0))

    await assert_fatal("UNKNOWN_STREAM", sc)


async def test_fatal_unknown_stream_window_update():
    async def sc(sess, raw):
        await raw.send(make_window_update(stream_id=2, credits=1))

    await assert_fatal("UNKNOWN_STREAM", sc)


async def test_fatal_open_wrong_parity():
    async def sc(sess, raw):
        await raw.send(_open(1))  # client expects even ids from peer

    await assert_fatal("BAD_STREAM_ID", sc)


async def test_fatal_open_non_increasing():
    async def sc(sess, raw):
        await raw.send(_open(4))
        await raw.send(_open(2))

    await assert_fatal("BAD_STREAM_ID", sc)


async def test_fatal_peer_exceeds_stream_limit():
    async def sc(sess, raw):
        for sid in (2, 4, 6):
            await raw.send(_open(sid))

    await assert_fatal("STREAM_LIMIT", sc, config=cfg(max_streams=2))


async def test_fatal_seq_gap():
    async def sc(sess, raw):
        await raw.send(_open(2))
        await raw.send(_data(2, 1))

    await assert_fatal("SEQ", sc)


async def test_fatal_flow_control_violation():
    async def sc(sess, raw):
        await raw.send(_open(2))
        await raw.send(_data(2, 0, data=bytes(4096)))
        await raw.send(_data(2, 1, data=b"x"))

    await assert_fatal("FLOW_CONTROL", sc, config=cfg(stream_window=MIN_STREAM_WINDOW))


async def test_fatal_data_after_fin():
    async def sc(sess, raw):
        await raw.send(_open(2))
        await raw.send(_data(2, 0, fin=True))
        await raw.send(_data(2, 1))

    await assert_fatal("DATA_AFTER_FIN", sc)


async def test_fatal_credit_overrun():
    async def sc(sess, raw):
        await raw.send(_open(2))
        await raw.send(make_window_update(stream_id=2, credits=1))

    await assert_fatal("CREDIT_OVERRUN", sc)


async def test_fatal_unsolicited_pong():
    async def sc(sess, raw):
        await raw.send(make_pong(nonce=nonce(7)))

    await assert_fatal("UNSOLICITED_PONG", sc)


async def test_fatal_duplicate_hello():
    async def sc(sess, raw):
        await raw.send(make_session_init(hello_body()))

    await assert_fatal("DUPLICATE_HELLO", sc)


async def test_peer_close_is_retryable_and_clean():
    async def sc(sess, raw):
        await raw.send(make_close("bye"))

    await assert_fatal("PEER_CLOSE", sc)


async def test_ping_is_answered_with_matching_pong():
    async with session_vs_raw() as (sess, raw):
        await raw.send(make_ping(nonce=nonce(9)))
        pong = await raw.expect(FrameType.PONG)
        assert pong.body == nonce(9)
        assert sess.state is SessionState.OPEN


async def test_bad_mac_resets_stream_but_session_survives():
    async with session_vs_raw() as (sess, raw):
        await raw.send(_open(2))
        st = await sess.accept(timeout=5)
        await raw.send(_data(2, 0, data=b"forged"))  # wrong MAC
        with pytest.raises(StreamError) as ei:
            await st.recv(timeout=5)
        assert ei.value.code == "VERIFY_FAILED"
        assert st.status is Status.UNAUTHENTICATED
        cancel = await raw.expect(FrameType.CANCEL)  # peer is told
        assert cancel.stream_id == 2
        assert sess.state is SessionState.OPEN


async def test_valid_mac_accepted_from_raw_peer():
    async with session_vs_raw() as (sess, raw):
        await raw.send(_open(2))
        st = await sess.accept(timeout=5)
        mac = _Signer().sign(2, 0, True, b"hello")
        await raw.send(_data(2, 0, data=b"hello", fin=True, mac=mac))
        assert await st.recv(timeout=5) == b"hello"
        assert await st.recv(timeout=5) is None


async def test_stale_frames_tolerated_then_flood_is_fatal():
    async with session_vs_raw() as (sess, raw):
        st = await sess.open_stream("k", b"", timeout=5)
        await raw.expect(FrameType.OPEN_STREAM)
        st.cancel("x")  # sid now retired
        chunk = bytes(32 * 1024)
        seq = 0
        for _ in range(8):  # 256 KiB: tolerated
            await raw.send(_data(st.stream_id, seq, data=chunk))
            seq += 1
        await asyncio.sleep(0.1)
        assert sess.state is SessionState.OPEN
        while sess.state is SessionState.OPEN and seq < 2000:  # > MAX_STALE_BYTES
            if not await raw.send(_data(st.stream_id, seq, data=chunk), strict=False):
                break
            seq += 1
            if seq % 16 == 0:
                await asyncio.sleep(0)
        await asyncio.wait_for(sess.wait_closed(), 5)
        assert sess.close_error.code == "STALE_FLOOD"
        assert sess.close_error.status is Status.RESOURCE_EXHAUSTED


async def test_ping_timeout_when_peer_never_answers():
    async with session_vs_raw(fast_cfg(idle_timeout=10.0, frame_timeout=1.0)) as (sess, raw):
        await asyncio.wait_for(sess.wait_closed(), 5)
        assert sess.close_error.code == "PING_TIMEOUT"
        pings = 0
        with contextlib.suppress(AssertionError):
            while pings < MAX_OUTSTANDING_PINGS:
                await raw.expect(FrameType.PING, timeout=1.0)
                pings += 1
        assert pings == MAX_OUTSTANDING_PINGS


# ════════════════════════════════════════════════════════════════════════════
# 5. Channel over a real Session
# ════════════════════════════════════════════════════════════════════════════


async def channel_over(client, server, mode, *, config=None):
    hello = ChannelHello(mode=mode, method="Test")
    cst = await client.open_stream("test", hello.encode(), timeout=5)
    sst = await server.accept(timeout=5)
    return (await open_channel(cst, hello, config=config), await accept_channel(sst, config=config))


async def test_channel_unary_over_real_session():
    async with session_pair() as (client, server):
        cc, sc = await channel_over(client, server, Mode.UNARY)
        await cc.send(b"req", end=True)
        m = await sc.recv_message(timeout=5)
        assert m is not None and m.data == b"req"
        assert await sc.recv_message(timeout=5) is None  # saw END + FIN
        await sc.send(b"resp", end=True)
        m = await cc.recv_message(timeout=5)
        assert m is not None and m.data == b"resp"
        assert await cc.recv_message(timeout=5) is None
        await cc.aclose()
        await sc.aclose()
        await eventually(lambda: client.active_streams == 0 and server.active_streams == 0)


async def test_channel_bidi_echo_200_messages_over_real_session():
    async with session_pair() as (client, server):
        cc, sc = await channel_over(client, server, Mode.BIDI)
        N = 200

        async def echo():
            async for msg in sc:
                await sc.send(msg)
            await sc.end()

        async def send_all():
            for i in range(N):
                await cc.send(b"m%04d" % i)
            await cc.end()

        et, st = asyncio.create_task(echo()), asyncio.create_task(send_all())
        got = []
        while True:
            m = await cc.recv_message(timeout=10)
            if m is None:
                break
            got.append(m.data)
        await asyncio.gather(et, st)
        assert got == [b"m%04d" % i for i in range(N)]


async def test_channel_chunk_larger_than_stream_window_is_terminal():
    """Pins current behavior: Channel ignores Stream.max_send_chunk. With a
    small L4 window and the default 60 KiB max_chunk_bytes, the first
    oversize envelope kills the channel (CHUNK_EXCEEDS_WINDOW)."""
    small = cfg(stream_window=MIN_STREAM_WINDOW)
    async with session_pair(small, small) as (client, server):
        cc, sc = await channel_over(client, server, Mode.BIDI)
        with pytest.raises(ChannelError):
            await cc.send(b"x" * 5000, timeout=2)
        assert cc.send_closed


async def test_channel_fragments_fit_small_window_when_configured():
    small = cfg(stream_window=MIN_STREAM_WINDOW)
    ccfg = ChannelConfig(max_chunk_bytes=2048)
    async with session_pair(small, small) as (client, server):
        cc, sc = await channel_over(client, server, Mode.BIDI, config=ccfg)
        payload = os.urandom(64 * 1024)
        r = asyncio.create_task(sc.recv_message(timeout=10))
        await cc.send(payload, timeout=10)
        m = await r
        assert m is not None and m.data == payload


async def test_channel_fails_when_session_closes_underneath():
    async with session_pair() as (client, server):
        cc, sc = await channel_over(client, server, Mode.BIDI)
        r = asyncio.create_task(sc.recv_message(timeout=10))
        await asyncio.sleep(0.05)
        await client.close("gone")
        with pytest.raises(ChannelError):
            await asyncio.wait_for(r, 5)
        assert sc.recv_closed


# async def test_close_propagates_and_fails_blocked_operations():
#     async with session_pair() as (client, server):
#         cst, sst = await open_pair(client, server)
#         blocked_recv = asyncio.create_task(sst.recv(timeout=10))
#         blocked_accept = asyncio.create_task(server.accept(timeout=10))
#         await asyncio.sleep(0.05)
#         await client.close("bye")
#         await asyncio.wait_for(server.wait_closed(), 5)
#         assert client.state is SessionState.CLOSED and server.state is SessionState.CLOSED
#         assert server.close_error.code == "PEER_CLOSE" and server.close_error.retryable
#         for t in (blocked_recv, blocked_accept):
#             with pytest.raises(AegisError):
#                 await asyncio.wait_for(t, 3)
#         with pytest.raises(StreamError) as ei:
#             await client.open_stream("k", b"", timeout=1)
#         assert ei.value.code == "CONN_CLOSED"
#         assert client.active_streams == 0


# # ════════════════════════════════════════════════════════════════════════════
# # 6. Known races (xfail, non-strict: they document what reading the code shows)
# # ════════════════════════════════════════════════════════════════════════════

# @pytest.mark.xfail(strict=False, reason=(
#     "Slot accounting race: Stream.cancel() frees the slot locally at once, "
#     "but the CANCEL is queued on the control loop while OPEN_STREAM is "
#     "written inline, so OPEN can overtake CANCEL. At the limit the peer "
#     "raises a *fatal* STREAM_LIMIT for behaviour two compliant peers can "
#     "hit. Fix: make on_open return a Denied (RESOURCE_EXHAUSTED) or allow "
#     "transient overshoot instead of raising."))

# async def test_cancel_then_immediate_open_must_not_kill_peer():
#     c = cfg(max_streams=1)
#     async with session_pair(c, c) as (client, server):
#         a = await client.open_stream("a", b"", timeout=5)
#         await server.accept(timeout=5)
#         a.cancel("done")
#         await client.open_stream("b", b"", timeout=5)
#         await server.accept(timeout=2)
#         assert server.state is SessionState.OPEN


# @pytest.mark.xfail(strict=False, reason=(
#     "Same root cause via FIN: the client considers stream A done once it has "
#     "sent FIN and drained the server's FIN, while the server still holds A "
#     "(its copy of the client's data is unread). Client reopens at "
#     "max_streams=1 -> server fatal STREAM_LIMIT."))
# async def test_slot_reuse_before_peer_drains_must_not_kill_peer():
#     c = cfg(max_streams=1)
#     async with session_pair(c, c) as (client, server):
#         a = await client.open_stream("a", b"", timeout=5)
#         sa = await server.accept(timeout=5)
#         await a.send(b"x", fin=True)
#         await sa.send(b"y", fin=True)               # server never reads the request
#         assert await a.recv(timeout=5) == b"y"
#         assert await a.recv(timeout=5) is None
#         assert client.active_streams == 0
#         await client.open_stream("b", b"", timeout=5)
#         await server.accept(timeout=2)
#         assert server.state is SessionState.OPEN
