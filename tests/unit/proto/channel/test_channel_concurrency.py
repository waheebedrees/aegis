"""Reentrancy, lock discipline, cancellation translation, deadlines."""

from __future__ import annotations

import asyncio
import time

import pytest

from libs.proto.channel.channel import ChannelConfig
from libs.proto.channel.hello import Mode
from libs.proto.errors import ChannelError, ProtocolError, Status

from tests.unit.proto.channel.harness import (
    MemoryStream,
    channel_duo,
    channel_vs_raw,
    data_frame,
    end_frame,
    error_frame,
    hand_rolled,
    make_hello,
    memory_stream_pair,
    stream_error,
)


FRAG = ChannelConfig(
    max_chunk_bytes=128, max_fragments=8192, max_message_bytes=1 << 20, terminal_fin_timeout=0.2
)


# =====================================================================
# send/recv locking
# =====================================================================
async def test_concurrent_sends_never_interleave_fragments():
    client, server, cs, _ = await channel_duo(Mode.BIDI, config=FRAG)
    a, b = b"a" * 8192, b"b" * 8192

    await asyncio.gather(client.send(a), client.send(b))

    m1 = await server.recv_message(timeout=5)
    m2 = await server.recv_message(timeout=5)
    bodies = {m1.data, m2.data}
    assert bodies == {a, b}, "fragments from two senders were interleaved"
    assert len(cs.frames()) > 100


async def test_many_concurrent_senders_all_arrive_intact():
    client, server, *_ = await channel_duo(Mode.BIDI, config=FRAG)
    payloads = [bytes([i]) * (500 + i * 37) for i in range(16)]
    await asyncio.gather(*(client.send(p) for p in payloads))
    got = set()
    for _ in payloads:
        got.add((await server.recv_message(timeout=5)).data)
    assert got == set(payloads)


async def test_concurrent_receivers_each_get_a_distinct_message():
    client, server, *_ = await channel_duo(Mode.BIDI, config=FRAG)
    await client.send(b"m1")
    await client.send(b"m2")
    r1, r2 = await asyncio.gather(server.recv_message(timeout=2), server.recv_message(timeout=2))
    assert {r1.data, r2.data} == {b"m1", b"m2"}


async def test_send_and_recv_use_independent_locks():
    """A stalled send must not block the receive path."""
    client, server, cs, _ = await channel_duo(Mode.BIDI, config=FRAG)
    gate = asyncio.Event()
    cs.send_gate = gate

    sender = asyncio.create_task(client.send(b"blocked"))
    await asyncio.sleep(0.05)
    assert not sender.done()

    await server.send(b"inbound")
    msg = await asyncio.wait_for(client.recv_message(timeout=1), 1.0)
    assert msg.data == b"inbound"

    gate.set()
    await asyncio.wait_for(sender, 2.0)


async def test_send_quota_is_atomic_under_concurrency():
    """UNARY: exactly one of N racing sends may win."""
    client, _server, cs, _ = await channel_duo(Mode.UNARY, config=FRAG)
    gate = asyncio.Event()
    cs.send_gate = gate
    results = (
        await asyncio.gather(
            *(_try(client.send(b"x")) for _ in range(8)),
        )
        if False
        else None
    )  # see below

    # gate first so all tasks pile up on the lock, then release
    tasks = [asyncio.create_task(client.send(b"x")) for _ in range(8)]
    await asyncio.sleep(0.05)
    gate.set()
    results = await asyncio.gather(*tasks, return_exceptions=True)

    ok = [r for r in results if r is None]
    bad = [r for r in results if isinstance(r, ProtocolError)]
    assert len(ok) == 1, f"quota leaked: {len(ok)} sends accepted"
    assert len(bad) == 7
    assert all(e.status is Status.FAILED_PRECONDITION for e in bad)


async def _try(coro):
    try:
        return await coro
    except Exception as exc:  # pragma: no cover
        return exc


async def test_end_serialises_behind_an_inflight_send():
    client, server, cs, _ = await channel_duo(Mode.BIDI, config=FRAG)
    gate = asyncio.Event()
    cs.send_gate = gate
    sender = asyncio.create_task(client.send(b"z" * 4096))
    await asyncio.sleep(0.05)
    ender = asyncio.create_task(client.end())
    await asyncio.sleep(0.05)
    assert not ender.done(), "end() overtook an in-flight send()"
    gate.set()
    await asyncio.gather(sender, ender)

    msg = await server.recv_message(timeout=5)
    assert msg.data == b"z" * 4096
    assert await server.recv_message(timeout=5) is None  # END came last


# =====================================================================
# cancellation
# =====================================================================
async def test_cancelled_send_reraises_cancellederror_and_kills_channel():
    client, _server, cs, _ = await channel_duo(Mode.BIDI, config=FRAG)
    cs.send_gate = asyncio.Event()  # never set
    task = asyncio.create_task(client.send(b"q" * 4096))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert client.send_closed and client.recv_closed
    assert cs.cancels == ["cancelled"]


async def test_cancelled_recv_reraises_and_leaves_the_lock_free(monkeypatch):
    client, _server, cs, _ss = await channel_duo(Mode.BIDI, config=FRAG)

    entered_recv = asyncio.Event()
    original_recv = cs.recv

    async def observed_recv(*, timeout=None):
        entered_recv.set()
        return await original_recv(timeout=timeout)

    monkeypatch.setattr(cs, "recv", observed_recv)
    task = asyncio.create_task(client.recv_message(timeout=5))

    try:
        # Ensure cancellation happens during stream I/O, not before it starts.
        await asyncio.wait_for(entered_recv.wait(), timeout=2)
        task.cancel()

        with pytest.raises(asyncio.CancelledError):
            await task

        assert not client._recv_lock.locked()
        assert cs.cancels
        assert client.send_closed and client.recv_closed

        with pytest.raises(ProtocolError) as ei:
            await client.recv_message(timeout=1)
        assert ei.value.status is Status.CANCELLED

    finally:
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)

async def test_cancellederror_is_never_converted_to_channelerror():
    client, *_ = await channel_duo(Mode.BIDI, config=FRAG)

    async def body():
        try:
            await client.recv_message(timeout=30)
        except ChannelError:  # must not happen
            pytest.fail("CancelledError was swallowed into a ChannelError")

    task = asyncio.create_task(body())
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


async def test_task_group_style_shutdown_is_clean():
    client, server, cs, _ = await channel_duo(Mode.BIDI, config=FRAG)
    gate = asyncio.Event()
    cs.send_gate = gate  # block inside stream.send

    async def pump():
        while True:
            await client.send(b"tick")
            await asyncio.sleep(0.01)

    t = asyncio.create_task(pump())
    await asyncio.sleep(0.05)
    assert not t.done()  # pump is parked in send

    t.cancel()
    with pytest.raises(asyncio.CancelledError):
        await t
    assert client.send_closed is client.recv_closed is True


# =====================================================================
# deadlines
# =====================================================================
async def test_deadline_is_derived_from_hello():
    hello = make_hello(Mode.BIDI, deadline_ms=2000)
    client, server, *_ = await channel_duo(Mode.BIDI, hello=hello, config=FRAG)
    for ch in (client, server):
        assert ch.deadline is not None
        assert 1.5 < ch.remaining_s() <= 2.0


async def test_no_deadline_means_no_remaining():
    client, *_ = await channel_duo(Mode.BIDI, config=FRAG)
    assert client.deadline is None
    assert client.remaining_s() is None


async def test_effective_timeout_is_the_min_of_user_and_deadline():
    hello = make_hello(Mode.BIDI, deadline_ms=300)
    client, _server, cs, _ = await channel_duo(Mode.BIDI, hello=hello, config=FRAG)
    with pytest.raises(ChannelError):
        await client.recv_message(timeout=60.0)
    used = cs.recv_timeouts[-1]
    assert used is not None and used <= 0.31, f"deadline not clamped: {used}"


async def test_user_timeout_wins_when_shorter_than_deadline():
    hello = make_hello(Mode.BIDI, deadline_ms=30_000)
    client, _server, cs, _ = await channel_duo(Mode.BIDI, hello=hello, config=FRAG)
    with pytest.raises(ChannelError):
        await client.recv_message(timeout=0.05)
    assert cs.recv_timeouts[-1] == pytest.approx(0.05, abs=0.01)


@pytest.mark.slow
async def test_expired_deadline_aborts_send_and_recv():
    hello = make_hello(Mode.BIDI, deadline_ms=60)
    client, _server, cs, _ = await channel_duo(Mode.BIDI, hello=hello, config=FRAG)
    await asyncio.sleep(0.12)

    with pytest.raises(ProtocolError) as ei:
        await client.send(b"too late")
    assert ei.value.status is Status.DEADLINE_EXCEEDED
    await client.wait_closed()

    assert client.send_closed and client.recv_closed
    assert cs.cancels == ["deadline_exceeded"]

    with pytest.raises(ProtocolError) as ei2:
        await client.recv_message(timeout=1)
    assert ei2.value.status is Status.DEADLINE_EXCEEDED



async def test_remaining_s_floors_at_zero():
    hello = make_hello(Mode.BIDI, deadline_ms=30)
    client, *_ = await channel_duo(Mode.BIDI, hello=hello, config=FRAG)
    await asyncio.sleep(0.08)
    assert client.remaining_s() == 0.0


async def test_user_timeout_without_deadline_is_recoverable():
    """A caller-supplied timeout is NOT a channel-level failure."""
    client, server, *_ = await channel_duo(Mode.BIDI, config=FRAG)
    with pytest.raises(ChannelError) as ei:
        await client.recv_message(timeout=0.05)
    assert ei.value.status is Status.DEADLINE_EXCEEDED
    assert client.recv_closed is False
    assert client.send_closed is False

    await server.send(b"late but valid")
    msg = await client.recv_message(timeout=2)
    assert msg.data == b"late but valid"


async def test_partial_message_survives_a_user_timeout():
    """Timing out mid-reassembly must not corrupt the pending message."""
    cfg = ChannelConfig(
        max_chunk_bytes=128, max_fragments=8192, max_message_bytes=1 << 20, terminal_fin_timeout=0.2
    )
    client, cs, peer = await channel_vs_raw(Mode.BIDI, config=cfg)
    peer.inject(data_frame(b"head", more=True))
    with pytest.raises(ChannelError):
        await client.recv_message(timeout=0.05)
    peer.inject(data_frame(b"tail", more=False))
    msg = await client.recv_message(timeout=1)
    assert msg.data == b"headtail"


async def test_terminal_arriving_mid_fragment_is_rejected():
    cfg = ChannelConfig(
        max_chunk_bytes=128, max_fragments=8192, max_message_bytes=1 << 20, terminal_fin_timeout=0.2
    )
    client, cs, peer = await channel_vs_raw(Mode.BIDI, config=cfg)
    peer.inject(data_frame(b"head", more=True))
    peer.inject(end_frame(Status.OK))
    peer.inject_fin()
    with pytest.raises(ProtocolError) as ei:
        await client.recv_message(timeout=1)
    assert ei.value.status is Status.MALFORMED
    assert cs.cancels


@pytest.mark.slow
async def test_sustained_ping_pong_throughput():
    client, server, *_ = await channel_duo(Mode.BIDI, config=FRAG)

    async def echo(n):
        for _ in range(n):
            m = await server.recv_message(timeout=5)
            await server.send(m.data)

    n = 200
    task = asyncio.create_task(echo(n))
    for i in range(n):
        await client.send(f"p{i}".encode())
        m = await client.recv_message(timeout=5)
        assert m.data == f"p{i}".encode()
    await task

async def test_context_manager_reports_crash_correctly():
    import contextlib
    client, server, *_ = await channel_duo(Mode.BIDI, config=FRAG)

    async def server_handler():
        async with server:
            _ = await server.recv_message()
            raise RuntimeError("handler crashed")

    task = asyncio.create_task(server_handler())

    await client.send(b"request")
    with pytest.raises(ChannelError):
        await client.recv_message()

    with contextlib.suppress(Exception):
        await task 
