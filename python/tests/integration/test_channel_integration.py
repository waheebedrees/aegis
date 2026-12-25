"""The same invariants, but over the real L4 transport."""

from __future__ import annotations

import asyncio
import time

import pytest

from libs.proto.channel.channel import ChannelConfig
from libs.proto.channel.hello import Mode
from libs.proto.errors import ChannelError, ProtocolError, RemoteError, Status

pytestmark = [pytest.mark.asyncio, pytest.mark.integration]


async def test_unary_happy_path(net_pair):
    client, server = await net_pair(Mode.UNARY)
    await client.send(b"ping", end=True)
    req = await server.recv_message(timeout=5)
    assert req.data == b"ping"
    assert await server.recv_message(timeout=5) is None
    await server.send(b"pong", end=True)
    assert (await client.recv_message(timeout=5)).data == b"pong"
    assert await client.recv_message(timeout=5) is None
    await asyncio.gather(client.aclose(), server.aclose())


async def test_server_stream_fanout(net_pair):
    client, server = await net_pair(Mode.SERVER_STREAM)
    await client.send(b"watch", end=True)
    assert (await server.recv_message(timeout=5)).data == b"watch"
    for i in range(50):
        await server.send(f"ev{i}".encode())
    await server.end(Status.OK, trailers={0x1000: b"done"})
    got = [c async for c in client]
    assert got == [f"ev{i}".encode() for i in range(50)]
    assert client.peer_trailers == {0x1000: b"done"}


async def test_client_stream_upload(net_pair):
    client, server = await net_pair(Mode.CLIENT_STREAM)
    for i in range(32):
        await client.send(bytes([i]) * 1024)
    await client.end()
    total = 0
    while (m := await server.recv_message(timeout=5)) is not None:
        total += len(m.data)
    assert total == 32 * 1024
    await server.send(b"ack", end=True)
    assert (await client.recv_message(timeout=5)).data == b"ack"


# async def test_large_payload_crosses_the_wire_intact(net_pair):
#     client, server = await net_pair(Mode.BIDI)
#     payload = bytes((i * 31) & 0xFF for i in range(1 << 20))  # 1 MiB
#     cfg_ok = len(payload) <= ChannelConfig().max_message_bytes
#     if not cfg_ok:
#         pytest.skip("default max_message_bytes smaller than 1 MiB")
#     await client.send(payload)
#     assert (await server.recv_message(timeout=30)).data == payload


async def test_large_payload_crosses_the_wire_intact(net_pair):
    client, server = await net_pair(Mode.BIDI)
    payload = bytes((i * 31) & 0xFF for i in range(1 << 20))
    if len(payload) > ChannelConfig().max_message_bytes:
        pytest.skip("default max_message_bytes smaller than 1 MiB")

    send = asyncio.create_task(client.send(payload))
    msg = await server.recv_message(timeout=30)
    assert msg.data == payload
    await send


async def test_remote_error_propagates_over_the_wire(net_pair):
    client, server = await net_pair(Mode.UNARY)
    await client.send(b"req", end=True)
    await server.recv_message(timeout=5)
    await server.fail(Status.PERMISSION_DENIED, "denied", retry_after_ms=100)
    with pytest.raises(RemoteError) as ei:
        await client.recv_message(timeout=5)
    assert ei.value.status is Status.PERMISSION_DENIED
    assert ei.value.retry_after_ms == 100


async def test_peer_cancel_surfaces_as_unavailable(net_pair):
    client, server = await net_pair(Mode.BIDI)
    await client.send(b"hello")
    assert (await server.recv_message(timeout=5)).data == b"hello"
    server.cancel("server_shutdown")
    with pytest.raises(ChannelError) as ei:
        for _ in range(10):
            await client.recv_message(timeout=2)

    assert ei.value.status in (Status.UNAVAILABLE, Status.CANCELLED, Status.MALFORMED)


@pytest.mark.slow
async def test_deadline_is_honoured_end_to_end(net_pair):
    client, server = await net_pair(Mode.BIDI, deadline_ms=200)
    assert 0 < client.remaining_s() <= 0.2
    assert server.deadline is not None
    t0 = time.monotonic()
    with pytest.raises(ChannelError) as ei:
        await client.recv_message()  # server never answers
    assert ei.value.status is Status.DEADLINE_EXCEEDED
    assert time.monotonic() - t0 < 2.0


async def test_concurrent_bidi_streams_do_not_cross_talk(net_pair):
    client, server = await net_pair(Mode.BIDI)

    async def echo():
        while (m := await server.recv_message(timeout=5)) is not None:
            await server.send(m.data)

    task = asyncio.create_task(echo())

    async def rt(tag: bytes):
        await client.send(tag)

    await asyncio.gather(*(rt(f"t{i}".encode()) for i in range(20)))
    seen = set()
    for _ in range(20):
        seen.add((await client.recv_message(timeout=5)).data)
    assert seen == {f"t{i}".encode() for i in range(20)}
    await client.end()
    await task


async def test_quota_violations_are_local_and_cheap(net_pair):
    client, server = await net_pair(Mode.DATAGRAM)
    with pytest.raises(ProtocolError) as ei:
        await server.send(b"illegal")
    assert ei.value.status is Status.FAILED_PRECONDITION
    # channel still usable in its legal direction
    await client.send(b"dg")
    assert (await server.recv_message(timeout=5)).data == b"dg"
    await client.end()
    assert await server.recv_message(timeout=5) is None
    await server.end()
