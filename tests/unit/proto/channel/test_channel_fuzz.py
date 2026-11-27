"""Adversarial wire input: the Channel must always fail as a ChannelError,
never with AttributeError/IndexError/struct.error, and must always tear the
stream down afterwards."""

from __future__ import annotations

import asyncio
import os
import random
import struct

import pytest

from libs.proto.channel.channel import ChannelConfig
from libs.proto.channel.envelope import (
    MAX_ENVELOPE_BYTES,
    MsgType,
    PREFIX_LEN,
)
from libs.proto.channel.hello import ChannelHello, Mode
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


CFG = ChannelConfig(terminal_fin_timeout=0.1, max_chunk_bytes=256, max_fragments=4096)


@pytest.mark.parametrize(
    "raw,why",
    [
        (b"", "empty frame"),
        (b"\x01", "1 byte"),
        (b"\x01\x01\x00\x00\x00", "prefix-1"),
        (hand_rolled(MsgType.DATA, version=2), "bad version"),
        (hand_rolled(MsgType.DATA, version=0), "version 0"),
        (hand_rolled(99), "unknown MsgType"),
        (hand_rolled(0), "MsgType 0"),
        (hand_rolled(MsgType.DATA, hlen=4096), "hlen past end"),
        (hand_rolled(MsgType.DATA, hlen=0xFFFF), "hlen u16 max"),
        (hand_rolled(MsgType.DATA, flags=0x0002), "COMPRESSED"),
        (hand_rolled(MsgType.DATA, flags=0x8000), "unknown flag"),
        (hand_rolled(MsgType.CONTROL), "CONTROL reserved in v1"),
        (hand_rolled(MsgType.CREDIT), "CREDIT reserved in v1"),
        (hand_rolled(MsgType.END), "END without STATUS"),
        (hand_rolled(MsgType.ERROR), "ERROR without STATUS"),
        (b"\x00" * (MAX_ENVELOPE_BYTES + 1), "oversized"),
    ],
)
async def test_malformed_frame_is_a_clean_channel_error(raw, why):
    client, cs, peer = await channel_vs_raw(Mode.BIDI, config=CFG)
    peer.inject(raw)
    with pytest.raises(ChannelError) as ei:
        await client.recv_message(timeout=1)
    assert ei.value.status in (
        Status.MALFORMED,
        Status.OUT_OF_RANGE,
        Status.UNIMPLEMENTED,
    ), why
    assert client.recv_closed and client.send_closed
    assert cs.cancels, f"stream not reset after {why}"


async def test_random_garbage_never_escapes_as_a_non_channel_error():
    rng = random.Random(0xC0FFEE)
    for i in range(300):
        client, cs, peer = await channel_vs_raw(Mode.BIDI, config=CFG)
        n = rng.randrange(0, 64)
        peer.inject(bytes(rng.randrange(256) for _ in range(n)))
        try:
            await client.recv_message(timeout=1)
        except ChannelError:
            pass
        except asyncio.CancelledError:  # pragma: no cover
            raise
        except Exception as exc:  # noqa: BLE001
            pytest.fail(f"iteration {i}: leaked {type(exc).__name__}: {exc}")


async def test_bit_flips_in_a_valid_frame_are_rejected_or_accepted_safely():
    rng = random.Random(7)
    base = data_frame(b"payload-under-test")
    for _ in range(200):
        client, _cs, peer = await channel_vs_raw(Mode.BIDI, config=CFG)
        buf = bytearray(base)
        buf[rng.randrange(len(buf))] ^= 1 << rng.randrange(8)
        peer.inject(bytes(buf))
        try:
            msg = await client.recv_message(timeout=1)
            if msg is not None:
                assert isinstance(msg.data, bytes)
        except ChannelError:
            pass


async def test_truncated_valid_frame_at_every_offset():
    base = data_frame(b"x" * 64)
    for cut in range(len(base)):
        client, _cs, peer = await channel_vs_raw(Mode.BIDI, config=CFG)
        peer.inject(base[:cut])
        try:
            await client.recv_message(timeout=1)
        except ChannelError:
            pass


async def test_header_bomb_is_rejected():
    """hlen claims the whole frame is headers but the TLVs are junk."""
    junk = os.urandom(2048)
    raw = struct.pack(">BBHH", 1, int(MsgType.DATA), 0, len(junk)) + junk
    client, cs, peer = await channel_vs_raw(Mode.BIDI, config=CFG)
    peer.inject(raw)
    with pytest.raises(ChannelError):
        await client.recv_message(timeout=1)
    assert cs.cancels


async def test_header_limits_are_configurable_and_enforced():
    tight = ChannelConfig(max_header_bytes=128, max_header_fields=2, terminal_fin_timeout=0.1)
    loose = ChannelConfig(max_header_bytes=4096, max_header_fields=32, terminal_fin_timeout=0.1)
    client, server, *_ = await channel_duo(Mode.BIDI, config=loose, server_config=tight)
    from libs.proto.channel.envelope import HeaderTag
    from libs.proto.channel.tlv import TLVEntry

    # await client.send(b"body", headers=(TLVEntry(int(HeaderTag.SCHEMA_ID), b"s" * 200),))

    # with pytest.raises(ChannelError):
    #     await server.recv_message(timeout=1)
    await client.send(b"body", headers=(TLVEntry(0x7FFF, b"s" * 200),))
    with pytest.raises(ChannelError):
        await server.recv_message(timeout=1)


@pytest.mark.parametrize("size", [0, 1, 255, 256, 1023, 1024, 4097, 65536])
async def test_payload_round_trip_property(size):
    cfg = ChannelConfig(
        max_chunk_bytes=512, max_fragments=8192, max_message_bytes=1 << 20, terminal_fin_timeout=0.2
    )
    client, server, *_ = await channel_duo(Mode.BIDI, config=cfg)
    payload = os.urandom(size)
    await client.send(payload)
    assert (await server.recv_message(timeout=5)).data == payload


async def test_hello_round_trip_is_canonical():
    hello = ChannelHello(
        mode=Mode.BIDI,
        method="svc/Method",
        content_type="application/cbor",
        deadline_ms=1234,
        correlation_id=b"\x01" * 16,
        traceparent="00-aaaa-bbbb-01",
        idempotency_key=b"key",
        accept_types=("application/cbor", "application/json"),
        schema_id="sch.v1",
        priority=3,
        initial_credit=64,
    )
    assert ChannelHello.decode(hello.encode()) == hello


@pytest.mark.parametrize(
    "kwargs",
    [
        {"mode": Mode.UNARY, "method": ""},  # method required
        {"mode": Mode.UNARY, "method": "has space"},  # non-printable range
        {"mode": Mode.UNARY, "method": "m", "deadline_ms": -1},
        {"mode": Mode.UNARY, "method": "m", "priority": 8},
        {"mode": Mode.UNARY, "method": "m", "correlation_id": b"short"},
        {"mode": Mode.UNARY, "method": "m", "accept_types": ("a,b",)},
        {"mode": Mode.UNARY, "method": "m", "initial_credit": 1},  # BIDI only
    ],
)
def test_hello_validation_rejects(kwargs):
    with pytest.raises(ProtocolError):
        ChannelHello(**kwargs)
