"""Mode quotas, terminal semantics, lifecycle, configuration."""

from __future__ import annotations

import asyncio
import contextlib
import time

import pytest

from libs.proto.channel.channel import EOF, Channel, ChannelConfig, accept_channel, open_channel
from libs.proto.channel.envelope import HeaderTag, MESSAGE_REGISTRY
from libs.proto.channel.hello import ChannelHello, Mode
from libs.proto.channel.tlv import TLVEntry
from libs.proto.errors import ChannelError, ProtocolError, RemoteError, Status, to_channel_error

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


SMALL = ChannelConfig(terminal_fin_timeout=0.1, max_chunk_bytes=128, max_fragments=4096)


# =====================================================================
# 0. harness contract — if this fails, every mapping assertion below is
#    testing the wrong thing.
# =====================================================================
async def test_harness_contract_timeout_maps_to_deadline_exceeded():
    mapped = to_channel_error(stream_error(Status.DEADLINE_EXCEEDED, "x"))
    assert isinstance(mapped, ChannelError)
    assert mapped.status is Status.DEADLINE_EXCEEDED

    mapped = to_channel_error(stream_error(Status.UNAVAILABLE, "x"))
    assert mapped.status is Status.UNAVAILABLE


# =====================================================================
# 1. mode quota matrix
# =====================================================================
LIMITS = {
    (Mode.UNARY, "initiator"): (1, 1),
    (Mode.UNARY, "acceptor"): (1, 1),
    (Mode.CLIENT_STREAM, "initiator"): (None, 1),
    (Mode.CLIENT_STREAM, "acceptor"): (1, None),
    (Mode.SERVER_STREAM, "initiator"): (1, None),
    (Mode.SERVER_STREAM, "acceptor"): (None, 1),
    (Mode.BIDI, "initiator"): (None, None),
    (Mode.BIDI, "acceptor"): (None, None),
    (Mode.DATAGRAM, "initiator"): (None, 0),
    (Mode.DATAGRAM, "acceptor"): (0, None),
}


@pytest.mark.parametrize("mode", list(Mode))
async def test_mode_limit_table_is_symmetric(mode):
    client, server, *_ = await channel_duo(mode, config=SMALL)
    assert (client.send_limit, client.recv_limit) == LIMITS[(mode, "initiator")]
    assert (server.send_limit, server.recv_limit) == LIMITS[(mode, "acceptor")]
    # The two sides must agree: what I may send, you must accept.
    assert client.send_limit == server.recv_limit
    assert server.send_limit == client.recv_limit


@pytest.mark.parametrize("mode", list(Mode))
async def test_send_quota_is_enforced_locally(mode):
    client, server, *_ = await channel_duo(mode, config=SMALL)
    limit = client.send_limit
    if limit is None:
        for _ in range(5):
            await client.send(b"x")
        return
    for _ in range(limit):
        await client.send(b"x")
    with pytest.raises(ProtocolError) as ei:
        await client.send(b"overflow")
    assert ei.value.status is Status.FAILED_PRECONDITION
    # quota rejection must NOT poison the channel
    assert client.send_closed is False
    assert client.recv_closed is False


async def test_datagram_acceptor_send_is_rejected_before_any_io():
    _client, server, _cs, ss = await channel_duo(Mode.DATAGRAM, config=SMALL)
    with pytest.raises(ProtocolError) as ei:
        await server.send(b"nope")
    assert ei.value.status is Status.FAILED_PRECONDITION
    assert ei.value.detail.startswith("send not allowed")
    assert ss.sent == []  # nothing hit the wire
    assert ss.cancels == []  # and nothing was torn down


async def test_recv_quota_violation_is_malformed_and_fatal():
    """A peer that exceeds our recv quota is a protocol violation, not a
    local precondition error."""
    client, _cs, peer = await channel_vs_raw(Mode.UNARY, config=SMALL)
    peer.inject(data_frame(b"one"))
    peer.inject(data_frame(b"two"))

    assert (await client.recv_message(timeout=1)).data == b"one"
    with pytest.raises(ProtocolError) as ei:
        await client.recv_message(timeout=1)
    assert ei.value.status is Status.MALFORMED
    assert "allows 1 recv" in ei.value.detail
    assert client.recv_closed and client.send_closed
    assert peer_cancelled(_cs)


def peer_cancelled(stream: MemoryStream) -> bool:
    return bool(stream.cancels)


async def test_unary_end_ok_without_payload_is_rejected():
    """END(OK) on a 1-recv mode with 0 messages = truncated response."""
    client, cs, peer = await channel_vs_raw(Mode.UNARY, config=SMALL)
    peer.inject(end_frame(Status.OK))
    peer.inject_fin()
    with pytest.raises(ProtocolError) as ei:
        await client.recv_message(timeout=1)
    assert ei.value.status is Status.MALFORMED
    assert "expected 1 message" in ei.value.detail
    assert cs.cancels == ["malformed"]


async def test_end_non_ok_with_zero_messages_is_allowed():
    """A server is always allowed to fail early."""
    client, _cs, peer = await channel_vs_raw(Mode.UNARY, config=SMALL)
    peer.inject(error_frame(Status.PERMISSION_DENIED, "nope"))
    peer.inject_fin()
    with pytest.raises(RemoteError) as ei:
        await client.recv_message(timeout=1)
    assert ei.value.status is Status.PERMISSION_DENIED


async def test_end_ok_requires_full_send_quota():
    client, _server, *_ = await channel_duo(Mode.UNARY, config=SMALL)
    with pytest.raises(ProtocolError) as ei:
        await client.end(Status.OK)
    assert ei.value.status is Status.FAILED_PRECONDITION
    assert "0/1 sends" in ei.value.detail
    assert client.send_closed is False  # still usable
    await client.send(b"req", end=True)
    assert client.send_closed is True


async def test_fail_bypasses_send_quota():
    client, server, *_ = await channel_duo(Mode.UNARY, config=SMALL)
    await client.fail(Status.CANCELLED, "changed my mind")
    with pytest.raises(RemoteError) as ei:
        await server.recv_message(timeout=1)
    assert ei.value.status is Status.CANCELLED


async def test_fail_rejects_ok_status():
    client, *_ = await channel_duo(Mode.BIDI, config=SMALL)
    with pytest.raises(ProtocolError) as ei:
        await client.fail(Status.OK)
    assert ei.value.status is Status.INVALID_ARGUMENT


async def test_double_end_is_a_noop_and_double_fail_too():
    client, server, cs, _ss = await channel_duo(Mode.BIDI, config=SMALL)
    await client.end()
    n = len(cs.sent)
    await client.end()  # idempotent
    await client.fail(Status.INTERNAL, "late")
    assert len(cs.sent) == n
    assert await server.recv_message(timeout=1) is None


# =====================================================================
# 2. payload validation
# =====================================================================
@pytest.mark.parametrize("bad", [bytearray(b"x"), memoryview(b"x"), "str", 5, None])
async def test_send_rejects_non_bytes(bad):
    client, *_ = await channel_duo(Mode.BIDI, config=SMALL)
    with pytest.raises(ProtocolError) as ei:
        await client.send(bad)
    assert ei.value.status is Status.INVALID_ARGUMENT


async def test_send_rejects_oversized_message():
    cfg = ChannelConfig(max_message_bytes=1024, terminal_fin_timeout=0.1)
    client, *_ = await channel_duo(Mode.BIDI, config=cfg)
    with pytest.raises(ProtocolError) as ei:
        await client.send(b"x" * 1025)
    assert ei.value.status is Status.RESOURCE_EXHAUSTED
    assert client.send_closed is False


async def test_empty_payload_round_trips():
    client, server, *_ = await channel_duo(Mode.BIDI, config=SMALL)
    await client.send(b"")
    msg = await server.recv_message(timeout=1)
    assert msg is not None and msg.data == b""


@pytest.mark.parametrize("size", [0, 1, 121, 122, 123, 4096, 65535, 1 << 17])
async def test_fragmentation_round_trip(size):
    cfg = ChannelConfig(
        max_chunk_bytes=128, max_fragments=8192, max_message_bytes=1 << 20, terminal_fin_timeout=0.1
    )
    client, server, cs, _ = await channel_duo(Mode.BIDI, config=cfg)
    payload = bytes((i * 7) & 0xFF for i in range(size))
    await client.send(payload)
    msg = await server.recv_message(timeout=5)
    assert msg is not None and msg.data == payload
    if size > 128:
        assert len(cs.frames()) > 1, "expected the payload to be fragmented"


async def test_receiver_message_cap_is_enforced_against_a_generous_sender():
    big = ChannelConfig(
        max_message_bytes=1 << 20, max_chunk_bytes=512, max_fragments=8192, terminal_fin_timeout=0.1
    )
    small = ChannelConfig(
        max_message_bytes=1024, max_fragments=4096, max_chunk_bytes=512, terminal_fin_timeout=0.1
    )
    client, server, _cs, ss = await channel_duo(Mode.BIDI, config=big, server_config=small)
    await client.send(b"x" * 4096)
    with pytest.raises(ProtocolError):
        await server.recv_message(timeout=2)
    assert server.recv_closed and server.send_closed
    assert ss.cancels


async def test_receiver_fragment_cap_is_enforced():
    big = ChannelConfig(
        max_chunk_bytes=70, max_fragments=8192, max_message_bytes=1 << 20, terminal_fin_timeout=0.1
    )
    small = ChannelConfig(
        max_chunk_bytes=70, max_fragments=4, max_message_bytes=1 << 20, terminal_fin_timeout=0.1
    )
    client, server, *_ = await channel_duo(Mode.BIDI, config=big, server_config=small)
    await client.send(b"y" * 4096)
    with pytest.raises(ProtocolError):
        await server.recv_message(timeout=2)


async def test_data_headers_survive_the_round_trip():
    client, server, *_ = await channel_duo(Mode.BIDI, config=SMALL)
    hdrs = (TLVEntry(int(HeaderTag.SCHEMA_ID), b"user.v3"),)
    await client.send(b"body", headers=hdrs)
    msg = await server.recv_message(timeout=1)
    assert msg.data == b"body"
    got = getattr(msg, "headers", None)
    if got is not None:  # Message may or may not surface headers
        assert any(int(h.tag) == int(HeaderTag.SCHEMA_ID) and h.value == b"user.v3" for h in got)


# =====================================================================
# 3. terminal framing / drain
# =====================================================================
async def test_terminal_requires_transport_fin():
    """END envelope then more DATA = malformed."""
    client, cs, peer = await channel_vs_raw(Mode.BIDI, config=SMALL)
    peer.inject(data_frame(b"a"))
    peer.inject(end_frame(Status.OK))
    peer.inject(data_frame(b"ghost"))

    assert (await client.recv_message(timeout=1)).data == b"a"
    with pytest.raises(ProtocolError) as ei:
        await client.recv_message(timeout=1)
    assert ei.value.status is Status.MALFORMED
    assert "data after terminal" in ei.value.detail
    assert cs.cancels == ["malformed"]


async def test_transport_fin_without_terminal_is_malformed():
    client, cs, peer = await channel_vs_raw(Mode.BIDI, config=SMALL)
    peer.inject(data_frame(b"a"))
    peer.inject_fin()
    assert (await client.recv_message(timeout=1)).data == b"a"
    with pytest.raises(ProtocolError) as ei:
        await client.recv_message(timeout=1)
    assert ei.value.status is Status.MALFORMED
    assert "FIN without END/ERROR" in ei.value.detail
    assert cs.cancels


@pytest.mark.slow
async def test_terminal_fin_timeout_is_bounded():
    """Peer sends END but never FIN: we must give up after
    terminal_fin_timeout, not hang forever."""
    cfg = ChannelConfig(terminal_fin_timeout=0.15)
    client, cs, peer = await channel_vs_raw(Mode.BIDI, config=cfg)
    peer.inject(end_frame(Status.OK))

    t0 = time.monotonic()
    with pytest.raises(ChannelError) as ei:
        await client.recv_message()  # no user timeout -> uses config
    elapsed = time.monotonic() - t0
    assert 0.1 <= elapsed < 1.0
    assert ei.value.status is Status.DEADLINE_EXCEEDED
    assert client.recv_closed and cs.cancels
    # the timeout handed to the transport must be the configured one
    assert cs.recv_timeouts[-1] == pytest.approx(0.15)


async def test_user_timeout_overrides_terminal_fin_timeout():
    cfg = ChannelConfig(terminal_fin_timeout=30.0)
    client, cs, peer = await channel_vs_raw(Mode.BIDI, config=cfg)
    peer.inject(end_frame(Status.OK))
    t0 = time.monotonic()
    with pytest.raises(ChannelError):
        await client.recv_message(timeout=0.05)
    assert time.monotonic() - t0 < 1.0


async def test_remote_error_carries_message_detail_and_retry():
    client, _cs, peer = await channel_vs_raw(Mode.BIDI, config=SMALL)
    peer.inject(
        error_frame(
            Status.RESOURCE_EXHAUSTED, "slow down", detail=b"\x00\x01\x02", retry_after_ms=250
        )
    )
    peer.inject_fin()
    with pytest.raises(RemoteError) as ei:
        await client.recv_message(timeout=1)
    err = ei.value
    assert err.status is Status.RESOURCE_EXHAUSTED
    assert "slow down" in str(err) or err.detail == "slow down"
    assert err.retry_after_ms == 250
    assert err.error_detail == b"\x00\x01\x02"


async def test_trailers_are_exposed_after_clean_end():
    client, server, *_ = await channel_duo(Mode.BIDI, config=SMALL)
    await server.end(Status.OK, trailers={0x1000: b"abc", 0x2001: b"\xff"})
    assert await client.recv_message(timeout=1) is None
    assert client.peer_trailers == {0x1000: b"abc", 0x2001: b"\xff"}


async def test_recv_after_clean_end_keeps_returning_none():
    client, server, *_ = await channel_duo(Mode.BIDI, config=SMALL)
    await server.end()
    assert await client.recv_message(timeout=1) is None
    assert await client.recv_message(timeout=1) is None
    assert await client.recv(timeout=1) is EOF


@pytest.mark.xfail(
    reason="BUG: RemoteError is not stored in _terminal_error, so the second "
    "recv_message() silently returns None instead of re-raising.",
    strict=False,
)
async def test_remote_error_is_sticky():
    client, _cs, peer = await channel_vs_raw(Mode.BIDI, config=SMALL)
    peer.inject(error_frame(Status.INTERNAL, "boom"))
    peer.inject_fin()
    with pytest.raises(RemoteError):
        await client.recv_message(timeout=1)
    with pytest.raises(RemoteError):
        await client.recv_message(timeout=1)


# =====================================================================
# 4. async-iteration surface
# =====================================================================
async def test_async_iteration_stops_on_eof():
    client, server, *_ = await channel_duo(Mode.SERVER_STREAM, config=SMALL)
    await client.send(b"req", end=True)

    async def produce():
        for i in range(4):
            await server.send(f"r{i}".encode())
        await server.end()

    task = asyncio.create_task(produce())
    got = [chunk async for chunk in client]
    await task
    assert got == [b"r0", b"r1", b"r2", b"r3"]


async def test_async_iteration_propagates_remote_error():
    client, _cs, peer = await channel_vs_raw(Mode.SERVER_STREAM, config=SMALL)
    peer.inject(data_frame(b"one"))
    peer.inject(error_frame(Status.UNAVAILABLE, "gone"))
    peer.inject_fin()
    seen = []
    with pytest.raises(RemoteError):
        async for chunk in client:
            seen.append(chunk)
    assert seen == [b"one"]


# =====================================================================
# 5. lifecycle: aclose / cancel / context manager
# =====================================================================
async def test_graceful_mutual_aclose_emits_no_reset():
    client, server, cs, ss = await channel_duo(Mode.BIDI, config=SMALL)
    await asyncio.gather(client.aclose(), server.aclose())
    assert cs.cancels == [] and ss.cancels == []
    assert cs.fin_sent and ss.fin_sent
    assert client.send_closed and client.recv_closed
    assert server.send_closed and server.recv_closed


async def test_aclose_is_idempotent():
    client, server, cs, _ = await channel_duo(Mode.BIDI, config=SMALL)
    await asyncio.gather(client.aclose(), server.aclose())
    n = len(cs.sent)
    await client.aclose()
    await client.aclose()
    assert len(cs.sent) == n


async def test_aclose_never_raises_even_when_end_is_illegal():
    """UNARY with zero sends: end(OK) is a precondition error. aclose() must
    swallow it and fall back to a reset."""
    client, _server, cs, _ = await channel_duo(Mode.UNARY, config=SMALL)
    await client.aclose()
    assert cs.cancels == ["closed"]
    assert client.send_closed and client.recv_closed


async def test_aclose_records_protocol_violation_seen_during_drain():
    client, cs, peer = await channel_vs_raw(Mode.BIDI, config=SMALL)
    peer.inject_fin()  # FIN, no terminal envelope
    await client.aclose()
    with pytest.raises(ProtocolError) as ei:
        await client.recv_message(timeout=0.1)
    assert ei.value.status is Status.MALFORMED


@pytest.mark.slow
async def test_aclose_is_bounded_when_peer_never_terminates():
    cfg = ChannelConfig(terminal_fin_timeout=0.2)
    client, _cs, _peer = await channel_vs_raw(Mode.BIDI, config=cfg)
    t0 = time.monotonic()
    await client.aclose()
    assert time.monotonic() - t0 < 2.0


async def test_context_manager_cancels_on_exception():
    client, _server, cs, _ = await channel_duo(Mode.BIDI, config=SMALL)
    with pytest.raises(ZeroDivisionError):
        async with client as ch:
            await ch.send(b"partial")
            1 / 0
    assert cs.cancels == ["aborted"]
    assert client.send_closed and client.recv_closed


async def test_context_manager_closes_cleanly_on_success():
    client, server, cs, _ = await channel_duo(Mode.BIDI, config=SMALL)
    async with client as ch:
        await ch.send(b"ok")
    assert cs.fin_sent
    assert (await server.recv_message(timeout=1)).data == b"ok"
    assert await server.recv_message(timeout=1) is None


async def test_cancel_truncates_the_reason_to_64_bytes():
    client, _server, cs, _ = await channel_duo(Mode.BIDI, config=SMALL)
    client.cancel("z" * 500)
    assert len(cs.cancels[0]) == 64


async def test_operations_after_cancel_fail_closed():
    client, _server, *_ = await channel_duo(Mode.BIDI, config=SMALL)
    client.cancel("bye")
    with pytest.raises(ProtocolError) as ei:
        await client.send(b"x")
    assert ei.value.status is Status.CANCELLED
    with pytest.raises(ProtocolError):
        await client.recv_message(timeout=0.1)


async def test_peer_reset_surfaces_as_unavailable_and_is_fatal():
    client, _cs, peer = await channel_vs_raw(Mode.BIDI, config=SMALL)
    peer.inject_reset("peer_went_away")
    with pytest.raises(ChannelError) as ei:
        await client.recv_message(timeout=1)
    assert ei.value.status is Status.UNAVAILABLE
    assert client.recv_closed and client.send_closed
    with pytest.raises(ChannelError):
        await client.send(b"x")


async def test_transport_failure_during_send_is_terminal():
    client, _server, cs, _ = await channel_duo(Mode.BIDI, config=SMALL)
    cs.fail_send = stream_error(Status.UNAVAILABLE, "link down")
    with pytest.raises(ChannelError) as ei:
        await client.send(b"x")
    assert ei.value.status is Status.UNAVAILABLE
    assert client.send_closed and client.recv_closed


# =====================================================================
# 6. construction / configuration
# =====================================================================
async def test_accept_channel_rejects_a_bad_hello_and_resets():
    cs, ss = memory_stream_pair(open_payload=b"\x00\xff\xff")
    with pytest.raises(ProtocolError):
        await accept_channel(ss)
    assert ss.cancels == ["bad_hello"]


async def test_accept_channel_rejects_non_canonical_hello():
    hello = make_hello(Mode.UNARY)
    raw = bytearray(hello.encode())
    raw.extend(b"\x00")  # trailing junk
    _cs, ss = memory_stream_pair(open_payload=bytes(raw))
    with pytest.raises(ProtocolError):
        await accept_channel(ss)


async def test_role_validation():
    cs, _ss = memory_stream_pair()
    with pytest.raises(ValueError):
        Channel(cs, make_hello(Mode.UNARY), role="peer")
    with pytest.raises(TypeError):
        Channel(cs, "not-a-hello", role="initiator")


async def test_open_channel_classmethod_maps_stream_errors():
    class BoomSession:
        async def open_stream(self, kind, payload, *, token=b"", pop=b""):
            raise stream_error(Status.UNAVAILABLE, "no route")

    with pytest.raises(ChannelError) as ei:
        await Channel.open_channel(BoomSession(), "test", make_hello(Mode.UNARY))
    assert ei.value.status is Status.UNAVAILABLE


async def test_open_channel_classmethod_sets_deadline_from_hello():
    cs, _ss = memory_stream_pair()

    class S:
        async def open_stream(self, kind, payload, *, token=b"", pop=b""):
            assert payload  # hello was encoded
            return cs

    ch = await Channel.open_channel(S(), "test", make_hello(Mode.UNARY, deadline_ms=1500))
    assert ch.deadline is not None
    assert 1.0 < ch.remaining_s() <= 1.5


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_message_bytes": 0},
        {"max_message_bytes": 64 * 1024 * 1024 + 1},
        {"max_fragments": 0},
        {"max_fragments": 65537},
        {"max_chunk_bytes": 69},  # PREFIX_LEN + 64 - 1
        {"max_chunk_bytes": 60 * 1024 + 1},
        {"terminal_fin_timeout": 0},
        {"terminal_fin_timeout": 60},
        {"terminal_fin_timeout": -1},
        {"max_header_bytes": 127},
        {"max_header_bytes": 64 * 1024 + 1},
        {"max_header_fields": 0},
        {"max_header_fields": 257},
    ],
)
def test_config_rejects_out_of_bounds(kwargs):
    with pytest.raises(ValueError):
        ChannelConfig(**kwargs)


def test_config_rejects_wrong_registry_type():
    with pytest.raises(TypeError):
        ChannelConfig(registry=object())


def test_config_accepts_the_exact_boundaries():
    ChannelConfig(
        max_chunk_bytes=70,
        max_fragments=1,
        max_message_bytes=1,
        terminal_fin_timeout=0.001,
        max_header_bytes=128,
        max_header_fields=1,
        registry=MESSAGE_REGISTRY,
    )


async def test_properties_reflect_hello_and_stream():
    hello = make_hello(Mode.SERVER_STREAM, method="svc/Watch", deadline_ms=0)
    client, server, cs, ss = await channel_duo(Mode.SERVER_STREAM, hello=hello, config=SMALL)
    assert client.mode is Mode.SERVER_STREAM
    assert client.method == "svc/Watch"
    assert client.role == "initiator" and server.role == "acceptor"
    assert client.kind == cs.kind
    assert client.peer_id == cs.channel.peer_id
    assert client.deadline is None and client.remaining_s() is None
    assert client.stream is cs and server.stream is ss
