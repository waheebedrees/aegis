from __future__ import annotations

import asyncio
import contextlib
import time
import pytest
from dataclasses import FrozenInstanceError
from libs.proto.channel.limits import Role, limits_for, Limits
from libs.proto.channel.hello import  Mode

from libs.proto.errors import (
    ProtocolError,
    Status,

)
from libs.proto.channel.envelope import (
    Envelope,
    MsgType,
    MsgFlag,
    decode_envelope,
    encode_envelope,
    Terminal

)

from tests.unit.proto.channel.harness import (
    MemoryStream,
    FRAG,
    channel_duo, memory_stream_pair as _stream_pair,
    make_hello,
)
from libs.proto.channel.channel import Channel, open_channel, accept_channel



def _data(payload: bytes, *, more: bool = False) -> bytes:
    env = (
        Envelope(MsgType.DATA, flags=MsgFlag.FRAG_MORE, payload=payload)
        if more
        else Envelope(MsgType.DATA, payload=payload)
    )
    return encode_envelope(env)

def start_pump(channel) -> asyncio.Task:
    """Background reader that processes inbound frames (CREDIT, CONTROL, END…)
    so a sender blocked on credit can be woken. Caller timeouts are
    recoverable, so the pump retries until cancelled."""
    async def pump():
        while True:
            try:
                msg = await channel.recv_message(timeout=2)
            except ProtocolError as exc:
                if exc.status is not Status.DEADLINE_EXCEEDED:
                    raise          # channel died — surface it
                continue           # recoverable caller timeout
            except TimeoutError:
                continue
            if msg is None:
                return             # recv side ended; nothing more to pump
    return asyncio.create_task(pump())


async def stop_pump(task: asyncio.Task) -> None:
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError, ProtocolError):
        await task



# Pin these to the exact statuses your spec mandates; change here, not in tests.
SEND_QUOTA_EXCEEDED = Status.FAILED_PRECONDITION
RECV_QUOTA_VIOLATION = Status.MALFORMED


class TestLimitsType:
    @pytest.mark.spec("§2.2")
    def test_zero_and_none_are_legal(self):
        Limits(send_limit=0, recv_limit=None)
        Limits(send_limit=None, recv_limit=0)
        Limits(send_limit=7, recv_limit=3)

    @pytest.mark.spec("§2.2")
    @pytest.mark.parametrize("bad", [-1, True, False, 1.0, "3", 2.5])
    @pytest.mark.parametrize("field", ["send_limit", "recv_limit"])
    def test_rejects_bad_values(self, bad, field):
        kw = {"send_limit": None, "recv_limit": None, field: bad}
        with pytest.raises(ValueError):
            Limits(**kw)

    def test_frozen(self):
        lim = Limits(1, 1)
        with pytest.raises(FrozenInstanceError):
            lim.send_limit = 2

    def test_slots(self):
        assert not hasattr(Limits(1, 1), "__dict__")




class TestModeQuotaGolden:
    """Pin every cell. Adding a mode is fine; changing a cell is not."""

    @pytest.mark.spec("§2.2")
    @pytest.mark.parametrize(
        ("mode", "role", "send", "recv"),
        [
            (Mode.UNARY, Role.INITIATOR, 1, 1),
            (Mode.UNARY, Role.ACCEPTOR, 1, 1),
            (Mode.CLIENT_STREAM, Role.INITIATOR, None, 1),
            (Mode.CLIENT_STREAM, Role.ACCEPTOR, 1, None),
            (Mode.SERVER_STREAM, Role.INITIATOR, 1, None),
            (Mode.SERVER_STREAM, Role.ACCEPTOR, None, 1),
            (Mode.BIDI, Role.INITIATOR, None, None),
            (Mode.BIDI, Role.ACCEPTOR, None, None),
            (Mode.DATAGRAM, Role.INITIATOR, None, 0),
            (Mode.DATAGRAM, Role.ACCEPTOR, 0, None),
        ],
    )
    def test_cell(self, mode, role, send, recv):
        lim = limits_for(mode, role)
        assert (lim.send_limit, lim.recv_limit) == (send, recv)

    def test_every_mode_role_combination_is_defined(self):
        # Canary: a new Mode member without a quota row fails here.
        for mode in Mode:
            for role in Role:
                limits_for(mode, role)

    def test_directions_agree(self):
        """One side's send quota must equal the peer's recv quota, per direction."""
        for mode in Mode:
            init = limits_for(mode, Role.INITIATOR)
            acc = limits_for(mode, Role.ACCEPTOR)
            assert init.send_limit == acc.recv_limit, mode
            assert acc.send_limit == init.recv_limit, mode

    async def test_channel_surfaces_role_limits(self):
        c, s, *_ = await channel_duo(Mode.CLIENT_STREAM, config=FRAG)
        assert c.send_limit is None and c.recv_limit == 1
        assert s.send_limit == 1 and s.recv_limit is None






@pytest.mark.spec("§2.2")
async def test_unary_full_exchange_and_clean_close():
    c, s, *_ = await channel_duo(Mode.UNARY, config=FRAG)
    await c.send(b"req", end=True)
    assert c.send_count == 1 and c.send_closed

    req = await s.recv_message(timeout=1)
    assert req is not None and req.data == b"req"
    await s.send(b"resp", end=True)

    resp = await c.recv_message(timeout=1)
    assert resp is not None and resp.data == b"resp"
    assert await c.recv_message(timeout=1) is None
    assert await s.recv_message(timeout=1) is None
    assert c.send_closed and c.recv_closed
    assert s.send_closed and s.recv_closed


@pytest.mark.spec("§2.2")
async def test_unary_second_message_rejected_locally_channel_survives():
    c, s, cs, _ss = await channel_duo(Mode.UNARY, config=FRAG)
    await c.send(b"req")
    frames_before = len(cs.frames())

    with pytest.raises(ProtocolError) as ei:
        await c.send(b"req2")
    assert ei.value.status is SEND_QUOTA_EXCEEDED

    assert c.send_count == 1
    assert not c.send_closed                 # caller error, not terminal
    assert len(cs.frames()) == frames_before  # nothing hit the wire

    msg = await s.recv_message(timeout=1)     # channel still fully usable
    assert msg is not None and msg.data == b"req"


@pytest.mark.spec("§2.2")
async def test_end_after_spending_full_quota_is_legal():
    """END carries no message: it must not consume send quota."""
    c, _s, cs, _ss = await channel_duo(Mode.UNARY, config=FRAG)
    await c.send(b"req")   # quota spent
    await c.end()          # must be allowed
    assert c.send_closed and c.send_count == 1
    assert cs.fin_sent




@pytest.mark.spec("§2.2")
async def test_client_stream_full_exchange():
    c, s, *_ = await channel_duo(Mode.CLIENT_STREAM, config=FRAG)
    for i in range(5):
        await c.send(f"chunk-{i}".encode())
    await c.end()

    for i in range(5):
        m = await s.recv_message(timeout=1)
        assert m is not None and m.data == f"chunk-{i}".encode()
    assert await s.recv_message(timeout=1) is None

    await s.send(b"summary", end=True)
    m = await c.recv_message(timeout=1)
    assert m is not None and m.data == b"summary"
    assert await c.recv_message(timeout=1) is None

    assert (c.send_count, s.recv_count, s.send_count) == (5, 5, 1)


@pytest.mark.spec("§2.2")
async def test_client_stream_acceptor_second_response_rejected():
    c, s, *_ = await channel_duo(Mode.CLIENT_STREAM, config=FRAG)
    await s.send(b"resp-1")
    with pytest.raises(ProtocolError) as ei:
        await s.send(b"resp-2")
    assert ei.value.status is SEND_QUOTA_EXCEEDED
    assert s.send_count == 1

    m = await c.recv_message(timeout=1)
    assert m is not None and m.data == b"resp-1"




@pytest.mark.spec("§2.2")
async def test_server_stream_full_exchange():
    c, s, *_ = await channel_duo(Mode.SERVER_STREAM, config=FRAG)
    await c.send(b"req", end=True)
    for i in range(3):
        await s.send(f"item-{i}".encode())
    await s.end()

    m = await s.recv_message(timeout=1)
    assert m is not None and m.data == b"req"
    assert await s.recv_message(timeout=1) is None

    items = [(await c.recv_message(timeout=1)) for _ in range(3)]
    assert [m.data for m in items if m is not None] == [f"item-{i}".encode() for i in range(3)]
    assert await c.recv_message(timeout=1) is None
    assert (c.send_count, s.send_count) == (1, 3)


@pytest.mark.spec("§2.2")
async def test_server_stream_initiator_second_request_rejected():
    c, s, *_ = await channel_duo(Mode.SERVER_STREAM, config=FRAG)
    await c.send(b"req")
    with pytest.raises(ProtocolError) as ei:
        await c.send(b"req-2")
    assert ei.value.status is SEND_QUOTA_EXCEEDED

    m = await s.recv_message(timeout=1)
    assert m is not None and m.data == b"req"




@pytest.mark.spec("§2.2")
async def test_datagram_one_way_fire_and_forget():
    c, s, *_ = await channel_duo(Mode.DATAGRAM, config=FRAG)
    for i in range(4):
        await c.send(f"dg-{i}".encode())
    got = [(await s.recv_message(timeout=1)) for _ in range(4)]
    assert [m.data for m in got if m is not None] == [f"dg-{i}".encode() for i in range(4)]
    assert s.send_count == 0

    await c.end()
    assert await s.recv_message(timeout=1) is None


@pytest.mark.spec("§2.2")
async def test_datagram_acceptor_cannot_send_data_channel_survives():
    c, s, _cs, ss = await channel_duo(Mode.DATAGRAM, config=FRAG)
    with pytest.raises(ProtocolError) as ei:
        await s.send(b"nope")
    assert ei.value.status is SEND_QUOTA_EXCEEDED
    assert s.send_count == 0
    assert not s.send_closed and ss.cancels == []   # rejected locally, not fatal

    await c.send(b"dg")  # one-way traffic still flows
    m = await s.recv_message(timeout=1)
    assert m is not None and m.data == b"dg"


@pytest.mark.spec("§2.2")
async def test_datagram_acceptor_may_send_terminal_despite_zero_send_quota():
    """
    END carries no message, so a 0-message sender must still be able to end().
    NOTE: if your implementation rejects end() here, resolve the spec answer
    first — this is a design decision, not just a test.
    """
    c, s, _cs, ss = await channel_duo(Mode.DATAGRAM, config=FRAG)
    await s.end()
    assert s.send_closed and s.send_count == 0
    assert ss.fin_sent

    # Initiator has recv_limit=0 but a terminal is not a message:
    assert await c.recv_message(timeout=1) is None
    assert c.recv_closed




@pytest.mark.spec("§2.2")
async def test_bidi_has_no_message_quota():
    c, s, *_ = await channel_duo(Mode.BIDI, config=FRAG)
    for i in range(20):
        await c.send(f"m{i}".encode())
    for i in range(20):
        m = await s.recv_message(timeout=1)
        assert m is not None and m.data == f"m{i}".encode()
    assert (c.send_count, s.recv_count) == (20, 20)




@pytest.mark.spec("§2.2 / §5")
@pytest.mark.parametrize(
    ("mode", "victim_is_initiator", "allowed"),
    [
        (Mode.UNARY, True, 1),
        (Mode.CLIENT_STREAM, True, 1),   # initiator may receive exactly 1 response
        (Mode.SERVER_STREAM, False, 1),  # acceptor may receive exactly 1 request
        (Mode.DATAGRAM, True, 0),        # initiator may never receive data
    ],
    ids=["unary-init", "cstream-init", "sstream-acc", "dgram-init"],
)
async def test_inbound_over_recv_limit_hard_resets(mode, victim_is_initiator, allowed):
    c, s, cs, ss = await channel_duo(mode, config=FRAG)
    victim = c if victim_is_initiator else s
    injector = ss if victim_is_initiator else cs
    victim_stream = cs if victim_is_initiator else ss

    for i in range(allowed):
        injector.inject(_data(f"ok-{i}".encode()))
        m = await victim.recv_message(timeout=1)
        assert m is not None

    injector.inject(_data(b"one-too-many"))
    with pytest.raises(ProtocolError) as ei:
        await victim.recv_message(timeout=1)
    assert ei.value.status is RECV_QUOTA_VIOLATION

    assert victim_stream.cancels, "inbound quota violation must hard-reset"
    # Hostile input: no terminal envelope may be emitted.
    assert all(
        decode_envelope(f).type is not MsgType.ERROR for f in victim_stream.frames()
    )


@pytest.mark.spec("§2.2 / §5")
async def test_inbound_fragmented_over_limit_message_aborts():
    """
    The over-limit message arrives fragmented. The abort may fire on the first
    fragment or at message completion — both are acceptable, but ONE
    recv_message() call must raise (it loops internally over raw frames).
    """
    c, _s, cs, ss = await channel_duo(Mode.UNARY, config=FRAG)

    ss.inject(_data(b"first"))
    m = await c.recv_message(timeout=1)
    assert m is not None and m.data == b"first"

    ss.inject(_data(b"A" * 100, more=True))
    ss.inject(_data(b"B" * 50))
    with pytest.raises(ProtocolError) as ei:
        await c.recv_message(timeout=1)
    assert ei.value.status is RECV_QUOTA_VIOLATION
    assert cs.cancels




@pytest.mark.spec("§2.2")
async def test_fragments_do_not_consume_send_quota():
    c, s, *_ = await channel_duo(Mode.UNARY, config=FRAG)
    payload = b"P" * 300  # 3 fragments at max_chunk_bytes=128
    await c.send(payload)
    assert c.send_count == 1  # one logical message

    with pytest.raises(ProtocolError) as ei:
        await c.send(b"next")
    assert ei.value.status is SEND_QUOTA_EXCEEDED

    m = await s.recv_message(timeout=1)
    assert m is not None and m.data == payload
    assert s.recv_count == 1




@pytest.mark.spec("§2.2")
def test_mode_limits_table():
    assert limits_for(Mode.UNARY, Role.INITIATOR) == Limits(1, 1)
    assert limits_for(Mode.UNARY, Role.ACCEPTOR) == Limits(1, 1)
    assert limits_for(Mode.CLIENT_STREAM, Role.INITIATOR) == Limits(None, 1)
    assert limits_for(Mode.CLIENT_STREAM, Role.ACCEPTOR) == Limits(1, None)
    assert limits_for(Mode.SERVER_STREAM, Role.INITIATOR) == Limits(1, None)
    assert limits_for(Mode.SERVER_STREAM, Role.ACCEPTOR) == Limits(None, 1)
    assert limits_for(Mode.BIDI, Role.INITIATOR) == Limits(None, None)
    assert limits_for(Mode.BIDI, Role.ACCEPTOR) == Limits(None, None)
    assert limits_for(Mode.DATAGRAM, Role.INITIATOR) == Limits(None, 0)
    assert limits_for(Mode.DATAGRAM, Role.ACCEPTOR) == Limits(0, None)


@pytest.mark.spec("§2.2")
def test_limits_invariant_rejects_bad_values():
    with pytest.raises(ValueError):
        Limits(send_limit=-1, recv_limit=None)
    with pytest.raises(ValueError):
        Limits(send_limit=None, recv_limit=-1)
    with pytest.raises(ValueError):
        Limits(send_limit=True, recv_limit=None)   # bool is not a valid int here
    with pytest.raises(ValueError):
        Limits(send_limit=None, recv_limit=True)
    # Valid edge cases
    assert Limits(send_limit=0, recv_limit=0)
    assert Limits(send_limit=None, recv_limit=None)
    assert Limits(send_limit=0, recv_limit=None)



@pytest.mark.spec("§2.2")
async def test_unary_full_cycle():
    """Classic request → response, both sides hit their limit of 1."""
    c, s, *_ = await channel_duo(Mode.UNARY, config=FRAG)

    assert c.send_limit == 1
    assert c.recv_limit == 1
    assert s.send_limit == 1
    assert s.recv_limit == 1

    await c.send(b"request")
    assert c.send_count == 1

    req = await s.recv_message(timeout=2)
    assert req is not None and req.data == b"request"
    assert s.recv_count == 1

    await s.send(b"response")
    assert s.send_count == 1

    resp = await c.recv_message(timeout=2)
    assert resp is not None and resp.data == b"response"
    assert c.recv_count == 1


@pytest.mark.spec("§2.2")
async def test_unary_second_send_rejected():
    """Initiator may send exactly 1 message; a second is a protocol violation."""
    c, s, *_ = await channel_duo(Mode.UNARY, config=FRAG)

    await c.send(b"first")
    assert c.send_count == 1

    with pytest.raises(ProtocolError) as ei:
        await c.send(b"second")
    assert ei.value.status in (Status.FAILED_PRECONDITION, Status.RESOURCE_EXHAUSTED)


@pytest.mark.spec("§2.2")
async def test_unary_second_server_send_rejected():
    """Acceptor may send exactly 1 reply; a second is a protocol violation."""
    c, s, *_ = await channel_duo(Mode.UNARY, config=FRAG)

    await c.send(b"req")
    await s.recv_message(timeout=2)

    await s.send(b"reply-1")
    await c.recv_message(timeout=2)

    with pytest.raises(ProtocolError) as ei:
        await s.send(b"reply-2")
    assert ei.value.status in (Status.FAILED_PRECONDITION, Status.RESOURCE_EXHAUSTED)


@pytest.mark.spec("§2.2")
async def test_unary_end_after_single_send():
    """end() is still legal after hitting the send limit (it's not a send)."""
    c, s, *_ = await channel_duo(Mode.UNARY, config=FRAG)

    await c.send(b"req")
    await c.end()
    assert c.send_closed

    req = await s.recv_message(timeout=2)
    assert req is not None and req.data == b"req"
    assert await s.recv_message(timeout=2) is None


# ════════════════════════════════════════════════════════════════════════════
# CLIENT_STREAM: initiator sends ∞, receives 1; acceptor sends 1, receives ∞
# ═══════════════════════════════════════════════════════════════════════════

@pytest.mark.spec("§2.2")
async def test_client_stream_multiple_sends_single_reply():
    c, s, *_ = await channel_duo(Mode.CLIENT_STREAM, config=FRAG)

    assert c.send_limit is None
    assert c.recv_limit == 1
    assert s.send_limit == 1
    assert s.recv_limit is None

    # Client streams 5 messages
    for i in range(5):
        await c.send(bytes([i]) * 32)
    assert c.send_count == 5

    # Server reads all 5
    for i in range(5):
        msg = await s.recv_message(timeout=2)
        assert msg is not None
    assert s.recv_count == 5

    # Server sends exactly 1 aggregate reply
    await s.send(b"aggregate")
    assert s.send_count == 1

    resp = await c.recv_message(timeout=2)
    assert resp is not None and resp.data == b"aggregate"
    assert c.recv_count == 1


@pytest.mark.spec("§2.2")
async def test_client_stream_second_server_send_rejected():
    c, s, *_ = await channel_duo(Mode.CLIENT_STREAM, config=FRAG)

    await c.send(b"chunk")
    await s.recv_message(timeout=2)

    await s.send(b"reply")
    await c.recv_message(timeout=2)

    with pytest.raises(ProtocolError) as ei:
        await s.send(b"second-reply")
    assert ei.value.status in (Status.FAILED_PRECONDITION, Status.RESOURCE_EXHAUSTED)


@pytest.mark.spec("§2.2")
async def test_client_stream_client_can_still_send_after_recv_limit():
    """Client's recv_limit=1 doesn't block its send side (independent halves)."""
    c, s, *_ = await channel_duo(Mode.CLIENT_STREAM, config=FRAG)

    await c.send(b"a")
    await s.recv_message(timeout=2)
    await s.send(b"done")
    await c.recv_message(timeout=2)
    assert c.recv_count == 1

    # Client can still send more (send_limit is None)
    await c.send(b"b")
    msg = await s.recv_message(timeout=2)
    assert msg is not None and msg.data == b"b"


# ════════════════════════════════════════════════════════════════════════════
# SERVER_STREAM: initiator sends 1, receives ∞; acceptor sends ∞, receives 1
# ════════════════════════════════════════════════════════════════════════════

@pytest.mark.spec("§2.2")
async def test_server_stream_single_request_multiple_replies():
    c, s, *_ = await channel_duo(Mode.SERVER_STREAM, config=FRAG)

    assert c.send_limit == 1
    assert c.recv_limit is None
    assert s.send_limit is None
    assert s.recv_limit == 1

    await c.send(b"query")
    assert c.send_count == 1

    req = await s.recv_message(timeout=2)
    assert req is not None and req.data == b"query"
    assert s.recv_count == 1

    # Server streams 3 results
    for i in range(3):
        await s.send(bytes([i]) * 16)
    assert s.send_count == 3

    for i in range(3):
        msg = await c.recv_message(timeout=2)
        assert msg is not None
    assert c.recv_count == 3


@pytest.mark.spec("§2.2")
async def test_server_stream_second_client_send_rejected():
    c, s, *_ = await channel_duo(Mode.SERVER_STREAM, config=FRAG)

    await c.send(b"query")
    await s.recv_message(timeout=2)

    with pytest.raises(ProtocolError) as ei:
        await c.send(b"second-query")
    assert ei.value.status in (Status.FAILED_PRECONDITION, Status.RESOURCE_EXHAUSTED)


# ════════════════════════════════════════════════════════════════════════════
# BIDI: unlimited in both directions (regression guard)
# ════════════════════════════════════════════════════════════════════════════

@pytest.mark.spec("§2.2")
async def test_bidi_unlimited_both_directions():
    c, s, *_ = await channel_duo(Mode.BIDI, config=FRAG)

    assert c.send_limit is None
    assert c.recv_limit is None
    assert s.send_limit is None
    assert s.recv_limit is None

    # 10 messages each direction — no limit violations
    for i in range(10):
        await c.send(bytes([i]) * 8)
    for i in range(10):
        await s.send(bytes([i + 100]) * 8)

    for _ in range(10):
        assert (await s.recv_message(timeout=2)) is not None
    for _ in range(10):
        assert (await c.recv_message(timeout=2)) is not None

    assert c.send_count == 10
    assert c.recv_count == 10
    assert s.send_count == 10
    assert s.recv_count == 10


# ════════════════════════════════════════════════════════════════════════════
# DATAGRAM: initiator sends ∞ / receives 0; acceptor sends 0 / receives ∞
# One-way fire-and-forget.
# ════════════════════════════════════════════════════════════════════════════

@pytest.mark.spec("§2.2")
async def test_datagram_initiator_cannot_receive():
    """recv_limit=0: receiving any DATA from the acceptor is a violation."""
    c, s, *_ = await channel_duo(Mode.DATAGRAM, config=FRAG)
    assert c.recv_limit == 0

    # Any DATA from the acceptor is immediately a protocol violation.
    s_stream = s._stream
    s_stream.inject(encode_envelope(Envelope(MsgType.DATA, payload=b"illegal")))
    with pytest.raises(ProtocolError) as ei:
        await c.recv_message(timeout=1)
    assert ei.value.status is RECV_QUOTA_VIOLATION

@pytest.mark.spec("§2.2")
async def test_datagram_acceptor_cannot_send():
    """send_limit=0: the acceptor's send side is already closed/halted."""
    c, s, *_ = await channel_duo(Mode.DATAGRAM, config=FRAG)

    assert s.send_limit == 0
    assert s.recv_limit is None

    with pytest.raises(ProtocolError) as ei:
        await s.send(b"reply")
    assert ei.value.status in (Status.FAILED_PRECONDITION, Status.RESOURCE_EXHAUSTED)


@pytest.mark.spec("§2.2")
async def test_datagram_one_way_delivery():
    """Initiator fires datagrams; acceptor receives them. No reply possible."""
    c, s, *_ = await channel_duo(Mode.DATAGRAM, config=FRAG)

    for i in range(5):
        await c.send(bytes([i]) * 64)
    assert c.send_count == 5

    for i in range(5):
        msg = await s.recv_message(timeout=2)
        assert msg is not None
        assert msg.data == bytes([i]) * 64
    assert s.recv_count == 5

    # Acceptor cannot send back
    with pytest.raises(ProtocolError):
        await s.send(b"ack")


# ════════════════════════════════════════════════════════════════════════════
# Cross-mode: limit + half-close interaction
# ════════════════════════════════════════════════════════════════════════════


@pytest.mark.spec("§2.2")
async def test_ok_terminal_requires_spent_quota_unary():
    """END consumes no quota — but an OK terminal certifies the quota was
    spent exactly (0/1 is illegal for OK). Error terminals are exempt."""
    c, s, *_ = await channel_duo(Mode.UNARY, config=FRAG)

    with pytest.raises(ProtocolError) as ei:
        await c.end()
    assert ei.value.status is Status.FAILED_PRECONDITION   # state rule, not quota
    assert not c.send_closed and c.send_count == 0         # caller error, channel alive

    # Abort path must always work regardless of quota
    await c.fail(Status.ABORTED, "gave up")
    assert c.send_closed and c.send_count == 0
    
@pytest.mark.spec("§2.2 + §9.7")
async def test_client_stream_peer_end_releases_remaining_sends():
    """After peer END, the client's send half stays open (half-close)."""
    c, s, *_ = await channel_duo(Mode.CLIENT_STREAM, config=FRAG)

    await c.send(b"a")
    await s.recv_message(timeout=2)

    # Server ends its send half (it used its 1 reply)
    await s.send(b"done")
    await c.recv_message(timeout=2)
    await s.end()
    assert await c.recv_message(timeout=2) is None

    # Client can still send (send_limit=None, half-close doesn't close our send)
    await c.send(b"extra")
    msg = await s.recv_message(timeout=2)
    assert msg is not None and msg.data == b"extra"


@pytest.mark.spec("§2.2")
async def test_server_stream_peer_end_stops_client_sends():
    """After peer END in SERVER_STREAM, client's send_limit is already 1
    and it was consumed — but even if it weren't, the channel is winding down."""
    c, s, *_ = await channel_duo(Mode.SERVER_STREAM, config=FRAG)

    await c.send(b"q")
    await s.recv_message(timeout=2)

    await s.send(b"r1")
    await c.recv_message(timeout=2)

    await s.end()
    assert await c.recv_message(timeout=2) is None

    # Client already used its 1 send; second is rejected regardless
    with pytest.raises(ProtocolError):
        await c.send(b"q2")


# ════════════════════════════════════════════════════════════════════════════
# Limit + credit interaction
# ════════════════════════════════════════════════════════════════════════════

@pytest.mark.spec("§2.2 / hello validation")
@pytest.mark.parametrize(
    "mode",
    [Mode.UNARY, Mode.CLIENT_STREAM, Mode.SERVER_STREAM, Mode.DATAGRAM],
)
def test_initial_credit_rejected_outside_bidi(mode):
    with pytest.raises(ProtocolError) as ei:
        make_hello(mode, initial_credit=4)
    assert ei.value.status is Status.MALFORMED


@pytest.mark.spec("§2.2 + §3.2.4")
async def test_end_without_send_is_legal_in_datagram():
    """DATAGRAM acceptor has send_limit=0; end() must not consume quota."""
    c, s, *_ = await channel_duo(Mode.DATAGRAM, config=FRAG)
    await s.end()
    assert s.send_count == 0
    assert s.send_closed
    assert await c.recv_message(timeout=2) is None

@pytest.mark.spec("§2.2 + §3.2.4")
async def test_unary_end_with_ok_requires_exactly_one_send():
    """UNARY: end(OK) is rejected unless exactly 1 message was sent."""
    c, s, *_ = await channel_duo(Mode.UNARY, config=FRAG)

    # 0 sends: rejected
    with pytest.raises(ProtocolError) as ei:
        await c.end()
    assert ei.value.status is Status.FAILED_PRECONDITION

    # 1 send: legal
    await c.send(b"req")
    await c.end()
    assert c.send_closed




@pytest.mark.spec("§2.2 + §9")
async def test_bidi_credit_exhaustion_blocks_send():
    hello = make_hello(Mode.BIDI, initial_credit=1)
    c, s, *_ = await channel_duo(
        Mode.BIDI, hello=hello, config=FRAG
    )

    await c.send(b"uses-the-one-credit")
    assert c.send_credit == 0

    # Consume the first message; receiving does not automatically grant credit.
    first = await s.recv_message(timeout=1)
    assert first is not None
    assert first.data == b"uses-the-one-credit"
    assert c.send_credit == 0

    pump = start_pump(c)
    blocked = asyncio.create_task(c.send(b"waits-for-credit"))

    try:
        await asyncio.sleep(0.05)
        assert not blocked.done()

        await s.grant_credit(1)
        await asyncio.wait_for(blocked, timeout=2)

        second = await s.recv_message(timeout=1)
        assert second is not None
        assert second.data == b"waits-for-credit"

        assert c.send_count == 2
        assert s.recv_count == 2
        assert c.send_credit == 0  # The granted credit was consumed.

    finally:
        if not blocked.done():
            blocked.cancel()
        await asyncio.gather(blocked, return_exceptions=True)
        await stop_pump(pump)

@pytest.mark.spec("§2.2 + §9")
async def test_bidi_credit_exhaustion_blocks():
    """BIDI: zero credit blocks send until granted, independent of quota."""
    hello = make_hello(Mode.BIDI, initial_credit=1)
    c, s, *_ = await channel_duo(Mode.BIDI, hello=hello, config=FRAG)

    await c.send(b"uses-the-one-credit")
    assert c.send_credit == 0

    pump = start_pump(c)
    try:
        blocked = asyncio.create_task(c.send(b"waits-for-credit"))
        await asyncio.sleep(0.05)
        assert not blocked.done()

        await s.grant_credit(1)
        await asyncio.wait_for(blocked, timeout=2)
    finally:
        await stop_pump(pump)

    m1 = await s.recv_message(timeout=1)
    m2 = await s.recv_message(timeout=1)
    assert m1 is not None and m1.data == b"uses-the-one-credit"
    assert m2 is not None and m2.data == b"waits-for-credit"
    assert c.send_count == 2

@pytest.mark.spec("§2.2 + §13")
async def test_cancel_after_partial_stream_respects_limit():
    """CLIENT_STREAM: cancel after 3 of N sends; limit is still 1 on server."""
    c, s, *_ = await channel_duo(Mode.CLIENT_STREAM, config=FRAG)

    for i in range(3):
        await c.send(bytes([i]) * 16)

    c.cancel("user aborted stream")

    # Server can still read the 3 in-flight messages
    for _ in range(3):
        msg = await s.recv_message(timeout=2)
        assert msg is not None

    # But server can only send 1 reply (send_limit=1)
    await s.send(b"partial-ack")
    with pytest.raises(ProtocolError):
        await s.send(b"second-ack")




# ════════════════════════════════════════════════════════════════════════════
# A. Credit concurrency, refunds, and ordering
# ════════════════════════════════════════════════════════════════════════════

async def test_credit_refunded_when_write_lock_times_out():
    """Reserved credit is refunded and channel survives if _write_lock times out."""
    hello = make_hello(Mode.BIDI, initial_credit=2)
    c, s, cs, _ss = await channel_duo(Mode.BIDI, hello=hello, config=FRAG)

    gate = asyncio.Event()
    entered = asyncio.Event()
    orig_send = cs.send

    async def gated_once(data, *, fin=False, timeout=None):
        cs.send = orig_send
        entered.set()
        await gate.wait()
        await orig_send(data, fin=fin, timeout=timeout)

    cs.send = gated_once

    t1 = asyncio.create_task(c.send(b"holder"))
    await asyncio.wait_for(entered.wait(), timeout=1)
    assert c.send_credit == 1

    # t2 reserves the 2nd credit, then times out waiting for _write_lock
    with pytest.raises(ProtocolError) as ei:
        await c.send(b"waiter", timeout=0.05)
    assert ei.value.status is Status.DEADLINE_EXCEEDED
    assert c.send_credit == 1           # refunded
    assert not c.send_closed            # lock-wait timeout is recoverable

    gate.set()
    await asyncio.wait_for(t1, timeout=1)

    # Refunded credit is genuinely usable
    await c.send(b"after-refund")
    assert c.send_credit == 0
    assert (await s.recv_message(timeout=1)).data == b"holder"
    assert (await s.recv_message(timeout=1)).data == b"after-refund"


async def test_credit_wait_timeout_is_recoverable():
    """Caller timeout inside _await_credit must NOT abort the channel."""
    hello = make_hello(Mode.BIDI, initial_credit=1)
    c, s, cs, _ss = await channel_duo(Mode.BIDI, hello=hello, config=FRAG)

    await c.send(b"one")
    assert c.send_credit == 0

    with pytest.raises(ProtocolError) as ei:
        await c.send(b"two", timeout=0.05)
    assert ei.value.status is Status.DEADLINE_EXCEEDED
    assert not c.send_closed and not cs.cancels
    assert c.send_credit == 0


async def test_multiple_credit_waiters_no_double_spend():
    """grant_credit(1) wakes exactly one of 3 blocked senders; grant_credit(2) wakes the rest."""
    hello = make_hello(Mode.BIDI, initial_credit=1)
    c, s, *_ = await channel_duo(Mode.BIDI, hello=hello, config=FRAG)

    await c.send(b"m0")
    assert (await s.recv_message(timeout=1)).data == b"m0"

    pump = start_pump(c)
    waiters = [asyncio.create_task(c.send(f"m{i}".encode())) for i in (1, 2, 3)]
    try:
        await asyncio.sleep(0.05)
        assert all(not w.done() for w in waiters)

        await s.grant_credit(1)
        done, pending = await asyncio.wait(waiters, timeout=1, return_when=asyncio.FIRST_COMPLETED)
        await asyncio.sleep(0.05)  # give any buggy second wakeup a chance to run
        done = {w for w in waiters if w.done()}
        pending = set(waiters) - done
        assert len(done) == 1 and len(pending) == 2
        assert c.send_credit == 0

        await s.grant_credit(2)
        await asyncio.wait_for(asyncio.gather(*pending), timeout=1)
        assert c.send_credit == 0
        assert c.send_count == 4

        got = {(await s.recv_message(timeout=1)).data for _ in range(3)}
        assert got == {b"m1", b"m2", b"m3"}
    finally:
        for w in waiters:
            if not w.done():
                w.cancel()
        await asyncio.gather(*waiters, return_exceptions=True)
        await stop_pump(pump)


async def test_grant_credit_commits_before_wire_write():
    """A peer replying with DATA before grant_credit()'s send() returns must be accepted."""
    hello = make_hello(Mode.BIDI, initial_credit=1)
    c, s, cs, ss = await channel_duo(Mode.BIDI, hello=hello, config=FRAG)

    # Spend the initial credit
    await c.send(b"m1")
    assert (await s.recv_message(timeout=1)).data == b"m1"
    assert s.recv_credit_balance == 0

    orig_send = ss.send
    replied = None

    async def fast_peer_send(data, *, fin=False, timeout=None):
        nonlocal replied
        # Peer injects DATA *before* server's stream.send() finishes
        cs.inject(_data(b"fast-m2"))
        replied = await s.recv_message(timeout=1)
        await orig_send(data, fin=fin, timeout=timeout)

    ss.send = fast_peer_send
    await s.grant_credit(1)
    assert replied is not None and replied.data == b"fast-m2"


async def test_write_lock_timeout_during_multifrag_send_does_not_kill_channel():
    """Reproduces Bug 1: waiter timing out on _write_lock must not abort an active multi-frag send."""
    c, s, cs, _ss = await channel_duo(Mode.BIDI, config=FRAG)

    gate = asyncio.Event()
    entered_frag2 = asyncio.Event()
    orig_send = cs.send
    calls = 0

    async def pause_on_frag2(data, *, fin=False, timeout=None):
        nonlocal calls
        calls += 1
        if calls == 2:
            entered_frag2.set()
            await gate.wait()
        await orig_send(data, fin=fin, timeout=timeout)

    cs.send = pause_on_frag2
    big = b"Z" * 300  # 3 fragments at max_chunk_bytes=128

    t1 = asyncio.create_task(c.send(big))
    await asyncio.wait_for(entered_frag2.wait(), timeout=1)

    with pytest.raises(ProtocolError) as ei:
        await c.send(b"contender", timeout=0.05)
    assert ei.value.status is Status.DEADLINE_EXCEEDED

    gate.set()
    await asyncio.wait_for(t1, timeout=1)
    assert (await s.recv_message(timeout=1)).data == big
    assert not c.send_closed and not cs.cancels


# ════════════════════════════════════════════════════════════════════════════
# B. Graceful close & background closer races
# ════════════════════════════════════════════════════════════════════════════

async def test_graceful_cancel_mid_fragment_hard_resets_without_terminal():
    """Never emit ERROR(CANCELLED) in the middle of a fragmented DATA message (§5.6.2)."""
    c, _s, cs, _ss = await channel_duo(Mode.BIDI, config=FRAG)

    gate = asyncio.Event()
    entered_frag2 = asyncio.Event()
    orig_send = cs.send
    calls = 0

    async def pause_on_frag2(data, *, fin=False, timeout=None):
        nonlocal calls
        calls += 1
        if calls == 2:
            entered_frag2.set()
            await gate.wait()
        await orig_send(data, fin=fin, timeout=timeout)

    cs.send = pause_on_frag2
    t = asyncio.create_task(c.send(b"X" * 300))
    await asyncio.wait_for(entered_frag2.wait(), timeout=1)

    c.cancel("abort-mid-msg", graceful=True)
    gate.set()
    with pytest.raises(ProtocolError):
        await asyncio.wait_for(t, timeout=1)
    await asyncio.wait_for(c.wait_closed(), timeout=1)

    assert cs.cancels
    assert all(decode_envelope(f).type is MsgType.DATA for f in cs.frames())


async def test_graceful_cancel_drains_peer_bytes_until_fin_without_reset():
    """_drain_peer_fin discards arbitrary peer bytes without parsing; closes cleanly on FIN."""
    c, _s, cs, ss = await channel_duo(Mode.BIDI, config=FRAG)

    ss.inject(b"\xff\xff\xff\xff")  # unparseable bytes must NOT crash drain
    ss.inject_fin()

    c.cancel("shutdown", graceful=True)
    await asyncio.wait_for(c.wait_closed(), timeout=1)

    assert cs.cancels == []
    assert len(cs.frames()) == 1
    env = decode_envelope(cs.frames()[0])
    assert env.type is MsgType.ERROR
    assert Terminal.parse(True, env.headers).status is Status.CANCELLED
    assert cs.fin_sent


async def test_graceful_cancel_resets_if_peer_withholds_fin():
    """If peer ignores our ERROR(CANCELLED)+FIN past terminal_fin_timeout, hard-reset."""
    c, _s, cs, _ss = await channel_duo(Mode.BIDI, config=FRAG)

    c.cancel("shutdown", graceful=True)
    await asyncio.wait_for(c.wait_closed(), timeout=1)

    assert cs.fin_sent
    assert cs.cancels, "must hard-reset after terminal_fin_timeout"


async def test_wait_closed_is_shielded_from_caller_cancel():
    """Cancelling one wait_closed() caller must not cancel the background closer."""
    c, _s, cs, ss = await channel_duo(Mode.BIDI, config=FRAG)

    c.cancel("shutdown", graceful=True)
    w = asyncio.create_task(c.wait_closed())
    await asyncio.sleep(0.02)
    w.cancel()
    with pytest.raises(asyncio.CancelledError):
        await w

    assert c._closer is not None and not c._closer.cancelled()
    ss.inject_fin()
    await asyncio.wait_for(c.wait_closed(), timeout=1)
    assert cs.cancels == []


async def test_context_manager_cancels_on_exception_and_reraises():
    c, _s, cs, _ss = await channel_duo(Mode.BIDI, config=FRAG)

    with pytest.raises(RuntimeError, match="boom"):
        async with c:
            raise RuntimeError("boom")

    assert cs.cancels == ["aborted"]
    assert c.send_closed and c.recv_closed


async def test_first_terminal_error_is_sticky():
    c, _s, *_ = await channel_duo(Mode.BIDI, config=FRAG)

    c.cancel("first-reason")
    c.cancel("second-reason")

    with pytest.raises(ProtocolError) as ei:
        await c.send(b"x")
    assert "first-reason" in str(ei.value)


# ════════════════════════════════════════════════════════════════════════════
# C. Control frames, credential refresh, and accept_channel
# ════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize(
    ("token", "pop"),
    [
        (b"", b""),
        ("not-bytes", b""),
        (bytearray(b"tok"), b""),
        (b"tok", "not-bytes"),
        (b"tok", bytearray(b"p")),
    ],
)
async def test_refresh_credentials_rejects_bad_args_without_closing(token, pop):
    c, s, cs, _ss = await channel_duo(Mode.BIDI, config=FRAG)

    with pytest.raises(ProtocolError) as ei:
        await c.refresh_credentials(token, pop)  # type: ignore[arg-type]
    assert ei.value.status is Status.INVALID_ARGUMENT
    assert not c.send_closed and cs.frames() == []

    # Sequence counter was not consumed by the failed call
    seq = await c.refresh_credentials(b"valid")
    assert seq == 1


async def test_refresh_credentials_authenticator_success_and_failure():
    hello = make_hello(Mode.BIDI)

    async def auth(creds, _hello):
        if creds.token == b"good":
            return {"sub": "alice"}
        if creds.token == b"denied":
            raise ProtocolError(Status.PERMISSION_DENIED, "revoked")
        raise ValueError("bad sig")

    # 1. Valid refresh populates claims
    cs, ss = _stream_pair(open_payload=hello.encode())
    c = await open_channel(cs, hello, config=FRAG)
    ss.open_token = b"good"
    s = await accept_channel(ss, config=FRAG, authenticator=auth)

    await c.refresh_credentials(b"good", b"pop")
    await c.send(b"ping")
    assert (await s.recv_message(timeout=1)).data == b"ping"
    assert s.credentials.claims == {"sub": "alice"}

    # 2. ChannelError status from authenticator is preserved
    await c.refresh_credentials(b"denied")
    with pytest.raises(ProtocolError) as ei:
        await s.recv_message(timeout=1)
    assert ei.value.status is Status.PERMISSION_DENIED
    assert ss.cancels

    # 3. Generic exception maps to UNAUTHENTICATED
    cs2, ss2 = _stream_pair(open_payload=hello.encode())
    ss2.open_token = b"good"
    c2 = await open_channel(cs2, hello, config=FRAG)
    s2 = await accept_channel(ss2, config=FRAG, authenticator=auth)
    await c2.refresh_credentials(b"garbage")
    with pytest.raises(ProtocolError) as ei2:
        await s2.recv_message(timeout=1)
    assert ei2.value.status is Status.UNAUTHENTICATED


async def test_refresh_credentials_after_channel_deadline_does_not_extend_budget():
    """Reproduces Bug 2: remaining_s() == 0.0 must not fall back to terminal_fin_timeout * 2."""
    hello = make_hello(Mode.BIDI)
    cs, ss = _stream_pair(open_payload=hello.encode())

    async def slow_auth(creds, _hello):
        if creds.seq == 0:
            return {"ok": True}
        await asyncio.sleep(0.15)
        return {"ok": True}

    c = await open_channel(cs, hello, config=FRAG)
    s = await accept_channel(
        ss, config=FRAG, deadline_at=time.monotonic() + 0.05, authenticator=slow_auth
    )

    await c.refresh_credentials(b"tok")
    await asyncio.sleep(0.04)  # barely inside deadline so recv reads the frame, auth hits 0.0
    t0 = time.monotonic()
    with pytest.raises(ProtocolError) as ei:
        await s.recv_message(timeout=1)
    elapsed = time.monotonic() - t0
    assert ei.value.status is Status.DEADLINE_EXCEEDED
    assert elapsed < FRAG.terminal_fin_timeout  # did not grant a fresh 2x budget


async def test_control_handler_cancellation_terminates_channel():
    """Frame is already consumed before on_control runs; cancel MUST terminate channel."""
    hello = make_hello(Mode.BIDI)
    cs, ss = _stream_pair(open_payload=hello.encode())
    entered = asyncio.Event()

    async def stuck_handler(_frame):
        entered.set()
        await asyncio.sleep(10)

    c = await open_channel(cs, hello, config=FRAG)
    s = await accept_channel(ss, config=FRAG, on_control=stuck_handler)

    await c.drain("slow")
    task = asyncio.create_task(s.recv_message(timeout=5))
    await asyncio.wait_for(entered.wait(), timeout=1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert s.recv_closed and s.send_closed
    with pytest.raises(ProtocolError) as ei:
        await s.recv_message(timeout=1)
    assert ei.value.status is Status.CANCELLED


async def test_accept_channel_auth_failure_emits_error_and_cancels():
    hello = make_hello(Mode.BIDI)
    _cs, ss = _stream_pair(open_payload=hello.encode())

    async def reject(_creds, _hello):
        raise RuntimeError("nope")

    with pytest.raises(ProtocolError) as ei:
        await accept_channel(ss, config=FRAG, authenticator=reject)
    assert ei.value.status is Status.UNAUTHENTICATED
    assert ss.cancels == ["unauthenticated"]
    assert ss.fin_sent
    env = decode_envelope(ss.frames()[0])
    assert env.type is MsgType.ERROR
    assert Terminal.parse(True, env.headers).status is Status.UNAUTHENTICATED


async def test_accept_channel_bad_hello_cancels_without_terminal():
    _cs, ss = _stream_pair(open_payload=b"\xff\xff\xff")
    with pytest.raises(ProtocolError):
        await accept_channel(ss, config=FRAG)
    assert ss.cancels == ["bad_hello"]
    assert ss.frames() == []


# ════════════════════════════════════════════════════════════════════════════
# D. Deadline precedence & mid-fragment recv cancellation
# ════════════════════════════════════════════════════════════════════════════

async def test_channel_deadline_beats_longer_caller_timeout_on_recv():
    """When channel deadline < caller timeout, expiry is terminal (not recoverable)."""
    hello = make_hello(Mode.BIDI)
    cs, ss = _stream_pair(open_payload=hello.encode())
    c = await open_channel(cs, hello, config=FRAG, deadline_at=time.monotonic() + 0.06)
    await accept_channel(ss, config=FRAG)

    with pytest.raises(ProtocolError) as ei:
        await c.recv_message(timeout=5.0)
    assert ei.value.status is Status.DEADLINE_EXCEEDED

    await asyncio.wait_for(c.wait_closed(), timeout=1)
    assert c.send_closed and c.recv_closed
    env = decode_envelope(cs.frames()[0])
    assert env.type is MsgType.ERROR
    assert Terminal.parse(True, env.headers).status is Status.DEADLINE_EXCEEDED


async def test_non_timeout_stream_error_not_misclassified_as_caller_timeout():
    """StreamError subclasses TimeoutError; UNAVAILABLE must abort, not retry."""
    c, _s, _cs, ss = await channel_duo(Mode.BIDI, config=FRAG)
    ss.inject_reset("link_down")

    with pytest.raises(ProtocolError) as ei:
        await c.recv_message(timeout=2.0)
    assert ei.value.status is Status.UNAVAILABLE
    assert c.send_closed and c.recv_closed


async def test_mid_fragment_recv_cancel_is_terminal_and_cleans_up():
    """Cancel between fragments: the partial message is NOT resumable (fail closed)."""
    c, _s, cs, ss = await channel_duo(Mode.BIDI, config=FRAG)

    orig_recv = cs.recv
    second_read = asyncio.Event()
    reads = 0

    async def count_reads(*, timeout=None):
        nonlocal reads
        reads += 1
        if reads == 2:
            second_read.set()
        return await orig_recv(timeout=timeout)

    cs.recv = count_reads
    ss.inject(_data(b"part1-", more=True))

    task = asyncio.create_task(c.recv_message(timeout=5))
    await asyncio.wait_for(second_read.wait(), timeout=1)  # fragment 1 consumed
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert not c._recv_lock.locked()
    assert cs.cancels == ["cancelled"]           # hard reset, no terminal on the wire
    assert c.send_closed and c.recv_closed
    assert all(decode_envelope(f).type is not MsgType.ERROR for f in cs.frames())

    # The tail of the message must never be stitched onto the stale prefix.
    ss.inject(_data(b"part2"))
    with pytest.raises(ProtocolError) as ei:
        await c.recv_message(timeout=1)
    assert ei.value.status is Status.CANCELLED