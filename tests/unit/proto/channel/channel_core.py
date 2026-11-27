"""M1 channel-core conformance tests.

Covers: round-trip with extended registry, hostile envelopes, fragment
bombs, mode races, cancellation, terminal/FIN handling, hello encoding,
and fail-closed on reserved/unknown-critical headers.
"""

from __future__ import annotations

import asyncio
import struct
import time
from dataclasses import dataclass

import pytest

from libs.proto.channel.channel import (
    EOF,
    Channel,
    ChannelConfig,
    accept_channel,
    open_channel,
)
from libs.proto.channel.envelope import (
    ENVELOPE_VERSION,
    MESSAGE_REGISTRY,
    PREFIX_LEN,
    Envelope,
    HeaderTag,
    MsgFlag,
    MsgType,
    decode_envelope,
    encode_envelope,
    make_end_headers,
)
from libs.proto.channel.fragment import Fragmenter, Reassembler
from libs.proto.channel.headers import HeaderSpec
from libs.proto.channel.hello import HELLO_REGISTRY, ChannelHello, Mode
from libs.proto.channel.tlv import TLVEntry
from libs.proto.errors import (
    ChannelError,
    ProtocolError,
    RemoteError,
    Status,
    StreamError,
)

import asyncio
import struct
from types import SimpleNamespace

import pytest

import libs.proto.stream.stream as stream_mod
from libs.proto.channel.envelope import MESSAGE_REGISTRY, PREFIX_LEN
from libs.proto.channel.fragment import Fragmenter, Reassembler
from libs.proto.channel.tlv import TLVEntry
from libs.proto.errors import ProtocolError, Status
from libs.proto.stream.multiplexer import StreamMultiplexer
from libs.proto.stream.session import ControlPlane
from libs.proto.stream.stream import MAC_LEN, Stream
from libs.transport.frame import (
    MAX_FRAME_BYTES,
    PING_NONCE_BYTES,
    FrameType,
    make_cancel,
    make_open_stream,
)


_PREFIX = struct.Struct(">BBHH")
_TLV = struct.Struct(">HBH")


# ─────────────────────────── in-memory stream pair ───────────────────────────


@dataclass
class _Info:
    peer_id: str


class _Reset(Exception):
    pass


class FakeStream:
    """Satisfies the ByteStream protocol. `send(fin=True)` delivers None to
    the peer after the data. `cancel()` makes the peer's recv raise RESET."""

    def __init__(self, kind: str, open_payload: bytes, peer_id: str) -> None:
        self.kind = kind
        self.open_payload = open_payload
        self.channel = _Info(peer_id)
        self._inbox: asyncio.Queue = asyncio.Queue()
        self._peer: FakeStream | None = None
        self.cancelled: str | None = None
        self.block_sends = False  # used by the cancellation test
        self.sent: list[tuple[bytes, bool]] = []

    @property
    def peer_id(self) -> str:
        return self.channel.peer_id

    def _wire(self, peer: FakeStream) -> None:
        self._peer = peer

    async def send(self, data: bytes, *, fin: bool = False, timeout=None) -> None:
        if self.cancelled:
            raise StreamError("SEND_CLOSED")
        if self.block_sends:
            await asyncio.Event().wait()  # park forever
        self.sent.append((data, fin))
        await asyncio.sleep(0)  # let other tasks interleave
        assert self._peer is not None
        self._peer._inbox.put_nowait(data)
        if fin:
            self._peer._inbox.put_nowait(None)

    async def recv(self, *, timeout=None) -> bytes | None:
        if self.cancelled:
            raise StreamError("RESET")
        try:
            item = await asyncio.wait_for(self._inbox.get(), timeout)
        except TimeoutError:
            raise StreamError("RECV_TIMEOUT") from None
        if isinstance(item, _Reset):
            raise StreamError("RESET")
        return item

    def cancel(self, reason: str = "cancelled") -> None:
        self.cancelled = reason
        if self._peer is not None:
            self._peer._inbox.put_nowait(_Reset())

    # test helpers
    def inject(self, raw: bytes | None) -> None:
        self._inbox.put_nowait(raw)


def pair(kind: str, hello: ChannelHello, cfg: ChannelConfig | None = None):
    cfg = cfg or ChannelConfig()
    payload = hello.encode(cfg.hello_registry)
    a = FakeStream(kind, payload, "spiffe://td/node/b")
    b = FakeStream(kind, payload, "spiffe://td/node/a")
    a._wire(b)
    b._wire(a)
    return a, b, cfg


async def channel_pair(mode: Mode, cfg: ChannelConfig | None = None, **hello_kw):
    hello = ChannelHello(mode=mode, method=hello_kw.pop("method", "M"), **hello_kw)
    a, b, cfg = pair("t.svc/v1", hello, cfg)
    init = await open_channel(a, hello, config=cfg)
    acc = await accept_channel(b, config=cfg)
    return init, acc, a, b


def raw_envelope(
    mtype: int,
    flags: int,
    hdr: bytes,
    payload: bytes = b"",
    *,
    version: int = ENVELOPE_VERSION,
) -> bytes:
    return _PREFIX.pack(version, mtype, flags, len(hdr)) + hdr + payload


def raw_tlv(tag: int, value: bytes, critical: bool = False) -> bytes:
    return _TLV.pack(tag, 1 if critical else 0, len(value)) + value


# ───────────────────────────── 1. round-trip ─────────────────────────────────


def test_envelope_roundtrip_with_extended_registry():
    reg = MESSAGE_REGISTRY.extend(
        HeaderSpec(0x1000, 1, 16, contexts=frozenset((int(MsgType.DATA),)))
    )
    env = Envelope(
        MsgType.DATA,
        headers=(
            TLVEntry(HeaderTag.SEQ, b"\x00" * 8),
            TLVEntry(0x1000, b"tenant-1", True),
        ),
        payload=b"hello",
        flags=MsgFlag.CRITICAL,
    )
    raw = encode_envelope(env, reg)
    back = decode_envelope(raw, reg)
    assert back == env
    # default registry: unknown critical 0x1000 must fail closed
    with pytest.raises(ProtocolError) as ei:
        decode_envelope(raw, MESSAGE_REGISTRY)
    assert ei.value.status is Status.UNIMPLEMENTED


def test_extended_registry_rejects_core_range():
    with pytest.raises(ValueError):
        MESSAGE_REGISTRY.extend(HeaderSpec(0x0042, 1, 1))


# ───────────────────────────── 2. hostile input ──────────────────────────────


@pytest.mark.parametrize(
    "raw, status",
    [
        (b"\x01\x01\x00\x00\x00", Status.MALFORMED),  # truncated prefix
        (raw_envelope(1, 0, b"", version=2), Status.MALFORMED),  # bad version
        (raw_envelope(9, 0, b""), Status.MALFORMED),  # unknown type
        (raw_envelope(1, 0x0008, b""), Status.MALFORMED),  # unknown flag
        (raw_envelope(1, MsgFlag.COMPRESSED, b""), Status.UNIMPLEMENTED),  # COMPRESSED
        (raw_envelope(4, 0, b""), Status.UNIMPLEMENTED),  # CONTROL
        (raw_envelope(5, 0, b""), Status.UNIMPLEMENTED),  # CREDIT
        (_PREFIX.pack(1, 1, 0, 50) + b"\x00" * 10, Status.MALFORMED),  # hlen > len
        (
            raw_envelope(1, 0, raw_tlv(5, b"\x00" * 8) + raw_tlv(3, b"x")),
            Status.MALFORMED,
        ),  # unsorted
        (
            raw_envelope(1, 0, raw_tlv(3, b"x") + raw_tlv(3, b"y")),
            Status.MALFORMED,
        ),  # duplicate
        (
            raw_envelope(1, 0, raw_tlv(0x2000, b"z", critical=True)),
            Status.UNIMPLEMENTED,
        ),  # unknown critical
        (
            raw_envelope(1, 0, raw_tlv(1, b"\x00\x00", critical=True)),
            Status.MALFORMED,
        ),  # STATUS on DATA
        (
            raw_envelope(2, 0, raw_tlv(1, b"\x00\x00")),
            Status.MALFORMED,
        ),  # STATUS not critical
        (
            raw_envelope(1, 0, raw_tlv(5, b"\x00" * 7)),
            Status.MALFORMED,
        ),  # SEQ wrong length
        (
            raw_envelope(1, 0, _TLV.pack(3, 0x02, 1) + b"x"),
            Status.MALFORMED,
        ),  # undefined TLV flag
        (
            raw_envelope(1, 0, _TLV.pack(3, 0, 20) + b"x"),
            Status.MALFORMED,
        ),  # truncated TLV value
    ],
)
def test_decode_envelope_fails_closed(raw: bytes, status: Status):
    with pytest.raises(ProtocolError) as ei:
        decode_envelope(raw)
    assert ei.value.status is status


def test_unknown_noncritical_preserved():
    raw = raw_envelope(1, 0, raw_tlv(0x3000, b"opaque"))
    env = decode_envelope(raw)
    assert env.header(0x3000) == b"opaque"


def test_e2e_sealed_critical_fails_closed():
    # 0x0008 is reserved but NOT implemented: must be treated as unknown.
    raw = raw_envelope(1, 0, raw_tlv(0x0008, b"\x01", critical=True))
    with pytest.raises(ProtocolError) as ei:
        decode_envelope(raw)
    assert ei.value.status is Status.UNIMPLEMENTED


# ─────────────────────────── 3. fragmentation ────────────────────────────────


def test_fragmenter_reassembler_roundtrip():
    frag = Fragmenter(PREFIX_LEN + 64)
    data = bytes(range(256)) * 10
    hdrs = (TLVEntry(HeaderTag.SEQ, b"\x00" * 7 + b"\x07"),)
    envs = list(frag.fragment(data, hdrs))
    assert envs[0].headers == hdrs and all(e.headers == () for e in envs[1:])
    assert all(e.is_frag_more for e in envs[:-1]) and not envs[-1].is_frag_more
    re = Reassembler()
    out = None
    for e in envs:
        out = re.feed(e)
    assert out is not None and out.data == data and out.headers == hdrs


def test_first_fragment_bomb_rejected_before_buffering():
    re = Reassembler(max_message_bytes=100)
    big = Envelope(MsgType.DATA, payload=b"x" * 101, flags=MsgFlag.FRAG_MORE)
    with pytest.raises(ProtocolError) as ei:
        re.feed(big)
    assert ei.value.status is Status.RESOURCE_EXHAUSTED
    assert len(re._buf) == 0


def test_single_fragment_too_large_rejected():
    re = Reassembler(max_message_bytes=100)
    with pytest.raises(ProtocolError) as ei:
        re.feed(Envelope(MsgType.DATA, payload=b"x" * 101))
    assert ei.value.status is Status.RESOURCE_EXHAUSTED


def test_fragment_count_bomb():
    re = Reassembler(max_message_bytes=1 << 20, max_fragments=3)
    re.feed(Envelope(MsgType.DATA, payload=b"a", flags=MsgFlag.FRAG_MORE))
    re.feed(Envelope(MsgType.DATA, payload=b"b", flags=MsgFlag.FRAG_MORE))
    re.feed(Envelope(MsgType.DATA, payload=b"c", flags=MsgFlag.FRAG_MORE))
    with pytest.raises(ProtocolError) as ei:
        re.feed(Envelope(MsgType.DATA, payload=b"d"))
    assert ei.value.status is Status.RESOURCE_EXHAUSTED


def test_continuation_with_headers_rejected():
    re = Reassembler()
    re.feed(Envelope(MsgType.DATA, payload=b"a", flags=MsgFlag.FRAG_MORE))
    with pytest.raises(ProtocolError):
        re.feed(Envelope(MsgType.DATA, headers=(TLVEntry(5, b"\x00" * 8),), payload=b"b"))


def test_terminal_mid_fragment_rejected():
    re = Reassembler()
    re.feed(Envelope(MsgType.DATA, payload=b"a", flags=MsgFlag.FRAG_MORE))
    with pytest.raises(ProtocolError) as ei:
        re.check_no_partial("END")
    assert ei.value.status is Status.MALFORMED
    # poisoned afterwards
    with pytest.raises(ProtocolError):
        re.feed(Envelope(MsgType.DATA, payload=b"a"))


# ───────────────────────────── 4. hello ──────────────────────────────────────


def test_hello_initial_credit_u32_roundtrip():
    h = ChannelHello(mode=Mode.BIDI, method="Chat", initial_credit=300)
    raw = h.encode()
    assert ChannelHello.decode(raw) == h


def test_hello_initial_credit_only_bidi():
    with pytest.raises(ProtocolError):
        ChannelHello(mode=Mode.UNARY, method="M", initial_credit=1)


def test_hello_accept_types_comma_rejected():
    with pytest.raises(ProtocolError):
        ChannelHello(mode=Mode.UNARY, method="M", accept_types=("a,b",))


def test_hello_unknown_critical_extension_fails_closed():
    h = ChannelHello(mode=Mode.UNARY, method="M")
    raw = h.encode() + raw_tlv(0x1234, b"x", critical=True)
    with pytest.raises(ProtocolError) as ei:
        ChannelHello.decode(raw)
    assert ei.value.status is Status.UNIMPLEMENTED
    # ...but decodes when the registry knows it
    reg = HELLO_REGISTRY.extend(HeaderSpec(0x1234, 1, 1, must_be_critical=True))
    back = ChannelHello.decode(raw, reg)
    assert back.extension(0x1234) == b"x"


def test_hello_non_canonical_rejected():
    h = ChannelHello(mode=Mode.UNARY, method="M", deadline_ms=0)
    # splice a DEADLINE_MS=0 field (encoder omits zero) → non-canonical
    raw = h.encode()
    spliced = raw + raw_tlv(0x0004, b"\x00\x00\x00\x00")
    with pytest.raises(ProtocolError):
        ChannelHello.decode(spliced)


def test_hello_bad_ascii_is_malformed_not_crash():
    h = ChannelHello(mode=Mode.UNARY, method="M")
    raw = h.encode()
    # overwrite the METHOD value byte ('M' = 0x4d) with 0xff
    idx = raw.index(b"M")
    bad = raw[:idx] + b"\xff" + raw[idx + 1 :]
    with pytest.raises(ProtocolError) as ei:
        ChannelHello.decode(bad)
    assert ei.value.status is Status.MALFORMED


# ───────────────────────────── 5. channel ────────────────────────────────────


async def test_unary_roundtrip_with_trailers():
    init, acc, *_ = await channel_pair(Mode.UNARY)

    async def server():
        req = await acc.recv()
        assert req == b"ping"
        assert await acc.recv() is EOF  # client END(OK)
        await acc.send(b"pong")
        await acc.end(Status.OK, trailers={0x1000: b"t"})

    srv = asyncio.create_task(server())
    await init.send(b"ping", end=True)
    assert await init.recv() == b"pong"
    assert await init.recv() is EOF
    assert init.peer_trailers == {0x1000: b"t"}
    await srv
    assert init.send_closed and init.recv_closed


async def test_remote_error_surfaces_retry_after():
    init, acc, *_ = await channel_pair(Mode.UNARY)
    await init.send(b"x", end=True)
    assert await acc.recv() == b"x"
    await acc.fail(Status.NOT_FOUND, "nope", retry_after_ms=250)
    with pytest.raises(RemoteError) as ei:
        await init.recv()
    assert ei.value.status is Status.NOT_FOUND
    assert ei.value.retry_after_ms == 250
    assert ei.value.detail == "nope"


async def test_unary_send_limit_under_concurrency():
    init, acc, *_ = await channel_pair(Mode.UNARY)
    results = await asyncio.gather(init.send(b"a"), init.send(b"b"), return_exceptions=True)
    ok = [r for r in results if r is None]
    bad = [r for r in results if isinstance(r, ProtocolError)]
    assert len(ok) == 1 and len(bad) == 1
    assert bad[0].status is Status.FAILED_PRECONDITION
    init.cancel()


async def test_unary_end_ok_before_send_rejected():
    init, *_ = await channel_pair(Mode.UNARY)
    with pytest.raises(ProtocolError) as ei:
        await init.end(Status.OK)
    assert ei.value.status is Status.FAILED_PRECONDITION
    init.cancel()


async def test_datagram_acceptor_cannot_send_data():
    init, acc, *_ = await channel_pair(Mode.DATAGRAM, method="")
    with pytest.raises(ProtocolError) as ei:
        await acc.send(b"nope")
    assert ei.value.status is Status.FAILED_PRECONDITION
    # ...but may END
    await init.send(b"ev", end=True)
    assert await acc.recv() == b"ev"
    assert await acc.recv() is EOF
    await acc.end(Status.OK)
    assert await init.recv() is EOF


async def test_recv_limit_enforced_on_peer():
    # Acceptor in SERVER_STREAM may receive exactly one DATA.
    init, acc, a, b = await channel_pair(Mode.SERVER_STREAM)
    await init.send(b"one")
    assert await acc.recv() == b"one"
    # forge a second DATA on the wire (bypasses initiator's own send-limit)
    b.inject(encode_envelope(Envelope(MsgType.DATA, payload=b"two")))
    with pytest.raises(ChannelError) as ei:
        await acc.recv()
    assert ei.value.status is Status.MALFORMED
    assert b.cancelled is not None


async def test_cancelled_error_propagates_from_send():
    init, acc, a, b = await channel_pair(Mode.BIDI)
    a.block_sends = True
    t = asyncio.create_task(init.send(b"x"))
    await asyncio.sleep(0.01)
    t.cancel()
    with pytest.raises(asyncio.CancelledError):
        await t
    assert a.cancelled is not None  # channel cancelled the stream on the way out


async def test_end_without_fin_is_bounded():
    cfg = ChannelConfig(terminal_fin_timeout=0.2)
    init, acc, a, b = await channel_pair(Mode.BIDI, cfg)
    # forge END with no FIN
    a.inject(encode_envelope(Envelope(MsgType.END, headers=make_end_headers(Status.OK))))
    t0 = time.monotonic()
    with pytest.raises(ChannelError) as ei:
        await init.recv()
    assert time.monotonic() - t0 < 1.0
    assert ei.value.status is Status.DEADLINE_EXCEEDED
    assert a.cancelled is not None


async def test_user_timeout_does_not_kill_channel():
    init, acc, *_ = await channel_pair(Mode.BIDI)
    with pytest.raises(ChannelError) as ei:
        await init.recv(timeout=0.05)
    assert ei.value.status is Status.DEADLINE_EXCEEDED
    assert not init.recv_closed  # still usable
    await acc.send(b"late")
    assert await init.recv() == b"late"
    init.cancel()


async def test_fin_without_end_is_malformed():
    init, acc, a, b = await channel_pair(Mode.BIDI)
    a.inject(None)
    with pytest.raises(ChannelError) as ei:
        await init.recv()
    assert ei.value.status is Status.MALFORMED


async def test_data_after_terminal_is_malformed():
    init, acc, a, b = await channel_pair(Mode.BIDI)
    a.inject(encode_envelope(Envelope(MsgType.END, headers=make_end_headers(Status.OK))))
    a.inject(encode_envelope(Envelope(MsgType.DATA, payload=b"late")))
    with pytest.raises(ChannelError) as ei:
        await init.recv()
    assert ei.value.status is Status.MALFORMED


async def test_concurrent_recv_after_remote_end():
    init, acc, *_ = await channel_pair(Mode.BIDI)
    await acc.end(Status.OK)
    r = await asyncio.gather(init.recv(), init.recv(), init.recv())
    assert r == [EOF, EOF, EOF]


async def test_deadline_propagates_to_acceptor():
    init, acc, *_ = await channel_pair(Mode.UNARY, deadline_ms=5000)
    assert acc.deadline is not None
    rem = acc.remaining_s()
    assert 4.0 < rem <= 5.0


async def test_expired_deadline_aborts():
    hello = ChannelHello(mode=Mode.BIDI, method="M", deadline_ms=1)
    a, b, cfg = pair("t/v1", hello)
    init = await open_channel(a, hello, config=cfg)
    await asyncio.sleep(0.01)
    with pytest.raises(ChannelError) as ei:
        await init.send(b"x")
    assert ei.value.status is Status.DEADLINE_EXCEEDED


async def test_large_message_fragments_through_channel():
    cfg = ChannelConfig(max_chunk_bytes=PREFIX_LEN + 128)
    init, acc, *_ = await channel_pair(Mode.BIDI, cfg)
    big = bytes(i % 251 for i in range(10_000))
    await init.send(big, headers=(TLVEntry(HeaderTag.SEQ, b"\x00" * 8),))
    msg = await acc.recv_message()
    assert msg is not None and msg.data == big
    assert msg.headers[0].tag == HeaderTag.SEQ
    init.cancel()


async def test_aclose_fin_without_end_leaves_error():
    init, acc, a, b = await channel_pair(Mode.BIDI)
    a.inject(None)  # peer closes without END
    await init.aclose()
    assert init.recv_closed
    assert init._terminal_error is not None
    assert init._terminal_error.status is Status.MALFORMED


async def test_terminal_send_failure_does_not_mark_ended_cleanly():
    init, acc, a, b = await channel_pair(Mode.BIDI)
    a.cancelled = "forced"  # send will raise SEND_CLOSED
    with pytest.raises(ChannelError):
        await init.end(Status.OK)
    assert init.send_closed and init.recv_closed
    assert init._terminal_error is not None


async def test_custom_hello_registry_threaded_through_config():
    reg = HELLO_REGISTRY.extend(HeaderSpec(0x1000, 1, 64, must_be_critical=True))
    cfg = ChannelConfig(hello_registry=reg)
    hello = ChannelHello(
        mode=Mode.UNARY,
        method="M",
        extensions=(TLVEntry(0x1000, b"spiffe://td/node/c", True),),
    )
    a, b, _ = pair("t/v1", hello, cfg)
    acc = await accept_channel(b, config=cfg)
    assert acc.hello.extension(0x1000) == b"spiffe://td/node/c"
    # default config must reject the same OPEN payload
    a2, b2, _ = pair("t/v1", hello, cfg)
    with pytest.raises(ProtocolError) as ei:
        await accept_channel(b2)
    assert ei.value.status is Status.UNIMPLEMENTED
    assert b2.cancelled == "bad_hello"


# --------------------------------------------------------------------------
# Fakes
# --------------------------------------------------------------------------


class FakeSigner:
    def sign(self, sid, seq, fin, data):
        return b"\x00" * MAC_LEN

    def verify(self, sid, seq, fin, data, mac):
        return None


class FakeHost:
    def __init__(self) -> None:
        self.peer_id = "peer"
        self.channel_binding = b"\x01" * 32
        self.peer_max_frame = MAX_FRAME_BYTES
        self.op_timeout = 5.0
        self.stop_event = asyncio.Event()
        self.close_error = None
        self.tag = "test"
        self.frames: list = []
        self.credits: list[int] = []

    @property
    def is_stopping(self) -> bool:
        return self.stop_event.is_set()

    async def write_frame(self, frame) -> bool:
        self.frames.append(frame)
        return True

    def request_stop(self, err) -> None:
        self.stop_event.set()

    def grant_window(self, stream, credits: int) -> None:
        self.credits.append(credits)

    def on_progress(self, stream) -> None:
        pass

    def reset(self, stream, status, reason, *, notify: bool) -> None:
        stream.mark_reset(status, reason)


def make_stream(host: FakeHost | None = None) -> Stream:
    return Stream(
        host or FakeHost(),
        SimpleNamespace(peer_id="peer"),
        1,
        kind="test",
        peer_window=64 * 1024,
        window=64 * 1024,
        open_body=b"",
        open_payload=b"",
        open_token=b"",
        open_pop=b"",
        signer=FakeSigner(),
    )


def chunk(seq: int, data: bytes, fin: bool = False):
    return SimpleNamespace(seq=seq, data=data, fin=fin, mac=b"\x00" * MAC_LEN)


class RaceDeadline:
    """Worst-case deadline wrapper: lets the awaitable finish, then reports a
    timeout anyway (what a separate-task wait_for can do before 3.12)."""

    def __init__(self, fail_on: str) -> None:
        self.fail_on = fail_on

    async def run(self, aw, op, **kw):
        result = await aw
        if op == self.fail_on:
            raise TimeoutError(op)
        return result

    def check(self, op) -> None:
        pass


# --------------------------------------------------------------------------
# Step 1: Stream
# --------------------------------------------------------------------------


async def test_standalone_fin_returns_none_not_empty_bytes():
    st = make_stream()
    st.deliver(chunk(0, b"hello"))
    st.deliver(chunk(1, b"", fin=True))

    assert await st.recv(timeout=1) == b"hello"
    assert await st.recv(timeout=1) is None
    assert await st.recv(timeout=1) is None  # EOF is repeatable


async def test_fin_on_data_chunk_still_returns_data_then_none():
    st = make_stream()
    st.deliver(chunk(0, b"last", fin=True))
    assert await st.recv(timeout=1) == b"last"
    assert await st.recv(timeout=1) is None


async def test_verifier_returning_false_fails_closed():
    class RejectingSigner(FakeSigner):
        def verify(self, *a):
            return False

    st = make_stream()
    st._signer = RejectingSigner()
    st.deliver(chunk(0, b"forged"))
    with pytest.raises(Exception):
        await st.recv(timeout=1)
    assert st.is_reset and st.status is Status.UNAUTHENTICATED


# --------------------------------------------------------------------------
# Step 2: multiplexer and control plane
# --------------------------------------------------------------------------


def open_frame(sid: int):
    return make_open_stream(stream_id=sid, kind="test", payload=b"", token=b"", pop=b"")


async def test_stream_limit_refuses_stream_instead_of_killing_connection():
    mux = StreamMultiplexer(
        FakeHost(),
        FakeSigner(),
        is_client=False,
        max_streams=1,
        local_window=64 * 1024,
        channel=SimpleNamespace(peer_id="peer", channel_binding=b""),
    )
    assert mux.on_open(open_frame(1), peer_window=64 * 1024) is None

    denied = mux.on_open(open_frame(3), peer_window=64 * 1024)
    assert denied == (3, Status.RESOURCE_EXHAUSTED, "stream_limit")
    assert mux.active == 1

    # Frames for the refused stream are tolerated as stale, not fatal.
    assert mux.on_cancel(make_cancel(stream_id=3, reason="x")) is None


async def test_stream_id_reuse_is_still_fatal():
    mux = StreamMultiplexer(
        FakeHost(),
        FakeSigner(),
        is_client=False,
        max_streams=4,
        local_window=64 * 1024,
        channel=SimpleNamespace(peer_id="peer", channel_binding=b""),
    )
    mux.on_open(open_frame(5), peer_window=64 * 1024)
    with pytest.raises(Exception):
        mux.on_open(open_frame(3), peer_window=64 * 1024)


async def test_pong_preempts_cancel_backlog():
    class GatedHost(FakeHost):
        def __init__(self) -> None:
            super().__init__()
            self.gate = asyncio.Event()

        async def write_frame(self, frame) -> bool:
            self.frames.append(frame.type)
            if len(self.frames) == 1:
                await self.gate.wait()  # stall on the first CANCEL
            return True

    host = GatedHost()
    ctl = ControlPlane(host)
    for sid in (1, 3, 5):
        ctl.enqueue_cancel(sid, "x")

    task = asyncio.create_task(ctl.run_control_loop())
    while not host.frames:
        await asyncio.sleep(0)
    ctl.enqueue_pong(b"\x00" * PING_NONCE_BYTES)
    host.gate.set()
    while len(host.frames) < 4:
        await asyncio.sleep(0)
    host.stop_event.set()
    ctl.wake()
    await asyncio.wait_for(task, 1)

    # Old code: CANCEL, CANCEL, CANCEL, PONG.
    assert host.frames == [
        FrameType.CANCEL,
        FrameType.PONG,
        FrameType.CANCEL,
        FrameType.CANCEL,
    ]


# --------------------------------------------------------------------------
# Step 3: headers and fragmenter
# --------------------------------------------------------------------------


async def test_local_duplicate_header_is_invalid_argument():
    dup = (TLVEntry(0x1001, b"a"), TLVEntry(0x1001, b"b"))
    with pytest.raises(ProtocolError) as ei:
        MESSAGE_REGISTRY.encode(dup, max_bytes=4096, max_fields=32)
    assert ei.value.status is Status.INVALID_ARGUMENT


async def test_inbound_duplicate_header_is_malformed():
    tlv = struct.Struct(">HBH")
    raw = tlv.pack(0x1001, 0, 1) + b"a" + tlv.pack(0x1001, 0, 1) + b"b"
    with pytest.raises(ProtocolError) as ei:
        MESSAGE_REGISTRY.decode(raw, max_bytes=4096, max_fields=32)
    assert ei.value.status is Status.MALFORMED


async def test_fragment_limit_rejected_before_any_envelope():
    cap = 64
    frag = Fragmenter(PREFIX_LEN + cap, max_fragments=3)

    assert len(list(frag.fragment(b"x" * (3 * cap)))) == 3

    with pytest.raises(ProtocolError) as ei:
        frag.fragment(b"x" * (3 * cap + 1))  # raises at call, not at iteration
    assert ei.value.status is Status.RESOURCE_EXHAUSTED


@pytest.mark.parametrize("size", [0, 1, 63, 64, 65, 128, 129, 1000])
async def test_fragment_reassemble_roundtrip(size):
    frag = Fragmenter(PREFIX_LEN + 64, max_fragments=64)
    reasm = Reassembler(max_message_bytes=4096, max_fragments=64)
    data = bytes(i % 251 for i in range(size))

    envelopes = list(frag.fragment(data))
    assert len(envelopes) == Fragmenter.count(size, 64, 64)

    results = [reasm.feed(e) for e in envelopes]
    assert all(r is None for r in results[:-1])
    assert results[-1].data == data
