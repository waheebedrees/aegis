"""tests/unit/proto/stream — Channel invariants (spec §2.1, §3.4)."""

import asyncio
import time
import unittest.mock

import pytest
from libs.proto.deadline import Deadline, deadline_scope, effective_deadline
from libs.proto.errors import DeadlineExceeded, Status, StreamError, TransportError
from libs.proto.stream.session import (
    HANDSHAKE_MAX_PAYLOAD,
    Session,
    TransportConfig,
    log,
)
from libs.proto.stream.stream import Stream
from libs.transport.frame import make_session_init, make_stream_data
from tests.unit.proto.conftest import apair

pytestmark = pytest.mark.asyncio


def _config(**overrides) -> TransportConfig:
    cfg = {
        "handshake_timeout": 2.0,
        "write_timeout": 2.0,
        # op_timeout=2.0,
        "idle_timeout": 10.0,
        "frame_timeout": 5.0,
        "ping_interval": 2.0,
        "stream_window": 64 * 1024,
        "max_frame": 128 * 1024,
    }
    cfg.update(overrides)
    return TransportConfig(**cfg)  # type: ignore


async def _open(client: Session, srv: Session) -> tuple[Stream, Stream]:
    cs = await client.open_stream("meta", token=b"tok", pop=b"pop")
    ss = await asyncio.wait_for(srv.accept(), 5)
    return cs, ss


async def accept(queue, timeout=0.8) -> Stream:
    try:
        t: Stream = await asyncio.wait_for(queue.get(), timeout)
        return t
    except BaseException:
        raise


async def test_deadline():
    outter = Deadline.after(1)
    inner = Deadline.after(10)

    t0 = time.monotonic()
    with pytest.raises(DeadlineExceeded):
        with deadline_scope(outter):
            await inner.run(asyncio.sleep(10), "test")

    elapsed = time.monotonic() - t0
    assert elapsed < 5


async def test_deadline_both():
    with pytest.raises(StreamError) as ei:
        effective_deadline(Deadline.after(1.0), 1.0, default=1.0, op="test")
    assert ei.value.code == "DEADLINE_AND_TIMEOUT"


async def test_flow_control(server_node, client_node):
    cfg = _config(stream_window=4 * 1024, max_frame=64 * 1024)

    async with apair(server_node, client_node, cfg, cfg) as (client, srv):
        accept_task = asyncio.create_task(srv.accept(deadline=2.0))
        inb = await client.open_stream("meta")

        await accept_task

        await inb.send(b"x" * 4096)

        with pytest.raises(DeadlineExceeded):
            await inb.send(b"x" * 4096, deadline=3.0)


async def test_seq_mismatch(server_node, client_node):
    cfg = _config(stream_window=4 * 1024, max_frame=64 * 1024)

    async with apair(server_node, client_node, cfg, cfg) as (client, server):
        accept_task = asyncio.create_task(server.accept(deadline=2.0))
        inb = await client.open_stream("meta")
        await accept_task

        # Craft a frame with seq=5 — must not match server's expected seq 0.
        # MAC doesn't matter; SEQ is checked before verify.
        bad = make_stream_data(
            stream_id=inb._stream_id,
            seq=5,
            data=b"x",
            mac=b"\x00" * 32,
            fin=False,
        )
        await client._fs.send(bad)
        await asyncio.wait_for(server._stop_ev.wait(), 2.0)
        assert "SEQ" in str(server._close_error or "")


async def test_data_after_fin(server_node, client_node):
    cfg = _config(stream_window=4 * 1024, max_frame=64 * 1024)

    async with apair(server_node, client_node, cfg, cfg) as (client, server):
        accept_task = asyncio.create_task(server.accept(deadline=2.0))
        inb = await client.open_stream("meta")
        await accept_task
        fin = make_stream_data(
            stream_id=inb._stream_id,
            seq=5,
            data=b"x",
            mac=b"\x00" * 32,
            fin=True,
        )
        await client._fs.send(fin)
        await asyncio.sleep(0.1)

        # Any further frame on the stream is a protocol violation.
        post = make_stream_data(
            stream_id=inb._stream_id,
            seq=1,
            data=b"y",
            mac=b"\x00" * 32,
            fin=False,
        )
        await client._fs.send(post)


async def test_stream_limit(server_node, client_node):
    cfg = _config(max_streams=2, stream_window=4 * 1024, max_frame=64 * 1024)

    async with apair(server_node, client_node, cfg, cfg) as (client, _server):
        s1 = await client.open_stream("t", deadline=Deadline.after(2.0))
        s2 = await client.open_stream("t", deadline=Deadline.after(2.0))
        with pytest.raises(StreamError) as ei:
            await client.open_stream("t", deadline=Deadline.after(2.0))
        assert ei.value.status is Status.RESOURCE_EXHAUSTED
        # Sanity: both earlier opens succeeded
        assert s1._stream_id and s2._stream_id


async def test_open_after_close(server_node, client_node):
    cfg = _config(max_streams=2, stream_window=4 * 1024, max_frame=64 * 1024)

    async with apair(server_node, client_node, cfg, cfg) as (client, _server):
        await client.close("test")
        await asyncio.wait_for(client.wait_closed(), 3.0)

        with pytest.raises(StreamError) as ei:
            await client.open_stream("t", deadline=Deadline.after(1.0))
        assert ei.value.status is not Status.OK, (
            f"conn_closed returned OK; got {ei.value.status}"
        )
        assert ei.value.status is Status.UNAVAILABLE


async def test_request_stop_none_ctl(server_node, client_node):
    cfg = _config(max_streams=2, stream_window=4 * 1024, max_frame=64 * 1024)

    async with apair(server_node, client_node, cfg, cfg) as (client, _server):
        client._ctl = None  # type: ignore
        # Must not raise.
        client._request_stop(TransportError("simulated_early_failure"))
        assert client._stopping
        # _shutdown also reaches _ctl._workers — must tolerate None.
        async with asyncio.timeout(5.0):
            await client._shutdown(client._close_error)  # type: ignore
        assert client._closed.is_set()


async def test_open_cancelled(server_node, client_node):
    cfg = _config(max_streams=2, stream_window=4 * 1024, max_frame=64 * 1024)

    async with apair(server_node, client_node, cfg, cfg) as (client, _server):

        async def raise_cancelled(self, frame):
            raise asyncio.CancelledError()

        with unittest.mock.patch.object(Session, "_write", raise_cancelled):
            task = asyncio.create_task(
                client.open_stream("t", deadline=Deadline.after(2.0))
            )
            with pytest.raises(asyncio.CancelledError):
                await task

        assert client._stopping


async def test_send_cancelled(server_node, client_node):
    cfg = _config(max_streams=2, stream_window=4 * 1024, max_frame=64 * 1024)

    async with apair(server_node, client_node, cfg, cfg) as (client, _server):

        async def raise_cancelled(self, frame):
            raise asyncio.CancelledError()

        st = await client.open_stream("t", deadline=Deadline.after(2.0))

        with unittest.mock.patch.object(Session, "_write", raise_cancelled):
            task = asyncio.create_task(st.send(b"hello", deadline=Deadline.after(2.0)))
            with pytest.raises(asyncio.CancelledError):
                await task

        assert client._stopping, (
            "session must enter stopping state after a cancelled write; "
            "otherwise _send_seq/_send_sent are committed but the peer "
            "may never have received the frame"
        )


async def test_round_trip_both_directions(server_node, client_node):
    cfg = _config()

    async with apair(server_node, client_node, cfg, cfg) as (client, server):
        _cs, ss = await _open(client, server)

        assert ss.open_body == b"\x00\x04meta"
        assert ss.open_token == b"tok"
        assert ss.open_pop == b"pop"

        print("waitdont")


async def test_muitple_concurrent_stream(server_node, client_node):
    cfg = _config()

    async with apair(server_node, client_node, cfg, cfg) as (client, server):
        queue = asyncio.Queue(maxsize=10)

        async def server_side():
            try:
                while True:
                    stream = await server.accept()
                    await queue.put(stream)
            except (StreamError, TransportError):
                return
            except asyncio.CancelledError:
                raise
            except Exception:
                return

        task = asyncio.create_task(server_side())
        pairs = []
        for i in range(5):
            c = await client.open_stream(kind=f"hello-{i}")
            s = await accept(queue, 2.0)
            pairs.append((c, s))
            log.info(f"{c=}")
            log.info(f"{s=}")

        for i, (c, s) in enumerate(pairs):
            await c.send(f"msg-{i}".encode())
            assert await s.recv() == f"msg-{i}".encode()
            await c.send(f"msg-{i}".encode())

        task.cancel()
        await asyncio.wait(task, timeout=2.0)


async def test_roundtrip(server_node, client_node):
    cfg = _config()

    async with apair(server_node, client_node, cfg, cfg) as (client, server):

        async def echo():
            st = await server.accept(deadline=Deadline.after(2.0))
            data = await st.recv(deadline=Deadline.after(2.0))
            print(data)
            assert data == b"hello"

            await st.send(data, fin=True, deadline=Deadline.after(2.0))
            assert await st.recv(deadline=Deadline.after(2.0)) is None
            await st.aclose()

        task = asyncio.create_task(echo())
        st = await client.open_stream("echo", deadline=Deadline.after(2.0))
        assert st.status is Status.OK
        await st.send(b"hello", fin=True, deadline=Deadline.after(2.0))
        assert await st.recv(deadline=Deadline.after(2.0)) == b"hello"
        assert await st.recv(deadline=Deadline.after(2.0)) is None
        await st.aclose()
        await task


async def test_multi_chunk(server_node, client_node):
    cfg = _config()

    async with apair(server_node, client_node, cfg, cfg) as (client, server):

        async def consume_n():
            st = await server.accept(deadline=Deadline.after(2.0))
            out = bytearray()
            while True:
                chunk = await st.recv(deadline=Deadline.after(2.0))
                if chunk is None:
                    break
                out.extend(chunk)
            await st.send(bytes(out), fin=True, deadline=Deadline.after(2.0))
            await st.aclose()

        task = asyncio.create_task(consume_n())
        st = await client.open_stream("t", deadline=Deadline.after(2.0))
        payload = bytes(range(256)) * 4
        await st.send(payload, deadline=Deadline.after(2.0))
        await st.send(b"", fin=True, deadline=Deadline.after(2.0))
        echo = await st.recv(deadline=Deadline.after(2.0))
        assert echo == payload
        assert await st.recv(deadline=Deadline.after(2.0)) is None
        await st.aclose()
        await task


async def test_authorize_denied(server_node, client_node):
    cfg = _config()

    async with apair(server_node, client_node, cfg, cfg) as (client, server):

        def deny_all(sid, kind, payload, token, pop):
            return (Status.PERMISSION_DENIED, "not_allowed")

        server._mux._authorizer = deny_all

        st = await client.open_stream("t", deadline=Deadline.after(2.0))
        # Wait for the CANCEL to come back.
        for _ in range(100):
            if st.is_reset:
                break
            await asyncio.sleep(0.02)
        assert st.is_reset
        log.info(st.reset_reason)
        assert "PERMISSION_DENIED" in (st.reset_reason or "")
        # Server must not have pending accepts.
        assert server.active_streams == 0


async def test_stream_cancel(server_node, client_node):
    cfg = _config()

    async with apair(server_node, client_node, cfg, cfg) as (client, server):
        accepted = asyncio.Event()
        peer_out: dict = {}

        async def server_side():
            st = await server.accept()
            accepted.set()
            try:
                while True:
                    d = await st.recv()
                    if d is None:
                        break

            except StreamError as e:
                peer_out["status"] = e.status
                peer_out["detail"] = e.detail

        task = asyncio.create_task(server_side())

        cs = await client.open_stream("hello")

        await asyncio.wait_for(accepted.wait(), 3.0)

        cs.cancel("test")
        await asyncio.wait_for(task, 3.9)

        assert peer_out["status"] is Status.ABORTED
        assert peer_out["detail"].startswith("peer:")


async def test_handshake_version(server_node, client_node):
    cfg = _config()

    import struct as _struct

    # Wrap the client-side hello builder to advertise version 3.

    async def patched(self):
        cfg = self._config
        mine = _struct.pack(
            ">HIIIH", 3, 0x0001, cfg.max_frame, cfg.stream_window, cfg.max_streams
        )
        if not await self._write(make_session_init(mine)):
            raise TransportError("HANDSHAKE_WRITE", notify=False)
        # Let the peer reply, then fail as the real code would.
        await self._fs.recv(
            idle_timeout=cfg.handshake_timeout,
            frame_timeout=cfg.handshake_timeout,
            max_payload=HANDSHAKE_MAX_PAYLOAD,
        )
        raise TransportError("VERSION", "3", notify=False)

    with unittest.mock.patch.object(Session, "_handshake", patched):
        with pytest.raises(TransportError) as ei:
            async with apair(server_node, client_node, cfg, cfg) as (_client, _server):
                pass

    assert ei.value.status is Status.FAILED_PRECONDITION
    assert ei.value.code == "VERSION"
