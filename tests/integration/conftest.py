"""Shared fixtures for the aegis transport test suite."""

from __future__ import annotations

import asyncio
import sys
import time
from collections.abc import AsyncGenerator
import contextlib
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path

import pytest

sys.path.append(str(Path(__file__).parent.parent))

from libs.proto.channel.channel import ChannelConfig, accept_channel, open_channel
from libs.proto.channel.hello import ChannelHello, Mode
from libs.proto.net import Dialer, Listener
from libs.proto.crypto.kdf import SessionSecrets
from libs.proto.stream.session import Session, TransportConfig
from libs.proto.stream.stream import Stream
from libs.proto.tls import TlsConnection
from config.local_pki import PKI, NodeSpec

ENDPOINTS = {
    "node-1": {"port": 5555, "host": "127.0.0.1"},
    "node-2": {"port": 5554, "host": "127.0.0.1"},
}


@pytest.fixture(scope="session")
def nodes():
    pki = PKI(Path("key"), ENDPOINTS, "aegis-test")
    return pki.make_node(name="node-1"), pki.make_node(name="node-2")


@pytest.fixture
async def net_pair(nodes):
    """Factory: await net_pair(mode, config=...) -> (client_ch, server_ch)."""
    server_node, client_node = nodes
    cleanup: list = []

    async def factory(mode: Mode, *, config: ChannelConfig | None = None, **hello_kw):
        sessions: asyncio.Queue = asyncio.Queue()
        lst = Listener(server_node)
        await lst.start()

        async def consume():
            async for sess in lst:
                await sessions.put(sess)

        task = asyncio.create_task(consume())
        dialer = Dialer(client_node)
        cleanup.append((lst, dialer, task))

        client_session = await dialer.dial(target="node-1")
        hello = ChannelHello(mode=mode, method=hello_kw.pop("method", "svc/Test"), **hello_kw)
        client_stream = await client_session.open_stream("test", hello.encode(), timeout=5.0)
        server_session = await asyncio.wait_for(sessions.get(), 5.0)
        server_stream = await server_session.accept(timeout=5.0)
        cleanup.append((client_session, server_session))

        return (
            await open_channel(client_stream, hello, config=config),
            await accept_channel(server_stream, config=config),
        )

    yield factory

    for item in reversed(cleanup):
        for obj in item:
            with contextlib.suppress(Exception):
                if isinstance(obj, asyncio.Task):
                    obj.cancel()
                    await asyncio.gather(obj, return_exceptions=True)
                elif hasattr(obj, "close"):
                    res = (
                        obj.close("test_cleanup")
                        if obj.close.__code__.co_argcount > 1
                        else obj.close()
                    )
                    if asyncio.iscoroutine(res):
                        await res


# Shared material so client signs with keys the server verifies, and vice versa.
SHARED_SECRETS = SessionSecrets(
    channel_binding=b"\xcb" * 32,
    stream_ikm_c2s=b"\x01" * 32,  # client → server
    stream_ikm_s2c=b"\x02" * 32,  # server → client
)


def make_config(**overrides) -> TransportConfig:
    """Fast test config — small windows, short timeouts."""
    cfg = {
        "handshake_timeout": 2.0,
        "write_timeout": 2.0,
        "op_timeout": 2.0,
        "idle_timeout": 10.0,
        "frame_timeout": 5.0,
        "ping_interval": 2.0,
        "stream_window": 64 * 1024,
        "max_frame": 128 * 1024,
    }
    cfg.update(overrides)
    return TransportConfig(**cfg)  # type: ignore


def make_tls(reader, writer, *, role: str, secrets: SessionSecrets) -> TlsConnection:
    return TlsConnection(
        reader=reader,
        writer=writer,
        tls_object=None,
        peer_id=f"spiffe://aegis/test/{role}",
        alpn="aegis/v1",
        tls_version="TLSv1.3",
        secrets=secrets,
        not_before=0.0,
        not_after=time.time() + 3600,
    )


@dataclass
class ServerHandle:
    port: int = 0
    sessions: list[Session] = field(default_factory=list)
    accepted: asyncio.Queue = field(default_factory=asyncio.Queue)

    async def wait(self, timeout=0.8) -> Stream:
        try:
            t: Stream = await asyncio.wait_for(self.accepted.get(), timeout)
            return t
        except BaseException:
            raise


@asynccontextmanager
async def apair(
    server_node: NodeSpec,
    client_node: NodeSpec,
    server_cfg: TransportConfig | None = None,
    client_cfg: TransportConfig | None = None,
) -> AsyncGenerator[tuple[Session, Session]]:
    server_cfg = server_cfg or TransportConfig()
    client_cfg = client_cfg or TransportConfig()
    accepted: asyncio.Queue = asyncio.Queue()
    servers: list[Session] = []

    async def handle(reader, writer):
        try:
            conn = TlsConnection.wrap(reader, writer, adapter=server_node.server_adapter())
        except Exception:
            writer.close()
            return
        try:
            t = await Session.establish(conn, server_cfg, is_client=False)
        except Exception:
            writer.close()
            return

        servers.append(t)
        await accepted.put(t)

    server = await asyncio.start_server(
        handle, server_node.host, server_node.port, ssl=server_node.server_ssl
    )
    endpoint = client_node.get_endpoint_for("server_node")

    reader, writer = await asyncio.open_connection(
        endpoint.host, endpoint.port, ssl=client_node.client_ssl
    )

    conn = TlsConnection.wrap(reader, writer, adapter=client_node.client_adapter("server_node"))
    client = await Session.establish(conn, client_cfg, is_client=True)

    try:
        srv = await asyncio.wait_for(accepted.get(), 5)
        yield client, srv
    finally:
        await client.close("test_done")
        for t in servers:
            await t.close("test_done")
        server.close()
        await server.wait_closed()


@pytest.fixture
def cfg(**kw) -> TransportConfig:
    return make_config(**kw)
