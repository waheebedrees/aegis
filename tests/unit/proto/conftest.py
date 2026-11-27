"""Shared fixtures for the aegis transport test suite."""

from __future__ import annotations

import asyncio
import sys
import time
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from libs.proto.crypto.kdf import SessionSecrets
from libs.proto.stream.session import Session, TransportConfig
from libs.proto.stream.stream import Stream
from libs.proto.tls import TlsConnection
from config.local_pki import PKI, NodeSpec

sys.path.append(str(Path(__file__).parent.parent))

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


pytestmark = pytest.mark.asyncio


endpoints = {
    "server_node": {"port": 5555, "host": "127.0.0.1"},
    "client_node": {"port": 5554, "host": "127.0.0.1"},
    "gateway_node": {"port": 5553, "host": "127.0.0.1"},
}


@pytest.fixture
def pki(tmp_path):
    return PKI(tmp_path, endpoints, "aegis-test")


@pytest.fixture
def server_node(pki):
    return pki.make_node("server_node")


@pytest.fixture
def client_node(pki):
    return pki.make_node("client_node")


@pytest.fixture
def gateway_node(pki):
    return pki.make_node("gateway")


async def _open(client, srv):
    cs = await client.open_stream(b"meta", token=b"tok", pop=b"pop")
    ss = await asyncio.wait_for(srv.accept(), 5)
    return cs, ss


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


async def make_pair(
    *,
    config: TransportConfig | None = None,
    client_secrets: SessionSecrets | None = None,
    server_secrets: SessionSecrets | None = None,
    client_handlers=None,
    server_handlers=None,
    data_handler=None,
):
    """Establish a real client↔server over 127.0.0.1. Returns
    (client, server, cleanup). Caller MUST `await cleanup()`."""
    config = config or make_config()
    cs = client_secrets or SHARED_SECRETS
    ss = server_secrets or SHARED_SECRETS
    loop = asyncio.get_running_loop()
    server_box: asyncio.Future = loop.create_future()

    async def handle(reader, writer):
        try:
            sess = await Session.establish(
                make_tls(reader, writer, role="server", secrets=ss),
                config,
                is_client=False,
                handlers=server_handlers,
                on_data=data_handler,
            )
            if not server_box.done():
                server_box.set_result(sess)
        except BaseException as exc:
            if not server_box.done():
                server_box.set_exception(exc)

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)

    try:
        client = await Session.establish(
            make_tls(reader, writer, role="client", secrets=cs),
            config,
            is_client=True,
            handlers=client_handlers,
            on_data=data_handler,
        )
        server_sess = await asyncio.wait_for(server_box, 3.0)
    except BaseException:
        server.close()
        try:
            await server.wait_closed()
        except Exception:
            pass
        raise

    async def cleanup():
        for s in (client, server_sess):
            try:
                await asyncio.wait_for(s.close(reason="test_cleanup"), 2.0)
            except Exception:
                pass
        server.close()
        try:
            await asyncio.wait_for(server.wait_closed(), 1.0)
        except Exception:
            pass

    return client, server_sess, cleanup


@pytest.fixture
async def pair_factory():
    """Async factory: `client, server = await pair_factory(**kwargs)`.
    All pairs created are torn down on test exit, even on failure."""
    cleanups = []

    async def _make(**kwargs):
        client, server, cleanup = await make_pair(**kwargs)
        cleanups.append(cleanup)
        return client, server

    try:
        yield _make
    finally:
        for cleanup in reversed(cleanups):
            try:
                await asyncio.wait_for(cleanup(), 2.0)
            except Exception:
                pass


@pytest.fixture
async def pair(pair_factory):
    """The common case: one client↔server pair."""
    return await pair_factory()


@pytest.fixture
async def cfg():
    """The common case: one client↔server pair."""
    return TransportConfig()
