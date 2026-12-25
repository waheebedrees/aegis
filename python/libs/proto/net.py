"""Listener and Dialer — connection management for Aegis sessions.

Listener:  bind TCP => TLS => Session.establish (server) => yield Session
Dialer:    dial TCP => TLS => Session.establish (client) => return Session

Neither does stream dispatch, channel construction, or RPC semantics.
Sessions are the output; callers drive accept/open_stream on them.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import ssl
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, AsyncIterator, Awaitable, Callable

from libs.proto.errors import Status, StreamError, TransportError
from libs.proto.stream.session import Session, TransportConfig
from libs.proto.stream.stream import Stream
from libs.proto.tls import (
    DEFAULT_TLS_POLICY,
    TlsConnection,
    TlsPolicy,
)
from libs.proto.tls.identity.spiffe_authorizer import (
    SpiffeAdapter,
    authorize_id,
    authorize_one_of,
    make_adapter,
)

if TYPE_CHECKING:
    from config.governance import NodeConfig
    from config.local_pki import NodeSpec

NodeLike = "NodeSpec | NodeConfig"


log = logging.getLogger(__name__)

__all__ = [
    "Listener",
    "ListenerConfig",
    "Dialer",
    "DialerConfig",
    "make_server_ssl_context",
    "make_client_ssl_context",
    "serve",
]


# SSLContext builders — TLS 1.3 only, mTLS required


def make_server_ssl_context(
    *,
    certfile: str,
    keyfile: str,
    cafile: str | None = None,
    alpn: str = "aegis/v1",
) -> ssl.SSLContext:
    """Server-side SSLContext: TLS 1.3, mTLS, ALPN.

    Requires a client cert. The client cert is verified against `cafile`
    or against `certfile` if `cafile` is None (single-CA / self-signed).
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = False
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
    ctx.load_verify_locations(cafile=cafile or certfile)
    ctx.set_alpn_protocols([alpn])
    return ctx


def make_client_ssl_context(
    *,
    certfile: str,
    keyfile: str,
    cafile: str,
    alpn: str = "aegis/v1",
) -> ssl.SSLContext:
    """Client-side SSLContext: TLS 1.3, mTLS, ALPN.

    SPIFFE identity is URI-SAN based; DNS hostname checking MUST be off.
    The post-handshake identity check happens in `SpiffeAdapter`.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = False
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
    ctx.load_verify_locations(cafile=cafile)
    ctx.set_alpn_protocols([alpn])
    return ctx


def _trust_domain_for(spec: Any) -> str:
    td = getattr(spec, "trust_domain", None)
    if td:
        return str(td)
    tls_cfg = getattr(spec, "tls", None)
    if tls_cfg is not None and getattr(tls_cfg, "trust_domains", None):
        return str(next(iter(tls_cfg.trust_domains)))
    spiffe_id = getattr(spec, "spiffe_id", "")
    if spiffe_id.startswith("spiffe://"):
        return spiffe_id[len("spiffe://") :].split("/", 1)[0]
    raise ValueError("cannot determine trust_domain from node config")


def _resolve_listen_address(spec: Any) -> tuple[str, int]:
    if hasattr(spec, "listen"):
        if spec.listen is None:
            raise ValueError("node config has no [listen] section")
        return (spec.listen.host, spec.listen.port)
    return (spec.host, spec.port)


def _resolve_endpoint(spec: Any, target: str) -> Any:
    if hasattr(spec, "get_endpoint_for"):
        return spec.get_endpoint_for(target)
    return spec.peer(target)


def _resolve_server_ssl(spec: Any, cfg: ListenerConfig) -> ssl.SSLContext:
    if cfg.ssl_context is not None:
        return cfg.ssl_context
    if hasattr(spec, "server_ssl"):
        return spec.server_ssl
    raise ValueError("ListenerConfig.ssl_context is required when using NodeConfig")


def _resolve_client_ssl(spec: Any, cfg: DialerConfig) -> ssl.SSLContext:
    if cfg.ssl_context is not None:
        return cfg.ssl_context
    if hasattr(spec, "client_ssl"):
        return spec.client_ssl
    raise ValueError("DialerConfig.ssl_context is required when using NodeConfig")


def _resolve_server_adapter(spec: Any, cfg: ListenerConfig) -> SpiffeAdapter:
    if cfg.adapter is not None:
        return cfg.adapter
    if hasattr(spec, "server_adapter"):
        return spec.server_adapter()
    allowed = {e.spiffe_id for e in spec.peers.values()}
    return make_adapter(
        peer_id=spec.spiffe_id,
        trust_domain=_trust_domain_for(spec),
        authorize=authorize_one_of(allowed),
        target_node_id=None,
    )


def _resolve_client_adapter(
    spec: Any,
    cfg: DialerConfig,
    target: str,
    endpoint: Any,
) -> SpiffeAdapter:
    if cfg.adapter_factory is not None:
        return cfg.adapter_factory(target)
    if hasattr(spec, "client_adapter"):
        return spec.client_adapter(target)
    return make_adapter(
        peer_id=spec.spiffe_id,
        trust_domain=_trust_domain_for(spec),
        authorize=authorize_id(endpoint.spiffe_id),
        target_node_id=endpoint.spiffe_id,
    )


@dataclass(frozen=True, slots=True)
class ListenerConfig:
    transport: TransportConfig = field(default_factory=TransportConfig)
    tls_policy: TlsPolicy = field(default_factory=lambda: DEFAULT_TLS_POLICY)
    ssl_context: ssl.SSLContext | None = None
    adapter: SpiffeAdapter | None = None
    backlog: int = 128
    max_sessions: int = 1024  # total concurrent live sessions
    session_grace: float = 0.5  # drain time on close


class Listener:
    """Binds TCP, does TLS+Session handshake, yields live Sessions.

    Usage:
        async with Listener(cfg) as lst:
            print("listening on", lst.address)
            async for session in lst:
                asyncio.create_task(handle_session(session))

    Handshake failures (TLS, SPIFFE, Aegis) close the connection and are
    NOT yielded. Session close is automatic — the iterator skips dead
    Sessions, but callers should also watch each Session for close.
    """

    def __init__(self, spec: NodeSpec | NodeConfig, cfg: ListenerConfig = ListenerConfig()) -> None:
        self._spec = spec
        self._cfg = cfg
        self._server: asyncio.Server | None = None
        self._sessions: set[Session] = set()
        self._session_tasks: set[asyncio.Task[None]] = set()
        self._queue: asyncio.Queue[Session] = asyncio.Queue(
            maxsize=cfg.max_sessions,
        )
        self._closing = False
        self._closed = asyncio.Event()

    async def start(self) -> None:
        if self._server is not None:
            return
        listen_host, listen_port = _resolve_listen_address(self._spec)
        server_ssl = _resolve_server_ssl(self._spec, self._cfg)
        self._server = await asyncio.start_server(
            self._on_connection,
            host=listen_host,
            port=listen_port,
            ssl=server_ssl,
            backlog=self._cfg.backlog,
            ssl_handshake_timeout=self._cfg.transport.handshake_timeout,
        )
        host, port, *_ = self._server.sockets[0].getsockname()
        log.info("listener up on %s:%d", host, port)

    @property
    def address(self) -> tuple[str, int]:
        if self._server is None:
            raise RuntimeError("listener not started")
        host, port, *_ = self._server.sockets[0].getsockname()
        return (host, port)

    async def _on_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        peer = writer.get_extra_info("peername") or ("?", 0)

        # Backpressure: reject when at session ceiling
        if self._closing or len(self._sessions) >= self._cfg.max_sessions:
            log.warning(
                "rejecting %s:%s (at max_sessions=%d)",
                peer[0],
                peer[1],
                self._cfg.max_sessions,
            )
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
            return

        # TLS verification + SPIFFE identity
        try:
            tls = await TlsConnection.awrap(
                reader,
                writer,
                adapter=_resolve_server_adapter(self._spec, self._cfg),
                policy=self._cfg.tls_policy,
            )
        except Exception as exc:
            log.warning(
                "TLS/identity verify failed from %s:%s: %s: %s",
                peer[0],
                peer[1],
                type(exc).__name__,
                exc,
            )
            return

        # Aegis handshake
        try:
            session = await Session.establish(
                tls,
                self._cfg.transport,
                is_client=False,
            )
        except Exception as exc:
            log.warning(
                "session handshake failed from %s:%s: %s: %s",
                peer[0],
                peer[1],
                type(exc).__name__,
                exc,
            )
            return

        self._sessions.add(session)
        task = asyncio.create_task(
            self._watch_session(session),
            name=f"listen-session:{session._tag}",
        )
        self._session_tasks.add(task)
        task.add_done_callback(self._session_tasks.discard)

        try:
            self._queue.put_nowait(session)
        except asyncio.QueueFull:
            # Queue is full: too many accepted-but-not-consumed sessions.
            # Close this one to refuse service.
            log.warning(
                "queue full, closing session peer=%s",
                session.peer_id,
            )
            self._sessions.discard(session)
            await session.close("queue_full")

    async def _watch_session(self, session: Session) -> None:
        with contextlib.suppress(Exception):
            await session.wait_closed()
        self._sessions.discard(session)
        log.info(
            "session ended peer=%s code=%s",
            session.peer_id,
            session.close_reason or "?",
        )

    async def __aiter__(self) -> AsyncIterator[Session]:
        if self._server is None:
            raise RuntimeError("listener not started")
        while not self._closing:
            try:
                session = await self._queue.get()
            except asyncio.CancelledError:
                return
            if session.closed:
                continue
            yield session

    async def close(self) -> None:
        if self._closing:
            await self._closed.wait()
            return
        self._closing = True

        # 1. Stop accepting new connections
        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await self._server.wait_closed()
            self._server = None

        # 2. Close live sessions (best-effort graceful)
        sessions = list(self._sessions)
        if sessions:
            await asyncio.gather(
                *(s.close("listener_shutdown") for s in sessions),
                return_exceptions=True,
            )

        # 3. Drain session tasks with grace
        if self._session_tasks:
            _, pending = await asyncio.wait(
                self._session_tasks,
                timeout=self._cfg.session_grace,
            )
            for t in pending:
                t.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

        self._closed.set()
        log.info("listener closed")

    async def wait_closed(self) -> None:
        await self._closed.wait()

    async def __aenter__(self) -> "Listener":
        await self.start()
        return self

    async def __aexit__(self, *exc) -> None:
        await self.close()


@dataclass(frozen=True, slots=True)
class DialerConfig:
    transport: TransportConfig = field(default_factory=TransportConfig)
    tls_policy: TlsPolicy = field(default_factory=lambda: DEFAULT_TLS_POLICY)
    ssl_context: ssl.SSLContext | None = None
    adapter_factory: Callable[[str], SpiffeAdapter] | None = None
    connect_timeout: float = 10.0
    server_hostname: str = "aegis"  # SNI; not used for identity


class Dialer:
    """Dials a peer, runs TLS+Session handshake, returns a live Session.

    Usage:
        async with Dialer(cfg) as d:
            session = await d.dial()
            stream = await session.open_stream("svc/x", hello_bytes)

    Reusable: `dial()` can be called multiple times (parallel sessions),
    or again after `close()`. Session pooling and reconnection are NOT
    this layer's job — build them on top.
    """

    def __init__(self, spec: NodeSpec | NodeConfig, cfg: DialerConfig = DialerConfig()) -> None:
        self._cfg = cfg
        self._spec = spec
        self._sessions: set[Session] = set()
        self._closing = False

    async def dial(self, target: str, *, timeout: float | None = None) -> Session:
        """Open one new Session to the configured peer."""
        if self._closing:
            raise TransportError(
                "DIALER_CLOSED",
                "dialer has been closed",
            )
        endpoint = _resolve_endpoint(self._spec, target)
        client_ssl = _resolve_client_ssl(self._spec, self._cfg)

        connect_timeout = timeout if timeout is not None else self._cfg.connect_timeout

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host=endpoint.host,
                    port=endpoint.port,
                    ssl=client_ssl,
                    server_hostname=self._cfg.server_hostname,
                    ssl_handshake_timeout=self._cfg.transport.handshake_timeout,
                ),
                timeout=connect_timeout,
            )
        except asyncio.TimeoutError:
            raise TransportError(
                "CONNECT_TIMEOUT",
                f"TCP connect to {endpoint.host}:{endpoint.port}",
            ) from None
        except Exception as exc:
            raise TransportError(
                "CONNECT_FAILED",
                f"{type(exc).__name__}: {exc}",
            ) from None

        try:
            tls = await TlsConnection.awrap(
                reader,
                writer,
                adapter=_resolve_client_adapter(self._spec, self._cfg, target, endpoint),
                policy=self._cfg.tls_policy,
            )
        except Exception as exc:
            raise TransportError(
                "TLS_VERIFY_FAILED",
                f"{type(exc).__name__}: {exc}",
            ) from None

        try:
            session = await Session.establish(
                tls,
                self._cfg.transport,
                is_client=True,
            )
        except Exception as exc:
            raise TransportError(
                "HANDSHAKE_FAILED",
                f"{type(exc).__name__}: {exc}",
            ) from None

        self._sessions.add(session)
        asyncio.create_task(
            self._watch(session),
            name=f"dial-watch:{session._tag}",
        )
        return session

    async def _watch(self, session: Session) -> None:
        with contextlib.suppress(Exception):
            await session.wait_closed()
        self._sessions.discard(session)

    async def close(self) -> None:
        if self._closing:
            return
        self._closing = True
        sessions = list(self._sessions)
        if sessions:
            await asyncio.gather(
                *(s.close("dialer_shutdown") for s in sessions),
                return_exceptions=True,
            )
        self._sessions.clear()

    async def __aenter__(self) -> "Dialer":
        return self

    async def __aexit__(self, *exc) -> None:
        await self.close()


async def serve(
    listener: Listener,
    handle_stream: Callable[["Stream"], Awaitable[None]],
    *,
    on_session_error: Callable[[Session, BaseException], None] | None = None,
) -> None:
    """Accept Sessions and their Streams forever, dispatching to a handler.

    This is the loop that every service on top of `Listener` needs, and
    the exact place where peer-disconnect mistakes hide. It:

      * treats UNAVAILABLE / CANCELLED on `session.accept()` as clean
        shutdown of the peer (returns from the session loop, not a crash)
      * spawns one task per stream (bounded by Session's own backpressure)
      * survives per-stream handler crashes without killing the session
      * propagates handler exceptions via `on_session_error` if provided
    """

    async def per_stream(stream: Stream) -> None:
        try:
            await handle_stream(stream)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.exception(
                "stream handler crashed peer=%s kind=%s",
                session.peer_id,
                stream.kind,
            )
            if on_session_error is not None:
                on_session_error(session, exc)
            with contextlib.suppress(Exception):
                stream.cancel("handler_crash")

    async def per_session(session: Session) -> None:
        while True:
            try:
                stream = await session.accept()
            except StreamError as exc:
                if exc.status in (Status.UNAVAILABLE, Status.CANCELLED):
                    return
                if exc.code in ("READ_CLOSED", "WRITE_CLOSED", "CONN_CLOSED", "PEER_CLOSE"):
                    return  # peer went away; classification may lag
                log.warning(
                    "session accept failed peer=%s: %s",
                    session.peer_id,
                    exc,
                )
                return
            except Exception as exc:
                log.exception(
                    "session accept crashed peer=%s",
                    session.peer_id,
                )
                if on_session_error is not None:
                    on_session_error(session, exc)
                return
            asyncio.create_task(
                per_stream(stream),
                name=f"stream:{session.peer_id}:{stream.kind}",
            )

    async for session in listener:
        asyncio.create_task(
            per_session(session),
            name=f"session-loop:{session.peer_id}",
        )

