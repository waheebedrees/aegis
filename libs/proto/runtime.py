"""M2 — MeshNode runtime: server dispatch and client calls (spec §5).

MeshNode is the central runtime that:
  - Serves incoming channels, dispatching to registered service handlers
  - Makes outbound calls to remote services
  - Runs interceptor chains around every handler invocation

Transport details never leak above this layer.  Services program against
ServerCall / ClientCall, never against raw channels or streams.
"""

from __future__ import annotations
introducing  =
import asyncio
import contextlib
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from libs.proto.channel.channel import (
    Channel,
    ChannelConfig,
    accept_channel,
)
from libs.proto.channel.hello import ChannelHello, Mode
from libs.proto.codecs.codecs import CBOR, Codec, CodecRegistry, DEFAULT_CODECS
from libs.proto.errors import (
    ChannelError,
    ProtocolError,
    Status,
    to_channel_error,
)
from libs.proto.net import Dialer, Listener
from libs.proto.net import serve as _net_serve
from libs.proto.registry import Interceptor, MethodDef, ServiceRegistry
from libs.proto.stream.session import Session
from libs.proto.stream.stream import Stream
from config.local_pki import NodeSpec

log = logging.getLogger(__name__)

__all__ = [
    "ClientCall",
    "MeshConfig",
    "MeshNode",
    "ServerCall",
]


# ── Configuration ───────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class MeshConfig:
    """Tuning knobs for a MeshNode."""

    channel_config: ChannelConfig = field(default_factory=ChannelConfig)
    default_content_type: str = CBOR
    default_deadline_ms: int = 30_000
    max_concurrent_calls: int = 1024


# ── Call wrappers ───────────────────────────────────────────────────


class ServerCall:
    """Context for a server-side handler.

    Wraps a Channel with codec and method metadata so handlers never
    touch raw bytes or framing.
    """

    __slots__ = ("_channel", "_codec", "_method_def")

    def __init__(
        self,
        channel: Channel,
        codec: Codec,
        method_def: MethodDef,
    ) -> None:
        self._channel = channel
        self._codec = codec
        self._method_def = method_def

    # ── Properties ──────────────────────────────────────────────────

    @property
    def channel(self) -> Channel:
        return self._channel

    @property
    def peer_id(self) -> str:
        return self._channel.peer_id

    @property
    def kind(self) -> str:
        return self._channel.kind

    @property
    def method_name(self) -> str:
        return self._method_def.name

    @property
    def method_def(self) -> MethodDef:
        return self._method_def

    @property
    def hello(self) -> ChannelHello:
        return self._channel.hello

    @property
    def deadline(self) -> float | None:
        return self._channel.deadline

    @property
    def codec(self) -> Codec:
        return self._codec

    # ── Messaging ───────────────────────────────────────────────────

    async def recv(self, *, timeout: float | None = None) -> Any:
        """Receive and decode one message. Returns None at end-of-stream."""
        msg = await self._channel.recv_message(timeout=timeout)
        if msg is None:
            return None
        return self._codec.decode(msg.data)

    async def send(
        self,
        obj: Any,
        *,
        end: bool = False,
        timeout: float | None = None,
    ) -> None:
        """Encode and send one message."""
        raw = self._codec.encode(obj)
        await self._channel.send(raw, end=end, timeout=timeout)

    async def end(
        self,
        status: Status = Status.OK,
        message: str = "",
        *,
        timeout: float | None = None,
    ) -> None:
        """Send END terminal with the given status."""
        await self._channel.end(status, message, timeout=timeout)

    async def fail(
        self,
        status: Status,
        message: str = "",
        *,
        detail: bytes = b"",
        retry_after_ms: int = 0,
        timeout: float | None = None,
    ) -> None:
        """Send ERROR terminal."""
        await self._channel.fail(
            status,
            message,
            detail=detail,
            retry_after_ms=retry_after_ms,
            timeout=timeout,
        )

    def cancel(self, reason: str = "cancelled") -> None:
        self._channel.cancel(reason)

    # ── Iteration ───────────────────────────────────────────────────

    def __aiter__(self) -> ServerCall:
        return self

    async def __anext__(self) -> Any:
        result = await self.recv()
        if result is None:
            raise StopAsyncIteration
        return result


class ClientCall:
    """Context for a client-side call.

    Wraps a Channel with codec so callers never touch raw bytes.
    Use as an async context manager for automatic cleanup::

        async with await node.open(...) as call:
            await call.send(request)
            response = await call.recv()
    """

    __slots__ = ("_channel", "_codec", "_session")

    def __init__(
        self,
        channel: Channel,
        codec: Codec,
        session: Session | None = None,
    ) -> None:
        self._channel = channel
        self._codec = codec
        self._session = session

    # ── Properties ──────────────────────────────────────────────────

    @property
    def channel(self) -> Channel:
        return self._channel

    @property
    def peer_id(self) -> str:
        return self._channel.peer_id

    @property
    def codec(self) -> Codec:
        return self._codec

    # ── Messaging ───────────────────────────────────────────────────

    async def send(
        self,
        obj: Any,
        *,
        end: bool = False,
        timeout: float | None = None,
    ) -> None:
        raw = self._codec.encode(obj)
        await self._channel.send(raw, end=end, timeout=timeout)

    async def recv(self, *, timeout: float | None = None) -> Any:
        msg = await self._channel.recv_message(timeout=timeout)
        if msg is None:
            return None
        return self._codec.decode(msg.data)

    async def end(
        self,
        status: Status = Status.OK,
        message: str = "",
    ) -> None:
        await self._channel.end(status, message)

    def cancel(self, reason: str = "cancelled") -> None:
        self._channel.cancel(reason)

    async def aclose(self) -> None:
        await self._channel.aclose()

    # ── Iteration ───────────────────────────────────────────────────

    def __aiter__(self) -> ClientCall:
        return self

    async def __anext__(self) -> Any:
        result = await self.recv()
        if result is None:
            raise StopAsyncIteration
        return result

    async def __aenter__(self) -> ClientCall:
        return self

    async def __aexit__(self, exc_type: type | None, *_: Any) -> None:
        if exc_type is not None:
            self.cancel("aborted")
        else:
            await self.aclose()


# ── Interceptor chain runner ────────────────────────────────────────


async def _run_server_interceptors(
    call: ServerCall,
    interceptors: tuple[Interceptor, ...],
    handler: Callable[..., Awaitable[None]],
) -> None:
    """Walk the interceptor chain, then invoke the handler."""
    if not interceptors:
        await handler(call)
        return

    async def nxt(c: ServerCall) -> None:
        await _run_server_interceptors(c, interceptors[1:], handler)

    await interceptors[0].server(call, nxt)


async def _run_client_interceptors(
    call: ClientCall,
    interceptors: tuple[Interceptor, ...],
    handler: Callable[..., Awaitable[None]],
) -> None:
    if not interceptors:
        await handler(call)
        return

    async def nxt(c: ClientCall) -> None:
        await _run_client_interceptors(c, interceptors[1:], handler)

    await interceptors[0].client(call, nxt)


# ── MeshNode ────────────────────────────────────────────────────────


class MeshNode:
    """Owns listeners, outbound connections, registries, and dispatch.

    Server side::

        node = MeshNode(spec, services, codecs)
        await node.serve()

    Client side::

        result = await node.call(target, "svc/v1", "Method", request)
    """

    def __init__(
        self,
        spec: NodeSpec,
        service_registry: ServiceRegistry,
        codec_registry: CodecRegistry | None = None,
        interceptors: tuple[Interceptor, ...] = (),
        config: MeshConfig | None = None,
    ) -> None:
        self._spec = spec
        self._services = service_registry
        self._codecs = (
            codec_registry if codec_registry is not None else DEFAULT_CODECS
        )
        self._interceptors = interceptors
        self._config = config if config is not None else MeshConfig()
        self._dialer: Dialer | None = None
        self._listener: Listener | None = None
        self._draining = False
        self._shutdown_event = asyncio.Event()

    # ── Identity ────────────────────────────────────────────────────

    @property
    def identity(self) -> str:
        return self._spec.spiffe_id

    @property
    def services(self) -> ServiceRegistry:
        return self._services

    @property
    def codecs(self) -> CodecRegistry:
        return self._codecs

    @property
    def draining(self) -> bool:
        return self._draining

    @property
    def listener(self) -> Listener | None:
        return self._listener

    # ── Server ──────────────────────────────────────────────────────

    async def serve(self) -> None:
        """Start serving incoming connections. Blocks until shutdown."""
        self._listener = Listener(self._spec)
        try:
            await self._listener.start()
            log.info("MeshNode serving on %s", self._listener.address)
            await _net_serve(self._listener, self._handle_stream)
        finally:
            if self._listener is not None:
                await self._listener.close()
                self._listener = None

    async def _handle_stream(
        self, session: Session, stream: Stream
    ) -> None:
        """Dispatch one incoming stream to the right service handler."""
        kind = stream.kind

        # 1. Resolve service by kind
        svc = self._services.resolve(kind)
        if svc is None:
            log.debug(
                "unknown service kind=%s peer=%s", kind, session.peer_id
            )
            stream.cancel(f"unsupported_protocol:{kind}"[:64])
            return

        # 2. Accept channel — decode ChannelHello
        try:
            channel = await accept_channel(
                stream, config=self._config.channel_config
            )
        except ProtocolError as exc:
            log.warning(
                "bad channel hello kind=%s peer=%s: %s",
                kind,
                session.peer_id,
                exc,
            )
            with contextlib.suppress(Exception):
                stream.cancel("bad_hello")
            return

        hello = channel.hello

        # 3. Reject if draining
        if self._draining:
            with contextlib.suppress(Exception):
                await channel.fail(Status.UNAVAILABLE, "node draining")
            return

        # 4. Resolve method
        method_def = svc.methods.get(hello.method)
        if method_def is None:
            with contextlib.suppress(Exception):
                await channel.fail(
                    Status.NOT_FOUND,
                    f"unknown method {hello.method}"[:64],
                )
            return

        # 5. Validate mode
        if hello.mode != method_def.mode:
            with contextlib.suppress(Exception):
                await channel.fail(
                    Status.INVALID_ARGUMENT,
                    f"mode mismatch: {hello.mode.name} vs {method_def.mode.name}"[
                        :64
                    ],
                )
            return

        # 6. Negotiate codec
        try:
            codec = self._codecs.negotiate(
                hello.content_type, hello.accept_types
            )
        except ProtocolError:
            with contextlib.suppress(Exception):
                await channel.fail(
                    Status.UNSUPPORTED_MEDIA,
                    f"no codec for {hello.content_type}"[:64],
                )
            return

        # 7. Build ServerCall and run handler through interceptor chain
        call = ServerCall(channel, codec, method_def)
        try:
            await _run_server_interceptors(
                call, self._interceptors, method_def.handler
            )
        except ChannelError:
            pass  # already terminal
        except Exception:
            log.exception(
                "handler crashed kind=%s method=%s peer=%s",
                kind,
                hello.method,
                session.peer_id,
            )
            with contextlib.suppress(Exception):
                await channel.fail(Status.INTERNAL, "handler error")
        finally:
            with contextlib.suppress(Exception):
                await channel.aclose()

    # ── Client ──────────────────────────────────────────────────────

    async def call(
        self,
        target: str,
        kind: str,
        method_name: str,
        request: Any,
        *,
        deadline_ms: int | None = None,
        content_type: str | None = None,
        idempotency_key: bytes = b"",
        timeout: float | None = None,
    ) -> Any:
        """Unary RPC: send one request, receive one response."""
        ct = content_type or self._config.default_content_type
        dl = (
            deadline_ms
            if deadline_ms is not None
            else self._config.default_deadline_ms
        )

        hello = ChannelHello(
            mode=Mode.UNARY,
            method=method_name,
            content_type=ct,
            deadline_ms=dl,
            idempotency_key=idempotency_key,
        )

        session = await self._dial(target, timeout=timeout)
        try:
            channel = await Channel.open_channel(
                session,
                kind,
                hello,
                config=self._config.channel_config,
            )
            codec = self._codecs.require(ct)
            raw = codec.encode(request)
            await channel.send(raw, end=True, timeout=timeout)
            msg = await channel.recv_message(timeout=timeout)
            if msg is None:
                return None
            return codec.decode(msg.data)
        finally:
            with contextlib.suppress(Exception):
                await session.close("call_done")

    async def open(
        self,
        target: str,
        kind: str,
        method_name: str,
        *,
        mode: Mode,
        deadline_ms: int | None = None,
        content_type: str | None = None,
        timeout: float | None = None,
    ) -> ClientCall:
        """Open a streaming channel. Returns a ClientCall for the caller
        to drive. Use as a context manager for automatic cleanup."""
        ct = content_type or self._config.default_content_type
        dl = (
            deadline_ms
            if deadline_ms is not None
            else self._config.default_deadline_ms
        )

        hello = ChannelHello(
            mode=mode,
            method=method_name,
            content_type=ct,
            deadline_ms=dl,
        )

        session = await self._dial(target, timeout=timeout)
        channel = await Channel.open_channel(
            session,
            kind,
            hello,
            config=self._config.channel_config,
        )
        codec = self._codecs.require(ct)
        return ClientCall(channel, codec, session=session)

    async def publish(
        self,
        target: str,
        kind: str,
        event: Any,
        *,
        content_type: str | None = None,
        timeout: float | None = None,
    ) -> None:
        """DATAGRAM fire-and-forget: send one event, no reply."""
        ct = content_type or self._config.default_content_type

        hello = ChannelHello(
            mode=Mode.DATAGRAM,
            method="",
            content_type=ct,
        )

        session = await self._dial(target, timeout=timeout)
        try:
            channel = await Channel.open_channel(
                session,
                kind,
                hello,
                config=self._config.channel_config,
            )
            codec = self._codecs.require(ct)
            raw = codec.encode(event)
            await channel.send(raw, end=True, timeout=timeout)
        finally:
            with contextlib.suppress(Exception):
                await session.close("publish_done")

    async def _dial(
        self, target: str, *, timeout: float | None = None
    ) -> Session:
        """Dial a peer. M5 will add session pooling."""
        if self._dialer is None:
            self._dialer = Dialer(self._spec)
        return await self._dialer.dial(target, timeout=timeout)

    # ── Lifecycle ───────────────────────────────────────────────────

    def drain(self, reason: str = "") -> None:
        """Stop accepting new channels. Existing channels continue."""
        self._draining = True
        log.info("MeshNode draining: %s", reason or "(no reason)")

    def resume(self) -> None:
        """Resume accepting channels after drain."""
        self._draining = False
        log.info("MeshNode resumed")

    async def shutdown(
        self, reason: str = "", *, grace: float = 5.0
    ) -> None:
        """Graceful shutdown: drain → close listener → close dialer."""
        self._draining = True
        log.info("MeshNode shutting down: %s", reason or "(no reason)")
        if self._listener is not None:
            await self._listener.close()
            self._listener = None
        if self._dialer is not None:
            await self._dialer.close()
            self._dialer = None
        self._shutdown_event.set()

    async def close(self) -> None:
        """Alias for shutdown("close")."""
        await self.shutdown("close")

    async def __aenter__(self) -> MeshNode:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()
