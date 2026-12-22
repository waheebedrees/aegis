"""Serves a ServiceCatalog and opens outbound calls."""
from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, Protocol

from config.local_pki import NodeSpec

from libs.proto.channel import (
    Channel, ChannelConfig,TLVEntry, ChannelHello, ChannelCredentials,
      ByteStream, ChannelPolicy, ControlHandler, CredentialAuthenticator,

)
from libs.proto.contracts.contract import AuthSpec, MethodContract
from libs.proto.contracts.types import Req, Res
from libs.proto.errors import ChannelError, ProtocolError, RemoteError, Status
from libs.proto.net import Dialer
from libs.proto.rpc._core import (
    CLIENT_CALLS, SERVER_CALLS, DatagramServerCall, _BaseClientCall, _BaseServerCall, _CallCore,
)
from libs.proto.rpc.admission import AdmissionController
from libs.proto.rpc.builtin import install_builtins
from libs.proto.rpc.context import (
    DEFAULT_PROPAGATION_MARGIN_S, CallContext, activate_call, derive_outbound_context,
)
from libs.proto.rpc.interceptors import ClientCallInfo, ServerCallInfo, InterceptorChain, Interceptor, BaseInterceptor
from libs.proto.rpc.errors import CallError, RpcError, _HandlerFault
from libs.proto.rpc.registry import EMPTY_CATALOG, BoundMethod, ServiceCatalog
from libs.proto.stream.session import Session
from libs.proto.types import AuthKind, Idempotency, Mode

log = logging.getLogger(__name__)

HELLO_EXT_CONTRACT_DIGEST: Final = 0x1000
CORE_KINDS: Final = frozenset({"aegis.health/v1", "aegis.control/v1"})


class CapabilityAuthorizer(Protocol):
    def verify(self, channel: Channel, *, auth_spec: AuthSpec) -> frozenset[str] | None:
        """Return granted capabilities and scopes, or None if the credential is invalid."""
        ...

@dataclass(frozen=True, slots=True)
class MeshNodeConfig:
    max_concurrent_calls: int = 1024  # not yet passed to AdmissionController
    reserved_core_calls: int = 8      # not yet passed to AdmissionController
    max_deadline_ms: int = 300_000
    propagation_margin_s: float = DEFAULT_PROPAGATION_MARGIN_S
    channel_config: ChannelConfig | None = None


def validate_hello_against_contract(
    hello: ChannelHello, contract: MethodContract[Any, Any]
) -> None:
    spec = contract.spec
    if hello.mode is not spec.mode:
        raise RpcError(Status.INVALID_ARGUMENT, f"expected mode {spec.mode.name}")
    if hello.content_type != spec.content_type:
        raise RpcError(Status.UNSUPPORTED_MEDIA, f"expected content_type {spec.content_type!r}")
    if spec.idempotency is Idempotency.KEYED and not hello.idempotency_key:
        raise RpcError(Status.INVALID_ARGUMENT, f"{spec.method} requires an idempotency_key")
    lowest = 1 if spec.initial_credit else 0  # non-BIDI specs always have 0
    if not lowest <= hello.initial_credit <= spec.initial_credit:
        raise RpcError(
            Status.OUT_OF_RANGE, f"initial_credit must be {lowest}..{spec.initial_credit}"
        )


async def _fail(
    ch: Channel,
    status: Status,
    message: str = "",
    *,
    detail: bytes = b"",
    retry_after_ms: int = 0,
    not_executed: bool = False,
) -> None:
    if ch.send_closed:
        return
    with contextlib.suppress(TimeoutError, ChannelError):
        async with asyncio.timeout(2.0):
            await ch.fail(
                status, message, detail=detail, retry_after_ms=retry_after_ms,
                not_executed=not_executed, timeout=None,
            )


async def run_with_watchdog(ch: Channel, run: Callable[[], Awaitable[None]]) -> bool:
    """Run until done, channel termination or deadline. True if `run` completed.
    The task never outlives this function, even if the caller is cancelled."""
    remaining = ch.remaining_s()
    if remaining is not None and remaining <= 0:
        raise ProtocolError(Status.DEADLINE_EXCEEDED, "channel deadline")

    handler = asyncio.ensure_future(run())
    terminated = asyncio.ensure_future(ch.wait_terminated())
    try:
        done, _ = await asyncio.wait(
            {handler, terminated}, timeout=remaining, return_when=asyncio.FIRST_COMPLETED
        )
        if handler in done:
            handler.result()  # re-raise whatever the handler raised
            return True
        if not done:
            raise ProtocolError(Status.DEADLINE_EXCEEDED, "channel deadline")
        return False
    finally:
        pending = [t for t in (handler, terminated) if not t.done()]
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.wait(pending)


async def finalize_call(call: _BaseServerCall, contract: MethodContract[Any, Any]) -> None:
    ch: Channel = call._core.ch  # noqa: SLF001
    if ch.send_closed:
        return
    if contract.mode in (Mode.UNARY, Mode.CLIENT_STREAM):
        await _fail(ch, Status.INTERNAL, "handler produced no response")
        return
    if contract.mode is Mode.DATAGRAM:
        assert isinstance(call, DatagramServerCall)
        try:
            async with asyncio.timeout(ch.remaining_s()):
                async for _ in call.events():
                    pass
        except TimeoutError:
            raise ProtocolError(Status.DEADLINE_EXCEEDED, "channel deadline") from None
    if not ch.send_closed:
        await ch.end(Status.OK)





def _resolve(self, ch: Channel) -> BoundMethod:
    if ch.kind not in self.catalog.services:
        raise RpcError(Status.UNIMPLEMENTED, f"unknown service kind {ch.kind!r}")
    digest = ch.hello.extension(HELLO_EXT_CONTRACT_DIGEST)
    if digest is None and self.require_digest:
        raise RpcError(Status.INVALID_ARGUMENT, "missing contract digest")
    if digest is not None and len(digest) != 32:
        raise RpcError(Status.INVALID_ARGUMENT, "contract digest must be 32 bytes")
    bound = self.catalog.resolve(ch.kind, ch.method, digest)
    if bound is None:
        raise RpcError(Status.NOT_FOUND, f"unknown method or digest: {ch.kind}.{ch.method}")
    return bound


class MeshDispatcher:
    def __init__(
        self,
        *,
        spec: NodeSpec,
        catalog: ServiceCatalog | None = None,   # None -> client-only node
        config: MeshNodeConfig | None = None,
        interceptors: Sequence[Interceptor] = (),
        authenticator: CredentialAuthenticator | None = None,
        authorizer: CapabilityAuthorizer | None = None,  # your protocol, now wired
        on_control: ControlHandler | None = None,
        policy: ChannelPolicy | None = None,
        max_deadline_ms: int | None = None,
        require_digest: bool = True,
    ) -> None:
        self._spec = spec
        self.config = config or MeshNodeConfig()
        self.catalog = catalog if catalog is not None else ServiceCatalog({}, {})

        self.admission = AdmissionController()
        self.interceptors = InterceptorChain(interceptors)
        self.channel_config = self.config.channel_config or ChannelConfig()
        self.max_deadline_ms = (
            max_deadline_ms if max_deadline_ms is not None else self.config.max_deadline_ms
        )
        self.authenticator = authenticator
        self.on_control = on_control
        self.policy = policy
        self.require_digest = require_digest
        self._inflight: set[asyncio.Task[Any]] = set()
        self._closed = False
        self.catalog = install_builtins(self.catalog, self)

    def begin_drain(self) -> None:
        self._closed = True

    def _extract_digest(self, hello: ChannelHello) -> bytes | None:
        raw = hello.extension(HELLO_EXT_CONTRACT_DIGEST)
        if raw is not None:
            if len(raw) != 32:
                raise RpcError(Status.INVALID_ARGUMENT, "malformed 32-byte contract digest")
            return raw
        return None

  
    async def _dispatch(self, stream: ByteStream) -> None:
        # 1. Decode ChannelHello & authenticate initial credentials (§4.3)
        try:
            ch = await Channel.accept_channel(
                stream,
                config=self.channel_config,
                authenticator=self.authenticator,
                on_control=self.on_control,
                policy=self.policy,
            )
        except ProtocolError:
            return

        permit  = None
        started = False
        try:
            # 2. Admission + Drain (§15)
            permit = self.admission.try_acquire()
            if permit is None:
                raise RpcError(
                    Status.RESOURCE_EXHAUSTED,
                    "node at capacity",
                    retry_after_ms=self.admission.retry_after_ms,
                )
            if self.draining and ch.kind not in CORE_KINDS:
                raise RpcError(Status.UNAVAILABLE, "node draining")


            if ch.kind not in self.catalog:
                raise RpcError(Status.UNIMPLEMENTED, f"unknown service kind {ch.kind!r}")

            wire_digest = self._extract_digest(ch.hello)
            if self.require_digest and wire_digest is None:
                raise RpcError(Status.INVALID_ARGUMENT, "missing required contract digest extension")
            bound = self.catalog.resolve(ch.kind, ch.method, wire_digest)
            if bound is None:
                raise RpcError(Status.NOT_FOUND, f"unknown method or digest for {ch.kind}.{ch.method}")

            contract = bound.contract

            # 6. Verify mode & credit bounds
            if contract.mode is not ch.mode:
                raise RpcError(
                    Status.INVALID_ARGUMENT,
                    f"mode mismatch: expected {contract.mode.name}, got {ch.mode.name}",
                )
            if ch.hello.initial_credit > contract.initial_credit:
                raise RpcError(
                    Status.OUT_OF_RANGE,
                    f"initial_credit {ch.hello.initial_credit} exceeds contract max {contract.initial_credit}",
                )

            # 7. Clamp channel deadline to min(node max, contract.max_deadline_ms) (§22)
            eff_max_ms = min(self.max_deadline_ms, contract.max_deadline_ms)
            cap = time.monotonic() + (eff_max_ms / 1000.0)
            if ch.deadline is None or ch.deadline > cap:
                ch._deadline = cap  # noqa: SLF001


            # 9. Bind CallContext + typed ServerCall
            ctx = CallContext(
                channel=ch,
                contract=contract,
                credentials=ch.credentials,
            )
            core = _CallCore(
                ch,
                contract,
                metadata=ctx.metadata,
            )
            call = SERVER_CALLS[contract.mode](core)
            info = ServerCallInfo(ctx, core)

            async def invoke() -> None:
                nonlocal started
                info.pre_dispatch = False
                started = True
                with activate_call(ctx):
                    res = bound.handler(call)
                    if inspect.isawaitable(res):
                        await res

            # 10. Run server interceptors + handler + finalization under deadline watchdog
            await run_with_watchdog(ch, lambda: self.interceptors.run_server(info, invoke))
            
            await finalize_call(call, contract)

        except RpcError as rej:
            if not ch.send_closed:
                await _fail(
                    ch,
                    rej.status,
                    rej.message,
                    detail=rej.detail,
                    retry_after_ms=rej.retry_after_ms,
                    not_executed=not started,
                )
        except RemoteError:
            pass
        except _HandlerFault as fault:
            if not ch.send_closed:
                await _fail(ch, fault.status, fault.message, not_executed=False)
        except ProtocolError as err:
            if not ch.send_closed:
                await _fail(ch, err.status, err.detail, not_executed=not started)
        except ChannelError:
            pass
        except asyncio.CancelledError:
            if not ch.send_closed and ch._terminal_error is None:  # noqa: SLF001
                await _fail(ch, Status.CANCELLED, "cancelled", not_executed=not started)
            raise
        except Exception as exc:
            # §6.3: class name only, never leak stack trace
            if not ch.send_closed:
                await _fail(ch, Status.INTERNAL, type(exc).__name__, not_executed=not started)
        finally:
            if permit is not None:
                permit.release()
            with contextlib.suppress(TimeoutError, ChannelError):
                async with asyncio.timeout(2.0):
                    await ch.aclose()
            with contextlib.suppress(TimeoutError, ChannelError):
                async with asyncio.timeout(5.0):
                    await ch.wait_closed()

    @property
    def identity(self) -> str:
        return self._spec.spiffe_id

    @property
    def draining(self) -> bool:
        return self._closed

    def resume(self) -> None:
        self._closed = False

    async def close(self) -> None:
        self._closed = True
        pending = [t for t in self._inflight if not t.done()]
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)

    async def __aenter__(self) -> MeshDispatcher:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()


    async def handle_stream(self, stream: ByteStream) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._inflight.add(task)
        try:
            await self._dispatch(stream)
        finally:
            if task is not None:
                self._inflight.discard(task)

    async def drain(self, timeout_s: float | None = 5.0) -> None:
        self._closed = True
        pending = [t for t in self._inflight if not t.done()]
        if not pending:
            return
        _, still = await asyncio.wait(pending, timeout=timeout_s)
        for task in still:
            task.cancel()
        if still:
            await asyncio.gather(*still, return_exceptions=True)

