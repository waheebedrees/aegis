"""Serves a ServiceCatalog and opens outbound calls."""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import inspect
import logging
import time


from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, Protocol

from libs.proto.authz.capability import CapabilityVerifier
from libs.proto.authz.channel_authz import accept_authorized_channel
from libs.proto.channel import (
    Channel, ChannelConfig, ChannelHello,
      ByteStream, ChannelPolicy, ControlHandler, CredentialAuthenticator,

)
from libs.proto.contracts.contract import AuthSpec, MethodContract
from libs.proto.errors import RETRYABLE, ChannelError, ProtocolError, RemoteError, Status
from libs.proto.net import Dialer, Listener, serve as _net_serve
from libs.proto.rpc._core import (
    CLIENT_CALLS, SERVER_CALLS, DatagramServerCall, UnaryServerCall, _BaseServerCall, _CallCore,
)
from libs.proto.rpc.admission import AdmissionController, Plane
from libs.proto.rpc.builtin import CORE_KINDS, install_builtins
from libs.proto.rpc.context import (
    DEFAULT_PROPAGATION_MARGIN_S, CallContext, activate_call, 
)
from libs.proto.rpc.idempotency import (
    IdempotencyScope,
    IdempotencyState,
    IdempotencyStore,
    InMemoryIdempotencyStore,
    fingerprint_payload,
)
from libs.proto.rpc.interceptors import  ServerCallInfo, InterceptorChain, Interceptor, BaseInterceptor
from libs.proto.rpc.errors import  RpcError, _HandlerFault
from libs.proto.rpc.policy import AuthorizationRequest, CallPolicy
from libs.proto.rpc.registry import  BoundMethod, ServiceCatalog
from libs.proto.stream.session import Session
from libs.proto.types import  AuthKind, Idempotency, Mode

log = logging.getLogger(__name__)

HELLO_EXT_CONTRACT_DIGEST: Final = 0x1000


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
    detail: bytes | str = b"",
    retry_after_ms: int = 0,
    not_executed: bool = False,
) -> None:
    if ch.send_closed:
        return
    raw_detail = detail.encode("utf-8") if isinstance(detail, str) else (detail or b"")
    with contextlib.suppress(TimeoutError, ChannelError):
        async with asyncio.timeout(2.0):
            await ch.fail(
                status, message, detail=raw_detail, retry_after_ms=retry_after_ms,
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



class _IdempotentReplay(BaseException):
    """Internal control-flow signal: cached KEYED outcome already replayed."""


class _KeyedUnaryCall(UnaryServerCall[Any, Any]):
    """UnaryServerCall wrapper enforcing KEYED idempotency (§11.2)."""

    __slots__ = ("_completed", "_owns_slot", "_scope", "_store")

    def __init__(
        self,
        core: _CallCore[Any, Any],
        store: IdempotencyStore,
        scope: IdempotencyScope,
    ) -> None:
        super().__init__(core)
        self._store = store
        self._scope = scope
        self._owns_slot = False
        self._completed = False

    async def request(self) -> Any:
        req = await super().request()
        fp = hashlib.sha256(self._core.contract.encode_request(req)).digest()
        decision = self._store.try_begin(self._scope, fp)
        if decision.state is IdempotencyState.NEW:
            self._owns_slot = True
            return req
        if decision.state is IdempotencyState.IN_PROGRESS:
            raise RpcError(
                Status.ABORTED,
                "idempotency key in progress",
                retry_after_ms=self._store.retry_after_ms,
            )
        if decision.state is IdempotencyState.CONFLICT:
            raise RpcError(Status.FAILED_PRECONDITION, "idempotency key reused")
        outcome = decision.outcome
        assert outcome is not None
        if outcome.error_status is not None:
            raise RpcError(
                outcome.error_status,
                outcome.error_message,
                detail=outcome.error_detail,
            )
        await super().respond(outcome.response, trailers=outcome.trailers)
        self._completed = True
        raise _IdempotentReplay()

    async def respond(self, response: Any, *, trailers: Mapping[int, bytes] | None = None) -> None:
        await super().respond(response, trailers=trailers)
        if self._owns_slot:
            self._store.complete(self._scope, response, trailers=trailers)
            self._completed = True


class MeshDispatcher:
    def __init__(
        self,
        *,
        catalog: ServiceCatalog | None = None, 
        config: MeshNodeConfig | None = None,
        interceptors: Sequence[Interceptor] = (),
        authenticator: CredentialAuthenticator | None = None,
        verifier: CapabilityVerifier | None = None,
        authorizer: CapabilityAuthorizer | None = None,
        call_policy: CallPolicy | None = None,
        idempotency_store: IdempotencyStore | None = None,
        on_control: ControlHandler | None = None,
        policy: ChannelPolicy | None = None,
        max_deadline_ms: int | None = None,
        require_digest: bool = True,
    ) -> None:
        self.config = config or MeshNodeConfig()
        self.catalog = catalog if catalog is not None else ServiceCatalog({}, {})
        self.admission = AdmissionController()
        self.interceptors = InterceptorChain(interceptors)
        self.channel_config = self.config.channel_config or ChannelConfig()
        self.max_deadline_ms = (
            max_deadline_ms if max_deadline_ms is not None else self.config.max_deadline_ms
        )
        self.authenticator = authenticator
        self.verifier = verifier
        self.listener = None  
        self.authorizer = authorizer
        self.call_policy = call_policy
        self.idempotency_store: IdempotencyStore = idempotency_store or InMemoryIdempotencyStore()
        self.on_control = on_control
        self.policy = policy
        self.require_digest = require_digest
        self._inflight: set[asyncio.Task[Any]] = set()
        self._closed = False
        self.catalog = install_builtins(self.catalog, self)

    def begin_drain(self) -> None:
        self._closed = True
    
    def resolve(self, ch: Channel) -> BoundMethod:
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

    async def serve(
        self,
        listener: Listener,
        *,
        on_session_error: Callable[[Session, BaseException], None] | None = None,
    ) -> None:
        """Accept incoming sessions and streams from `listener` and dispatch RPCs."""
        self.listener = listener
        await _net_serve(self.listener, self.handle_stream, on_session_error=on_session_error)

    async def handle_stream(self, stream: ByteStream) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._inflight.add(task)
        try:
            await self._dispatch(stream)
        finally:
            if task is not None:
                self._inflight.discard(task)

    async def _dispatch(self, stream: ByteStream) -> None:
        # 1. Decode ChannelHello & authenticate initial credentials (§4.3)
        try:
            if self.verifier is not None:
                ch = await accept_authorized_channel(
                    stream,
                    self.verifier,
                    config=self.channel_config,
                    on_control=self.on_control,
                    policy=self.policy,
                )
            else:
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
        keyed_call: _KeyedUnaryCall | None = None
        try:
            # 2. Admission + Drain (§15)
            plane = Plane.CORE if ch.kind in CORE_KINDS else Plane.RPC
            permit = self.admission.try_acquire(plane)
            if permit is None:
                raise RpcError(
                    Status.RESOURCE_EXHAUSTED,
                    "node at capacity",
                    retry_after_ms=self.admission.retry_after_ms,
                )
            if self.draining and ch.kind not in CORE_KINDS:
                raise RpcError(Status.UNAVAILABLE, "node draining")

            bound  = self.resolve(ch)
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

            # 8. Pre-handler policy / capability authorization
            if self.call_policy is not None:
                decision = await self.call_policy.authorize(
                    AuthorizationRequest(
                        peer_id=ch.peer_id,
                        credentials=ch.credentials,
                        kind=ch.kind,
                        contract=contract,
                        hello=ch.hello,
                    )
                )
                ctx.metadata["authz_decision"] = decision
            elif self.authorizer is not None:
                scopes = self.authorizer.verify(ch, auth_spec=contract.auth)
                if scopes is None:
                    raise RpcError(Status.PERMISSION_DENIED, "capability denied")
                if contract.required_scopes and not set(contract.required_scopes).issubset(scopes):
                    raise RpcError(Status.PERMISSION_DENIED, "missing required scopes")
                ctx.metadata["granted_scopes"] = scopes

            core = _CallCore(
                ch,
                contract,
                metadata=ctx.metadata,
            )
            if contract.idempotency is Idempotency.KEYED and contract.mode is Mode.UNARY:
                scope: IdempotencyScope = (
                    ch.peer_id,
                    ch.kind,
                    contract.method,
                    ch.hello.idempotency_key,
                )
                keyed_call = _KeyedUnaryCall(core, self.idempotency_store, scope)
                call: _BaseServerCall = keyed_call
            else:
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
            try:
                await run_with_watchdog(ch, lambda: self.interceptors.run_server(info, invoke))
            except _IdempotentReplay:
                return

            await finalize_call(call, contract)

        except RpcError as rej:
            if keyed_call is not None and keyed_call._owns_slot and not keyed_call._completed:
                if rej.status in RETRYABLE:
                    self.idempotency_store.release(keyed_call._scope)
                else:
                    self.idempotency_store.fail(
                        keyed_call._scope, rej.status, rej.message, detail=rej.detail
                    )
                keyed_call._completed = True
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
            if keyed_call is not None and keyed_call._owns_slot and not keyed_call._completed:
                if fault.status in RETRYABLE:
                    self.idempotency_store.release(keyed_call._scope)
                else:
                    self.idempotency_store.fail(keyed_call._scope, fault.status, fault.message)
                keyed_call._completed = True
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
            if keyed_call is not None and keyed_call._owns_slot and not keyed_call._completed:
                self.idempotency_store.fail(keyed_call._scope, Status.INTERNAL, type(exc).__name__)
                keyed_call._completed = True
            if not ch.send_closed:
                await _fail(ch, Status.INTERNAL, type(exc).__name__, not_executed=not started)
        finally:
            if keyed_call is not None and keyed_call._owns_slot and not keyed_call._completed:
                self.idempotency_store.release(keyed_call._scope)
            if permit is not None:
                permit.release()
            if not ch.send_closed:
                with contextlib.suppress(TimeoutError, ChannelError):
                    async with asyncio.timeout(2.0):
                        await ch.aclose()
            with contextlib.suppress(TimeoutError, ChannelError):
                async with asyncio.timeout(5.0):
                    await ch.wait_closed()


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

