from __future__ import annotations

from dataclasses import dataclass, field
from typing import Awaitable, Callable, Protocol, runtime_checkable, NoReturn, Sequence, Any

from libs.proto.contracts.contract import MethodContract, MethodSpec, AuthSpec
from libs.proto.errors import Status

from libs.proto.channel.hello import ChannelHello
from libs.proto.rpc._core import _CallCore
from libs.proto.rpc.context import CallContext
from libs.proto.channel._common import EOF, ChannelCredentials

from libs.proto. stream.session import Session
from libs.proto.rpc.errors import RpcError, CallError , _HandlerFault

NextFn = Callable[[], Awaitable[Any]]


@dataclass(slots=True)
class ClientCallInfo:
    target: str
    kind: str
    hello: ChannelHello
    contract: MethodContract[Any, Any]
    metadata: dict[str, Any] = field(default_factory=dict)
    headers: list[Any] = field(default_factory=list)


class ServerCallInfo:
    """View passed to server interceptors; pre-handler fail() emits NOT_EXECUTED."""

    __slots__ = ("_core", "_ctx", "pre_dispatch")

    def __init__(self, ctx: CallContext, core: _CallCore) -> None:
        self._ctx = ctx
        self._core = core
        self.pre_dispatch = True

    @property
    def peer_id(self) -> str:
        return self._ctx.peer_id

    @property
    def hello(self) -> ChannelHello:
        return self._ctx.hello

    @property
    def contract(self) -> MethodContract[Any, Any]:
        return self._ctx.contract

    @property
    def method(self) -> MethodSpec:
        return self._ctx.contract.spec

    @property
    def credentials(self) -> ChannelCredentials:
        return self._ctx.credentials

    @property
    def metadata(self) -> dict[str, Any]:
        return self._ctx.metadata

    @property
    def remaining_s(self) -> float | None:
        return self._ctx.remaining_s()

    async def fail(
        self,
        status: Status,
        message: str = "",
        *,
        detail: bytes =b"",
        retry_after_ms: int = 0,
    ) -> NoReturn:
        if self.pre_dispatch:
            encoded = self._core.encode_detail(detail)
            raise RpcError(
                status,
                message,
                detail=encoded,
                retry_after_ms=retry_after_ms,
            )
        await self._core.fail_wire(
            status,
            message,
            detail=detail,
            retry_after_ms=retry_after_ms,
        )
        raise _HandlerFault(status, message)


class Interceptor(Protocol):
    async def server(self, call: ServerCallInfo, nxt: NextFn) -> None: ...
    async def client(self, call: ClientCallInfo, nxt: NextFn) -> Any: ...


class BaseInterceptor:
    async def server(self, call: ServerCallInfo, nxt: NextFn) -> None:
        await nxt()

    async def client(self, call: ClientCallInfo, nxt: NextFn) -> Any:
        return await nxt()


@runtime_checkable
class CapabilityAuthorizer(Protocol):
    """Verifies capability/capchain tokens carried in ChannelCredentials."""

    def verify(
        self,
        peer_id: str,
        open_token: bytes,
        open_pop: bytes,
        channel_binding: bytes,
        *,
        auth_spec: AuthSpec,
    ) -> frozenset[str] | None:
        """Return granted capability/scope strings, or None if invalid / untrusted."""
        ...


class InterceptorChain:
    def __init__(self, interceptors: Sequence[Interceptor] = ()) -> None:
        self._interceptors = tuple(interceptors)

    async def run_server(self, info: ServerCallInfo, endpoint: NextFn) -> None:
        chain: NextFn = endpoint
        for interceptor in reversed(self._interceptors):
            prev = chain

            async def step(ic: Interceptor = interceptor, nxt: NextFn = prev) -> None:
                await ic.server(info, nxt)

            chain = step
        await chain()

    async def run_client(self, info: ClientCallInfo, endpoint: NextFn) -> Any:
        chain: NextFn = endpoint
        for interceptor in reversed(self._interceptors):
            prev = chain

            async def step(ic: Interceptor = interceptor, nxt: NextFn = prev) -> Any:
                return await ic.client(info, nxt)

            chain = step
        return await chain()
