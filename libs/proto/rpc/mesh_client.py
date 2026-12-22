from __future__ import annotations


from config.local_pki import NodeSpec
from libs.proto.channel.channel import Channel, ChannelConfig
from libs.proto.channel.hello import ChannelHello
from libs.proto.channel.tlv import TLVEntry
from libs.proto.contracts.contract import MethodContract
from libs.proto.contracts.types import Req, Res
from libs.proto.errors import Status
from libs.proto.net import Dialer
from libs.proto.rpc._core import _CallCore
from libs.proto.rpc._core import (
    BidiClientCall,
    ClientStreamClientCall,
    DatagramClientCall,
    ServerStreamClientCall,
    UnaryClientCall,
    _BaseClientCall,
    CLIENT_CALLS,
)
from libs.proto.rpc.errors import CallError
from libs.proto.stream.session import Session
from libs.proto.types import Idempotency, Mode
from libs.proto.rpc.context import derive_outbound_context
from libs.proto.rpc.interceptors import ClientCallInfo, InterceptorChain

from typing import Any, cast

from ._compat import make_hello 

HELLO_EXT_CONTRACT_DIGEST: int = 0x1000


class MeshClient:
    def __init__(self, spec: NodeSpec) -> None:
        self._spec = spec
        self._dialer: Dialer | None = None

    async def __aenter__(self) -> MeshClient:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    async def close(self) -> None:
        if self._dialer is not None:
            await self._dialer.close()
            self._dialer = None

    async def _dial(self, target: str, *, timeout: float | None = None) -> Session:
        """Dial a peer. M5 will add session pooling."""
        if self._dialer is None:
            self._dialer = Dialer(self._spec)
        return await self._dialer.dial(target, timeout=timeout)

    # ── Shared open path ────────────────────────────────────────────────

    async def _open_impl(
        self,
        target: str,
        *,
        kind: str,
        contract: MethodContract[Any, Any],
        deadline_s: float | None = None,
        idempotency_key: bytes = b"",
        traceparent: str | None = None,
        correlation_id: bytes | None = None,
        priority: int | None = None,
        token: bytes = b"",
        pop: bytes = b"",
        config: ChannelConfig | None = None,
        interceptors: InterceptorChain | None = None,
        headers: tuple[TLVEntry, ...] = (),
        initial_credit: int = 0,
    ) -> Any:
        """Shared open path. Mode validation lives in the public ``open_*`` wrappers."""

        # 1. Idempotency requirement
        if contract.idempotency is Idempotency.KEYED and not idempotency_key:
            raise CallError(
                Status.INVALID_ARGUMENT,
                f"{contract.method} requires an idempotency_key",
            )

        # 2. Outbound context inheritance (§13.3)
        deadline_ms, tp, corr_id, prio = derive_outbound_context(
            requested_deadline_s=deadline_s,
            requested_traceparent=traceparent,
            requested_correlation_id=correlation_id,
            requested_priority=priority,
            max_deadline_ms=contract.max_deadline_ms,
        )

        # 3. Build hello: contract digest reserved, caller headers appended
        extensions: list[TLVEntry] = [
            TLVEntry(HELLO_EXT_CONTRACT_DIGEST, contract.digest),
        ]
        for hdr in headers:
            if hdr.tag == HELLO_EXT_CONTRACT_DIGEST:
                raise CallError(
                    Status.INVALID_ARGUMENT,
                    "caller may not override contract digest extension",
                )
            extensions.append(hdr)

        hello = make_hello(
            mode=contract.mode,
            method=contract.method,
            content_type=contract.content_type,
            deadline_ms=deadline_ms,
            correlation_id=corr_id,
            traceparent=tp,
            idempotency_key=idempotency_key,
            priority=prio,
            initial_credit=initial_credit,
            extensions=tuple(extensions),
        )

        info = ClientCallInfo(
            target=target,
            kind=kind,
            hello=hello,
            contract=contract,
        )
        session = await self._dial(target)

        async def _open() -> _BaseClientCall:
            ch = await Channel.open_channel(
                session,
                kind=kind,
                hello=info.hello,
                token=token,
                pop=pop,
                config=config,
            )

            # BIDI: fail fast if server accepted a credit-less channel
            if contract.mode is Mode.BIDI and contract.initial_credit > 0:
                if ch.hello.initial_credit < 1:
                    await ch.aclose()
                    raise CallError(
                        Status.FAILED_PRECONDITION,
                        "server accepted BIDI channel with zero initial_credit",
                    )

            core = _CallCore(ch, contract=contract)
            call_cls = CLIENT_CALLS.get(contract.mode)
            if call_cls is None:
                await ch.aclose()
                raise CallError(
                    Status.UNIMPLEMENTED,
                    f"no client call implementation for mode {contract.mode.name}",
                )
            return call_cls(core)

        if interceptors is not None:
            return await interceptors.run_client(info, _open)  # type: ignore[no-any-return]
        return await _open()

    # ── Mode-specific openers ───────────────────────────────────────────

    async def open_unary(
        self,
        target: str,
        *,
        kind: str,
        contract: MethodContract[Req, Res],
        deadline_s: float | None = None,
        idempotency_key: bytes = b"",
        traceparent: str | None = None,
        correlation_id: bytes | None = None,
        priority: int | None = None,
        token: bytes = b"",
        pop: bytes = b"",
        config: ChannelConfig | None = None,
        interceptors: InterceptorChain | None = None,
        headers: tuple[TLVEntry, ...] = (),
    ) -> UnaryClientCall[Req, Res]:
        """UNARY: ``resp = await call(request)``."""
        if contract.mode is not Mode.UNARY:
            raise CallError(
                Status.INVALID_ARGUMENT,
                f"open_unary requires UNARY contract, got {contract.mode.name}",
            )
        if contract.response is None:
            raise CallError(
                Status.INVALID_ARGUMENT,
                f"{contract.method}: UNARY contract must declare a response",
            )
        return cast(
            UnaryClientCall[Req, Res],
            await self._open_impl(
                target,
                kind=kind,
                contract=contract,
                deadline_s=deadline_s,
                idempotency_key=idempotency_key,
                traceparent=traceparent,
                correlation_id=correlation_id,
                priority=priority,
                token=token,
                pop=pop,
                config=config,
                interceptors=interceptors,
                headers=headers,
            ),
        )

    async def open_server_stream(
        self,
        target: str,
        *,
        kind: str,
        contract: MethodContract[Req, Res],
        deadline_s: float | None = None,
        idempotency_key: bytes = b"",
        traceparent: str | None = None,
        correlation_id: bytes | None = None,
        priority: int | None = None,
        token: bytes = b"",
        pop: bytes = b"",
        config: ChannelConfig | None = None,
        interceptors: InterceptorChain | None = None,
        headers: tuple[TLVEntry, ...] = (),
    ) -> ServerStreamClientCall[Req, Res]:
        """SERVER_STREAM: ``async for msg in call.stream(request)``."""
        if contract.mode is not Mode.SERVER_STREAM:
            raise CallError(
                Status.INVALID_ARGUMENT,
                f"open_server_stream requires SERVER_STREAM contract, "
                f"got {contract.mode.name}",
            )
        if contract.response is None:
            raise CallError(
                Status.INVALID_ARGUMENT,
                f"{contract.method}: SERVER_STREAM contract must declare a response",
            )
        return cast(
            ServerStreamClientCall[Req, Res],
            await self._open_impl(
                target,
                kind=kind,
                contract=contract,
                deadline_s=deadline_s,
                idempotency_key=idempotency_key,
                traceparent=traceparent,
                correlation_id=correlation_id,
                priority=priority,
                token=token,
                pop=pop,
                config=config,
                interceptors=interceptors,
                headers=headers,
            ),
        )

    async def open_client_stream(
        self,
        target: str,
        *,
        kind: str,
        contract: MethodContract[Req, Res],
        deadline_s: float | None = None,
        idempotency_key: bytes = b"",
        traceparent: str | None = None,
        correlation_id: bytes | None = None,
        priority: int | None = None,
        token: bytes = b"",
        pop: bytes = b"",
        config: ChannelConfig | None = None,
        interceptors: InterceptorChain | None = None,
        headers: tuple[TLVEntry, ...] = (),
    ) -> ClientStreamClientCall[Req, Res]:
        """CLIENT_STREAM: ``await call.send(req)`` ×N, then ``await call.response()``."""
        if contract.mode is not Mode.CLIENT_STREAM:
            raise CallError(
                Status.INVALID_ARGUMENT,
                f"open_client_stream requires CLIENT_STREAM contract, "
                f"got {contract.mode.name}",
            )
        if contract.response is None:
            raise CallError(
                Status.INVALID_ARGUMENT,
                f"{contract.method}: CLIENT_STREAM contract must declare a response",
            )
        return cast(
            ClientStreamClientCall[Req, Res],
            await self._open_impl(
                target,
                kind=kind,
                contract=contract,
                deadline_s=deadline_s,
                idempotency_key=idempotency_key,
                traceparent=traceparent,
                correlation_id=correlation_id,
                priority=priority,
                token=token,
                pop=pop,
                config=config,
                interceptors=interceptors,
                headers=headers,
            ),
        )

    async def open_bidi(
        self,
        target: str,
        *,
        kind: str,
        contract: MethodContract[Req, Res],
        initial_credit: int | None = None,
        deadline_s: float | None = None,
        idempotency_key: bytes = b"",
        traceparent: str | None = None,
        correlation_id: bytes | None = None,
        priority: int | None = None,
        token: bytes = b"",
        pop: bytes = b"",
        config: ChannelConfig | None = None,
        interceptors: InterceptorChain | None = None,
        headers: tuple[TLVEntry, ...] = (),
    ) -> BidiClientCall[Req, Res]:
        """BIDI: ``await call.send(req)`` + ``async for msg in call.responses()``.

        ``initial_credit`` (optional) overrides ``contract.initial_credit`` and must
        lie in ``1..contract.initial_credit``. Pass ``None`` to use the contract default.
        """
        if contract.mode is not Mode.BIDI:
            raise CallError(
                Status.INVALID_ARGUMENT,
                f"open_bidi requires BIDI contract, got {contract.mode.name}",
            )
        if contract.response is None:
            raise CallError(
                Status.INVALID_ARGUMENT,
                f"{contract.method}: BIDI contract must declare a response",
            )

        if initial_credit is None:
            credit = contract.initial_credit
        else:
            if contract.initial_credit == 0:
                raise CallError(
                    Status.INVALID_ARGUMENT,
                    f"{contract.method}: contract disables flow control; "
                    "initial_credit override is not allowed",
                )
            if not (1 <= initial_credit <= contract.initial_credit):
                raise CallError(
                    Status.INVALID_ARGUMENT,
                    f"initial_credit must be in 1..{contract.initial_credit}, "
                    f"got {initial_credit}",
                )
            credit = initial_credit

        return cast(
            BidiClientCall[Req, Res],
            await self._open_impl(
                target,
                kind=kind,
                contract=contract,
                deadline_s=deadline_s,
                idempotency_key=idempotency_key,
                traceparent=traceparent,
                correlation_id=correlation_id,
                priority=priority,
                token=token,
                pop=pop,
                config=config,
                interceptors=interceptors,
                headers=headers,
                initial_credit=credit,
            ),
        )

    async def open_datagram(
        self,
        target: str,
        *,
        kind: str,
        contract: MethodContract[Req, Any],
        deadline_s: float | None = None,
        idempotency_key: bytes = b"",
        traceparent: str | None = None,
        correlation_id: bytes | None = None,
        priority: int | None = None,
        token: bytes = b"",
        pop: bytes = b"",
        config: ChannelConfig | None = None,
        interceptors: InterceptorChain | None = None,
        headers: tuple[TLVEntry, ...] = (),
    ) -> DatagramClientCall[Req]:
        """DATAGRAM: ``await call.send(req)`` (no response, no flow control)."""
        if contract.mode is not Mode.DATAGRAM:
            raise CallError(
                Status.INVALID_ARGUMENT,
                f"open_datagram requires DATAGRAM contract, got {contract.mode.name}",
            )
        if contract.response is not None:
            raise CallError(
                Status.INVALID_ARGUMENT,
                f"{contract.method}: DATAGRAM contract must not declare a response",
            )
        return cast(
            DatagramClientCall[Req],
            await self._open_impl(
                target,
                kind=kind,
                contract=contract,
                deadline_s=deadline_s,
                idempotency_key=idempotency_key,
                traceparent=traceparent,
                correlation_id=correlation_id,
                priority=priority,
                token=token,
                pop=pop,
                config=config,
                interceptors=interceptors,
                headers=headers,
            ),
        )

    # ── Backward-compatible dispatcher ──────────────────────────────────

    async def open_rpc_call(
        self,
        target: str,
        *,
        kind: str,
        contract: MethodContract[Req, Res],
        **kwargs: Any,
    ) -> _BaseClientCall:
        """Backward-compatible dispatcher.

        Prefer the explicit ``open_unary`` / ``open_server_stream`` /
        ``open_client_stream`` / ``open_bidi`` / ``open_datagram`` methods —
        they reject mismatched contracts at the call site and preserve
        ``Req``/``Res`` in the return type.
        """
        if contract.mode is Mode.UNARY:
            return await self.open_unary(target, kind=kind, contract=contract, **kwargs)
        if contract.mode is Mode.SERVER_STREAM:
            return await self.open_server_stream(target, kind=kind, contract=contract, **kwargs)
        if contract.mode is Mode.CLIENT_STREAM:
            return await self.open_client_stream(target, kind=kind, contract=contract, **kwargs)
        if contract.mode is Mode.BIDI:
            return await self.open_bidi(target, kind=kind, contract=contract, **kwargs)
        if contract.mode is Mode.DATAGRAM:
            return await self.open_datagram(target, kind=kind, contract=contract, **kwargs)
        raise CallError(
            Status.UNIMPLEMENTED,
            f"unsupported mode {contract.mode.name}",
        )