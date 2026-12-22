"""Core Channel binding and outbound context inheritance."""
from __future__ import annotations

from collections.abc import Generator, Mapping
import contextlib
import contextvars
from dataclasses import dataclass, field 
import os
import time
from typing import Any, Final, Generic
import asyncio
from collections.abc import AsyncIterator, Mapping
import contextlib
from typing import Any, ClassVar, Generic, TypeVar

from libs.proto.channel._common import EOF, ChannelCredentials
from libs.proto.channel.hello import ChannelHello
from libs.proto.contracts.contract import MethodContract, AuthSpec
from libs.proto.errors import ChannelError, Status
from libs.proto.types import Mode
from libs.proto.contracts.types import Req, Res
from libs.proto.types import Mode
from libs.proto.rpc.errors import CallError
from libs.proto.channel.channel import Channel
from libs.proto.channel.hello import ChannelHello
from libs.proto.codecs import SchemaError
from libs.proto.codecs.codecs import DEFAULT_CODECS, Codec
from libs.proto.contracts.contract import MethodContract, MethodSpec
from libs.proto.contracts.types import Req, Res
from libs.proto.errors import ProtocolError, Status
from libs.proto.types import Mode
from libs.proto.rpc.errors import CallError, _HandlerFault


RESERVED_HEADER_TAG_MAX: Final[int] = 0x0FFF
DEFAULT_PROPAGATION_MARGIN_S: Final[float] = 0.050
MAX_DETAIL_BYTES = 1024



# ---------------------------------------------------------------------------
# Trailers & Error Helpers
# ---------------------------------------------------------------------------

def _validate_trailers(
    trailers: Mapping[int, bytes] | None,
    *,
    max_fields: int,
) -> dict[int, bytes] | None:
    if not trailers:
        return None
    if len(trailers) > max_fields:
        raise CallError(Status.RESOURCE_EXHAUSTED, "too many trailers")
    out: dict[int, bytes] = {}
    for tag, value in trailers.items():
        itag = int(tag)
        if itag <= RESERVED_HEADER_TAG_MAX or itag > 0xFFFF:
            raise CallError(
                Status.INVALID_ARGUMENT,
                f"trailer tag 0x{itag:04x} must be 0x1000..0xFFFF",
            )
        if type(value) is not bytes:
            raise CallError(Status.INVALID_ARGUMENT, "trailer value must be bytes")
        out[itag] = value
    return out


class _CallCore(Generic[Req, Res]):
    """Binds one Channel to one MethodContract[Req, Res]."""

    __slots__ = (
        "ch",
        "codec",
        "contract",
        "metadata",
        "got_response",
        "max_app_headers",
        "peer_done",
        "responded",
        "sent_first"
    )

    def __init__(
        self,
        ch: Channel,
        contract: MethodContract[Req, Res],
        *,
        metadata: dict[str, Any] | None = None,
        max_app_headers: int = 16,
    ) -> None:
        self.ch = ch
        self.contract = contract
        self.peer_done: bool = False
        self.responded: bool = False
        self.got_response: bool = False
        self.max_app_headers = max_app_headers
        self.codec = DEFAULT_CODECS.require(ch.hello.content_type)
        self.metadata: dict[str, Any] = {} if metadata is None else metadata
        self.sent_first: bool = False

    @property
    def server(self):
        return self.ch.is_server
        


    def _outbound_limit(self) -> int:
        ch_max = self.ch.config.max_message_bytes
        c_max = (
            self.contract.max_response_bytes
            if self.server
            else self.contract.max_request_bytes
        )
        return min(ch_max, c_max)

    def _inbound_limit(self) -> int:
        ch_max = self.ch.config.max_message_bytes
        c_max = (
            self.contract.max_request_bytes
            if self.server
            else self.contract.max_response_bytes
        )
        return min(ch_max, c_max)

    def _encode_outbound(self, obj: Any) -> bytes:
        if self.server:
            return self.contract.encode_response(obj)
        return self.contract.encode_request(obj)

    def _decode_inbound(self, raw: bytes) -> Any:
        if self.server:
            return self.contract.decode_request(raw)
        return self.contract.decode_response(raw)
    async def send_obj(
        self,
        obj: Any,
        *,
        end: bool = False,
        trailers: Mapping[int, bytes] | None = None,
        timeout: float | None = None,
    ) -> None:
        if self.ch.send_closed:
            raise CallError(Status.FAILED_PRECONDITION, "send half is closed")
        clean_trailers = _validate_trailers(trailers, max_fields=self.max_app_headers)
        try:
            raw = self._encode_outbound(obj)
        except CallError:
            raise
        except SchemaError as exc:
            raise CallError(Status.INVALID_ARGUMENT, f"TTLV encode failed: {exc}") from None
        except Exception as exc:
            raise CallError(Status.INVALID_ARGUMENT, f"encode failed: {exc}") from None

        limit = self._outbound_limit()
        if len(raw) > limit:
            raise CallError(
                Status.RESOURCE_EXHAUSTED,
                f"encoded message {len(raw)}B exceeds limit {limit}B",
            )

        if clean_trailers:
            await self.ch.send(raw, end=False, timeout=timeout)
            self.sent_first = True
            if end:
                await self.ch.end(Status.OK, trailers=clean_trailers, timeout=timeout)
        else:
            await self.ch.send(raw, end=end, timeout=timeout)
            self.sent_first = True

    async def recv_obj(self, *, timeout: float | None = None) -> Any:
        if self.peer_done:
            return EOF
        msg = await self.ch.recv_message(timeout=timeout)
        if msg is None:
            self.peer_done = True
            return EOF
        if not self.server:
            self.got_response = True

        limit = self._inbound_limit()
        if len(msg.data) > limit:
            if self.server:
                raise _HandlerFault(
                    Status.RESOURCE_EXHAUSTED,
                    f"request {len(msg.data)}B exceeds limit {limit}B",
                )
            self.ch.cancel("message_too_large")
            raise CallError(Status.RESOURCE_EXHAUSTED, "response exceeds max_response_bytes")

        try:
            return self._decode_inbound(msg.data)
        except SchemaError as exc:
            if self.server:
                raise _HandlerFault(
                    Status.INVALID_ARGUMENT, f"invalid request payload: {exc}"
                ) from None
            self.ch.cancel("decode_error")
            raise CallError(Status.INTERNAL, "response decode failed") from None
        except Exception:
            if self.server:
                raise _HandlerFault(Status.INVALID_ARGUMENT, "invalid request payload") from None
            self.ch.cancel("decode_error")
            raise CallError(Status.INTERNAL, "response decode failed") from None



    async def expect_eof(self, *, timeout: float | None = None) -> None:
        if self.peer_done:
            return
        item = await self.recv_obj(timeout=timeout)
        if item is not EOF:
            if self.server:
                raise _HandlerFault(Status.MALFORMED, "unexpected extra request message")
            self.ch.cancel("unexpected_extra_message")
            raise CallError(Status.MALFORMED, "unexpected extra response message")

    def require_peer_done(self) -> None:
        """Enforce §3.2.3 Response Completion Rule."""
        if (
            self.server
            and self.contract.mode in (Mode.UNARY, Mode.CLIENT_STREAM)
            and not self.peer_done
        ):
            raise CallError(
                Status.FAILED_PRECONDITION,
                f"cannot complete {self.contract.mode.name} response before client END",
            )
    def encode_detail(self, detail: Any) -> bytes:
        if detail is None or detail == b"":
            return b""
        if isinstance(detail, bytes):
            raw = detail
        else:
            raw = self.codec.encode(detail)
        if len(raw) > MAX_DETAIL_BYTES:
            raise CallError(Status.INVALID_ARGUMENT, f"detail exceeds {MAX_DETAIL_BYTES}B")
        return raw
    

    async def fail_wire(
        self,
        status: Status,
        message: str = "",
        *,
        detail: bytes = b"",
        retry_after_ms: int = 0,
    ) -> None:
        if status is Status.OK:
            raise CallError(Status.INVALID_ARGUMENT, "fail() requires non-OK status")
        if type(detail) is not bytes:
            raise CallError(Status.INVALID_ARGUMENT, "detail must be bytes")
        await self.ch.fail(
            status,
            message,
            detail=detail,
            retry_after_ms=retry_after_ms,
            not_executed=False,
        )



class _BaseServerCall:
    __slots__ = ("_core",)

    def __init__(self, core: _CallCore) -> None:
        self._core = core

    @property
    def peer_id(self) -> str:
        return self._core.ch.peer_id

    @property
    def remaining_s(self) -> float | None:
        return self._core.ch.remaining_s()

    @property
    def hello(self) -> ChannelHello:
        return self._core.ch.hello

    @property
    def contract(self) -> MethodContract[Any, Any]:
        return self._core.contract

    @property
    def method(self) -> MethodSpec:
        return self._core.contract.spec

    @property
    def credentials(self) -> ChannelCredentials:
        return self._core.ch.credentials

    @property
    def metadata(self) -> dict[str, Any]:
        return self._core.metadata

    async def fail(
        self,
        status: Status,
        message: str = "",
        *,
        detail: bytes  = b"",
        retry_after_ms: int = 0,
    ) -> None:
        await self._core.fail_wire(
            status,
            message,
            detail=detail,
            retry_after_ms=retry_after_ms,
        )


class UnaryServerCall(_BaseServerCall, Generic[Req, Res]):
    _CALL_MODE: ClassVar[Mode] = Mode.UNARY
    __slots__ = ("_req_read",)

    def __init__(self, core: _CallCore) -> None:
        super().__init__(core)
        self._req_read = False

    async def request(self) -> Req:
        if self._req_read:
            raise CallError(Status.FAILED_PRECONDITION, "request() already called")
        self._req_read = True
        item = await self._core.recv_obj()
        if item is EOF:
            raise CallError(Status.MALFORMED, "unary channel ended without request")
        await self._core.expect_eof()
        return item  # type: ignore[no-any-return]

    async def respond(self, response: Res, *, trailers: Mapping[int, bytes] | None = None) -> None:
        if self._core.responded:
            raise CallError(Status.FAILED_PRECONDITION, "respond() already called")
        self._core.require_peer_done()
        self._core.responded = True
        await self._core.send_obj(response, end=True, trailers=trailers)


class ServerStreamServerCall(_BaseServerCall, Generic[Req, Res]):
    _CALL_MODE: ClassVar[Mode] = Mode.SERVER_STREAM
    __slots__ = ("_req_read",)

    def __init__(self, core: _CallCore) -> None:
        super().__init__(core)
        self._req_read = False

    async def request(self) -> Req:
        if self._req_read:
            raise CallError(Status.FAILED_PRECONDITION, "request() already called")
        self._req_read = True
        item = await self._core.recv_obj()
        if item is EOF:
            raise CallError(Status.MALFORMED, "server_stream ended without request")
        await self._core.expect_eof()
        return item  # type: ignore[no-any-return]

    async def send(self, response: Res) -> None:
        await self._core.send_obj(response, end=False)

    async def close_send(self, *, trailers: Mapping[int, bytes] | None = None) -> None:
        if self._core.ch.send_closed:
            return
        clean = _validate_trailers(trailers, max_fields=self._core.max_app_headers)
        await self._core.ch.end(Status.OK, trailers=clean)


class ClientStreamServerCall(_BaseServerCall, Generic[Req, Res]):
    _CALL_MODE: ClassVar[Mode] = Mode.CLIENT_STREAM
    __slots__ = ()

    async def requests(self) -> AsyncIterator[Req]:
        while True:
            item = await self._core.recv_obj()
            if item is EOF:
                return
            yield item  # type: ignore[misc]

    async def respond(self, response: Res, *, trailers: Mapping[int, bytes] | None = None) -> None:
        if self._core.responded:
            raise CallError(Status.FAILED_PRECONDITION, "respond() already called")
        self._core.require_peer_done()
        self._core.responded = True
        await self._core.send_obj(response, end=True, trailers=trailers)


class BidiServerCall(_BaseServerCall, Generic[Req, Res]):
    _CALL_MODE: ClassVar[Mode] = Mode.BIDI
    __slots__ = ()

    async def requests(self) -> AsyncIterator[Req]:
        while True:
            item = await self._core.recv_obj()
            if item is EOF:
                return
            yield item  # type: ignore[misc]

    async def send(self, response: Res) -> None:
        await self._core.send_obj(response, end=False)

    async def grant_credit(self, credits: int, *, timeout: float | None = None) -> None:
        await self._core.ch.grant_credit(credits, timeout=timeout)

    async def close_send(self, *, trailers: Mapping[int, bytes] | None = None) -> None:
        if self._core.ch.send_closed:
            return
        clean = _validate_trailers(trailers, max_fields=self._core.max_app_headers)
        await self._core.ch.end(Status.OK, trailers=clean)


class DatagramServerCall(_BaseServerCall, Generic[Req]):
    _CALL_MODE: ClassVar[Mode] = Mode.DATAGRAM
    __slots__ = ()

    async def events(self) -> AsyncIterator[Req]:
        while True:
            item = await self._core.recv_obj()
            if item is EOF:
                return
            yield item  # type: ignore[misc]


SERVER_CALLS: Final[dict[Mode, type[_BaseServerCall]]] = {
    Mode.UNARY: UnaryServerCall,
    Mode.CLIENT_STREAM: ClientStreamServerCall,
    Mode.SERVER_STREAM: ServerStreamServerCall,
    Mode.BIDI: BidiServerCall,
    Mode.DATAGRAM: DatagramServerCall,
}


class _BaseClientCall:
    __slots__ = ("_core", "_on_close")

    def __init__(self, core: _CallCore, *, on_close: Any = None) -> None:
        self._core = core
        self._on_close = on_close

    @property
    def remaining_s(self) -> float | None:
        return self._core.ch.remaining_s()

    @property
    def trailers(self) -> dict[int, bytes]:
        return self._core.ch.peer_trailers

    @property
    def got_response(self) -> bool:
        return self._core.got_response

    def cancel(self, reason: str = "cancelled") -> None:
        self._core.ch.cancel(reason)

    async def __aenter__(self) -> Any:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            if exc_type is not None:
                self.cancel("aborted")
            else:
                await self._graceful_exit()
        finally:
            if self._on_close is not None:
                cb = self._on_close
                self._on_close = None
                cb()

    async def _graceful_exit(self) -> None:
        with contextlib.suppress(TimeoutError, ChannelError):
            async with asyncio.timeout(5.0):
                await self._core.ch.aclose()
        with contextlib.suppress(TimeoutError, ChannelError):
            async with asyncio.timeout(5.0):
                await self._core.ch.wait_closed()


class UnaryClientCall(_BaseClientCall, Generic[Req, Res]):
    _CALL_MODE: ClassVar[Mode] = Mode.UNARY
    __slots__ = ("_used",)

    def __init__(self, core: _CallCore, *, on_close: Any = None) -> None:
        super().__init__(core, on_close=on_close)
        self._used = False

    async def __call__(self, req: Req, *, timeout: float | None = None) -> Res:
        if self._used:
            raise CallError(Status.FAILED_PRECONDITION, "UnaryClientCall already called")
        self._used = True
        await self._core.send_obj(req, end=True, timeout=timeout)
        res = await self._core.recv_obj(timeout=timeout)
        if res is EOF:
            raise CallError(Status.INTERNAL, "server ended unary call without response")
        await self._core.expect_eof(timeout=timeout)
        return res  # type: ignore[no-any-return]

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            if exc_type is not None:
                self.cancel("aborted")
                with contextlib.suppress(TimeoutError, ChannelError):
                    async with asyncio.timeout(2.0):
                        await self._core.ch.aclose()
            else:
                await self._graceful_exit()
        finally:
            if self._on_close is not None:
                cb = self._on_close
                self._on_close = None
                cb()


class ClientStreamClientCall(_BaseClientCall, Generic[Req, Res]):
    _CALL_MODE: ClassVar[Mode] = Mode.CLIENT_STREAM
    __slots__ = ("_finished",)

    def __init__(self, core: _CallCore, *, on_close: Any = None) -> None:
        super().__init__(core, on_close=on_close)
        self._finished = False

    async def send(self, req: Req, *, timeout: float | None = None) -> None:
        if self._finished:
            raise CallError(Status.FAILED_PRECONDITION, "send() after finish()")
        await self._core.send_obj(req, end=False, timeout=timeout)

    async def finish(self, *, timeout: float | None = None) -> Res:
        if self._finished:
            raise CallError(Status.FAILED_PRECONDITION, "finish() already called")
        self._finished = True
        if not self._core.ch.send_closed:
            await self._core.ch.end(Status.OK, timeout=timeout)
        res = await self._core.recv_obj(timeout=timeout)
        if res is EOF:
            raise CallError(Status.INTERNAL, "server ended client_stream without response")
        await self._core.expect_eof(timeout=timeout)
        return res  # type: ignore[no-any-return]


class ServerStreamClientCall(_BaseClientCall, Generic[Req, Res]):
    _CALL_MODE: ClassVar[Mode] = Mode.SERVER_STREAM
    __slots__ = ("_started",)

    def __init__(self, core: _CallCore, *, on_close: Any = None) -> None:
        super().__init__(core, on_close=on_close)
        self._started = False

    def stream(self, req: Req, *, timeout: float | None = None) -> AsyncIterator[Res]:
        if self._started:
            raise CallError(Status.FAILED_PRECONDITION, "stream() already started")
        self._started = True

        async def _iter() -> AsyncIterator[Res]:
            await self._core.send_obj(req, end=True, timeout=timeout)
            while True:
                item = await self._core.recv_obj(timeout=timeout)
                if item is EOF:
                    return
                yield item  # type: ignore[misc]

        return _iter()


class BidiClientCall(_BaseClientCall, Generic[Req, Res]):
    _CALL_MODE: ClassVar[Mode] = Mode.BIDI
    __slots__ = ()

    async def send(self, req: Req, *, timeout: float | None = None) -> None:
        await self._core.send_obj(req, end=False, timeout=timeout)

    async def responses(self, *, timeout: float | None = None) -> AsyncIterator[Res]:
        while True:
            item = await self._core.recv_obj(timeout=timeout)
            if item is EOF:
                return
            yield item  # type: ignore[misc]

    async def grant_credit(self, credits: int, *, timeout: float | None = None) -> None:
        await self._core.ch.grant_credit(credits, timeout=timeout)

    async def close_send(self, *, timeout: float | None = None) -> None:
        if not self._core.ch.send_closed:
            await self._core.ch.end(Status.OK, timeout=timeout)


class DatagramClientCall(_BaseClientCall, Generic[Req]):
    _CALL_MODE: ClassVar[Mode] = Mode.DATAGRAM
    __slots__ = ("_closed",)

    def __init__(self, core: _CallCore, *, on_close: Any = None) -> None:
        super().__init__(core, on_close=on_close)
        self._closed = False

    async def send(self, req: Req, *, timeout: float | None = None) -> None:
        if self._closed:
            raise CallError(Status.FAILED_PRECONDITION, "send() after close()")
        await self._core.send_obj(req, end=False, timeout=timeout)

    async def close(self, *, wait: bool = True, timeout: float | None = None) -> None:
        if self._closed:
            return
        self._closed = True
        if not self._core.ch.send_closed:
            await self._core.ch.end(Status.OK, timeout=timeout)
        if not wait:
            self._core.ch.cancel("datagram_no_wait")
            return
        fin_timeout = self._core.ch.config.terminal_fin_timeout
        eff = fin_timeout if timeout is None else min(fin_timeout, timeout)
        if self._core.ch.remaining_s() is not None:
            rem = self._core.ch.remaining_s()
            assert rem is not None
            eff = min(eff, rem)
        try:
            while not self._core.ch.recv_closed:
                msg = await self._core.ch.recv_message(timeout=eff)
                if msg is None:
                    self._core.peer_done = True
                    break
        except (ChannelError, TimeoutError):
            self._core.ch.cancel("datagram_close_timeout")

    async def _graceful_exit(self) -> None:
        await self.close(wait=True)


CLIENT_CALLS: Final[dict[Mode, type[_BaseClientCall]]] = {
    Mode.UNARY: UnaryClientCall,
    Mode.CLIENT_STREAM: ClientStreamClientCall,
    Mode.SERVER_STREAM: ServerStreamClientCall,
    Mode.BIDI: BidiClientCall,
    Mode.DATAGRAM: DatagramClientCall,
}

