from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncGenerator, AsyncIterator, Callable, Mapping
from types import MappingProxyType
from typing import Any, Final


from libs.proto.channel.channel import Channel, accept_channel, open_channel
from libs.proto.channel.fragment import Fragmenter, Message, Reassembler
from libs.proto.channel.hello import ChannelHello, Mode
from libs.proto.channel.config import ChannelConfig

from libs.proto.channel.limits import Role, limits_for
from libs.proto.channel.tlv import TLVEntry
from libs.proto.errors import (
    ChannelError,
    ProtocolError,
    RemoteError,
    Status,
    StreamError,
    to_channel_error,
)
from libs.proto.stream.session import Session



class DuplexPump:
    def __init__(self, channel:Channel, max_inbound_buffer:int=16) -> None:
        self._ch = channel
        self._inbound: asyncio.Queue[Message| BaseException| None] =(
             asyncio.Queue(max_inbound_buffer)
        )
        self._pump_task: asyncio.Task[None] | None =  None
        self._close_ev = asyncio.Event()
        self._error: BaseException | None  = None
        self._ensure_task()

    @property
    def hello(self):
        return self._ch.hello
    @property
    def peer_id(self):
        return self._ch.peer_id
    
    def _ensure_task(self):
        if self._pump_task is None:
            self._pump_task = asyncio.create_task(
                self._pump(),
                name=f"reader-task-{self.peer_id}"
            )

    async def _cancel_task(self):
        if self._pump_task is not None:
            self._pump_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._pump_task
    async def _enqueue(self, msg: Message | BaseException | None):
        await self._inbound.put(msg)


    async def _pump(self) -> None:
        try:
            while True:
                try:
                    msg = await self._ch.recv_message()
                except asyncio.CancelledError:
                    raise
                except ChannelError as exc:
                    self._error = exc
                    await self._enqueue(exc)
                    return 
                except BaseException as exc:
                    self._error = exc
                    await self._enqueue(exc)
                    return 

                if msg is None:
                    await self._enqueue(None)
                    return
                await self._enqueue(msg)
        except asyncio.CancelledError:
            raise

    async def recv(self, *,timeout: float | None = None) -> Message | None:
        timeout = timeout or 5.0
        try:
            item = self._inbound.get_nowait()
        except asyncio.QueueEmpty:
            if self._close_ev.is_set():
                return None
            try:
                async with asyncio.timeout(timeout):
                    item = await self._inbound.get()
            except TimeoutError:
                raise ProtocolError(Status.DEADLINE_EXCEEDED, "recv timed out") from None
            
        if isinstance(item , BaseException):
            raise item
        return item

    async def recv_bytes(self,*, timeout: float |None =None) -> bytes | None:
        msg = await self.recv(timeout=timeout)
        return None if msg is None else msg.data

    async def send(
        self,
        payload: bytes,
        *,
        headers: tuple[TLVEntry, ...] = (),
        end: bool = False,
        timeout: float | None = None,
    ):
        await self._ch.send(payload, headers=headers, end=end, timeout=timeout)

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        await self._ch.__aexit__(exc_type, exc, tb)
        if exc_type is not None:
            await self.abort("abort")
        else:
            await self.aclose()

    def __aiter__(self) -> AsyncIterator[Message]:
        return self 

    async def __anext__(self):
        msg = await self.recv()
        if msg is None:
            raise StopAsyncIteration
        return msg

    async def abort(self, reason: str):
        self._ch.cancel(reason)
        self._close_ev.set()
        await self._cancel_task()
        with contextlib.suppress(asyncio.QueueFull):
            self._inbound.put_nowait(None)

    async def aclose(self, *,timeout: float | None = None):
        if self._close_ev.is_set():
            return 
        timeout = timeout or 5.0

        try:
            with contextlib.suppress(ChannelError):
                await self._ch.end(Status.OK, timeout=timeout)
            if self._pump_task is not None:
                try:
                    async with asyncio.timeout(timeout):
                        await self._pump_task
                except TimeoutError:
                    self._ch.cancel("clost_timeout")
                    await self._cancel_task()

        finally:
            self._close_ev.set()
            with contextlib.suppress(asyncio.QueueFull):
                self._inbound.put_nowait(None)

    @classmethod
    async def accept(
        cls,
        stream:Any,
        *,
        config: ChannelConfig | None = None,
        max_inbound_buffer:int=16,
        **accept_kwargs,
    ) -> DuplexPump:
        ch = await Channel.accept_channel(stream, config=config, **accept_kwargs)
        return cls(ch, max_inbound_buffer)
    
    @classmethod
    async def open(
        cls,
        session:Session,
        *,
        config: ChannelConfig | None = None,
        max_inbound_buffer:int=16,
        **open_kwargs,
    ) -> DuplexPump:

        ch = await Channel.open_channel(session, config=config, **open_kwargs)
        return cls(ch, max_inbound_buffer)

