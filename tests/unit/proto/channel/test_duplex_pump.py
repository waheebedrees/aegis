from __future__ import annotations

import asyncio
import contextlib
import time
import pytest
from libs.proto.channel.limits import Role, limits_for, Limits
from libs.proto.channel.hello import  Mode, ChannelHello

from libs.proto.errors import (
    ProtocolError,
    Status,

)
from libs.proto.channel.envelope import (
    Envelope,
    MsgType,
    MsgFlag,
    decode_envelope,
    encode_envelope,
    Terminal

)

from tests.unit.proto.channel.harness import (
    MemoryStream,
    FRAG,
    channel_duo, memory_stream_pair as _stream_pair,
    make_hello,
)
from libs.proto.channel.duplex_pump import DuplexPump

pytestmark = pytest.mark.asyncio


BIDI = make_hello(mode=Mode.BIDI)


async def _duplexs(**kwargs):
    cli, server, *_ = await channel_duo(Mode.BIDI, **kwargs)
    return (
        DuplexPump(cli),
        DuplexPump(server)
    )




async def test_duplex_echo():
    cli, server = await _duplexs()

    async def echo():
        async for msg in server:
            await server.send(msg.data)


    echo_t = asyncio.create_task(echo())

    await cli.send(b"hello")
    msg = await cli.recv()
    assert msg.data == b"hello"

    assert cli._pump_task 
    await echo_t

async def test_duplex_echo():
    cli, server = await _duplexs()

    async def echo():
        async for msg in server:
            await server.send(msg.data)

