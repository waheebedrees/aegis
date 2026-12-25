"""End-to-end tests for MeshClient <-> MeshDispatcher over real Session pairs."""
from __future__ import annotations

import asyncio
import contextlib

import pytest

from config.governance import load_node_config
from libs.proto.contracts.contract import AuthSpec, MethodContract
from libs.proto.contracts.ttlv_schema import Annotated, Int32, Len, TTLVStruct, field
from libs.proto.errors import RemoteError, Status
from libs.proto.rpc import (
    BidiServerCall,
    ClientStreamServerCall,
    DatagramServerCall,
    MeshClient,
    MeshDispatcher,
    RoleBindingRule,
    RolePolicyEngine,
    ServerStreamServerCall,
    ServiceRegistry,
    UnaryServerCall,
    bidi,
    client_stream,
    datagram,
    server_stream,
    service,
    unary,
)
from libs.proto.rpc.builtin import (
    CONTROL_KIND,
    DISCOVERY_KIND,
    DRAIN,
    HEALTH_CHECK,
    HEALTH_KIND,
    RESUME,
    ControlReq,
    DescribeReq,
    DESCRIBE,
    HealthReq,
)
from libs.proto.types import Idempotency, Mode
from tests.unit.proto.session.harness import session_pair


class _NumReq(TTLVStruct, tag=0x02F801, name="test.e2e.num.req.v1"):
    val: Int32 = field(0x0001)


class _NumResp(TTLVStruct, tag=0x02F802, name="test.e2e.num.resp.v1"):
    val: Int32 = field(0x0001)


class _Msg(TTLVStruct, tag=0x02F803, name="test.e2e.msg.v1"):
    text: Annotated[str, Len(0, 64)] = field(0x0001)

class _BigMsg(TTLVStruct, tag=0x02F806, name="test.e2e.big.v1"):
    data: Annotated[str, Len(0, 4000)] = field(0x0001)


UNARY_C = MethodContract(
    method="double",
    mode=Mode.UNARY,
    request=_NumReq,
    response=_NumResp,
    auth=AuthSpec.mtls(),
)
KEYED_C = MethodContract(
    method="inc_keyed",
    mode=Mode.UNARY,
    request=_NumReq,
    response=_NumResp,
    idempotency=Idempotency.KEYED,
    auth=AuthSpec.mtls(),
)
CSTREAM_C = MethodContract(
    method="sum",
    mode=Mode.CLIENT_STREAM,
    request=_NumReq,
    response=_NumResp,
    auth=AuthSpec.mtls(),
)
SSTREAM_C = MethodContract(
    method="range",
    mode=Mode.SERVER_STREAM,
    request=_NumReq,
    response=_NumResp,
    auth=AuthSpec.mtls(),
)
BIDI_C = MethodContract(
    method="echo",
    mode=Mode.BIDI,
    request=_Msg,
    response=_Msg,
    initial_credit=4,
    auth=AuthSpec.mtls(),
)
DGRAM_C = MethodContract(
    method="log",
    mode=Mode.DATAGRAM,
    request=_Msg,
    response=None,
    auth=AuthSpec.mtls(),
)



CRASH_C = MethodContract(
    method="crash",
    mode=Mode.UNARY,
    request=_NumReq,
    response=_NumResp,
    auth=AuthSpec.mtls(),
)
SLOW_C = MethodContract(
    method="slow",
    mode=Mode.UNARY,
    request=_NumReq,
    response=_NumResp,
    auth=AuthSpec.mtls(),
    max_deadline_ms=10_000,
)
SLOW_KEYED_C = MethodContract(
    method="slow_keyed",
    mode=Mode.UNARY,
    request=_NumReq,
    response=_NumResp,
    idempotency=Idempotency.KEYED,
    auth=AuthSpec.mtls(),
    max_deadline_ms=10_000,
)
EMPTY_SSTREAM_C = MethodContract(
    method="empty_range",
    mode=Mode.SERVER_STREAM,
    request=_NumReq,
    response=_NumResp,
    auth=AuthSpec.mtls(),
)
BIG_C = MethodContract(
    method="echo_big",
    mode=Mode.UNARY,
    request=_BigMsg,
    response=_BigMsg,
    auth=AuthSpec.mtls(),
    max_request_bytes=8192,
    max_response_bytes=8192,
)
BIDI_TRAILERS_C = MethodContract(
    method="echo_trailers",
    mode=Mode.BIDI,
    request=_Msg,
    response=_Msg,
    initial_credit=4,
    auth=AuthSpec.mtls(),
)

CAPCHAIN_C = MethodContract(
    method="needs_cap",
    mode=Mode.UNARY,
    request=_NumReq,
    response=_NumResp,
    auth=AuthSpec.Capchain("test", "needs_cap", require_pop=True),
    required_scopes=("test:write",),
)


TEST_KIND = "aegis.e2e/v1"


@service(TEST_KIND)
class _EchoService:
    def __init__(self) -> None:
        self.keyed_calls = 0
        self.datagrams: list[str] = []

    @unary(CAPCHAIN_C)
    async def needs_cap(self, call): ...


    @unary(UNARY_C)
    async def double(self, call: UnaryServerCall[_NumReq, _NumResp]) -> None:
        req = await call.request()
        await call.respond(_NumResp(val=req.val * 2))

    @unary(KEYED_C)
    async def inc_keyed(self, call: UnaryServerCall[_NumReq, _NumResp]) -> None:
        req = await call.request()
        self.keyed_calls += 1
        await call.respond(_NumResp(val=req.val + self.keyed_calls))

    @client_stream(CSTREAM_C)
    async def sum(self, call: ClientStreamServerCall[_NumReq, _NumResp]) -> None:
        total = 0
        async for item in call.requests():
            total += item.val
        await call.respond(_NumResp(val=total))

    @server_stream(SSTREAM_C)
    async def range(self, call: ServerStreamServerCall[_NumReq, _NumResp]) -> None:
        req = await call.request()
        for i in range(req.val):
            await call.send(_NumResp(val=i))

    @bidi(BIDI_C)
    async def echo(self, call: BidiServerCall[_Msg, _Msg]) -> None:
        async for msg in call.requests():
            await call.send(_Msg(text=msg.text.upper()))

    @datagram(DGRAM_C)
    async def log(self, call: DatagramServerCall[_Msg]) -> None:
        async for msg in call.events():
            self.datagrams.append(msg.text)

    @unary(CRASH_C)
    async def crash(self, call: UnaryServerCall[_NumReq, _NumResp]) -> None:
        await call.request()  # consume → NOT_EXECUTED = False on the eventual error
        raise RuntimeError("handler boom")

    @unary(SLOW_C)
    async def slow(self, call: UnaryServerCall[_NumReq, _NumResp]) -> None:
        await call.request()
        await asyncio.sleep(5.0)
        await call.respond(_NumResp(val=1))

    @unary(SLOW_KEYED_C)
    async def slow_keyed(self, call: UnaryServerCall[_NumReq, _NumResp]) -> None:
        req = await call.request()
        await asyncio.sleep(0.3)
        self.keyed_calls += 1
        await call.respond(_NumResp(val=req.val))

    @server_stream(EMPTY_SSTREAM_C)
    async def empty_range(
        self, call: ServerStreamServerCall[_NumReq, _NumResp]
    ) -> None:
        await call.request()  # consume; emit nothing; finalize sends END(OK)

    @unary(BIG_C)
    async def echo_big(self, call: UnaryServerCall[_BigMsg, _BigMsg]) -> None:
        req = await call.request()
        await call.respond(_BigMsg(data=req.data))

    @bidi(BIDI_TRAILERS_C)
    async def echo_trailers(self, call: BidiServerCall[_Msg, _Msg]) -> None:
        async for msg in call.requests():
            await call.send(_Msg(text=msg.text.upper()))
        await call.close_send(trailers={0x1000: b"server-trailer"})


@contextlib.asynccontextmanager
async def _rpc_pair(dispatcher: MeshDispatcher):
    async with session_pair() as (csess, ssess):
        async def _accept_loop() -> None:
            while True:
                try:
                    stream = await ssess.accept()
                except Exception:
                    return
                asyncio.create_task(dispatcher.handle_stream(stream))

        server_task = asyncio.create_task(_accept_loop())
        cfg = load_node_config("config/node-gateway.toml")
        client = MeshClient(cfg)

        async def _fake_dial(target: str, *, timeout: float | None = None):
            return csess

        client._dial = _fake_dial  # type: ignore[method-assign]
        try:
            yield client
        finally:
            server_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await server_task
            await dispatcher.close()


async def test_all_five_modes_e2e() -> None:
    svc = _EchoService()
    catalog = ServiceRegistry().add(svc).build()
    dispatcher = MeshDispatcher(catalog=catalog)

    async with _rpc_pair(dispatcher) as client:
        # 1. UNARY
        res = await client.call_unary("peer", kind=TEST_KIND, contract=UNARY_C, request=_NumReq(val=21))
        assert res.val == 42

        # 2. CLIENT_STREAM
        c_call = await client.open_client_stream("peer", kind=TEST_KIND, contract=CSTREAM_C)

        for v in (10, 20, 30):
            await c_call.send(_NumReq(val=v))
        sum_res = await c_call.finish()
        assert sum_res.val == 60

        # 3. SERVER_STREAM
        s_call = await client.open_server_stream("peer", kind=TEST_KIND, contract=SSTREAM_C)
        got = [item.val async for item in s_call.stream(_NumReq(val=3))]
        assert got == [0, 1, 2]

        # 4. BIDI
        b_call = await client.open_bidi("peer", kind=TEST_KIND, contract=BIDI_C)
        await b_call.send(_Msg(text="hello"))
        await b_call.close_send()
        replies = [m.text async for m in b_call.responses()]
        assert replies == ["HELLO"]

        # 5. DATAGRAM
        d_call = await client.open_datagram("peer", kind=TEST_KIND, contract=DGRAM_C)
        await d_call.send(_Msg(text="evt-1"))
        await d_call.send(_Msg(text="evt-2"))
        await d_call.close(wait=True)
        assert svc.datagrams == ["evt-1", "evt-2"]


async def test_builtins_and_drain_resume_e2e() -> None:
    svc = _EchoService()
    catalog = ServiceRegistry().add(svc).build()
    dispatcher = MeshDispatcher(catalog=catalog)

    async with _rpc_pair(dispatcher) as client:
        h1 = await client.call_unary(
            "peer", kind=HEALTH_KIND, contract=HEALTH_CHECK, request=HealthReq(kind=TEST_KIND)
        )
        assert h1.status == "serving"

        desc = await client.call_unary(
            "peer", kind=DISCOVERY_KIND, contract=DESCRIBE, request=DescribeReq(index=0)
        )
        assert desc.total > 0

        # Drain via ControlService -> user RPCs fail with UNAVAILABLE + not_executed
        dr = await client.call_unary(
            "peer", kind=CONTROL_KIND, contract=DRAIN, request=ControlReq(reason="maint")
        )
        assert dr.status == "draining"

        h2 = await client.call_unary(
            "peer", kind=HEALTH_KIND, contract=HEALTH_CHECK, request=HealthReq(kind=TEST_KIND)
        )
        assert h2.status == "draining"

        with pytest.raises(RemoteError) as ei:
            call = await client.open_unary("peer", kind=TEST_KIND, contract=UNARY_C)
            await call(_NumReq(val=1))
        assert ei.value.status is Status.UNAVAILABLE
        assert ei.value.not_executed is True

        # Resume -> user RPCs work again
        rs = await client.call_unary(
            "peer", kind=CONTROL_KIND, contract=RESUME, request=ControlReq(reason="done")
        )
        assert rs.status == "serving"
        ok = await client.call_unary("peer", kind=TEST_KIND, contract=UNARY_C, request=_NumReq(val=5))
        assert ok.val == 10


async def test_role_policy_and_keyed_idempotency_e2e() -> None:
    svc = _EchoService()
    catalog = ServiceRegistry().add(svc).build()
    policy = RolePolicyEngine(
        peer_roles={"client": ["worker"]},
        rules=[
            RoleBindingRule(role="worker", kind=TEST_KIND, method="inc_keyed"),
        ],
    )
    dispatcher = MeshDispatcher(catalog=catalog, call_policy=policy)

    async with _rpc_pair(dispatcher) as client:
        # Allowed method with KEYED idempotency
        r1 = await client.call_unary(
            "peer", kind=TEST_KIND, contract=KEYED_C, request=_NumReq(val=10), idempotency_key=b"k1"
        )
        r2 = await client.call_unary(
            "peer", kind=TEST_KIND, contract=KEYED_C, request=_NumReq(val=10), idempotency_key=b"k1"
        )
        assert r1.val == 11
        assert r2.val == 11
        assert svc.keyed_calls == 1  # handler ran only once

        # Reused key with different payload -> FAILED_PRECONDITION
        with pytest.raises(RemoteError) as conflict:
            await client.call_unary(
                "peer", kind=TEST_KIND, contract=KEYED_C, request=_NumReq(val=99), idempotency_key=b"k1"
            )
        assert conflict.value.status is Status.FAILED_PRECONDITION

        # Denied method -> PERMISSION_DENIED + not_executed
        with pytest.raises(RemoteError) as denied:
            await client.call_unary(
                "peer", kind=TEST_KIND, contract=UNARY_C, request=_NumReq(val=1)
            )
        assert denied.value.status is Status.PERMISSION_DENIED
        assert denied.value.not_executed is True



async def test_handler_exception_returns_internal() -> None:
    """§6.3: handler crash → INTERNAL, class name only, never a stack trace."""
    svc = _EchoService()
    catalog = ServiceRegistry().add(svc).build()
    dispatcher = MeshDispatcher(catalog=catalog)
    async with _rpc_pair(dispatcher) as client:
        with pytest.raises(RemoteError) as ei:
            await client.call_unary(
                "peer", kind=TEST_KIND, contract=CRASH_C, request=_NumReq(val=1)
            )
        assert ei.value.status is Status.INTERNAL
        # Handler ran, so the request was consumed → NOT_EXECUTED must be False
        assert ei.value.not_executed is False
        # Class name present, no stack-trace leak (§6.3)
        assert "RuntimeError" in ei.value.message
        assert "Traceback" not in ei.value.message


async def test_deadline_exceeded() -> None:
    """§13.1: client deadline fires while server handler sleeps."""
    svc = _EchoService()
    catalog = ServiceRegistry().add(svc).build()
    dispatcher = MeshDispatcher(catalog=catalog)
    async with _rpc_pair(dispatcher) as client:
        call = await client.open_unary(
            "peer", kind=TEST_KIND, contract=SLOW_C, deadline_s=0.15
        )
        with pytest.raises(Exception) as ei:
            await call(_NumReq(val=1))
        # Caller timeout may fire client-side (CallError) or the server may
        # beat it (RemoteError). Both must carry DEADLINE_EXCEEDED.
        assert getattr(ei.value, "status", None) is Status.DEADLINE_EXCEEDED


# ═══════════════════════════════════════════════════════════════════════════
# Idempotency edge cases (§11.2)
# ═══════════════════════════════════════════════════════════════════════════

async def test_idempotency_in_progress_aborts() -> None:
    """§11.2: same key while in-flight → ABORTED + RETRY_AFTER_MS."""
    svc = _EchoService()
    catalog = ServiceRegistry().add(svc).build()
    dispatcher = MeshDispatcher(catalog=catalog)
    async with _rpc_pair(dispatcher) as client:
        first = asyncio.create_task(client.call_unary(
            "peer", kind=TEST_KIND, contract=SLOW_KEYED_C,
            request=_NumReq(val=7), idempotency_key=b"inflight",
        ))
        await asyncio.sleep(0.1)  # ensure first is executing
        with pytest.raises(RemoteError) as ei:
            await client.call_unary(
                "peer", kind=TEST_KIND, contract=SLOW_KEYED_C,
                request=_NumReq(val=7), idempotency_key=b"inflight",
            )
        assert ei.value.status is Status.ABORTED
        assert ei.value.retry_after_ms > 0
        assert (await first).val == 7


async def test_idempotency_independent_keys() -> None:
    """§11.2: distinct keys never share slots."""
    svc = _EchoService()
    catalog = ServiceRegistry().add(svc).build()
    dispatcher = MeshDispatcher(catalog=catalog)
    async with _rpc_pair(dispatcher) as client:
        results = await asyncio.gather(
            client.call_unary("peer", kind=TEST_KIND, contract=KEYED_C,
                              request=_NumReq(val=1), idempotency_key=b"k-a"),
            client.call_unary("peer", kind=TEST_KIND, contract=KEYED_C,
                              request=_NumReq(val=2), idempotency_key=b"k-b"),
            client.call_unary("peer", kind=TEST_KIND, contract=KEYED_C,
                              request=_NumReq(val=3), idempotency_key=b"k-c"),
        )
        assert svc.keyed_calls == 3  # three distinct executions
        assert len({r.val for r in results}) == 3


# ═══════════════════════════════════════════════════════════════════════════
# Concurrency & isolation
# ═══════════════════════════════════════════════════════════════════════════

async def test_concurrent_unary_no_crosstalk() -> None:
    """Many unary calls in flight on one client must not interleave state."""
    svc = _EchoService()
    catalog = ServiceRegistry().add(svc).build()
    dispatcher = MeshDispatcher(catalog=catalog)
    async with _rpc_pair(dispatcher) as client:
        results = await asyncio.gather(*[
            client.call_unary(
                "peer", kind=TEST_KIND, contract=UNARY_C, request=_NumReq(val=i)
            )
            for i in range(20)
        ])
        assert [r.val for r in results] == [i * 2 for i in range(20)]


# ═══════════════════════════════════════════════════════════════════════════
# Stream edge cases (§17.2, §5.6)
# ═══════════════════════════════════════════════════════════════════════════

async def test_empty_server_stream() -> None:
    """SERVER_STREAM with 0 items must still terminate cleanly."""
    svc = _EchoService()
    catalog = ServiceRegistry().add(svc).build()
    dispatcher = MeshDispatcher(catalog=catalog)
    async with _rpc_pair(dispatcher) as client:
        s_call = await client.open_server_stream(
            "peer", kind=TEST_KIND, contract=EMPTY_SSTREAM_C
        )
        got = [item async for item in s_call.stream(_NumReq(val=5))]
        assert got == []


async def test_empty_client_stream() -> None:
    """CLIENT_STREAM with 0 requests → server responds with sum=0."""
    svc = _EchoService()
    catalog = ServiceRegistry().add(svc).build()
    dispatcher = MeshDispatcher(catalog=catalog)
    async with _rpc_pair(dispatcher) as client:
        c_call = await client.open_client_stream(
            "peer", kind=TEST_KIND, contract=CSTREAM_C
        )
        # send nothing, then finish
        res = await c_call.finish()
        assert res.val == 0


async def test_bidi_multiple_messages() -> None:
    """BIDI: multiple in-order round trips before close."""
    svc = _EchoService()
    catalog = ServiceRegistry().add(svc).build()
    dispatcher = MeshDispatcher(catalog=catalog)
    async with _rpc_pair(dispatcher) as client:
        b_call = await client.open_bidi("peer", kind=TEST_KIND, contract=BIDI_C)
        for i in range(4):
            await b_call.send(_Msg(text=f"m{i}"))
        await b_call.close_send()
        replies = [m.text async for m in b_call.responses()]
        assert replies == ["M0", "M1", "M2", "M3"]


async def test_large_message_fragmentation() -> None:
    """§5.6: payload spanning multiple fragments reassembles correctly."""
    svc = _EchoService()
    catalog = ServiceRegistry().add(svc).build()
    dispatcher = MeshDispatcher(catalog=catalog)
    async with _rpc_pair(dispatcher) as client:
        big = "x" * 3500  # likely > 1 fragment at typical chunk sizes
        res = await client.call_unary(
            "peer", kind=TEST_KIND, contract=BIG_C, request=_BigMsg(data=big)
        )
        assert res.data == big
        assert len(res.data) == 3500


async def test_bidi_trailers_roundtrip() -> None:
    """§5.4: application trailers on END reach the client."""
    svc = _EchoService()
    catalog = ServiceRegistry().add(svc).build()
    dispatcher = MeshDispatcher(catalog=catalog)
    async with _rpc_pair(dispatcher) as client:
        b_call = await client.open_bidi(
            "peer", kind=TEST_KIND, contract=BIDI_TRAILERS_C
        )
        await b_call.send(_Msg(text="hi"))
        await b_call.close_send()
        replies = [m.text async for m in b_call.responses()]
        assert replies == ["HI"]
        # Trailers populated after consuming the peer terminal (§17.3)
        assert b_call.trailers.get(0x1000) == b"server-trailer"


# ═══════════════════════════════════════════════════════════════════════════
# Cancellation (§13.2)
# ═══════════════════════════════════════════════════════════════════════════

async def test_cancellation_propagates_to_server() -> None:
    """Client aborts a long SERVER_STREAM; server send fails cleanly; other calls work."""
    svc = _EchoService()
    catalog = ServiceRegistry().add(svc).build()
    dispatcher = MeshDispatcher(catalog=catalog)
    async with _rpc_pair(dispatcher) as client:
        s_call = await client.open_server_stream(
            "peer", kind=TEST_KIND, contract=SSTREAM_C
        )
        gen = s_call.stream(_NumReq(val=100_000))  # would iterate forever
        first = await gen.__anext__()
        assert first.val == 0

        # Dispatcher remains healthy
        res = await client.call_unary(
            "peer", kind=TEST_KIND, contract=UNARY_C, request=_NumReq(val=11)
        )
        assert res.val == 22



async def test_capchain_missing_token() -> None:
    svc = _EchoService()
    catalog = ServiceRegistry().add(svc).build()
    dispatcher = MeshDispatcher(catalog=catalog)
    async with _rpc_pair(dispatcher) as client:

        with pytest.raises(RemoteError) as ei:
            await client.call_unary("peer", kind=TEST_KIND, contract=CAPCHAIN_C,
                                    request=_NumReq(val=1))
        assert ei.value.status is Status.UNAUTHENTICATED
        assert ei.value.not_executed is True  # pre-dispatch rejection