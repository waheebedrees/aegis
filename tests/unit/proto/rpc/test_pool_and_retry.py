"""Unit tests for M5 SessionPool, CircuitBreaker, RetryPolicy, and MeshClient.call_unary."""
from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock

import pytest

from libs.proto.net import Listener, ListenerConfig, Dialer
from config.governance import load_node_config
from libs.proto.contracts.contract import AuthSpec, MethodContract
from libs.proto.contracts.ttlv_schema import Int32, TTLVStruct, field
from libs.proto.errors import RemoteError, Status, TransportError
from libs.proto.rpc import (
    CallError,
    CircuitBreaker,
    CircuitBreakerConfig,
    CircuitState,
    MeshClient,
    RetryPolicy,
    SessionPool,
)
from libs.proto.types import Idempotency, Mode


class _FakeReq(TTLVStruct, tag=0x02F901, name="test.pool.req.v1"):
    x: Int32 = field(0x0001)


class _FakeResp(TTLVStruct, tag=0x02F902, name="test.pool.resp.v1"):
    y: Int32 = field(0x0001)


class _FakeSession:
    def __init__(self) -> None:
        self.closed = False

    async def close(self, reason: str = "") -> None:
        self.closed = True


class _FakeDialer:
    def __init__(self) -> None:
        self.calls = 0
        self.sessions: list[_FakeSession] = []
        self.closed = False

    async def dial(self, target: str, *, timeout: float | None = None) -> _FakeSession:
        self.calls += 1
        await asyncio.sleep(0)
        s = _FakeSession()
        self.sessions.append(s)
        return s

    async def close(self) -> None:
        self.closed = True
        for s in self.sessions:
            s.closed = True


async def test_session_pool_singleflight_and_eviction() -> None:
    dialer = _FakeDialer()
    pool = SessionPool(dialer)  # type: ignore[arg-type]

    s1, s2 = await asyncio.gather(pool.acquire("tool"), pool.acquire("tool"))
    assert s1 is s2
    assert dialer.calls == 1

    # Closed session is evicted on next acquire
    s1.closed = True
    s3 = await pool.acquire("tool")
    assert s3 is not s1
    assert dialer.calls == 2

    # Invalidate forces re-dial
    pool.invalidate("tool", s3)
    s4 = await pool.acquire("tool")
    assert s4 is not s3
    assert dialer.calls == 3

    await pool.close()
    assert dialer.closed is True
    with pytest.raises(CallError):
        await pool.acquire("tool")


def test_circuit_breaker_transitions_and_app_error_isolation() -> None:
    now = 100.0
    breaker = CircuitBreaker(
        CircuitBreakerConfig(failure_threshold=2, reset_timeout_s=5.0),
        clock=lambda: now,
    )

    # Application errors must NOT trip the breaker
    breaker.record_error("tool", RemoteError(Status.NOT_FOUND, "missing"))
    breaker.record_error("tool", RemoteError(Status.INVALID_ARGUMENT, "bad"))
    assert breaker.state("tool") is CircuitState.CLOSED

    # Transport/UNAVAILABLE errors trip after threshold
    breaker.record_error("tool", TransportError("CONNECT_FAILED", "down"))
    assert breaker.state("tool") is CircuitState.CLOSED
    breaker.record_error("tool", RemoteError(Status.UNAVAILABLE, "draining"))
    assert breaker.state("tool") is CircuitState.OPEN

    with pytest.raises(CallError) as ei:
        breaker.check("tool")
    assert ei.value.status is Status.UNAVAILABLE

    # After reset_timeout_s, transitions to HALF_OPEN for a single probe
    now += 6.0
    breaker.check("tool")
    assert breaker.state("tool") is CircuitState.HALF_OPEN
    with pytest.raises(CallError):
        breaker.check("tool")

    # Probe success closes the circuit
    breaker.record_success("tool")
    assert breaker.state("tool") is CircuitState.CLOSED


def test_retry_policy_eligibility_and_backoff() -> None:
    policy = RetryPolicy(max_attempts=3, base_delay_s=0.05, max_delay_s=1.0)

    assert policy.should_retry(
        TransportError("CONNECT_FAILED", "down"),
        idempotency=Idempotency.NONE,
        opened=False,
    )
    assert not policy.should_retry(
        TransportError("WRITE_FAILED", "broken"),
        idempotency=Idempotency.NONE,
        opened=True,
    )
    assert policy.should_retry(
        RemoteError(Status.UNAVAILABLE, "draining", not_executed=True),
        idempotency=Idempotency.NONE,
        opened=True,
    )
    assert not policy.should_retry(
        RemoteError(Status.UNAVAILABLE, "busy", not_executed=False),
        idempotency=Idempotency.NONE,
        opened=True,
    )
    assert policy.should_retry(
        RemoteError(Status.UNAVAILABLE, "busy", not_executed=False),
        idempotency=Idempotency.IDEMPOTENT,
        opened=True,
    )
    assert not policy.should_retry(
        CallError(Status.INVALID_ARGUMENT, "local"),
        idempotency=Idempotency.IDEMPOTENT,
        opened=False,
    )
    assert policy.next_delay_s(1, retry_after_ms=250) >= 0.25


async def test_mesh_client_call_unary_retries_on_not_executed() -> None:
    cfg = load_node_config("config/node-gateway.toml")
    client = MeshClient(cfg, retry_policy=RetryPolicy(max_attempts=3, base_delay_s=0.0))

    attempts = 0

    async def fake_open_unary(*args, **kwargs):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RemoteError(Status.UNAVAILABLE, "draining", not_executed=True)
        return AsyncMock(return_value=_FakeResp(y=42))

    client.open_unary = fake_open_unary  # type: ignore[method-assign]

    contract = MethodContract(
        method="echo",
        mode=Mode.UNARY,
        request=_FakeReq,
        response=_FakeResp,
        auth=AuthSpec.mtls(),
    )
    res = await client.call_unary("tool", kind="aegis.test/v1", contract=contract, request=_FakeReq(x=1))
    assert res.y == 42
    assert attempts == 2
