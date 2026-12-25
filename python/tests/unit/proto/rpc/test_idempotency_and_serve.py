"""Unit tests for KEYED IdempotencyStore and MeshDispatcher.serve()."""
from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from libs.proto.codecs.codecs import CBOR, DEFAULT_CODECS
from libs.proto.errors import Status
from libs.proto.rpc import (
    IdempotencyState,
    InMemoryIdempotencyStore,
    MeshDispatcher,
)
from libs.proto.rpc.idempotency import fingerprint_payload


def test_in_memory_idempotency_store_lifecycle() -> None:
    now = 1000.0
    store = InMemoryIdempotencyStore(ttl_s=60.0, retry_after_ms=75, clock=lambda: now)
    scope = ("spiffe://aegis/worker", "aegis.pay/v1", "charge", b"key-1")
    fp1 = fingerprint_payload(DEFAULT_CODECS.require(CBOR), {"amount": 100})
    fp2 = fingerprint_payload(DEFAULT_CODECS.require(CBOR), {"amount": 200})

    # 1. New key -> NEW
    d1 = store.try_begin(scope, fp1)
    assert d1.state is IdempotencyState.NEW

    # 2. Same key, same fp while in progress -> IN_PROGRESS
    d2 = store.try_begin(scope, fp1)
    assert d2.state is IdempotencyState.IN_PROGRESS

    # 3. Same key, different fp -> CONFLICT
    d3 = store.try_begin(scope, fp2)
    assert d3.state is IdempotencyState.CONFLICT

    # 4. Complete -> subsequent calls return COMPLETED with stored response
    store.complete(scope, {"ok": True})
    d4 = store.try_begin(scope, fp1)
    assert d4.state is IdempotencyState.COMPLETED
    assert d4.outcome is not None
    assert d4.outcome.response == {"ok": True}

    # 5. After TTL expires, entry is pruned -> NEW again
    now += 61.0
    d5 = store.try_begin(scope, fp2)
    assert d5.state is IdempotencyState.NEW

    # 6. Release clears slot for retry
    store.release(scope)
    d6 = store.try_begin(scope, fp2)
    assert d6.state is IdempotencyState.NEW

    # 7. Fail stores non-retryable error outcome
    store.fail(scope, Status.INVALID_ARGUMENT, "bad card")
    d7 = store.try_begin(scope, fp2)
    assert d7.state is IdempotencyState.COMPLETED
    assert d7.outcome is not None
    assert d7.outcome.error_status is Status.INVALID_ARGUMENT
    assert d7.outcome.error_message == "bad card"


async def test_mesh_dispatcher_serve_delegates_to_net_serve() -> None:
    dispatcher = MeshDispatcher()
    fake_listener = object()

    with patch("libs.proto.rpc.dispatcher._net_serve", new_callable=AsyncMock) as mock_serve:
        await dispatcher.serve(fake_listener)  # type: ignore[arg-type]
        mock_serve.assert_awaited_once_with(
            fake_listener,
            dispatcher.handle_stream,
            on_session_error=None,
        )
