
from __future__ import annotations

import contextlib
import contextvars
import os
import time
from dataclasses import dataclass, field 
from typing import Any, Final
from collections.abc import Generator, Mapping

from libs.proto.contracts.contract import MethodContract, MethodSpec
from libs.proto.errors import ProtocolError, Status

from libs.proto.channel import (
    Channel, ChannelConfig,TLVEntry, ChannelHello, ChannelCredentials,
      ByteStream, ChannelPolicy, ControlHandler, CredentialAuthenticator,

)



HELLO_EXT_CONTRACT_DIGEST: Final[int] = 0x1000
RESERVED_HEADER_TAG_MAX: Final[int] = 0x0FFF
DEFAULT_PROPAGATION_MARGIN_S: Final[float] = 0.050
DEFAULT_MAX_CATALOG_BYTES: Final[int] = 16 * 1024
HARD_MAX_CATALOG_BYTES: Final[int] = 64 * 1024


MAX_DETAIL_BYTES = 1024
CORE_KINDS: Final[frozenset[str]] = frozenset({
    "sys.mesh.health/v1",
    "sys.mesh.discovery/v1",
    "sys.mesh.control/v1",
})

_CURRENT_CALL: contextvars.ContextVar[CallContext | None] = contextvars.ContextVar(
    "aegis_current_call", default=None
)


@dataclass(slots=True)
class CallContext:
    channel: Channel
    contract: MethodContract[Any, Any]
    credentials: ChannelCredentials
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def method(self) -> MethodSpec:
        return self.contract.spec

    @property
    def peer_id(self) -> str:
        return self.channel.peer_id

    @property
    def hello(self) -> ChannelHello:
        return self.channel.hello

    @property
    def deadline_at(self) -> float | None:
        return self.channel.deadline

    def remaining_s(self) -> float | None:
        return self.channel.remaining_s()


def current_call() -> CallContext | None:
    return _CURRENT_CALL.get()


@contextlib.contextmanager
def activate_call(ctx: CallContext) -> Generator[None]:
    token = _CURRENT_CALL.set(ctx)
    try:
        yield
    finally:
        _CURRENT_CALL.reset(token)



def derive_traceparent(parent_tp: str) -> str:
    """Keep W3C trace ID and flags, replace span ID with fresh 8 random bytes."""
    if not parent_tp:
        return ""
    parts = parent_tp.split("-")
    if len(parts) == 4 and len(parts[1]) == 32 and len(parts[3]) == 2:
        span_id = os.urandom(8).hex()
        return f"{parts[0]}-{parts[1]}-{span_id}-{parts[3]}"
    return parent_tp


def derive_outbound_context(
    *,
    requested_deadline_s: float | None,
    requested_traceparent: str | None,
    requested_correlation_id: bytes | None,
    requested_priority: int | None,
    max_deadline_ms: int,
    propagation_margin_s: float = DEFAULT_PROPAGATION_MARGIN_S,
) -> tuple[int, str, bytes, int]:
    """Apply §13.3 inheritance rules from active parent CallContext (if any).
    Returns ``(deadline_ms, traceparent, correlation_id, priority)``.
    ``idempotency_key`` is NEVER inherited (§13.3).
    """
    parent = current_call()
    deadline_s = requested_deadline_s
    if parent is not None and parent.deadline_at is not None:
        parent_rem = parent.deadline_at - time.monotonic()
        budget = parent_rem - propagation_margin_s
        if budget <= 0:
            raise ProtocolError(
                Status.DEADLINE_EXCEEDED,
                "parent deadline exhausted within propagation margin",
            )
        deadline_s = budget if deadline_s is None else min(deadline_s, budget)
    if deadline_s is None:
        deadline_ms = max_deadline_ms
    else:
        if deadline_s <= 0:
            raise ProtocolError(Status.DEADLINE_EXCEEDED, "outbound deadline already expired")
        deadline_ms = max(1, min(max_deadline_ms, int(deadline_s * 1000)))
    if requested_traceparent is not None:
        traceparent = requested_traceparent
    elif parent is not None:
        traceparent = derive_traceparent(parent.hello.traceparent)
    else:
        traceparent = ""
    if requested_correlation_id is not None:
        correlation_id = requested_correlation_id
    elif parent is not None:
        correlation_id = parent.hello.correlation_id
    else:
        correlation_id = b""
    if requested_priority is not None:
        priority = requested_priority
    elif parent is not None:
        priority = parent.hello.priority
    else:
        priority = 0
    return deadline_ms, traceparent, correlation_id, priority


