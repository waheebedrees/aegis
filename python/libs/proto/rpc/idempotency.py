"""Server-side KEYED idempotency store (§11.2)."""
from __future__ import annotations

import enum
import hashlib
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from libs.proto.codecs.codecs import Codec
from libs.proto.errors import Status

__all__ = [
    "IdempotencyDecision",
    "IdempotencyOutcome",
    "IdempotencyScope",
    "IdempotencyState",
    "IdempotencyStore",
    "InMemoryIdempotencyStore",
    "fingerprint_payload",
]

IdempotencyScope = tuple[str, str, str, bytes]  # (peer_id, kind, method, idempotency_key)


def fingerprint_payload(codec: Codec, obj: Any) -> bytes:
    """Compute SHA-256 over canonical encoded request bytes."""
    return hashlib.sha256(codec.encode(obj)).digest()


class IdempotencyState(enum.Enum):
    NEW = "new"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    CONFLICT = "conflict"


@dataclass(frozen=True, slots=True)
class IdempotencyOutcome:
    response: Any = None
    trailers: Mapping[int, bytes] | None = None
    error_status: Status | None = None
    error_message: str = ""
    error_detail: bytes = b""


@dataclass(frozen=True, slots=True)
class IdempotencyDecision:
    state: IdempotencyState
    outcome: IdempotencyOutcome | None = None


@runtime_checkable
class IdempotencyStore(Protocol):
    retry_after_ms: int

    def try_begin(self, scope: IdempotencyScope, fingerprint: bytes) -> IdempotencyDecision: ...
    def complete(
        self,
        scope: IdempotencyScope,
        response: Any,
        *,
        trailers: Mapping[int, bytes] | None = None,
    ) -> None: ...
    def fail(
        self,
        scope: IdempotencyScope,
        status: Status,
        message: str = "",
        *,
        detail: bytes = b"",
    ) -> None: ...
    def release(self, scope: IdempotencyScope) -> None: ...


@dataclass(slots=True)
class _Entry:
    fingerprint: bytes
    expires_at: float
    in_progress: bool = True
    outcome: IdempotencyOutcome | None = None


class InMemoryIdempotencyStore:
    """In-memory TTL idempotency store for KEYED methods (§11.2)."""

    def __init__(
        self,
        *,
        ttl_s: float = 86_400.0,
        retry_after_ms: int = 50,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if ttl_s <= 0:
            raise ValueError("ttl_s must be > 0")
        self.ttl_s = ttl_s
        self.retry_after_ms = retry_after_ms
        self._clock = clock
        self._entries: dict[IdempotencyScope, _Entry] = {}

    def _prune_expired(self, now: float) -> None:
        expired = [k for k, v in self._entries.items() if v.expires_at <= now]
        for k in expired:
            del self._entries[k]

    def try_begin(self, scope: IdempotencyScope, fingerprint: bytes) -> IdempotencyDecision:
        now = self._clock()
        self._prune_expired(now)
        existing = self._entries.get(scope)
        if existing is None:
            self._entries[scope] = _Entry(
                fingerprint=fingerprint,
                expires_at=now + self.ttl_s,
            )
            return IdempotencyDecision(IdempotencyState.NEW)

        if existing.fingerprint != fingerprint:
            return IdempotencyDecision(IdempotencyState.CONFLICT)

        if existing.in_progress:
            return IdempotencyDecision(IdempotencyState.IN_PROGRESS)

        return IdempotencyDecision(IdempotencyState.COMPLETED, existing.outcome)

    def complete(
        self,
        scope: IdempotencyScope,
        response: Any,
        *,
        trailers: Mapping[int, bytes] | None = None,
    ) -> None:
        entry = self._entries.get(scope)
        if entry is None:
            return
        entry.in_progress = False
        entry.expires_at = self._clock() + self.ttl_s
        entry.outcome = IdempotencyOutcome(response=response, trailers=trailers)

    def fail(
        self,
        scope: IdempotencyScope,
        status: Status,
        message: str = "",
        *,
        detail: bytes = b"",
    ) -> None:
        entry = self._entries.get(scope)
        if entry is None:
            return
        entry.in_progress = False
        entry.expires_at = self._clock() + self.ttl_s
        entry.outcome = IdempotencyOutcome(
            error_status=status,
            error_message=message,
            error_detail=detail,
        )

    def release(self, scope: IdempotencyScope) -> None:
        self._entries.pop(scope, None)
