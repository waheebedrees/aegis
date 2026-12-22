"""Client-side session pooling, circuit breaking, and retry policy (M5)."""
from __future__ import annotations

import asyncio
import enum
import random
import time
from collections.abc import Callable
from dataclasses import dataclass

from libs.proto.errors import RemoteError, Status, StreamError, TransportError
from libs.proto.net import Dialer
from libs.proto.rpc.errors import CallError
from libs.proto.stream.session import Session
from libs.proto.types import Idempotency

__all__ = [
    "CircuitBreaker",
    "CircuitBreakerConfig",
    "CircuitState",
    "RetryPolicy",
    "SessionPool",
]

_RETRYABLE_STATUSES = frozenset({
    Status.UNAVAILABLE,
    Status.RESOURCE_EXHAUSTED,
    Status.ABORTED,
})
_IDEMPOTENT_ONLY_STATUSES = frozenset({
    Status.INTERNAL,
    Status.DATA_LOSS,
})
_BREAKER_TRIP_STATUSES = frozenset({
    Status.UNAVAILABLE,
    Status.DEADLINE_EXCEEDED,
})


class CircuitState(enum.Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass(frozen=True, slots=True)
class CircuitBreakerConfig:
    failure_threshold: int = 5
    reset_timeout_s: float = 10.0

    def __post_init__(self) -> None:
        if self.failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if self.reset_timeout_s <= 0:
            raise ValueError("reset_timeout_s must be > 0")


class _TargetBreaker:
    __slots__ = ("_cfg", "_clock", "_failures", "_opened_at", "_probe_in_flight", "state")

    def __init__(self, cfg: CircuitBreakerConfig, clock: Callable[[], float]) -> None:
        self._cfg = cfg
        self._clock = clock
        self.state = CircuitState.CLOSED
        self._failures = 0
        self._opened_at = 0.0
        self._probe_in_flight = False

    def allow(self, target: str) -> None:
        if self.state is CircuitState.CLOSED:
            return
        if self.state is CircuitState.OPEN:
            elapsed = self._clock() - self._opened_at
            if elapsed < self._cfg.reset_timeout_s:
                raise CallError(
                    Status.UNAVAILABLE,
                    f"circuit open for {target!r}",
                )
            self.state = CircuitState.HALF_OPEN
            self._probe_in_flight = True
            return
        # HALF_OPEN: allow only one concurrent probe
        if self._probe_in_flight:
            raise CallError(
                Status.UNAVAILABLE,
                f"circuit half-open probe in flight for {target!r}",
            )
        self._probe_in_flight = True

    def record_success(self) -> None:
        self.state = CircuitState.CLOSED
        self._failures = 0
        self._probe_in_flight = False

    def record_failure(self) -> None:
        self._probe_in_flight = False
        if self.state is CircuitState.HALF_OPEN:
            self.state = CircuitState.OPEN
            self._opened_at = self._clock()
            return
        self._failures += 1
        if self._failures >= self._cfg.failure_threshold:
            self.state = CircuitState.OPEN
            self._opened_at = self._clock()


class CircuitBreaker:
    """Per-target circuit breaker (§18.2).

    Trips on UNAVAILABLE, DEADLINE_EXCEEDED, and transport/stream faults.
    Application errors (e.g. NOT_FOUND, INVALID_ARGUMENT) do not trip it.
    """

    def __init__(
        self,
        config: CircuitBreakerConfig | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._cfg = config or CircuitBreakerConfig()
        self._clock = clock
        self._targets: dict[str, _TargetBreaker] = {}

    def _entry(self, target: str) -> _TargetBreaker:
        entry = self._targets.get(target)
        if entry is None:
            entry = _TargetBreaker(self._cfg, self._clock)
            self._targets[target] = entry
        return entry

    def state(self, target: str) -> CircuitState:
        return self._entry(target).state

    def check(self, target: str) -> None:
        self._entry(target).allow(target)

    def record_success(self, target: str) -> None:
        self._entry(target).record_success()

    def record_error(self, target: str, exc: BaseException) -> None:
        if isinstance(exc, (TransportError, StreamError, TimeoutError)):
            self._entry(target).record_failure()
            return
        if isinstance(exc, RemoteError) and exc.status in _BREAKER_TRIP_STATUSES:
            self._entry(target).record_failure()


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    """Exponential backoff with full jitter (§12)."""

    max_attempts: int = 3
    base_delay_s: float = 0.05
    max_delay_s: float = 2.0

    def __post_init__(self) -> None:
        if self.max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        if self.base_delay_s < 0 or self.max_delay_s < 0:
            raise ValueError("delays must be >= 0")

    def should_retry(
        self,
        exc: BaseException,
        *,
        idempotency: Idempotency,
        opened: bool,
    ) -> bool:
        if isinstance(exc, CallError):
            return False
        if not opened and isinstance(exc, (TransportError, StreamError, TimeoutError)):
            return True
        if isinstance(exc, RemoteError):
            if exc.not_executed:
                return True
            if idempotency in (Idempotency.IDEMPOTENT, Idempotency.KEYED):
                return exc.status in _RETRYABLE_STATUSES or exc.status in _IDEMPOTENT_ONLY_STATUSES
        return False

    def next_delay_s(self, attempt: int, *, retry_after_ms: int = 0) -> float:
        """Return jittered backoff delay (1-based `attempt`), floored by `retry_after_ms`."""
        cap = min(self.max_delay_s, self.base_delay_s * (2 ** max(0, attempt - 1)))
        jittered = random.uniform(0.0, cap)
        floor_s = max(0.0, retry_after_ms / 1000.0)
        return max(jittered, floor_s)


class SessionPool:
    """Singleflight L4 Session pool keyed by target."""

    def __init__(self, dialer: Dialer) -> None:
        self._dialer = dialer
        self._sessions: dict[str, Session] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._closed = False

    def _lock_for(self, target: str) -> asyncio.Lock:
        lock = self._locks.get(target)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[target] = lock
        return lock

    async def acquire(self, target: str, *, timeout: float | None = None) -> Session:
        if self._closed:
            raise CallError(Status.FAILED_PRECONDITION, "session pool is closed")
        existing = self._sessions.get(target)
        if existing is not None and not existing.closed:
            return existing

        async with self._lock_for(target):
            if self._closed:
                raise CallError(Status.FAILED_PRECONDITION, "session pool is closed")
            existing = self._sessions.get(target)
            if existing is not None and not existing.closed:
                return existing
            session = await self._dialer.dial(target, timeout=timeout)
            self._sessions[target] = session
            return session

    def invalidate(self, target: str, session: Session | None = None) -> None:
        current = self._sessions.get(target)
        if current is None:
            return
        if session is None or current is session:
            self._sessions.pop(target, None)

    async def close(self) -> None:
        self._closed = True
        self._sessions.clear()
        await self._dialer.close()
