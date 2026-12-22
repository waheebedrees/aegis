from __future__ import annotations

import asyncio
import asyncio
from collections.abc import Awaitable, Callable, Hashable
from dataclasses import dataclass
from typing import Generic, TypeVar

K = TypeVar("K", bound=Hashable)
T = TypeVar("T")


@dataclass(slots=True)
class _Flight(Generic[T]):
    task: asyncio.Task[T]
    waiters: int = 0


class SingleFlight(Generic[K, T]):

    def __init__(self, *, op_timeout_s: float) -> None:
        if op_timeout_s <= 0:
            raise ValueError("op_timeout_s must be positive")

        self._op_timeout_s = op_timeout_s
        self._flights: dict[K, _Flight[T]] = {}

    async def _run(
        self,
        fn: Callable[[], Awaitable[T]],
    ) -> T:
        async with asyncio.timeout(self._op_timeout_s):
            return await fn()

    def _remove(
        self,
        key: K,
        flight: _Flight[T],
    ) -> None:
        # Do not remove a newer flight for the same key.
        if self._flights.get(key) is flight:
            del self._flights[key]

    def _on_done(
        self,
        key: K,
        flight: _Flight[T],
        task: asyncio.Task[T],
    ) -> None:
        self._remove(key, flight)

        # Retrieve unobserved exceptions.
        if not task.cancelled():
            task.exception()

    async def execute(
        self,
        key: K,
        fn: Callable[[], Awaitable[T]],
        *,
        wait_timeout_s: float | None = None,
    ) -> T:

        if wait_timeout_s is not None and wait_timeout_s <= 0:
            raise TimeoutError("caller deadline expired")

        flight = self._flights.get(key)

        if flight is None or flight.task.done():

            task = asyncio.create_task(self._run(fn))

            flight = _Flight(task=task)
            self._flights[key] = flight

            task.add_done_callback(
                lambda task, k=key, f=flight:
                    self._on_done(k, f, task)
            )

        flight.waiters += 1

        try:
            if wait_timeout_s is None:
                return await asyncio.shield(flight.task)

            async with asyncio.timeout(wait_timeout_s):
                return await asyncio.shield(flight.task)

        finally:
            flight.waiters -= 1

            # Cancel the shared operation only when
            # nobody is interested in its result.
            if flight.waiters == 0 and not flight.task.done():
                self._remove(key, flight)
                flight.task.cancel()

    def cancel_all(self) -> None:
        flights = list(self._flights.values())
        self._flights.clear()

        for flight in flights:
            if not flight.task.done():
                flight.task.cancel()
          
