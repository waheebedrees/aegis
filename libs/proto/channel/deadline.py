from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from libs.proto.errors import ProtocolError, Status

if TYPE_CHECKING:
    from libs.proto.channel.hello import ChannelHello

__all__ = ["Deadline"]


@dataclass(frozen=True, slots=True)
class Deadline:
    """Absolute channel deadline on a monotonic clock.

    Invariants:
      * the channel deadline bounds EVERY blocking operation;
      * a per-call timeout may tighten it, never loosen it;
      * expiry of the channel deadline is fatal to the channel;
        expiry of a per-call timeout is not.
    """

    at: float | None
    clock: Callable[[], float] = field(default=time.monotonic, compare=False, repr=False)

    @classmethod
    def from_hello(cls, hello: ChannelHello) -> Deadline:
        if hello.deadline_ms:
            return cls(time.monotonic() + hello.deadline_ms / 1000.0)
        return cls(None)

    @property
    def expired(self) -> bool:
        return self.at is not None and self.clock() >= self.at

    def remaining(self) -> float | None:
        if self.at is None:
            return None
        return max(0.0, self.at - self.clock())

    def effective_timeout(self, caller_timeout: float | None) -> float | None:
        """min(caller_timeout, time left). Raises if the channel is out of time."""
        if self.at is None:
            return caller_timeout
        remaining = self.at - self.clock()
        if remaining <= 0:
            raise ProtocolError(Status.DEADLINE_EXCEEDED, "channel deadline exceeded")
        if caller_timeout is None:
            return remaining
        return min(caller_timeout, remaining)
