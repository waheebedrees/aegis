"""aegis.meta/v1 — Self-description and liveness (spec §6).

Describe  returns the full service catalog so peers can discover
          protocols at runtime without lockstep deploys.
Ping      application-level liveness check and RTT measurement.
"""

from __future__ import annotations

import time

from libs.proto.channel.hello import Mode
from libs.proto.registry import ServiceRegistry, method, service


__all__ = ["MetaService"]


@service("aegis.meta/v1")
class MetaService:
    """Self-description service.  Every MeshNode should register this."""

    def __init__(self, registry: ServiceRegistry) -> None:
        self._registry = registry

    @method("Describe", mode=Mode.UNARY)
    async def describe(self, call: "ServerCall") -> None:  # noqa: F821
        """Return the full service catalog."""
        # Consume the request (may be empty / null).
        await call.recv()
        catalog = self._registry.catalog()
        await call.send(catalog, end=True)

    @method("Ping", mode=Mode.UNARY)
    async def ping(self, call: "ServerCall") -> None:  # noqa: F821
        """Echo with a server timestamp for RTT measurement."""
        req = await call.recv()
        await call.send(
            {
                "ts": time.time(),
                "echo": req,
            },
            end=True,
        )
