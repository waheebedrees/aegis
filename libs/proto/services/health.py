"""aegis.health/v1 — Readiness and liveness for schedulers (spec §6).

Check   returns the health status of a named service (or the whole node).
Watch   streams status changes until the client disconnects.
"""

from __future__ import annotations

import asyncio
import enum
from typing import Any

from libs.proto.channel.hello import Mode
from libs.proto.errors import ChannelError
from libs.proto.registry import method, service

__all__ = ["HealthService", "HealthStatus"]


class HealthStatus(enum.Enum):
    """Tri-state health, same semantics as gRPC health checking."""

    UNKNOWN = "UNKNOWN"
    SERVING = "SERVING"
    NOT_SERVING = "NOT_SERVING"


@service("aegis.health/v1")
class HealthService:
    """Health checking service.

    Usage::

        health = HealthService()
        registry.register_instance(health)

        # Mark a service healthy:
        health.set_status("aegis.meta/v1", HealthStatus.SERVING)

        # Node-level (empty key):
        health.set_status("", HealthStatus.SERVING)
    """

    def __init__(self) -> None:
        self._statuses: dict[str, HealthStatus] = {}
        self._watchers: list[asyncio.Queue[tuple[str, HealthStatus]]] = []

    # ── Control plane (not RPC, called by the node owner) ───────────

    def set_status(
        self, service_key: str, status: HealthStatus
    ) -> None:
        """Set the health status of *service_key* and notify watchers."""
        self._statuses[service_key] = status
        for q in self._watchers:
            try:
                q.put_nowait((service_key, status))
            except asyncio.QueueFull:
                pass  # slow watcher, skip

    def get_status(self, service_key: str = "") -> HealthStatus:
        return self._statuses.get(service_key, HealthStatus.UNKNOWN)

    # ── RPC handlers ────────────────────────────────────────────────

    @method("Check", mode=Mode.UNARY)
    async def check(self, call: Any) -> None:
        """Return the current health status of a service (or node)."""
        req = await call.recv()
        key = req.get("service", "") if isinstance(req, dict) else ""
        status = self._statuses.get(key, HealthStatus.UNKNOWN)
        await call.send(
            {"status": status.value, "service": key},
            end=True,
        )

    @method("Watch", mode=Mode.SERVER_STREAM)
    async def watch(self, call: Any) -> None:
        """Stream health status changes until the client disconnects."""
        req = await call.recv()
        key = req.get("service", "") if isinstance(req, dict) else ""

        # Send current status immediately.
        status = self._statuses.get(key, HealthStatus.UNKNOWN)
        await call.send({"status": status.value, "service": key})

        # Then stream changes.
        q: asyncio.Queue[tuple[str, HealthStatus]] = asyncio.Queue(
            maxsize=64
        )
        self._watchers.append(q)
        try:
            while True:
                svc, st = await q.get()
                if key and svc != key:
                    continue
                await call.send({"status": st.value, "service": svc})
        except (ChannelError, asyncio.CancelledError):
            pass
        finally:
            if q in self._watchers:
                self._watchers.remove(q)
            with __import__("contextlib").suppress(Exception):
                await call.end()
