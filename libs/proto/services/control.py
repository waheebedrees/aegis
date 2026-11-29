"""aegis.control/v1 — Graceful node lifecycle (spec §6).

Drain     stop accepting new channels (existing channels continue).
Resume    undo a drain.
Reload    trigger configuration or service reload.
Shutdown  graceful shutdown with a deadline.

The service delegates to a ``NodeControl`` protocol so that it stays
decoupled from MeshNode's concrete type.  MeshNode satisfies this
protocol structurally.
"""

from __future__ import annotations

import asyncio
from typing import Any, Awaitable, Protocol, runtime_checkable

from libs.proto.channel.hello import Mode
from libs.proto.registry import method, service

__all__ = ["ControlService", "NodeControl"]


@runtime_checkable
class NodeControl(Protocol):
    """The lifecycle surface a ControlService needs from its node."""

    def drain(self, reason: str = "") -> None: ...
    def resume(self) -> None: ...
    async def shutdown(
        self, reason: str = "", *, grace: float = 5.0
    ) -> None: ...


@service("aegis.control/v1")
class ControlService:
    """Node lifecycle service.

    Usage::

        node = MeshNode(spec, registry, codecs)
        ctrl = ControlService(node)
        registry.register_instance(ctrl)
    """

    def __init__(self, node: NodeControl) -> None:
        self._node = node
        self._reload_callback: Any | None = None

    def set_reload_callback(
        self, callback: Any
    ) -> None:
        """Register an application-specific reload handler."""
        self._reload_callback = callback

    @method("Drain", mode=Mode.UNARY)
    async def drain_method(self, call: Any) -> None:
        """Signal the node to stop accepting new channels."""
        req = await call.recv()
        reason = req.get("reason", "") if isinstance(req, dict) else ""
        self._node.drain(reason)
        await call.send({"status": "ok"}, end=True)

    @method("Resume", mode=Mode.UNARY)
    async def resume_method(self, call: Any) -> None:
        """Undo a drain — resume accepting channels."""
        await call.recv()
        self._node.resume()
        await call.send({"status": "ok"}, end=True)

    @method("Reload", mode=Mode.UNARY)
    async def reload_method(self, call: Any) -> None:
        """Trigger a configuration or service reload."""
        await call.recv()
        if self._reload_callback is not None:
            result = self._reload_callback()
            if asyncio.iscoroutine(result):
                await result
        await call.send({"status": "ok"}, end=True)

    @method("Shutdown", mode=Mode.UNARY)
    async def shutdown_method(self, call: Any) -> None:
        """Graceful shutdown with optional deadline."""
        req = await call.recv()
        reason = ""
        grace = 5.0
        if isinstance(req, dict):
            reason = req.get("reason", "")
            grace = req.get("grace_seconds", 5.0)
        # Respond *before* shutting down so the caller gets an ack.
        await call.send({"status": "ok"}, end=True)
        # Schedule shutdown on the event loop (non-blocking).
        asyncio.create_task(self._node.shutdown(reason, grace=grace))
