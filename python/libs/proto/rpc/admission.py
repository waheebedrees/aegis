"""Per-plane admission control and deadline ceilings."""
from __future__ import annotations

from dataclasses import dataclass
import enum
import threading

__all__ = [
    "AdmissionPermit",
    "Plane",
    "AdmissionController",
    "PlaneConfig",
]


class Plane(enum.Enum):
    CORE = "core"        # health, control
    RPC = "rpc"          # unary / short streams / tool calls
    SESSION = "session"  # long-horizon agent.attach streams
    FABRIC = "fabric"    # cross-node event bus links


@dataclass(frozen=True, slots=True)
class PlaneConfig:
    max_concurrent: int
    max_deadline_ms: int
    drain_on_shutdown: bool = True


DEFAULT_PLANE_CONFIGS: dict[Plane, PlaneConfig] = {
    Plane.CORE: PlaneConfig(max_concurrent=16, max_deadline_ms=30_000, drain_on_shutdown=False),
    Plane.RPC: PlaneConfig(max_concurrent=1024, max_deadline_ms=300_000),
    Plane.SESSION: PlaneConfig(max_concurrent=512, max_deadline_ms=3_600_000),  # 60 min lease
    Plane.FABRIC: PlaneConfig(max_concurrent=256, max_deadline_ms=3_600_000),   # 60 min lease
}


class AdmissionPermit:
    __slots__ = ("_controller", "_released", "plane")

    def __init__(self, controller: AdmissionController, plane: Plane) -> None:
        self._controller = controller
        self.plane = plane
        self._released = False

    def release(self) -> None:
        if not self._released:
            self._released = True
            self._controller._release(self.plane)  # noqa: SLF001


class AdmissionController:
    """Thread-safe per-plane concurrency limiter."""

    def __init__(
        self,
        configs: dict[Plane, PlaneConfig] | None = None,
        *,
        retry_after_ms: int = 50,
    ) -> None:
        merged = dict(DEFAULT_PLANE_CONFIGS)
        if configs:
            merged.update(configs)
        self._configs = merged
        self.retry_after_ms = retry_after_ms
        self._lock = threading.Lock()
        self._active: dict[Plane, int] = {p: 0 for p in Plane}

    def config_for(self, plane: Plane) -> PlaneConfig:
        return self._configs[plane]

    def try_acquire(self, plane: Plane=Plane.RPC) -> AdmissionPermit | None:
        limit = self._configs[plane].max_concurrent
        with self._lock:
            cur = self._active[plane]
            if cur >= limit:
                return None
            self._active[plane] = cur + 1
            return AdmissionPermit(self, plane)

    def _release(self, plane: Plane) -> None:
        with self._lock:
            self._active[plane] = max(0, self._active[plane] - 1)

    def active_count(self, plane: Plane) -> int:
        with self._lock:
            return self._active[plane]


