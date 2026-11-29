"""M3 — Core Aegis services (spec §6).

Re-exports for convenience::

    from libs.proto.services import MetaService, HealthService, ControlService
"""

from libs.proto.services.meta import MetaService
from libs.proto.services.health import HealthService, HealthStatus
from libs.proto.services.control import ControlService, NodeControl

__all__ = [
    "ControlService",
    "HealthService",
    "HealthStatus",
    "MetaService",
    "NodeControl",
]
