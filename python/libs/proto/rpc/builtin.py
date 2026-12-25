"""Built-in services under sys.mesh.*"""
from __future__ import annotations

from typing import Any, Final, Protocol

from libs.proto.contracts.contract import AuthSpec, MethodContract
from libs.proto.contracts.ttlv_schema import Annotated, Int32, Len, TTLVStruct, field
from libs.proto.errors import Status
from libs.proto.rpc._core import UnaryServerCall
from libs.proto.rpc.errors import RpcError
from libs.proto.rpc.registry import ServiceCatalog, ServiceRegistry
from libs.proto.rpc.service import service, unary
from libs.proto.types import EffectKind, Idempotency, Mode

HEALTH_KIND: Final = "sys.mesh.health/v1"
DISCOVERY_KIND: Final = "sys.mesh.discovery/v1"
CONTROL_KIND: Final = "sys.mesh.control/v1"
CORE_KINDS: Final = frozenset({HEALTH_KIND, DISCOVERY_KIND, CONTROL_KIND})

SCOPE_READ: Final = "mesh:read"
SCOPE_ADMIN: Final = "mesh:admin"


class NodeState(Protocol):
    """What the built-ins may see of a node."""
    catalog: ServiceCatalog

    @property
    def draining(self) -> bool: ...
    def begin_drain(self) -> None: ...
    def resume(self) -> None: ...


# ── schemas ──
class HealthReq(TTLVStruct, tag=0x02F001, name="sys.mesh.health.req.v1"):
    kind: Annotated[str, Len(0, 64)] = field(0x0001)  # "" = whole node


class HealthResp(TTLVStruct, tag=0x02F002, name="sys.mesh.health.resp.v1"):
    status: Annotated[str, Len(0, 16)] = field(0x0001)  # serving | draining | unknown


class DescribeReq(TTLVStruct, tag=0x02F003, name="sys.mesh.describe.req.v1"):
    index: Int32 = field(0x0001, min_int=0)


class DescribeResp(TTLVStruct, tag=0x02F004, name="sys.mesh.describe.resp.v1"):
    total: Int32 = field(0x0001, min_int=0)
    kind: Annotated[str, Len(0, 64)] = field(0x0002)
    method: Annotated[str, Len(0, 128)] = field(0x0003)
    mode: Annotated[str, Len(0, 32)] = field(0x0004)
    digest: Annotated[str, Len(0, 64)] = field(0x0005)  # hex


class ControlReq(TTLVStruct, tag=0x02F005, name="sys.mesh.control.req.v1"):
    reason: Annotated[str, Len(0, 256)] = field(0x0001)


class ControlResp(TTLVStruct, tag=0x02F006, name="sys.mesh.control.resp.v1"):
    status: Annotated[str, Len(0, 16)] = field(0x0001)


# ── contracts ──
def _contract(
    method: str,
    request: type,
    response: type,
    *,
    scopes: tuple[str, ...] = (),
    effect: EffectKind = EffectKind.READ,
    idempotency: Idempotency = Idempotency.NONE,
) -> MethodContract[Any, Any]:
    return MethodContract(
        method=method, 
        mode=Mode.UNARY, 
        request=request, 
        response=response,
        effect=effect, 
        idempotency=idempotency, required_scopes=scopes,
        max_deadline_ms=5_000, max_request_bytes=1024, max_response_bytes=1024,
        auth=AuthSpec.mtls(),
    )


HEALTH_CHECK: Final = _contract("health.check", HealthReq, HealthResp)
DESCRIBE: Final = _contract(
    "discovery.describe", DescribeReq, DescribeResp, scopes=(SCOPE_READ,)
)
DRAIN: Final = _contract(
    "control.drain", ControlReq, ControlResp, scopes=(SCOPE_ADMIN,),
    effect=EffectKind.PRIVILEGED, idempotency=Idempotency.IDEMPOTENT,
)
RESUME: Final = _contract(
    "control.resume", ControlReq, ControlResp, scopes=(SCOPE_ADMIN,),
    effect=EffectKind.PRIVILEGED, idempotency=Idempotency.IDEMPOTENT,
)


# ── services ──
@service(HEALTH_KIND)
class HealthService:
    def __init__(self, node: NodeState) -> None:
        self._node = node

    @unary(HEALTH_CHECK)
    async def check(self, call: UnaryServerCall[HealthReq, HealthResp]) -> None:
        req = await call.request()
        if req.kind and req.kind not in self._node.catalog.services:
            status = "unknown"
        elif self._node.draining and req.kind not in CORE_KINDS:
            status = "draining"
        else:
            status = "serving"
        await call.respond(HealthResp(status=status))


@service(DISCOVERY_KIND)
class DiscoveryService:
    def __init__(self, node: NodeState) -> None:
        self._node = node

    @unary(DESCRIBE)
    async def describe(self, call: UnaryServerCall[DescribeReq, DescribeResp]) -> None:
        req = await call.request()
        keys = sorted(self._node.catalog.methods)
        if req.index >= len(keys):
            raise RpcError(Status.OUT_OF_RANGE, f"index must be below {len(keys)}")
        kind, method, digest = keys[req.index]
        contract = self._node.catalog.methods[keys[req.index]].contract
        await call.respond(DescribeResp(
            total=len(keys), kind=kind, method=method,
            mode=contract.mode.name, digest=digest.hex(),
        ))


@service(CONTROL_KIND)
class ControlService:
    def __init__(self, node: NodeState) -> None:
        self._node = node

    @unary(DRAIN)
    async def drain(self, call: UnaryServerCall[ControlReq, ControlResp]) -> None:
        await call.request()
        self._node.begin_drain()  # don't await drain(): it would wait on this call
        await call.respond(ControlResp(status="draining"))

    @unary(RESUME)
    async def resume(self, call: UnaryServerCall[ControlReq, ControlResp]) -> None:
        await call.request()
        self._node.resume()
        await call.respond(ControlResp(status="serving"))


def install_builtins(user: ServiceCatalog, node: NodeState) -> ServiceCatalog:
    builtins = ServiceRegistry(allow_reserved=True).add(
        HealthService(node), DiscoveryService(node), ControlService(node)
    ).build()
    return user.merge(builtins)