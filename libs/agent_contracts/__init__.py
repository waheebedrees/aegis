"""Application contracts shared between orchestrator and worker."""
from __future__ import annotations

from libs.proto.contracts.contract import AuthSpec, MethodContract
from libs.proto.contracts.ttlv_schema import Annotated, Len, TTLVStruct, field
from libs.proto.types import EffectKind, Idempotency, Mode


class WorkerTaskReq(TTLVStruct, tag=0x030101, name="aegis.worker.task.req.v1"):
    task_id: Annotated[str, Len(0, 128)] = field(0x0001)
    payload: Annotated[str, Len(0, 4096)] = field(0x0002)


class WorkerTaskRes(TTLVStruct, tag=0x030102, name="aegis.worker.task.res.v1"):
    task_id: Annotated[str, Len(0, 128)] = field(0x0001)
    result: Annotated[str, Len(0, 4096)] = field(0x0002)


WORKER_RUN_V1 = MethodContract(
    method="run",
    mode=Mode.UNARY,
    request=WorkerTaskReq,
    response=WorkerTaskRes,
    idempotency=Idempotency.IDEMPOTENT,
    effect=EffectKind.READ,
    max_deadline_ms=30_000,
    max_request_bytes=4096,
    max_response_bytes=4096,
    auth=AuthSpec.mtls(),
)