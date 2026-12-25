"""Shared contracts for the Aegis reference topology.

Four services, four contracts. Every service's digest is derived from its
MethodSpec fields — mode, schemas, idempotency — and carried in the HELLO's
HELLO_EXT_CONTRACT_DIGEST extension. Mismatch  NOT_FOUND on the server.
"""
from __future__ import annotations

from libs.proto.contracts.contract import AuthSpec, MethodContract
from libs.proto.contracts.cbor_schema import (
    Annotated, Int32, Len, Struct, field,
)
from libs.proto.types import EffectKind, Idempotency, Mode


class OrchestrateReq(Struct, name="aegis.orchestrator.goal.req.v1"):
    goal: Annotated[str, Len(0, 4096)] = field(0x0001)


class OrchestrateResp(Struct, name="aegis.orchestrator.goal.res.v1"):
    summary: Annotated[str, Len(0, 8192)] = field(0x0001)
    step_count: Int32 = field(0x0002, min_int=0)


ORCHESTRATE_V1 = MethodContract(
    method="orchestrate",
    mode=Mode.UNARY,
    request=OrchestrateReq,
    response=OrchestrateResp,
    idempotency=Idempotency.IDEMPOTENT,
    effect=EffectKind.MUTATE,
    max_deadline_ms=120_000,
    max_request_bytes=8192,
    max_response_bytes=16384,
    auth=AuthSpec.mtls(),
)


class WorkerTaskReq(Struct, name="aegis.worker.task.req.v1"):
    task_id: Annotated[str, Len(0, 64)] = field(0x0001)
    task_type: Annotated[str, Len(0, 32)] = field(0x0002)
    payload: Annotated[str, Len(0, 4096)] = field(0x0003)


class WorkerTaskResp(Struct, name="aegis.worker.task.res.v1"):
    task_id: Annotated[str, Len(0, 64)] = field(0x0001)
    result: Annotated[str, Len(0, 8192)] = field(0x0002)
    elapsed_ms: Int32 = field(0x0003, min_int=0)


WORKER_RUN_V1 = MethodContract(
    method="run",
    mode=Mode.UNARY,
    request=WorkerTaskReq,
    response=WorkerTaskResp,
    idempotency=Idempotency.IDEMPOTENT,
    effect=EffectKind.EXTERNAL,
    max_deadline_ms=60_000,
    max_request_bytes=8192,
    max_response_bytes=16384,
    auth=AuthSpec.mtls(),
)

# ── LLM Gateway ─────────────────────────────────────────────────────────────

class LLMCompleteReq(Struct,  name="aegis.llm.complete.req.v1"):
    prompt: Annotated[str, Len(0, 8192)] = field(0x0001)
    max_tokens: Int32 = field(0x0002, min_int=1)


class LLMCompleteResp(Struct,name="aegis.llm.complete.res.v1"):
    completion: Annotated[str, Len(0, 32768)] = field(0x0001)
    tokens_used: Int32 = field(0x0002, min_int=0)


LLM_COMPLETE_V1 = MethodContract(
    method="complete",
    mode=Mode.UNARY,
    request=LLMCompleteReq,
    response=LLMCompleteResp,
    idempotency=Idempotency.IDEMPOTENT,
    effect=EffectKind.EXTERNAL,
    max_deadline_ms=60_000,
    max_request_bytes=16384,
    max_response_bytes=65536,
    auth=AuthSpec.mtls(),
)


class ToolExecReq(Struct, name="aegis.tools.exec.req.v1"):
    tool: Annotated[str, Len(0, 64)] = field(0x0001)
    args: Annotated[str, Len(0, 4096)] = field(0x0002)  # JSON object


class ToolExecResp(Struct, name="aegis.tools.exec.res.v1"):
    result: Annotated[str, Len(0, 16384)] = field(0x0001)


TOOL_EXEC_V1 = MethodContract(
    method="exec",
    mode=Mode.UNARY,
    request=ToolExecReq,
    response=ToolExecResp,
    idempotency=Idempotency.IDEMPOTENT,
    effect=EffectKind.EXTERNAL,
    max_deadline_ms=30_000,
    max_request_bytes=8192,
    max_response_bytes=32768,
    auth=AuthSpec.mtls(),
)