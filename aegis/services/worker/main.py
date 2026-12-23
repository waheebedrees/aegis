"""Worker: executes tasks by dispatching to tools or llm-gateway."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import time

from libs.agent_contracts import (
    LLM_COMPLETE_V1, LLMCompleteReq,
    TOOL_EXEC_V1, ToolExecReq,
    WORKER_RUN_V1, WorkerTaskReq, WorkerTaskResp,
)
from libs.config.spec import Endpoint, ServiceSpec
from libs.proto.errors import Status
from libs.proto.rpc import MeshClient, UnaryServerCall, service, unary
from libs.proto.rpc.runtime import run_service

log = logging.getLogger("aegis.worker")





def make_spec() -> ServiceSpec:
    return ServiceSpec(
        spiffe_id="spiffe://spire.lab.acme/worker",
        host="0.0.0.0",
        port=8443,
        trust_domain="spire.lab.acme",
        peers={
            "orchestrator": Endpoint(
                host="orchestrator", port=8443,
                spiffe_id="spiffe://spire.lab.acme/orchestrator",
            ),
            "llm-gateway": Endpoint(
                host="llm-gateway", port=8443,
                spiffe_id="spiffe://spire.lab.acme/llm-gateway",
            ),
            "tools": Endpoint(
                host="tools", port=8443,
                spiffe_id="spiffe://spire.lab.acme/tools",
            ),
        },
    )


@service("aegis.worker/v1")
class WorkerService:
    def __init__(self, client: MeshClient) -> None:
        self._client = client

    @unary(WORKER_RUN_V1)
    async def run(
        self, call: UnaryServerCall[WorkerTaskReq, WorkerTaskResp]
    ) -> None:
        req = await call.request()
        t0 = time.monotonic()
        log.info("task=%s type=%s from=%s",
                 req.task_id, req.task_type, call.peer_id)

        try:
            if req.task_type == "llm":
                result = await self._call_llm(req.payload)
            elif req.task_type == "tool":
                result = await self._call_tool(req.payload)
            else:
                await call.fail(
                    Status.INVALID_ARGUMENT,
                    f"unknown task_type {req.task_type!r}",
                )
                return
        except Exception as exc:
            log.exception("task failed: task_id=%s", req.task_id)
            await call.fail(Status.INTERNAL, type(exc).__name__)
            return

        elapsed = int((time.monotonic() - t0) * 1000)
        await call.respond(WorkerTaskResp(
            task_id=req.task_id,
            result=result,
            elapsed_ms=elapsed,
        ))

    async def _call_llm(self, prompt: str) -> str:
        if not prompt:
            raise ValueError("empty prompt")
        resp = await self._client.call_unary(
            "llm-gateway",
            kind="aegis.llm/v1",
            contract=LLM_COMPLETE_V1,
            request=LLMCompleteReq(prompt=prompt, max_tokens=256),
        )
        return resp.completion

    async def _call_tool(self, payload: str) -> str:
        # Payload shape: "<tool_name> <json_args>" or just "<tool_name>"
        name, _, argstr = payload.partition(" ")
        argstr = argstr.strip() or "{}"
        if not name.strip():
            raise ValueError("empty tool name")
        resp = await self._client.call_unary(
            "tools",
            kind="aegis.tools/v1",
            contract=TOOL_EXEC_V1,
            request=ToolExecReq(tool=name.strip(), args=argstr),
        )
        return resp.result



async def main() -> None:
    await run_service(
        spec=make_spec(),
        service_factory=lambda client: WorkerService(client),
        service_name="aegis.worker",
    )

if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    async def _run_forever() -> None:
        while True:
            try:
                await main()
                return
            except Exception as exc:
                log.warning(
                    "startup failed: %s: %s; retrying in 1s",
                    type(exc).__name__, exc,
                )
                await asyncio.sleep(1)

    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(_run_forever())