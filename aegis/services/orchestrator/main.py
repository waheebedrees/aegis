"""Orchestrator: goal → decompose → dispatch to worker → aggregate."""
from __future__ import annotations

import asyncio
import contextlib
import logging
from dataclasses import dataclass

from libs.agent_contracts import (
    ORCHESTRATE_V1, OrchestrateReq, OrchestrateResp,
    WORKER_RUN_V1, WorkerTaskReq,
)
from libs.config.spec import Endpoint, ServiceSpec
from libs.proto.errors import Status
from libs.proto.rpc import MeshClient, UnaryServerCall, service, unary
from libs.proto.rpc.runtime import run_service

log = logging.getLogger("aegis.orchestrator")



def make_spec() -> ServiceSpec:
    return ServiceSpec(
        spiffe_id="spiffe://spire.lab.acme/orchestrator",
        host="0.0.0.0",
        port=8443,
        trust_domain="spire.lab.acme",
        peers={
            "worker": Endpoint(
                host="worker", port=8443,
                spiffe_id="spiffe://spire.lab.acme/worker",
            ),
            # api-gateway is the *client* identity the demo script presents.
            # It's in the allowlist so the inbound mTLS adapter accepts it.
            "api-gateway": Endpoint(
                host="api-gateway", port=8444,
                spiffe_id="spiffe://spire.lab.acme/api-gateway",
            ),
        },
    )


@dataclass
class _Step:
    index: int
    task_type: str
    payload: str


@service("aegis.orchestrator/v1")
class OrchestratorService:
    def __init__(self, client: MeshClient) -> None:
        self._client = client

    @unary(ORCHESTRATE_V1)
    async def orchestrate(
        self, call: UnaryServerCall[OrchestrateReq, OrchestrateResp]
    ) -> None:
        req = await call.request()
        steps = _decompose(req.goal)
        log.info("goal=%r → %d step(s) from=%s",
                 req.goal[:80], len(steps), call.peer_id)

        if not steps:
            await call.respond(OrchestrateResp(
                summary="(empty goal)", step_count=0,
            ))
            return

        try:
            results = await asyncio.gather(
                *(self._dispatch_one(s) for s in steps)
            )
            
        except Exception as exc:
            log.exception("orchestration failed")
            await call.fail(Status.INTERNAL, type(exc).__name__)
            return

        summary = "\n".join(
            f"[{s.index}] ({s.task_type}) {r}"
            for s, r in zip(steps, results)
        )
        await call.respond(OrchestrateResp(
            summary=summary, step_count=len(steps),
        ))

    async def _dispatch_one(self, step: _Step) -> str:
        res = await self._client.call_unary(
            "worker",
            kind="aegis.worker/v1",
            contract=WORKER_RUN_V1,
            request=WorkerTaskReq(
                task_id=f"step-{step.index}",
                task_type=step.task_type,
                payload=step.payload,
            ),
        )
        return res.result


def _decompose(goal: str) -> list[_Step]:
    """Split one line per step. Real impl would call an LLM planner."""
    parts = [p.strip() for p in goal.split("\n") if p.strip()]
    if not parts:
        parts = [goal]
    steps: list[_Step] = []
    for i, p in enumerate(parts):
        task_type, payload = _classify(p)
        steps.append(_Step(index=i, task_type=task_type, payload=payload))
    return steps


def _classify(text: str) -> tuple[str, str]:
    """Return ``(task_type, payload)`` with any routing prefix stripped."""
    low = text.lstrip().lower()
    if low.startswith("tool:"):
        return "tool", text.lstrip()[5:].strip()
    if low.startswith(("math:", "compute:")):
        return "tool", text.lstrip()
    if low.startswith("llm:"):
        return "llm", text.lstrip()[4:].strip()
    return "llm", text




async def main() -> None:
    await run_service(
        spec=make_spec(),
        service_factory=lambda client: OrchestratorService(client),
        service_name="aegis.orchestrator",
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