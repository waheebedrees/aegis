"""LLM gateway: model inference with token accounting (mock)."""
from __future__ import annotations

import asyncio
import contextlib
import logging

from libs.agent_contracts import LLM_COMPLETE_V1, LLMCompleteReq, LLMCompleteResp
from libs.config.spec import Endpoint, ServiceSpec
from libs.proto.errors import Status
from libs.proto.rpc import UnaryServerCall, service, unary
from libs.proto.rpc.runtime import run_service

log = logging.getLogger("aegis.llm")


def make_spec() -> ServiceSpec:
    return ServiceSpec(
        spiffe_id="spiffe://spire.lab.acme/llm-gateway",
        host="0.0.0.0",
        port=8443,
        trust_domain="spire.lab.acme",
        peers={
            "worker": Endpoint(
                host="worker", port=8443,
                spiffe_id="spiffe://spire.lab.acme/worker",
            ),
        },
    )


@service("aegis.llm/v1")
class LLMGatewayService:
    def __init__(self) -> None:
        self._tokens = 0
        self._calls = 0

    @unary(LLM_COMPLETE_V1)
    async def complete(
        self, call: UnaryServerCall[LLMCompleteReq, LLMCompleteResp]
    ) -> None:
        req = await call.request()
        if not req.prompt:
            await call.fail(Status.INVALID_ARGUMENT, "empty prompt")
            return
        if not (1 <= req.max_tokens <= 4096):
            await call.fail(Status.INVALID_ARGUMENT, "max_tokens out of range")
            return

        # Mock model. Replace with:
        #   resp = await anthropic.messages.create(...)
        #   return LLMCompleteResp(completion=..., tokens_used=...)
        completion = f"[llm:{req.max_tokens}] {req.prompt.upper()}"

        tokens = len(req.prompt.split()) + len(completion.split())
        self._calls += 1
        self._tokens += tokens
        log.info("call #%d tokens=%d cumulative=%d",
                 self._calls, tokens, self._tokens)

        await call.respond(LLMCompleteResp(
            completion=completion, tokens_used=tokens,
        ))



async def main() -> None:
    await run_service(
        spec=make_spec(),
        service_factory=lambda _client: LLMGatewayService(),
        service_name="aegis.llm",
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