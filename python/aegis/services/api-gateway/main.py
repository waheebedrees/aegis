"""Demo driver: send a goal to the orchestrator, print the summary.

Run inside the orchestrator container as api-gateway's uid (10010) so SPIRE

    docker compose run --rm --user 10010:10010 \
        --entrypoint python  /app/demo.py \
        "llm: explain zero trust
         tool:math.add {\"a\": 2, \"b\": 3}
         llm: summarize the results"
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
import sys

from libs.agent_contracts import ORCHESTRATE_V1, OrchestrateReq
from libs.agentid.identity import bootstrap
from libs.config.spec import Endpoint, ServiceSpec
from libs.proto.net import DialerConfig
from libs.proto.rpc import MeshClient

log = logging.getLogger("aegis.demo")





def make_spec() -> ServiceSpec:
    return ServiceSpec(
        spiffe_id="spiffe://spire.lab.acme/events",
        host="0.0.0.0", port=8443, trust_domain="spire.lab.acme",
        peers={
            "worker": Endpoint(host="worker", port=8443,
                               spiffe_id="spiffe://spire.lab.acme/worker"),
            "orchestrator": Endpoint(host="orchestrator", port=8443,
                                     spiffe_id="spiffe://spire.lab.acme/orchestrator"),
            "llm-gateway": Endpoint(host="llm-gateway", port=8443,
                                    spiffe_id="spiffe://spire.lab.acme/llm-gateway"),
            "tools": Endpoint(host="tools", port=8443,
                              spiffe_id="spiffe://spire.lab.acme/tools"),
        },
    )


async def run(goal: str) -> int:
    boot = await bootstrap(watch=False)
    log.info("client identity: %s", boot.spiffe_id)
    client = MeshClient(
        make_spec(),
        dialer_config=DialerConfig(ssl_context=boot.ssl.client),
    )
    try:
        resp = await client.call_unary(
            "orchestrator",
            kind="aegis.orchestrator/v1",
            contract=ORCHESTRATE_V1,
            request=OrchestrateReq(goal=goal),
            deadline_s=120.0,
        )
        print(f"\n=== {resp.step_count} step(s) ===")
        print(resp.summary)
        return 0
    finally:
        await client.close()
        await boot.stop()


DEFAULT_GOAL = (
    "llm: explain zero-trust identity\n"
    "tool: math.add {\"a\": 40, \"b\": 2}\n"
    "llm: summarize the results"
)


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    goal = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_GOAL
    with contextlib.suppress(KeyboardInterrupt):
        rc = asyncio.run(run(goal))
        sys.exit(rc)