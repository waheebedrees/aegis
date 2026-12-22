from __future__ import annotations

import asyncio
import contextlib
import logging
from types import SimpleNamespace

from libs.agent_contracts import WORKER_RUN_V1, WorkerTaskReq
from libs.agentid.identity import bootstrap
from libs.proto.net import DialerConfig
from libs.proto.rpc import MeshClient


log = logging.getLogger("aegis.orchestrator")


class _Spec:
    def __init__(self, spiffe_id: str, host: str, port: int,
                 trust_domain: str, peers: dict[str, SimpleNamespace]) -> None:
        self.spiffe_id = spiffe_id
        self.host = host
        self.port = port
        self.trust_domain = trust_domain
        self.peers = peers

    def peer(self, name: str) -> SimpleNamespace:
        return self.peers[name]


def _spec() -> _Spec:
    return _Spec(
        spiffe_id="spiffe://spire.lab.acme/orchestrator",
        host="0.0.0.0",
        port=8443,
        trust_domain="spire.lab.acme",
        peers={
            "worker": SimpleNamespace(
                host="worker",
                port=8443,
                spiffe_id="spiffe://spire.lab.acme/worker",
            ),
        },
    )






async def main() -> None:
    boot = await bootstrap(watch=True)
    log.info("orchestrator identity: %s", boot.spiffe_id)
    boot.identity.subscribe(lambda s: log.info(
        "orchestrator ROTATE cred=%s remain=%.1fs", s.credential_id[12:24], s.remain,
    ))

    spec = _spec()
    client = MeshClient(
        spec,
        dialer_config=DialerConfig(ssl_context=boot.ssl.client),
    )
    boot.identity.subscribe(client.on_svid_rotated)

    # Give worker time to open its listener
    await asyncio.sleep(3.0)

    for i in range(20):
        try:
            res = await client.call_unary(
                "worker",
                kind="aegis.worker/v1",
                contract=WORKER_RUN_V1,
                request=WorkerTaskReq(task_id=f"t-{i}", payload=f"hello-{i}"),
            )
            log.info("orchestrator got result: %s", res)
        except Exception:
            log.exception("worker call failed (attempt %d)", i)
        await asyncio.sleep(2.0)

    await client.close()
    await boot.stop()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(main())