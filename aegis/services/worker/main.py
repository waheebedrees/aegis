from __future__ import annotations

import asyncio
import contextlib
import logging
import signal
from types import SimpleNamespace

from libs.agentid.identity import IdentitySnapshot, bootstrap
from libs.agent_contracts import WORKER_RUN_V1, WorkerTaskReq, WorkerTaskRes
from libs.proto.net import Listener, ListenerConfig, serve
from libs.proto.rpc import (
    MeshDispatcher,
    ServiceRegistry,
    UnaryServerCall,
    service,
    unary,
)

log = logging.getLogger("aegis.worker")


class _Spec:
    def __init__(self, spiffe_id, host, port, trust_domain, peers):
        self.spiffe_id = spiffe_id
        self.host = host
        self.port = port
        self.trust_domain = trust_domain
        self.peers = peers

    def peer(self, name):
        return self.peers[name]


@service("aegis.worker/v1")
class WorkerService:
    @unary(WORKER_RUN_V1)
    async def run(self, call: UnaryServerCall[WorkerTaskReq, WorkerTaskRes]) -> None:
        req = await call.request()
        log.info("worker got task_id=%s payload=%r from=%s",
                 req.task_id, req.payload, call.peer_id)
        await call.respond(WorkerTaskRes(
            task_id=req.task_id,
            result=f"processed:{req.payload.upper()}",
        ))






def _spec() -> _Spec:
    return _Spec(
        spiffe_id="spiffe://spire.lab.acme/worker",
        host="0.0.0.0",
        port=8443,
        trust_domain="spire.lab.acme",
        peers={
            "orchestrator": SimpleNamespace(
                host="orchestrator",
                port=8443,
                spiffe_id="spiffe://spire.lab.acme/orchestrator",
            ),
        },
    )




async def main() -> None:
    boot = await bootstrap(watch=True)
    log.info("worker identity: %s", boot.spiffe_id)
    boot.identity.subscribe(lambda s: log.info(
        "worker ROTATE cred=%s remain=%.1fs", s.credential_id[12:24], s.remain))

    spec = _spec()
    catalog = ServiceRegistry().add(WorkerService()).build()
    dispatcher = MeshDispatcher(catalog=catalog)

    listener = Listener(spec, ListenerConfig(ssl_context=boot.ssl.server))

    shutdown = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(sig, shutdown.set)

    async with listener, dispatcher:
        log.info("worker serving on %s:%d", spec.host, spec.port)
        task = asyncio.create_task(serve(listener, dispatcher.handle_stream))
        try:
            await shutdown.wait()
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            await dispatcher.drain(timeout_s=5.0)

    await boot.stop()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(main())