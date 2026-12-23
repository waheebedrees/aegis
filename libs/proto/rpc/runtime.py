"""One-shot service runtime: identity → mesh client → dispatcher → listener → serve."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import signal
from typing import Any, Callable

from agentid.identity import bootstrap
from libs.proto.net import DialerConfig, Listener, ListenerConfig, serve
from libs.proto.rpc import MeshClient, MeshDispatcher, ServiceRegistry


async def run_service(
    *,
    spec: Any,
    service_factory: Callable[[MeshClient], Any],
    service_name: str,
) -> None:
    """Boot one service end-to-end.

    ``service_factory`` receives the ``MeshClient`` so handlers can make
    outbound RPCs. Return an instance of a ``@service``-decorated class;
    ``ServiceRegistry`` will discover its contracts.
    """
    log = logging.getLogger(service_name)

    boot = await bootstrap(watch=True)
    log.info(
        "identity %s cred=%s remain=%.1fs",
        boot.spiffe_id,
        boot.identity.current.credential_id[12:24],
        boot.identity.current.remain,
    )
    boot.identity.subscribe(
        lambda s: log.info(
            "ROTATE cred=%s remain=%.1fs", s.credential_id[12:24], s.remain
        )
    )

    # MeshClient pins the Dialer to the *current* SSLContext. boot.ssl.client
    # mutates in place on rotation, so new dials automatically pick up the
    # rotated SVID; the old sessions close with a rotation reason and the pool
    # evicts them.
    client = MeshClient(
        spec,
        dialer_config=DialerConfig(ssl_context=boot.ssl.client),
    )

    boot.identity.subscribe(client.on_svid_rotated)

    service = service_factory(client)
    catalog = ServiceRegistry().add(service).build()
    dispatcher = MeshDispatcher(catalog=catalog)
    listener = Listener(spec, ListenerConfig(ssl_context=boot.ssl.server))

    shutdown = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(sig, shutdown.set)

    log.info("listening on %s:%d", spec.host, spec.port)
    async with listener, dispatcher:
        task = asyncio.create_task(serve(listener, dispatcher.handle_stream))
        try:
            await shutdown.wait()
        finally:
            log.info("draining")
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            await dispatcher.drain(timeout_s=5.0)
            await client.close()

    await boot.stop()