"""Tool server: sandboxed execution of pure-function tools."""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from typing import Any, Callable

from libs.agent_contracts import TOOL_EXEC_V1, ToolExecReq, ToolExecResp
from libs.config.spec import Endpoint, ServiceSpec
from libs.proto.errors import Status
from libs.proto.rpc import UnaryServerCall, service, unary
from libs.proto.rpc.runtime import run_service

log = logging.getLogger("aegis.tools")


def make_spec() -> ServiceSpec:
    return ServiceSpec(
        spiffe_id="spiffe://spire.lab.acme/tools",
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


def _parse_args(raw: str) -> dict[str, Any]:
    if not raw.strip():
        return {}
    d = json.loads(raw)
    if not isinstance(d, dict):
        raise ValueError("args must be a JSON object")
    return d


def _upper(a: dict[str, Any]) -> str:
    return str(a["text"]).upper()


def _lower(a: dict[str, Any]) -> str:
    return str(a["text"]).lower()


def _add(a: dict[str, Any]) -> str:
    return str(int(a["a"]) + int(a["b"]))


def _mul(a: dict[str, Any]) -> str:
    return str(int(a["a"]) * int(a["b"]))


def _pow(a: dict[str, Any]) -> str:
    exp = int(a["b"])
    if not (0 <= exp <= 100):
        raise ValueError("exponent must be in 0..100")
    return str(int(a["a"]) ** exp)


TOOLS: dict[str, Callable[[dict[str, Any]], str]] = {
    "text.upper": _upper,
    "text.lower": _lower,
    "math.add": _add,
    "math.mul": _mul,
    "math.pow": _pow,
    # Aliases for the "compute:" routing prefix
    "compute:add": _add,
    "compute:mul": _mul,
    "compute:pow": _pow,
}


@service("aegis.tools/v1")
class ToolService:
    @unary(TOOL_EXEC_V1)
    async def exec(
        self, call: UnaryServerCall[ToolExecReq, ToolExecResp]
    ) -> None:
        req = await call.request()
        fn = TOOLS.get(req.tool)
        if fn is None:
            await call.fail(Status.NOT_FOUND, f"unknown tool {req.tool!r}")
            return
        try:
            args = _parse_args(req.args)
            result = fn(args)
        except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            await call.fail(Status.INVALID_ARGUMENT, f"bad args: {exc}")
            return
        except Exception as exc:
            log.exception("tool failed: %s", req.tool)
            await call.fail(Status.INTERNAL, type(exc).__name__)
            return
        await call.respond(ToolExecResp(result=result))


async def main() -> None:
    await run_service(
        spec=make_spec(),
        service_factory=lambda _client: ToolService(),
        service_name="aegis.tools",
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