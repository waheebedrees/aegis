

from __future__ import annotations

from typing import Any

from libs.proto import ProtocolError, Status


class CallError(ProtocolError):
    """Local API misuse (§17.4). Raised before any wire I/O."""



class RpcError(Exception):
    """Raised by handlers (or the runtime) to terminate a call with a status.

    This is the ONLY exception whose status reaches the wire. Any other
    handler exception becomes INTERNAL with the class name only (§6.3).
    """

    def __init__(
        self,
        status: Status,
        message: str = "",
        *,
        detail: Any = None,
        retry_after_ms: int = 0,
    ) -> None:
        if status is Status.OK:
            raise ValueError("RpcError requires a non-OK status")
        super().__init__(f"{status.name}: {message}")
        self.status = status
        self.message = message
        self.detail = detail
        self.retry_after_ms = retry_after_ms



class _HandlerFault(Exception):
    """In-handler wire/validation failure mapped to ch.fail(not_executed=False)."""

    def __init__(self, status: Status, message: str) -> None:
        self.status = status
        self.message = message
        super().__init__(message)



