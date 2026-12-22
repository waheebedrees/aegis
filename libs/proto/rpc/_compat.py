
"""Single adaptation point between L6 and the L5 package.

Adjust imports / field names here if your L5 differs. Nothing else in
L6 imports L5 directly.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any


from libs.proto.channel import TLVEntry, ChannelHello, Mode


# Core envelope header tags (§5.4). These are wire constants, never renumbered.
HDR_SCHEMA_ID = 0x0003
HDR_CONTENT_TYPE = 0x0009
APP_TAG_MIN = 0x1000


def header_value(headers: Any, tag: int) -> bytes | None:
    """Return the value of *tag* from a Message.headers collection."""
    if isinstance(headers, Mapping):
        return headers.get(tag)
    for entry in headers or ():
        if entry.tag == tag:
            return entry.value
    return None


def make_header(tag: int, value: bytes) -> TLVEntry:
    return TLVEntry(tag=tag, value=value, critical=False)


def make_hello(
    *,
    mode: Mode,
    content_type: str,
    method: str,
    deadline_ms: int = 0,
    correlation_id: bytes= b"",
    traceparent: str = "",
    idempotency_key: bytes  = b"",
    schema_id: str = "",
    priority: int = 0,
    initial_credit: int = 0,
    extensions=(),

) -> ChannelHello:
    return ChannelHello(
        mode=mode,
        content_type=content_type,
        method=method,
        deadline_ms=deadline_ms,
        correlation_id=correlation_id,
        traceparent=traceparent,
        idempotency_key=idempotency_key,
        schema_id=schema_id,
        priority=priority,
        initial_credit=initial_credit,
        extensions=extensions
    )