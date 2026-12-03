from __future__ import annotations

import enum
import hashlib
import math
import struct
from collections.abc import Callable
from dataclasses import dataclass


from libs.proto.errors import Status
from libs.transport.frame import (
    DEFAULT_REGISTRY,
    FIXED_OVERHEAD,
    MAX_CHUNK_BYTES,
    MAX_FRAME_BYTES,
    OPEN_MAX_BODY,
    STREAM_MAC_BYTES,
    OPEN_MAX_POP,
    OPEN_MAX_TOKEN,
    FrameRegistry,
)


# SESSION_INIT body: version, features, max_frame, stream_window, max_streams
HELLO = struct.Struct(">HIIIH")

assert HELLO.size == 16, HELLO.size

MAX_OUTSTANDING_PINGS = 3
PROTOCOL_VERSION = 4
MIN_MAX_FRAME = 64 * 1024
MIN_STREAM_WINDOW = 4 * 1024
MAX_STREAM_WINDOW = 1024 * 1024
MAX_STREAMS = 256
MAX_BUFFERED = 32 * 1024 * 1024
PER_STREAM_OVERHEAD = OPEN_MAX_TOKEN + OPEN_MAX_POP + OPEN_MAX_BODY
MAX_STREAM_OVERHEAD = 4 * 1024 * 1024
HANDSHAKE_MAX_PAYLOAD = FIXED_OVERHEAD + 64
CLOSE_WRITE_TIMEOUT = 1.0
SHUTDOWN_GRACE = 0.5

MAX_STALE_BYTES = 8 * 1024 * 1024
RETIRED_RING_FACTOR = 8

MAC_LEN = STREAM_MAC_BYTES


def _pos(value: object, name: str) -> None:
    if (
        type(value) not in (int, float)
        or not math.isfinite(value)  # type: ignore
        or value <= 0  # type: ignore
    ):
        raise ValueError(f"{name} must be a finite positive number")


def _bounded(v: object, name: str, lo: int, hi: int) -> None:
    if type(v) is not int or not lo <= v <= hi:
        raise ValueError(f"{name} must be an int in {lo}..{hi}")


def _nonnegative(value: object, name: str) -> None:
    if (
        type(value) not in (int, float)
        or not math.isfinite(value)  # type: ignore[arg-type]
        or value < 0  # type: ignore[operator]
    ):
        raise ValueError(f"{name} must be a finite non-negative number")


class Feature(enum.IntFlag):
    STREAMS = 0x0001


class SessionState(enum.Enum):
    HANDSHAKING = "handshaking"
    OPEN = "open"
    CLOSING = "closing"
    CLOSED = "closed"


@dataclass(frozen=True, slots=True)
class TransportConfig:
    max_frame: int = MAX_FRAME_BYTES
    max_streams: int = 32
    stream_window: int = 256 * 1024
    handshake_timeout: float = 10.0
    write_timeout: float = 30.0
    op_timeout: float = 30.0  # default bound for send/recv/accept/open
    idle_timeout: float = 60.0
    frame_timeout: float = 30.0
    ping_interval: float = 20.0
    stream_idle_timeout: float = 300.0
    skew: float = 30.0
    features: int = int(Feature.STREAMS)
    required_features: int = int(Feature.STREAMS)
    strict_features: bool = False
    registry: FrameRegistry = DEFAULT_REGISTRY
    require_stream_authorization: bool = False

    def __post_init__(self) -> None:
        _bounded(self.max_frame, "max_frame", MIN_MAX_FRAME, MAX_FRAME_BYTES)
        _bounded(self.max_streams, "max_streams", 1, MAX_STREAMS)
        _bounded(
            self.stream_window,
            "stream_window",
            MIN_STREAM_WINDOW,
            MAX_STREAM_WINDOW,
        )

        if self.max_streams * self.stream_window > MAX_BUFFERED:
            raise ValueError("max_streams * stream_window exceeds MAX_BUFFERED")

        if self.max_streams * PER_STREAM_OVERHEAD > MAX_STREAM_OVERHEAD:
            raise ValueError("max_streams * per-stream OPEN metadata exceeds MAX_STREAM_OVERHEAD")

        if FIXED_OVERHEAD + MAC_LEN + 8 + min(self.stream_window, MAX_CHUNK_BYTES) > self.max_frame:
            raise ValueError("max_frame too small for stream_window")

        for name in (
            "handshake_timeout",
            "write_timeout",
            "op_timeout",
            "idle_timeout",
            "frame_timeout",
            "ping_interval",
            "stream_idle_timeout",
        ):
            _pos(getattr(self, name), name)

        _nonnegative(self.skew, "skew")

        if self.idle_timeout < 2 * self.ping_interval:
            raise ValueError("idle_timeout must be >= 2 * ping_interval")

        if self.frame_timeout > self.idle_timeout:
            raise ValueError("frame_timeout must be <= idle_timeout")

        for name in ("features", "required_features"):
            value = getattr(self, name)
            if type(value) is not int or not 0 <= value <= 0xFFFFFFFF:
                raise ValueError(f"{name} must be a u32")

        if self.required_features & ~self.features:
            raise ValueError("required_features must be a subset of features")

        if (self.features & int(Feature.STREAMS)) == 0:
            raise ValueError("Feature.STREAMS must be enabled")

        if not isinstance(self.registry, FrameRegistry):
            raise TypeError("registry must be a FrameRegistry")


@dataclass(frozen=True, slots=True)
class ChannelContext:
    """Verified identity & binding properties exposed to streams and agent layers."""

    peer_id: str
    alpn: str
    tls_version: str
    channel_binding: bytes
    is_client: bool
    connection_id: str
