"""Channel configuration with fail-fast validation."""

from __future__ import annotations

from dataclasses import dataclass, field
import math

from libs.proto.channel.envelope import (
    MAX_ENVELOPE_BYTES,
    MAX_HDR_BYTES,
    MESSAGE_REGISTRY,
    PREFIX_LEN,
)
from libs.proto.channel.fragment import (
    DEFAULT_MAX_FRAGMENTS,
    DEFAULT_MAX_MESSAGE_BYTES,
)
from libs.proto.channel.headers import HeaderRegistry
from libs.proto.channel.hello import HELLO_REGISTRY

__all__ = ["ChannelConfig"]


def _check_int_range(
    name: str,
    value: int,
    minimum: int,
    maximum: int,
) -> None:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{name} out of bounds")


@dataclass(frozen=True, slots=True)
class ChannelConfig:
    max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES
    max_fragments: int = DEFAULT_MAX_FRAGMENTS
    max_chunk_bytes: int = 60 * 1024
    terminal_fin_timeout: float = 5.0
    max_consecutive_control: int = 64

    registry: HeaderRegistry = MESSAGE_REGISTRY
    max_header_bytes: int = MAX_HDR_BYTES
    max_header_fields: int = 32
    hello_registry: HeaderRegistry = field(default_factory=lambda: HELLO_REGISTRY)
    
    def __post_init__(self) -> None:
        _check_int_range(
            "max_message_bytes",
            self.max_message_bytes,
            1,
            64 * 1024 * 1024,
        )
        _check_int_range(
            "max_fragments",
            self.max_fragments,
            1,
            65536,
        )
        _check_int_range(
            "max_chunk_bytes",
            self.max_chunk_bytes,
            PREFIX_LEN + 64,
            MAX_ENVELOPE_BYTES,
        )
        _check_int_range(
            "max_header_bytes",
            self.max_header_bytes,
            128,
            64 * 1024,
        )
        _check_int_range(
            "max_header_fields",
            self.max_header_fields,
            1,
            256,
        )

        if (
            isinstance(self.terminal_fin_timeout, bool)
            or not isinstance(self.terminal_fin_timeout, (int, float))
            or not math.isfinite(self.terminal_fin_timeout)
            or not 0 < self.terminal_fin_timeout < 60
        ):
            raise ValueError("terminal_fin_timeout out of bounds")

        if not isinstance(self.registry, HeaderRegistry):
            raise TypeError("registry must be a HeaderRegistry")

        if not isinstance(self.hello_registry, HeaderRegistry):
            raise TypeError("hello_registry must be a HeaderRegistry")
