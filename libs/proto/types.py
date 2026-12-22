"""Shared protocol enums. Stdlib only; no internal imports."""
from __future__ import annotations

import re
import enum

from dataclasses import dataclass
from typing import Any


_CAP_RE = re.compile(r"^[a-z][a-z0-9_]*(:[a-z0-9_*]+){1,3}$")


class ContractError(ValueError):
    """Boot-time contract declaration or registration failure (§16.2)."""


__all__ = [
    "AuthKind",
    "EffectKind",
    "Idempotency",
    "Mode",
]


@enum.unique
class Mode(enum.IntEnum):
    """RPC interaction pattern. Keep values aligned with channel/hello.py."""
    UNARY = 1
    CLIENT_STREAM = 2
    SERVER_STREAM = 3
    BIDI = 4
    DATAGRAM = 5

    @property
    def has_response_data(self) -> bool:
        """DATAGRAM acceptors send a terminal but never DATA."""
        return self is not Mode.DATAGRAM

    @property
    def request_is_replayable(self) -> bool:
        """The full request exists before the reply starts: UNARY, CLIENT_STREAM."""
        return self in (Mode.UNARY, Mode.CLIENT_STREAM)
    
    @property
    def is_streaming(self) -> bool:
        return self in (Mode.CLIENT_STREAM, Mode.SERVER_STREAM, Mode.BIDI)

    @property
    def is_server_streaming(self) -> bool:
        return self in (Mode.SERVER_STREAM, Mode.BIDI)

    @property
    def is_client_streaming(self) -> bool:
        return self in (Mode.CLIENT_STREAM, Mode.BIDI)


@enum.unique
class Idempotency(enum.IntEnum):

    NONE = 1  # re-execution may duplicate effects
    IDEMPOTENT = 2  # inherently safe to re-execute
    KEYED = 3  # server deduplicates on IDEMPOTENCY_KEY


@enum.unique
class EffectKind(enum.IntEnum):
    PURE = 1        # deterministic, no external state read/write
    READ = 2        # read-only state query
    MUTATE = 3      # internal state mutation
    EXTERNAL = 4    # irreversible external side effect
    PRIVILEGED = 5  # security / policy / authority mutation



@enum.unique
class AuthKind(enum.IntEnum):
    """Cross-layer authentication & authorization contract for a method."""

    MTLS = 1  # Authenticated SPIFFE peer + node policy
    CAPABILITY = 2  # mTLS + static peer capability check
    CAPCHAIN = 3  # mTLS + capchain Token in OPEN + channel-bound PoP


