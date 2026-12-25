"""Mode quotas — who may send/receive, and how much (spec §2.2)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from libs.proto.channel.hello import Mode


class Role(StrEnum):
    INITIATOR = "initiator"
    ACCEPTOR = "acceptor"


@dataclass(frozen=True, slots=True)
class Limits:
    """Per-side quotas. None means unlimited.

    Invariant: limits are None or non-negative ints.
    """

    send_limit: int | None
    recv_limit: int | None

    def __post_init__(self) -> None:
        for name, value in (("send_limit", self.send_limit), ("recv_limit", self.recv_limit)):
            if value is not None and (
                isinstance(value, bool) or not isinstance(value, int) or value < 0
            ):
                raise ValueError(f"{name} must be None or a non-negative int")


_MODE_LIMITS: dict[tuple[Mode, Role], Limits] = {
    (Mode.UNARY, Role.INITIATOR): Limits(1, 1),
    (Mode.UNARY, Role.ACCEPTOR): Limits(1, 1),
    (Mode.CLIENT_STREAM, Role.INITIATOR): Limits(None, 1),
    (Mode.CLIENT_STREAM, Role.ACCEPTOR): Limits(1, None),
    (Mode.SERVER_STREAM, Role.INITIATOR): Limits(1, None),
    (Mode.SERVER_STREAM, Role.ACCEPTOR): Limits(None, 1),
    (Mode.BIDI, Role.INITIATOR): Limits(None, None),
    (Mode.BIDI, Role.ACCEPTOR): Limits(None, None),
    (Mode.DATAGRAM, Role.INITIATOR): Limits(None, 0),
    (Mode.DATAGRAM, Role.ACCEPTOR): Limits(0, None),
}


def limits_for(mode: Mode, role: Role) -> Limits:
    return _MODE_LIMITS[(mode, role)]
