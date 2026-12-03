from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Final, Any, Callable, Awaitable, Protocol, runtime_checkable

from libs.proto.channel.hello import ChannelHello
from libs.proto.channel.envelope import ControlFrame, Envelope
from libs.proto.channel.tlv import TLVEntry
from libs.proto.errors import ProtocolError, Status


class _EOF:
    __slots__ = ()

    def __repr__(self) -> str:
        return "EOF"


EOF: Final[_EOF] = _EOF()


@dataclass(frozen=True, slots=True)
class ChannelCredentials:
    peer_id: str
    channel_binding: bytes = b""
    token: bytes = b""
    pop: bytes = b""
    seq: int = 0
    claims: Any = None


CredentialAuthenticator = Callable[
    [ChannelCredentials, ChannelHello],
    Any | Awaitable[Any],
]


ControlHandler = Callable[[ControlFrame], None | Awaitable[None]]
CredentialFactory = Callable[
    [bytes, str, bytes],
    tuple[bytes, bytes] | Awaitable[tuple[bytes, bytes]],
]


def extract_credentials(stream: Any, *, claims: Any = None) -> ChannelCredentials:
    peer_id = getattr(stream, "peer_id", None)
    if peer_id is None and hasattr(stream, "channel"):
        peer_id = stream.channel.peer_id
    return ChannelCredentials(
        peer_id=peer_id or "",
        channel_binding=getattr(stream, "channel_binding", b""),
        token=getattr(stream, "open_token", b""),
        pop=getattr(stream, "open_pop", b""),
        seq=0,
        claims=claims,
    )


def validate_timeout(timeout: float | None) -> None:
    if timeout is None:
        return
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout < 0
    ):
        raise ProtocolError(
            Status.INVALID_ARGUMENT,
            "timeout must be a finite non-negative number or None",
        )


class _Peer(Protocol):
    @property
    def peer_id(self) -> str: ...


@runtime_checkable
class ByteStream(Protocol):
    """The part of Stream required by Channel."""

    @property
    def channel(self) -> _Peer: ...
    @property
    def kind(self) -> str: ...
    @property
    def open_payload(self) -> bytes: ...

    async def send(
        self, data: bytes, *, fin: bool = False, timeout: float | None = None
    ) -> None: ...

    async def recv(self, *, timeout: float | None = None) -> bytes | None: ...

    def cancel(self, reason: str = "cancelled") -> None: ...


@runtime_checkable
class ChannelPolicy(Protocol):
    def check_send(self, payload: bytes, headers: tuple[TLVEntry, ...]) -> None: ...
    def check_inbound(self, envelope: Envelope) -> None: ...


class _OpenPolicy:
    __slots__ = ()

    def check_send(self, payload: bytes, headers: tuple[TLVEntry, ...]) -> None:
        return None

    def check_inbound(self, envelope: Envelope) -> None:
        return None


OPEN_POLICY: Final[_OpenPolicy] = _OpenPolicy()
