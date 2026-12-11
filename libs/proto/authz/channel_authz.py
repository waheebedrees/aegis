"""Bind capability chains to Channel OPEN and CONTROL credential refresh."""

from __future__ import annotations

import contextlib
import time
from collections.abc import Callable

from libs.proto.authz.capability import (
    POP_LEN,
    AuthzError,
    CapabilityKey,
    CapabilityVerifier,
    Grant,
    Presenter,
    Purpose,
    present,
)
from libs.proto.channel._common import ByteStream, ChannelCredentials
from libs.proto.channel.channel import Channel 
from libs.proto.channel.config import ChannelConfig
from libs.proto.channel.hello import ChannelHello
from libs.proto.channel.limits import Role
from libs.proto.errors import ProtocolError, Status
from libs.proto.stream.session import Session

__all__ = [
    "ChannelAuthorizer",
    "accept_authorized_channel",
    "enforce_expiry",
    "open_authorized_channel",
    "refresh_capability",
]

_SCOPE_CODES = frozenset({"AUDIENCE", "SCOPE_KIND", "SCOPE_METHOD", "SCOPE_MODE"})
_CONTROL_HEADER_OVERHEAD = 64  # TLV framing for token + pop + CONTROL_SEQ (conservative)


def _reject(code: str) -> ProtocolError:
    # Only the stable code reaches the wire (accept_channel echoes err.detail).
    status = Status.PERMISSION_DENIED if code in _SCOPE_CODES else Status.UNAUTHENTICATED
    return ProtocolError(status, f"unauthorized:{code}")


def _presenter(role: Role) -> Presenter:
    return Presenter.INITIATOR if role is Role.INITIATOR else Presenter.ACCEPTOR


class ChannelAuthorizer:
    """`authenticator=` for exactly one Channel.

    Acceptor: first call verifies the OPEN credentials; later calls verify the
    initiator's refreshes. Initiator: every call verifies an acceptor refresh.
    Refreshes must keep the same subject and root issuer and an increasing seq.
    """

    __slots__ = ("_clock", "_grant", "_hello_raw", "_kind", "_last_seq", "_local", "_verifier")

    def __init__(
        self,
        verifier: CapabilityVerifier,
        *,
        kind: str,
        hello_raw: bytes,
        local_role: Role,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if type(hello_raw) is not bytes or not hello_raw:
            raise ValueError("hello_raw must be the exact OPEN payload bytes")
        self._verifier = verifier
        self._kind = kind
        self._hello_raw = hello_raw
        self._local = local_role
        self._clock = clock
        self._grant: Grant | None = None
        self._last_seq = 0

    @property
    def grant(self) -> Grant | None:
        return self._grant

    def __call__(self, creds: ChannelCredentials, hello: ChannelHello) -> Grant:
        if self._local is Role.ACCEPTOR and self._grant is None:
            purpose, presenter, seq = Purpose.OPEN, Presenter.INITIATOR, 0
        else:
            seq = creds.seq
            if type(seq) is not int or seq <= self._last_seq:
                raise _reject("BAD_SEQ")
            purpose = Purpose.REFRESH
            # The proof was produced by the peer, i.e. the opposite role.
            presenter = Presenter.ACCEPTOR if self._local is Role.INITIATOR else Presenter.INITIATOR
        try:
            grant = self._verifier.verify(
                token=creds.token,
                pop=creds.pop,
                peer_id=creds.peer_id,
                channel_binding=creds.channel_binding,
                kind=self._kind,
                hello_raw=self._hello_raw,
                method=hello.method,
                mode=int(hello.mode),
                purpose=purpose,
                presenter=presenter,
                seq=seq,
                now=self._clock(),
            )
        except AuthzError as exc:
            raise _reject(exc.code) from None
        prev = self._grant
        if prev is not None and (
            grant.subject != prev.subject or grant.root_issuer != prev.root_issuer
        ):
            raise _reject("SUBJECT_CHANGED")
        self._grant = grant
        if purpose is Purpose.REFRESH:
            self._last_seq = seq
        return grant


async def accept_authorized_channel(
    stream: ByteStream,
    verifier: CapabilityVerifier,
    *,
    config: ChannelConfig | None = None,
    deadline_at: float | None = None,
    on_control=None,
    policy=None,
    clock: Callable[[], float] = time.time,
) -> Channel:
    """Acceptor: verify OPEN token/pop, fail closed with ERROR(UNAUTHENTICATED)."""
    raw = stream.open_payload
    if type(raw) is not bytes or not raw:
        with contextlib.suppress(Exception):
            stream.cancel("bad_hello")
        raise ProtocolError(Status.MALFORMED, "empty hello")
    authz = ChannelAuthorizer(
        verifier, kind=stream.kind, hello_raw=raw, local_role=Role.ACCEPTOR, clock=clock
    )
    # Channel.accept_channel, NOT the module-level accept_channel (it skips auth).
    return await Channel.accept_channel(
        stream,
        config=config,
        deadline_at=deadline_at,
        authenticator=authz,
        on_control=on_control,
        policy=policy,
    )


async def open_authorized_channel(
    transport: Session,
    kind: str,
    hello: ChannelHello,
    *,
    chain: bytes,
    key: CapabilityKey,
    peer_verifier: CapabilityVerifier | None = None,
    config: ChannelConfig | None = None,
    on_control=None,
    policy=None,
    clock: Callable[[], float] = time.time,
) -> Channel:
    """Initiator: present the chain in OPEN, bound to transport.channel_binding.

    Pass the session whose channel binding the verifier will see: the E2E
    session for the destination, the hop session for the relay.
    With `peer_verifier`, acceptor credential refreshes are verified too.
    """
    cfg = config if config is not None else ChannelConfig()
    raw = hello.encode(registry=cfg.hello_registry)  # identical to what open_channel sends

    def credentials(cb: bytes, kind_: str, payload: bytes) -> tuple[bytes, bytes]:
        if kind_ != kind or payload != raw:
            raise ProtocolError(Status.INTERNAL, "credential context mismatch")
        return present(
            chain,
            key,
            channel_binding=cb,
            kind=kind,
            hello_raw=payload,
            method=hello.method,
            mode=int(hello.mode),
        )

    authz = (
        None
        if peer_verifier is None
        else ChannelAuthorizer(
            peer_verifier, kind=kind, hello_raw=raw, local_role=Role.INITIATOR, clock=clock
        )
    )
    return await Channel.open_channel(
        transport,
        kind,
        hello,
        config=cfg,
        credentials=credentials,
        authenticator=authz,
        on_control=on_control,
        policy=policy,
    )


async def refresh_capability(
    channel: Channel, chain: bytes, key: CapabilityKey, *, timeout: float | None = None
) -> int:
    """Send a new chain in a sequenced CONTROL frame; the PoP binds the allocated seq."""
    cfg = channel._config
    if len(chain) + POP_LEN + _CONTROL_HEADER_OVERHEAD > cfg.max_header_bytes:
        raise AuthzError("TOKEN_TOO_LARGE", "chain exceeds CONTROL header budget")
    hello = channel.hello
    raw = hello.encode(registry=cfg.hello_registry)  # canonical: same bytes as OPEN
    cb = channel.credentials.channel_binding
    presenter = _presenter(channel.role)

    def pop_for(seq: int) -> bytes:
        return present(
            chain,
            key,
            channel_binding=cb,
            kind=channel.kind,
            hello_raw=raw,
            method=hello.method,
            mode=int(hello.mode),
            purpose=Purpose.REFRESH,
            presenter=presenter,
            seq=seq,
        )[1]

    return await channel.refresh_credentials(chain, pop_factory=pop_for, timeout=timeout)


async def enforce_expiry(
    channel: Channel, *, grace_s: float = 0.0, clock: Callable[[], float] = time.time
) -> None:
    """Run as a task on the verifying side: cancel gracefully when the current
    grant expires without a verified refresh. Refreshes are verified only while
    someone is calling recv()/recv_message()."""
    while True:
        grant = channel.credentials.claims
        if not isinstance(grant, Grant):
            channel.cancel("unauthorized", graceful=True)
            return
        delay = grant.not_after + grace_s - clock()
        if delay <= 0:
            channel.cancel("capability_expired", graceful=True)
            return
        try:
            await channel.wait_terminated(timeout=delay)
            return
        except ProtocolError as exc:
            if exc.status is not Status.DEADLINE_EXCEEDED:
                raise
            # Timer fired: re-read claims (a refresh may have extended them).
