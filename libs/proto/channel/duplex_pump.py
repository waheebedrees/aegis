

from __future__ import annotations

import asyncio
import contextlib
import enum
import time
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from typing import Any
import inspect


from libs.proto.channel.channel import _hello_deadline, _run_maybe_async
from libs.proto.errors import Status , ProtocolError, ChannelError , to_channel_error, StreamError
from libs.proto.channel import (
    Envelope, MsgType,ControlFrame, encode_envelope, make_end_headers,
    ChannelHello, ChannelConfig,Role, TLVEntry, Channel,
    EOF,
    ByteStream,
    ChannelCredentials,
    ChannelPolicy,
    ControlHandler,
    CredentialAuthenticator,
    _EOF,
    extract_credentials,
    validate_timeout,
)

from libs.proto.stream.session import Session
from libs.proto.authz.capability import CapabilityKey, CapabilityVerifier, Grant, present
from libs.proto.authz.channel_authz import (
    accept_authorized_channel,
    enforce_expiry,
    ChannelAuthorizer,
    open_authorized_channel,
    refresh_capability,
)




class CreditMode(enum.Enum):
    AUTO = "auto"
    MANUAL = "manual"


@dataclass(frozen=True, slots=True)
class _OutboundData:
    payload: bytes
    headers: tuple[TLVEntry, ...]


@dataclass(frozen=True, slots=True)
class _OutboundEnd:
    trailers: dict[int, bytes] | None


async def _maybe_await(fn: Callable[..., Any], *args: Any) -> Any:
    res = fn(*args)
    if inspect.isawaitable(res):
        return await res
    return res


@dataclass(frozen=True, slots=True)
class LocalCredentials:
    """Capability chain THIS side presents and periodically refreshes to the peer."""
    key: CapabilityKey
    issue_chain: Callable[[], bytes]  # Callback minting/fetching a fresh chain
    refresh_every_s: float            # Must be < chain TTL (e.g. ttl_s * 0.5)


@dataclass(frozen=True, slots=True)
class PeerVerification:
    """Verifier THIS side uses to authenticate the peer and enforce expiry."""
    verifier: CapabilityVerifier
    grace_s: float = 2.0
    initial_grant_timeout_s: float = 5.0  # Client wait budget for Server's seq=1 grant
    clock: Callable[[], float] = time.time


def make_control_hook(
    user_on_control: ControlHandler | None = None,
    grant_ready: asyncio.Event | None = None,
) -> ControlHandler:
    """Prevents Channel._controls queue overflow on repeated refreshes and signals initial grant."""
    async def _on_control(frame: ControlFrame) -> None:
        if frame.credential_token and grant_ready is not None:
            grant_ready.set()
        if user_on_control is not None:
            await _maybe_await(user_on_control, frame)

    return _on_control


async def wait_initial_grant(
    channel: Channel,
    grant_ready: asyncio.Event,
    timeout_s: float,
) -> None:
    """Used on the Client when mutual auth is enabled: waits for Server's seq=1 CONTROL grant."""
    if isinstance(channel.credentials.claims, Grant):
        return
    try:
        async with asyncio.timeout(timeout_s):
            while not isinstance(channel.credentials.claims, Grant):
                if channel.terminated or channel.recv_closed:
                    return
                await grant_ready.wait()
                grant_ready.clear()
    except TimeoutError:
        channel.cancel("server_unauthorized", graceful=True)
        raise ProtocolError(
            Status.UNAUTHENTICATED, "timed out waiting for server capability"
        ) from None


async def refresh_loop(channel: Channel, creds: LocalCredentials) -> None:
    """Periodically sends sequenced CONTROL credential refreshes."""
    while not channel.terminated and not channel.send_closed:
        await asyncio.sleep(creds.refresh_every_s)
        if channel.terminated or channel.send_closed:
            return
        chain = creds.issue_chain()
        await refresh_capability(channel, chain, creds.key)


@contextlib.asynccontextmanager
async def open_client_channel(
    transport: Session,
    kind: str,
    hello: ChannelHello,
    *,
    local_creds: LocalCredentials,
    peer_verify: PeerVerification | None = None,
    config: ChannelConfig | None = None,
    on_control: ControlHandler | None = None,
    policy: ChannelPolicy | None = None,
):
    """Client (Initiator) Channel with automatic outbound refresh and optional Server verification."""
    grant_ready = asyncio.Event() if peer_verify is not None else None
    hook = make_control_hook(on_control, grant_ready)

    ch = await open_authorized_channel(
        transport,
        kind,
        hello,
        chain=local_creds.issue_chain(),
        key=local_creds.key,
        peer_verifier=peer_verify.verifier if peer_verify else None,
        config=config,
        on_control=hook,
        policy=policy,
        clock=peer_verify.clock if peer_verify else time.time,
    )

    tasks: list[asyncio.Task[Any]] = [
        asyncio.create_task(refresh_loop(ch, local_creds), name="client-ch-refresh")
    ]
    if peer_verify is not None and grant_ready is not None:
        async def _client_enforce() -> None:
            await wait_initial_grant(ch, grant_ready, peer_verify.initial_grant_timeout_s)
            if not ch.terminated:
                await enforce_expiry(ch, grace_s=peer_verify.grace_s, clock=peer_verify.clock)

        tasks.append(asyncio.create_task(_client_enforce(), name="client-ch-enforce"))

    try:
        async with ch:
            yield ch
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@contextlib.asynccontextmanager
async def accept_server_channel(
    stream: ByteStream,
    *,
    peer_verify: PeerVerification,
    local_creds: LocalCredentials | None = None,
    config: ChannelConfig | None = None,
    deadline_at: float | None = None,
    on_control: ControlHandler | None = None,
    policy: ChannelPolicy | None = None,
):
    """Server (Acceptor) Channel with Client OPEN/REFRESH verification and optional Server refresh."""
    hook = make_control_hook(on_control)

    ch = await accept_authorized_channel(
        stream,
        peer_verify.verifier,
        config=config,
        deadline_at=deadline_at,
        on_control=hook,
        policy=policy,
        clock=peer_verify.clock,
    )

    tasks: list[asyncio.Task[Any]] = []
    try:
        # If mutual auth is active, immediately present Server's seq=1 capability
        if local_creds is not None:
            await refresh_capability(ch, local_creds.issue_chain(), local_creds.key)
            tasks.append(
                asyncio.create_task(refresh_loop(ch, local_creds), name="server-ch-refresh")
            )

        tasks.append(
            asyncio.create_task(
                enforce_expiry(ch, grace_s=peer_verify.grace_s, clock=peer_verify.clock),
                name="server-ch-enforce",
            )
        )

        async with ch:
            yield ch
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


class DuplexPump:
    def __init__(
        self,
        channel: Channel,

        *,
        grant_ready: asyncio.Event | None = None,
        credit_mode: CreditMode = CreditMode.AUTO,
        credit_watermark: int | None = None,
        inbound_capacity: int = 5,
        outbound_capacity: int = 5,
        close_timeout: float = 5.0,
        local_creds: LocalCredentials | None = None,
        peer_verify: PeerVerification | None = None,
    ) -> None:
        self._ch = channel        
        self._grant_ready = grant_ready
        hello  = channel.hello
        if hello.credit_enabled:
            initial = hello.initial_credit
            if credit_watermark is None:
                credit_watermark = max(1, initial // 2)
            if not 1 <= credit_watermark <= initial:
                raise ValueError("credit_watermark out of range")
            inbound_max = initial
        else:
            if credit_watermark is not None:
                raise ValueError("credit_watermark requires a credit-enabled channel")
            if inbound_capacity < 1:
                raise ValueError("inbound_capacity must be >= 1")
            inbound_max = inbound_capacity

        self._inbound: asyncio.Queue[bytes] = asyncio.Queue(inbound_max)
        self._outbound: asyncio.Queue[_OutboundData | _OutboundEnd] = asyncio.Queue(
            outbound_capacity
        )
        self._watermark = credit_watermark or 1
        self._credit_mode = credit_mode
        self._close_timeout = close_timeout

        self._credit_wakeup = asyncio.Event()
        self._pending_grant = 0
        self._unacked = 0
        self._shutting_down = False
        self._pump__terminal_exc: BaseException | None = None

        loop = asyncio.get_running_loop()
        self._reader_task = loop.create_task(self._reader(), name=f"{self.role.value}-pump-reader")
        self._writer_task = loop.create_task(self._writer(), name=f"{self.role.value}-pump-writer")
        self._tasks: list[asyncio.Task[None]] = [self._reader_task, self._writer_task]
        if self.hello.credit_enabled:
            self._tasks.append(
                loop.create_task(self._credit(), name=f"{self.role.value}-pump-credit")
            )
        if local_creds is not None:
            self._tasks.append(
                loop.create_task(
                    self._cred_refresher(local_creds),
                    name=f"{self.role.value}-pump-cred-refresh",
                )
            )
        if peer_verify is not None:
            self._tasks.append(
                loop.create_task(
                    self._cred_enforcer(peer_verify),
                    name=f"{self.role.value}-pump-cred-enforce",
                )
            )

    @property
    def role(self):
        return self._ch.role

    @property
    def hello(self):
        return self._ch.hello

    @property
    def is_server(self):
        return self.role is Role.ACCEPTOR
    
    @property
    def peer_id(self) -> str:
        return self._ch.peer_id

    @property
    def kind(self) -> str:
        return self._ch._stream.kind

    @property
    def deadline(self) -> float | None:
        """Absolute ``monotonic()`` deadline, or ``None`` if unlimited."""
        return self._ch._deadline

    @property
    def credentials(self) -> ChannelCredentials:
        return self._ch._credentials

    @property
    def peer_trailers(self) -> dict[int, bytes]:
        return dict(self._ch.peer_trailers)

    @property
    def terminal_error(self) -> ChannelError | None:
        """Sticky terminal error once the channel has terminated, else ``None``."""
        return self._ch.terminal_error

    @property
    def terminated(self) -> bool:
        """True once a terminal error has been recorded.

        The channel is unusable; all further operations raise the
        stored error.  Note that *terminated* ≠ *closed*: a channel
        may be terminating gracefully in the background.
        """
        return self._ch.terminal_error is not None
    
    # ── Send-side state ────────────────────────────────────────────────────


    @property
    def send_closed(self) -> bool:
        return self._ch.send_side.closed

    @property
    def send_count(self) -> int:
        return self._ch.send_side.count

    @property
    def send_limit(self) -> int | None:
        return self._ch.send_side.limit



    @property
    def recv_closed(self) -> bool:
        return self._ch.recv_side.closed

    @property
    def recv_count(self) -> int:
        return self._ch.recv_side.count

    @property
    def recv_limit(self) -> int | None:
        return self._ch.recv_side.limit



    @property
    def peer_draining(self) -> bool:
        return self._ch.peer_draining

    @property
    def peer_drain_reason(self) -> str:
        return self._ch.peer_drain_reason

    # ── Internal state accessors (used by tests and sub-classes) ───────────


    @property
    def send_side(self) :
        return self._ch.send_side

    @property
    def recv_side(self):
        return self._ch.recv_side

    @property
    def remote_error(self):
        return self._ch.remote_error

    # ── Authorized Client & Server Constructors ────────────────────────────
    @classmethod
    async def open_client(
        cls,
        transport: Session,
        kind: str,
        hello: ChannelHello,
        *,
        local_creds: LocalCredentials,
        peer_verify: PeerVerification | None = None,
        config: ChannelConfig | None = None,
        on_control: ControlHandler | None = None,
        policy: ChannelPolicy | None = None,
        credit_mode: CreditMode = CreditMode.AUTO,
        credit_watermark: int | None = None,
        inbound_capacity: int = 5,
        outbound_capacity: int = 5,
        close_timeout: float = 5.0,
    ) -> DuplexPump:
        """Client (Initiator): Open stream with initial capability + PoP, wrap in pump.

        The pump's ``_reader``/``_writer`` tasks own the underlying Channel from
        this point on — external callers can only reach the pump API (send_bytes,
        recv_bytes, close_send, release_credit). The raw ``send``/``recv_message``
        /``grant_credit`` are not reachable from the pump.
        """
        cfg = config or ChannelConfig()
        deadline = _hello_deadline(hello)
        raw_hello = hello.encode(registry=cfg.hello_registry)
        initial_chain = local_creds.issue_chain()

        token, pop = present(
            initial_chain,
            local_creds.key,
            channel_binding=transport.channel_binding,
            kind=kind,
            hello_raw=raw_hello,
            method=hello.method,
            mode=int(hello.mode),
        )

        rem = None if deadline is None else max(0.0, deadline - time.monotonic())
        try:
            stream = await transport.open_stream(
                kind=kind, payload=raw_hello, pop=pop, token=token, timeout=rem
            )
        except StreamError as exc:
            raise to_channel_error(exc) from None

        authz = (
            None
            if peer_verify is None
            else ChannelAuthorizer(
                peer_verify.verifier,
                kind=kind,
                hello_raw=raw_hello,
                local_role=Role.INITIATOR,
                clock=peer_verify.clock,
            )
        )

        # INITIATOR role + peer_verify present → we wait for the server's seq=1
        # grant on the control hook. The event is set by make_control_hook when a
        # CONTROL frame carrying credential_token arrives.
        grant_ready: asyncio.Event | None = (
            asyncio.Event() if peer_verify is not None else None
        )
        effective_on_control = (
            make_control_hook(on_control, grant_ready)
            if (local_creds is not None or peer_verify is not None)
            else on_control
        )

        ch = Channel(
            stream,
            hello,
            role=Role.INITIATOR,
            config=cfg,
            deadline_at=deadline,
            authenticator=authz,
            on_control=effective_on_control,
            policy=policy,
        )

        return cls(
            channel=ch,
            grant_ready=grant_ready,
            credit_mode=credit_mode,
            credit_watermark=credit_watermark,
            inbound_capacity=inbound_capacity,
            outbound_capacity=outbound_capacity,
            close_timeout=close_timeout,
            local_creds=local_creds,
            peer_verify=peer_verify,
        )

    @classmethod
    async def accept_server(
        cls,
        stream: ByteStream,
        *,
        peer_verify: PeerVerification,
        local_creds: LocalCredentials | None = None,
        config: ChannelConfig | None = None,
        deadline_at: float | None = None,
        on_control: ControlHandler | None = None,
        policy: ChannelPolicy | None = None,
        credit_mode: CreditMode = CreditMode.AUTO,
        credit_watermark: int | None = None,
        inbound_capacity: int = 5,
        outbound_capacity: int = 5,
        close_timeout: float = 5.0,
    ) -> DuplexPump:
        """Server (Acceptor): Verify Client OPEN credentials, wrap in pump, send seq=1 grant.

        Error handling (verify failure, bad hello, bad credentials) happens *before*
        any pump is constructed — the stream is reset with an ERROR envelope, no
        pump objects leak.
        """
        cfg = config or ChannelConfig()
        raw_hello = stream.open_payload
        if type(raw_hello) is not bytes or not raw_hello:
            with contextlib.suppress(Exception):
                stream.cancel("bad_hello")
            raise ProtocolError(Status.MALFORMED, "empty hello")

        try:
            hello = ChannelHello.decode(raw_hello, registry=cfg.hello_registry)
        except ProtocolError:
            with contextlib.suppress(Exception):
                stream.cancel("bad_hello")
            raise

        authz = ChannelAuthorizer(
            peer_verify.verifier,
            kind=stream.kind,
            hello_raw=raw_hello,
            local_role=Role.ACCEPTOR,
            clock=peer_verify.clock,
        )

        creds = extract_credentials(stream)
        try:
            claims = await _run_maybe_async(authz, creds, hello)
        except Exception as exc:
            err = (
                exc
                if isinstance(exc, ProtocolError)
                else ProtocolError(Status.UNAUTHENTICATED, "authentication failed")
            )
            with contextlib.suppress(Exception):
                err_env = Envelope(
                    MsgType.ERROR, headers=make_end_headers(err.status, err.detail)
                )
                await stream.send(
                    encode_envelope(err_env, registry=cfg.registry),
                    fin=True,
                    timeout=1.0,
                )
            with contextlib.suppress(Exception):
                stream.cancel("unauthenticated")
            raise err from None

        verified_creds = ChannelCredentials(
            peer_id=creds.peer_id,
            channel_binding=creds.channel_binding,
            token=creds.token,
            pop=creds.pop,
            seq=0,
            claims=claims,
        )

        # ACCEPTOR role: never waits for a server grant (we're the one sending it).
        # The hook is still wrapped so that if the client subsequently sends a
        # CONTROL with a credential_token, the user's on_control sees it.
        effective_on_control = (
            make_control_hook(on_control, None)
            if (local_creds is not None or peer_verify is not None)
            else on_control
        )

        ch = Channel(
            stream,
            hello,
            role=Role.ACCEPTOR,
            config=cfg,
            deadline_at=deadline_at,
            credentials=verified_creds,
            authenticator=authz,
            on_control=effective_on_control,
            policy=policy,
        )

        pump = cls(
            channel=ch,
            grant_ready=None,  # ACCEPTOR: no grant wait
            credit_mode=credit_mode,
            credit_watermark=credit_watermark,
            inbound_capacity=inbound_capacity,
            outbound_capacity=outbound_capacity,
            close_timeout=close_timeout,
            local_creds=local_creds,
            peer_verify=peer_verify,
        )

        # Present Server's initial seq=1 capability. Must go through the raw
        # Channel — refresh_capability operates on the Channel interface, and the
        # pump's send/control surface is intentionally not exposed.
        if local_creds is not None:
            try:
                await refresh_capability(ch, local_creds.issue_chain(), local_creds.key)
            except BaseException as exc:
                await pump._fatal(exc, reason="server_cred_init_failed")
                raise

        return pump
    # ── Background Credential Tasks ────────────────────────────────────────

    async def _cred_refresher(self, creds: LocalCredentials) -> None:
        try:
            while not self._ch.terminated and not self._ch.send_closed and not self.send_side.halted:
                await asyncio.sleep(creds.refresh_every_s)
                if self.terminated or self.send_closed or self.send_side.halted:
                    return
                await refresh_capability(self._ch, creds.issue_chain(), creds.key)

        except asyncio.CancelledError:
            raise
        except ChannelError as exc:
            if self.terminated or self.send_closed:
                return
            await self._fatal(exc, reason="cred_refresh_failed")
        except Exception as exc:
            # Wrap unexpected errors so _ensure_terminate() surfaces a ChannelError.
            await self._fatal(
                ProtocolError(
                    Status.INTERNAL,
                    f"credential refresh failed: {type(exc).__name__}: {exc}",
                ),
                reason="cred_refresh_failed",
            )

    async def _cred_enforcer(self, peer_verify: PeerVerification) -> None:
        try:
            if self.role is Role.INITIATOR and self._grant_ready is not None:
                await wait_initial_grant(
                    self._ch, self._grant_ready, peer_verify.initial_grant_timeout_s
                )
            if self.terminated or self.recv_closed:
                return

            await enforce_expiry(
                self._ch, grace_s=peer_verify.grace_s, clock=peer_verify.clock
            )
            # If enforce_expiry triggered termination, immediately wake queued readers/writers
            if self.terminal_error is not None:
                await self._fatal(self.terminal_error)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            await self._fatal(exc)

    # ── Core Pump Machinery ────────────────────────────────────────────────

    def _schedule_credit(self, count: int) -> None:
        self._pending_grant += count
        if self._pending_grant >= self._watermark or self._inbound.empty():
            self._credit_wakeup.set()

    def _ensure_terminate(self) -> None:
        if self._pump__terminal_exc is not None:
            raise self._pump__terminal_exc
        self._ch._check_terminate()

    async def _stop_tasks(self) -> None:
        current = asyncio.current_task()
        others = [t for t in self._tasks if t is not current and not t.done()]
        for t in others:
            t.cancel()
        if others:
            await asyncio.gather(*others, return_exceptions=True)
        self._tasks.clear()

    async def _writer(self) -> None:
        try:
            while True:
                item = await self._outbound.get()
                if isinstance(item, _OutboundEnd):
                    if not self.send_closed:
                        await self._ch.end(Status.OK, trailers=item.trailers)
                    self._credit_wakeup.set()
                    return
                await self._ch.send(item.payload, headers=item.headers)
        except asyncio.QueueShutDown:
            return
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            await self._fatal(exc)

    async def _reader(self) -> None:
        try:
            while True:
                msg = await self._ch.recv_message()
                if msg is None:
                    self._inbound.shutdown()
                    return
                await self._inbound.put(msg.data)
        except asyncio.QueueShutDown:
            return
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            await self._fatal(exc)

    async def _credit(self) -> None:
        try:
            while True:
                await self._credit_wakeup.wait()
                self._credit_wakeup.clear()
                if (
                    self.terminal_error is not None
                    or self.recv_closed
                    or self.send_closed
                    or self.send_side.halted
                    or self.terminated
                    or self._pump__terminal_exc is not None
                ):
                    return
                if self._pending_grant > 0:
                    delta = self._pending_grant
                    self._pending_grant = 0
                    try:
                        await self._ch.grant_credit(delta)
                    except ChannelError as exc:
                        if self.terminated or self.send_closed or self.recv_closed:
                            return
                        await self._fatal(exc)
                        return
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            await self._fatal(exc)

    async def _fatal(self, exc: BaseException | None = None, *, reason: str = "cancelled") -> None:
        if self._pump__terminal_exc is None and exc is not None:
            self._pump__terminal_exc = exc
        self.cancel(reason)
        await self._shutdown()

    async def _shutdown(self) -> None:
        if self._shutting_down:
            return
        self._shutting_down = True
        try:
            self._outbound.shutdown(immediate=True)
            self._inbound.shutdown(immediate=True)
            self._credit_wakeup.set()
            await self._stop_tasks()
        finally:
            await self._ch.wait_closed()
            with contextlib.suppress(Exception):
                await self._ch.aclose()

    async def recv_bytes(self, timeout: float | None = None) -> bytes | _EOF:
        validate_timeout(timeout)
        self._ensure_terminate()
        try:
            async with asyncio.timeout(timeout):
                msg = await self._inbound.get()
        except TimeoutError:
            raise ProtocolError(Status.DEADLINE_EXCEEDED, "recv timed out") from None
        except asyncio.QueueShutDown:
            self._ensure_terminate()
            return EOF

        if self._ch.credit_enabled:
            if self._credit_mode is CreditMode.AUTO:
                self._schedule_credit(1)
            else:
                self._unacked += 1
        return msg

    async def send_bytes(
        self,
        payload: bytes,
        *,
        headers: tuple[TLVEntry, ...] = (),
        timeout: float | None = None,
    ) -> None:
        validate_timeout(timeout)
        self._ensure_terminate()
        if self.send_closed:
            raise ProtocolError(Status.FAILED_PRECONDITION, "send side closed")
        data = _OutboundData(payload, headers)
        try:
            async with asyncio.timeout(timeout):
                await self._outbound.put(data)
        except TimeoutError:
            raise ProtocolError(Status.DEADLINE_EXCEEDED, "send timed out") from None
        except asyncio.QueueShutDown:
            self._ensure_terminate()
            raise ProtocolError(Status.CANCELLED, "channel is closed for sending") from None

    async def close_send(
        self,
        *,
        trailers: dict[int, bytes] | None = None,
        timeout: float | None = None,
    ) -> None:
        validate_timeout(timeout)
        self._ensure_terminate()
        if self.send_closed:
            return
        eff_timeout = self._close_timeout if timeout is None else timeout
        try:
            async with asyncio.timeout(eff_timeout):
                with contextlib.suppress(asyncio.QueueShutDown):
                    await self._outbound.put(_OutboundEnd(trailers=trailers))
                if self._writer_task is not None and not self._writer_task.done():
                    await asyncio.shield(self._writer_task)
        except TimeoutError:
            raise ProtocolError(Status.DEADLINE_EXCEEDED, "close_send timed out") from None
        self._ensure_terminate()

    def release_credit(self, count: int = 1) -> None:
        if type(count) is not int or count < 1:
            raise ValueError("count must be a positive int")
        if not self._ch.credit_enabled:
            return
        if self._credit_mode is not CreditMode.MANUAL:
            raise ProtocolError(
                Status.FAILED_PRECONDITION,
                "release_credit() is only valid in CreditMode.MANUAL",
            )
        if count > self._unacked:
            raise ProtocolError(
                Status.FAILED_PRECONDITION,
                f"cannot release {count}; only {self._unacked} unacked",
            )
        self._unacked -= count
        self._schedule_credit(count)

        
    def cancel(self, reason: str = "cancelled", *, graceful: bool = False) -> None:
        """Terminate and wake every blocked recv/send on the pump queues."""
        self._ch.cancel(reason, graceful=graceful)
        # Shut down both queues so parked getters/setters observe termination.
        # shutdown() is idempotent and non-raising.
        self._inbound.shutdown(immediate=True)
        self._outbound.shutdown(immediate=True)
        self._credit_wakeup.set()

    async def __aenter__(self) -> DuplexPump:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: Any,
    ) -> None:
        if exc_type is not None:
            await self._fatal(reason="abort")
        else:
            await self._ch.aclose()
            await self._shutdown()

    def __aiter__(self) -> AsyncIterator[bytes]:
        return self

    async def __anext__(self) -> bytes:
        value = await self.recv_bytes()
        if value is EOF:
            raise StopAsyncIteration
        assert isinstance(value, bytes)
        return value

