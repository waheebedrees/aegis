"""Mode-enforced, deadline-aware messaging over one L4 stream.

Concurrency model
A Channel is safe for concurrent asyncio tasks on the same event loop.
It is not thread-safe.

Protocol model

* The send lock serializes complete messages and terminal envelopes.
* The receive lock serializes reads and access to the reassembler.
* A terminal envelope must be followed by transport FIN.
* Terminal channel errors are sticky.

Timeout model
A caller timeout covers the entire operation, including time spent waiting
for a lock. The effective timeout is the earlier of the caller timeout and
the channel deadline.

This implementation conservatively aborts a channel when an operation is
cancelled or times out after transport I/O has started. Whether a timeout
can safely be retried depends on the guarantees of the underlying Stream.
"""

from __future__ import annotations

import asyncio
import contextlib
import math
import time
from collections.abc import AsyncGenerator, AsyncIterator
from dataclasses import dataclass, field
from typing import Any, Final, Protocol, runtime_checkable

from libs.proto.channel.envelope import (
    Envelope,
    MsgType,
    Terminal,
    decode_envelope,
    encode_envelope,
    make_end_headers,
)
from libs.proto.channel.fragment import (
    Fragmenter,
    Message,
    Reassembler,
)
from libs.proto.channel.hello import ChannelHello, Mode
from libs.proto.channel.tlv import TLVEntry
from libs.proto.errors import (
    ChannelError,
    ProtocolError,
    RemoteError,
    Status,
    StreamError,
    to_channel_error,
)
from libs.proto.stream.session import Session
from libs.proto.channel.config import ChannelConfig
from libs.proto.channel.limits import limits_for, Role

__all__ = [
    "ByteStream",
    "Channel",
    "EOF",
    "accept_channel",
    "open_channel",
]


def _validate_timeout(timeout: float | None) -> None:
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


def _hello_deadline(hello: ChannelHello) -> float | None:
    if not hello.deadline_ms:
        return None
    return time.monotonic() + hello.deadline_ms / 1000.0


class _EOF:
    __slots__ = ()

    def __repr__(self) -> str:
        return "EOF"


EOF: Final = _EOF()


class _Peer(Protocol):
    @property
    def peer_id(self) -> str: ...


@runtime_checkable
class ByteStream(Protocol):
    """The part of Stream required by Channel.

    The original Stream API accesses the peer through stream.channel.peer_id.
    """

    @property
    def channel(self) -> _Peer: ...

    @property
    def kind(self) -> str: ...

    @property
    def open_payload(self) -> bytes: ...

    async def send(
        self,
        data: bytes,
        *,
        fin: bool = False,
        timeout: float | None = None,
    ) -> None: ...

    async def recv(
        self,
        *,
        timeout: float | None = None,
    ) -> bytes | None: ...

    def cancel(self, reason: str = "cancelled") -> None: ...


@dataclass(slots=True)
class _Side:
    limit: int | None
    count: int = 0
    ended: bool = False
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


@dataclass(slots=True)
class _Operation:
    """Tracks whether an interrupted operation may have changed the stream."""

    deadline: float | None
    io_started: bool = False  # any I/O (drives the "aborted" fallback)
    send_io_started: bool = False  # send I/O (partial-write risk)


class Channel:
    """One logical channel over one transport stream."""

    def __init__(
        self,
        stream: ByteStream,
        hello: ChannelHello,
        *,
        role: Role,
        config: ChannelConfig | None = None,
        deadline_at: float | None = None,
    ) -> None:
        if role not in ("initiator", "acceptor"):
            raise ValueError("role must be 'initiator' or 'acceptor'")

        if not isinstance(hello, ChannelHello):
            raise TypeError("hello must be a ChannelHello")

        if deadline_at is not None:
            if (
                isinstance(deadline_at, bool)
                or not isinstance(deadline_at, (int, float))
                or not math.isfinite(deadline_at)
            ):
                raise ValueError("deadline_at must be finite or None")

        self._stream = stream
        self._hello = hello
        self._role = role
        self._config = config if config is not None else ChannelConfig()
        self._deadline = deadline_at

        limits = limits_for(self.mode, self.role)
        self._send_side = _Side(limit=limits.send_limit)
        self._recv_side = _Side(limit=limits.recv_limit)

        self._fragmenter = Fragmenter(
            self._config.max_chunk_bytes,
            registry=self._config.registry,
            max_header_bytes=self._config.max_header_bytes,
            max_header_fields=self._config.max_header_fields,
            max_fragments=self._config.max_fragments,
        )
        self._reassembler = Reassembler(
            self._config.max_message_bytes,
            self._config.max_fragments,
        )

        self._terminal_error: ChannelError | None = None
        self._peer_trailers: dict[int, bytes] = {}

    @property
    def stream(self) -> ByteStream:
        return self._stream

    @property
    def peer_id(self) -> str:
        return self._stream.channel.peer_id

    @property
    def kind(self) -> str:
        return self._stream.kind

    @property
    def hello(self) -> ChannelHello:
        return self._hello

    @property
    def mode(self) -> Mode:
        return self._hello.mode

    @property
    def method(self) -> str:
        return self._hello.method

    @property
    def role(self) -> Role:
        return self._role

    @property
    def deadline(self) -> float | None:
        return self._deadline

    @property
    def send_limit(self) -> int | None:
        return self._send_side.limit

    @property
    def recv_limit(self) -> int | None:
        return self._recv_side.limit

    @property
    def send_closed(self) -> bool:
        return self._send_side.ended or self._terminal_error is not None

    @property
    def recv_closed(self) -> bool:
        return self._recv_side.ended or self._terminal_error is not None

    @property
    def peer_trailers(self) -> dict[int, bytes]:
        # Do not expose mutable internal state.
        return dict(self._peer_trailers)

    def remaining_s(self) -> float | None:
        if self._deadline is None:
            return None

        return max(0.0, self._deadline - time.monotonic())

    def _check_error(self) -> None:
        if self._terminal_error is not None:
            raise self._terminal_error

    def _terminate(
        self,
        error: ChannelError,
        *,
        reason: str | None = None,
    ) -> ChannelError:
        """Record the first terminal error and cancel the stream."""

        if self._terminal_error is None:
            self._terminal_error = error

        self._send_side.ended = True
        self._recv_side.ended = True

        cancel_reason = reason or self._terminal_error.status.name.lower()

        # Cancellation is best effort; the original channel error wins.
        with contextlib.suppress(Exception):
            self._stream.cancel(cancel_reason[:64])

        return self._terminal_error

    def _timeout_error(self) -> ChannelError:
        if self._channel_expired():
            return self._terminate(ProtocolError(Status.DEADLINE_EXCEEDED, "channel deadline"))
        return ProtocolError(Status.DEADLINE_EXCEEDED, "operation deadline exceeded")

    def _channel_expired(self) -> bool:
        return self._deadline is not None and time.monotonic() >= self._deadline

    def _operation_deadline(self, timeout: float | None) -> float | None:
        _validate_timeout(timeout)
        if self._channel_expired():
            raise self._timeout_error()
        caller_deadline = None if timeout is None else time.monotonic() + timeout

        if self._deadline is None:
            return caller_deadline

        if caller_deadline is None:
            return self._deadline

        return min(self._deadline, caller_deadline)

    def _remaining(self, deadline: float | None) -> float | None:
        if deadline is None:
            return None
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise self._timeout_error()
        return rem

    @contextlib.asynccontextmanager
    async def _operation(
        self,
        timeout: float | None,
    ) -> AsyncGenerator[_Operation]:
        """Bound one public operation, including its lock acquisition."""

        operation = _Operation(deadline=self._operation_deadline(timeout))
        try:
            # Reject *synchronously* if the channel deadline already passed —
            # asyncio.timeout(0) would not fire without yielding first.
            if self._channel_expired():
                raise self._terminate(
                    ProtocolError(Status.DEADLINE_EXCEEDED, "channel deadline exceeded")
                )

            async with asyncio.timeout(self._remaining(operation.deadline)):
                self._check_error()
                yield operation

        except TimeoutError:
            error = ProtocolError(
                Status.DEADLINE_EXCEEDED,
                "channel deadline exceeded" if self._channel_expired() else "operation timed out",
            )
            # Channel deadline or partial send → terminal. Recv timeout → recoverable.
            if self._channel_expired() or operation.send_io_started:
                raise self._terminate(error) from None
            raise error from None

        except asyncio.CancelledError:
            if operation.send_io_started:
                self._terminate(ProtocolError(Status.CANCELLED, "operation cancelled"))
            raise

        except ChannelError as exc:
            # _write / _read / _decode / _receive_* already terminated.
            # Only pre-I/O validators (quota, closed, oversized) fall through
            # here — those must propagate without terminating.
            if operation.send_io_started and self._terminal_error is None:
                self._terminate(exc)
            raise

        except Exception:
            if operation.io_started:
                self._terminate(ProtocolError(Status.ABORTED, "operation aborted"))
            raise

    def _encode(self, envelope: Envelope) -> bytes:
        return encode_envelope(
            envelope,
            registry=self._config.registry,
            max_hdr_bytes=self._config.max_header_bytes,
            max_hdr_fields=self._config.max_header_fields,
        )

    def _decode(self, raw: bytes) -> Envelope:
        try:
            return decode_envelope(
                raw,
                registry=self._config.registry,
                max_hdr_bytes=self._config.max_header_bytes,
                max_hdr_fields=self._config.max_header_fields,
            )
        except ProtocolError as exc:
            raise self._terminate(exc) from None

    async def _write(
        self,
        envelope: Envelope,
        *,
        fin: bool,
        operation: _Operation,
    ) -> None:
        # Encode before marking I/O as started: local validation failures
        # should not abort an otherwise usable channel.
        raw = self._encode(envelope)

        self._check_error()
        operation.io_started = True
        operation.send_io_started = True

        try:
            await self._stream.send(
                raw,
                fin=fin,
                timeout=self._remaining(operation.deadline),
            )
        except asyncio.CancelledError:
            raise
        except TimeoutError:
            raise
        except ChannelError as exc:
            raise self._terminate(exc) from None
        except Exception as exc:
            raise self._terminate(to_channel_error(exc)) from None

        # cancel() may have been called by another task during the await.
        self._check_error()

    async def _read(
        self,
        operation: _Operation,
        *,
        timeout_cap: float | None = None,
    ) -> bytes | None:
        self._check_error()

        remaining = self._remaining(operation.deadline)
        timeout = remaining

        if timeout_cap is not None:
            timeout = timeout_cap if remaining is None else min(remaining, timeout_cap)

        operation.io_started = True

        try:
            # Enforce the cap ourselves as well as passing it to Stream.
            async with asyncio.timeout(timeout):
                raw = await self._stream.recv(timeout=timeout)
        except asyncio.CancelledError:
            raise
        except TimeoutError:
            raise
        except ChannelError as exc:
            raise self._terminate(exc) from None
        except Exception as exc:
            raise self._terminate(to_channel_error(exc)) from None

        self._check_error()
        return raw

    def _check_send_allowed(self) -> None:
        self._check_error()

        side = self._send_side

        if side.ended:
            raise ProtocolError(
                Status.FAILED_PRECONDITION,
                "send side closed",
            )

        if self.send_limit == 0:
            raise ProtocolError(
                Status.FAILED_PRECONDITION,
                f"send not allowed in {self._hello.mode.name}",
            )
        if side.limit is not None and side.count >= side.limit:
            raise ProtocolError(
                Status.FAILED_PRECONDITION,
                f"{self.mode.name} allows {side.limit} send(s)",
            )

    async def request(
        self,
        payload: bytes,
        *,
        headers: tuple[TLVEntry, ...] = (),
        end: bool = False,
        timeout: float | None = None,
        reply_timeout: float | None = None,
    ) -> Message | None:
        await self.send(payload, headers=headers, end=end, timeout=timeout)
        return await self.recv_message(timeout=reply_timeout)

    async def send(
        self,
        payload: bytes,
        *,
        headers: tuple[TLVEntry, ...] = (),
        end: bool = False,
        timeout: float | None = None,
    ) -> None:
        if type(payload) is not bytes:
            raise ProtocolError(
                Status.INVALID_ARGUMENT,
                "payload must be bytes",
            )

        if len(payload) > self._config.max_message_bytes:
            raise ProtocolError(
                Status.RESOURCE_EXHAUSTED,
                f"message {len(payload)}B exceeds limit",
            )

        if not isinstance(headers, tuple):
            raise ProtocolError(
                Status.INVALID_ARGUMENT,
                "headers must be a tuple",
            )

        async with self._operation(timeout) as operation:
            async with self._send_side.lock:
                self._check_send_allowed()

                fragment_count = 0

                for envelope in self._fragmenter.fragment(payload, headers):
                    fragment_count += 1

                    if fragment_count > self._config.max_fragments:
                        raise ProtocolError(
                            Status.RESOURCE_EXHAUSTED,
                            "message exceeds fragment limit",
                        )

                    await self._write(
                        envelope,
                        fin=False,
                        operation=operation,
                    )

                self._send_side.count += 1

                if end:
                    await self._send_terminal_locked(
                        status=Status.OK,
                        message="",
                        detail=b"",
                        trailers=None,
                        retry_after_ms=0,
                        is_error=False,
                        operation=operation,
                    )

    async def _send_terminal_locked(
        self,
        *,
        status: Status,
        message: str,
        detail: bytes,
        trailers: dict[int, bytes] | None,
        retry_after_ms: int,
        is_error: bool,
        operation: _Operation,
    ) -> None:
        """Send a terminal envelope. Caller must hold the send lock."""

        self._check_error()

        side = self._send_side

        if side.ended:
            return

        if status is Status.OK and side.limit is not None and side.count != side.limit:
            raise ProtocolError(
                Status.FAILED_PRECONDITION,
                f"cannot end {self.mode.name} with OK after {side.count}/{side.limit} sends",
            )

        headers = make_end_headers(
            status,
            message=message,
            detail=detail,
            retry_after_ms=retry_after_ms,
            trailers=trailers,
        )

        envelope = Envelope(
            MsgType.ERROR if is_error else MsgType.END,
            headers=headers,
        )

        await self._write(
            envelope,
            fin=True,
            operation=operation,
        )
        side.ended = True

    async def end(
        self,
        status: Status = Status.OK,
        message: str = "",
        *,
        detail: bytes = b"",
        trailers: dict[int, bytes] | None = None,
        timeout: float | None = None,
    ) -> None:
        async with self._operation(timeout) as operation:
            async with self._send_side.lock:
                await self._send_terminal_locked(
                    status=status,
                    message=message,
                    detail=detail,
                    trailers=trailers,
                    retry_after_ms=0,
                    # DETAIL is only valid on ERROR in the supplied
                    # terminal-header validation.
                    is_error=status is not Status.OK,
                    operation=operation,
                )

    async def fail(
        self,
        status: Status,
        message: str = "",
        *,
        detail: bytes = b"",
        retry_after_ms: int = 0,
        timeout: float | None = None,
    ) -> None:
        if status is Status.OK:
            raise ProtocolError(
                Status.INVALID_ARGUMENT,
                "fail requires non-OK status",
            )

        async with self._operation(timeout) as operation:
            async with self._send_side.lock:
                await self._send_terminal_locked(
                    status=status,
                    message=message,
                    detail=detail,
                    trailers=None,
                    retry_after_ms=retry_after_ms,
                    is_error=True,
                    operation=operation,
                )

    async def recv(
        self,
        *,
        timeout: float | None = None,
    ) -> bytes | _EOF:
        message = await self.recv_message(timeout=timeout)
        return EOF if message is None else message.data

    async def recv_message(
        self,
        *,
        timeout: float | None = None,
    ) -> Message | None:
        async with self._operation(timeout) as operation:
            async with self._recv_side.lock:
                self._check_error()

                if self._recv_side.ended:
                    return None

                while True:
                    raw = await self._read(operation)

                    if raw is None:
                        raise self._terminate(
                            ProtocolError(
                                Status.MALFORMED,
                                "transport FIN without END/ERROR",
                            )
                        )

                    envelope = self._decode(raw)

                    if envelope.type is MsgType.DATA:
                        message = self._receive_data(envelope)

                        if message is not None:
                            return message

                        continue

                    if envelope.type in (MsgType.END, MsgType.ERROR):
                        return await self._receive_terminal(
                            envelope,
                            operation=operation,
                        )

                    raise self._terminate(
                        ProtocolError(
                            Status.MALFORMED,
                            f"unexpected envelope type {envelope.type.name}",
                        )
                    )

    def _receive_data(self, envelope: Envelope) -> Message | None:
        side = self._recv_side

        if side.limit is not None and side.count >= side.limit:
            raise self._terminate(
                ProtocolError(
                    Status.MALFORMED,
                    f"{self.mode.name} allows {side.limit} recv(s)",
                )
            )

        try:
            message = self._reassembler.feed(envelope)
        except ProtocolError as exc:
            raise self._terminate(exc) from None

        if message is not None:
            side.count += 1

        return message

    async def _receive_terminal(
        self,
        envelope: Envelope,
        *,
        operation: _Operation,
    ) -> None:
        try:
            if envelope.payload or envelope.flags:
                raise ProtocolError(
                    Status.MALFORMED,
                    "terminal envelope must not contain payload or flags",
                )

            self._reassembler.check_no_partial(envelope.type.name)

            terminal = Terminal.parse(
                envelope.type is MsgType.ERROR,
                envelope.headers,
            )

            side = self._recv_side

            if terminal.status is Status.OK and side.limit == 1 and side.count != 1:
                raise ProtocolError(
                    Status.MALFORMED,
                    f"expected 1 message before END(OK), got {side.count}",
                )

        except ProtocolError as exc:
            raise self._terminate(exc) from None

        # END/ERROR alone is insufficient: the peer must also send FIN.

        try:
            tail = await self._read(
                operation,
                timeout_cap=self._config.terminal_fin_timeout,
            )
        except TimeoutError:
            raise self._terminate(
                ProtocolError(
                    Status.DEADLINE_EXCEEDED,
                    "peer did not send transport FIN after terminal envelope",
                )
            ) from None
        if tail is not None:
            raise self._terminate(
                ProtocolError(
                    Status.MALFORMED,
                    "data after terminal envelope",
                )
            )

        self._recv_side.ended = True
        self._peer_trailers = dict(terminal.trailers)

        if terminal.status is not Status.OK:
            err = RemoteError(
                terminal.status,
                terminal.message,
                retry_after_ms=terminal.retry_after_ms,
                error_detail=terminal.detail,
            )
            self._terminal_error = err
            raise err
        return None

    def cancel(self, reason: str = "cancelled") -> None:
        self._terminate(
            ProtocolError(Status.CANCELLED, "channel cancelled"),
            reason=reason,
        )

    async def aclose(self) -> None:
        """Best-effort graceful close, bounded by terminal_fin_timeout.

        If graceful shutdown cannot finish, cancel the stream. External
        task cancellation is propagated.
        """

        if self.send_closed and self.recv_closed:
            return

        try:
            async with asyncio.timeout(self._config.terminal_fin_timeout):
                if not self.send_closed:
                    await self.end(Status.OK)
                while not self.recv_closed:
                    await self.recv_message()

        except (ChannelError, TimeoutError):
            # Cleanup falls back to cancellation below.
            pass

        finally:
            if not (self.send_closed and self.recv_closed):
                self.cancel("closed")

    async def __aenter__(self) -> Channel:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: Any,
    ) -> None:
        if exc_type is not None:
            self.cancel("aborted")
        else:
            await self.aclose()

    def __aiter__(self) -> AsyncIterator[bytes]:
        return self

    async def __anext__(self) -> bytes:
        value = await self.recv()

        if value is EOF:
            raise StopAsyncIteration

        # Identity comparison above excludes the EOF sentinel at runtime.
        assert isinstance(value, bytes)
        return value

    @classmethod
    async def open_channel(
        cls,
        transport: Session,
        kind: str,
        hello: ChannelHello,
        token: bytes = b"",
        pop: bytes = b"",
        *,
        config: ChannelConfig | None = None,
    ) -> Channel:
        cfg = config if config is not None else ChannelConfig()
        deadline = _hello_deadline(hello)

        payload = hello.encode(registry=cfg.hello_registry)
        rem = None if deadline is None else max(0.0, deadline - time.monotonic())
        print(f"rem:{rem}")
        if rem is not None and rem <= 0:
            raise ProtocolError(Status.DEADLINE_EXCEEDED, "channel deadline")
        try:
            stream = await transport.open_stream(
                kind,
                payload,
                token=token,
                pop=pop,
                timeout=rem,
            )
        except StreamError as exc:
            raise to_channel_error(exc) from None

        return cls(
            stream,
            hello,
            role=Role.INITIATOR,
            config=cfg,
            deadline_at=deadline,
        )


async def open_channel(
    stream: ByteStream,
    hello: ChannelHello,
    *,
    config: ChannelConfig | None = None,
    deadline_at: float | None = None,
) -> Channel:
    if deadline_at is None:
        deadline_at = _hello_deadline(hello)

    return Channel(
        stream,
        hello,
        role=Role.INITIATOR,
        config=config,
        deadline_at=deadline_at,
    )


async def accept_channel(
    stream: ByteStream,
    *,
    config: ChannelConfig | None = None,
    deadline_at: float | None = None,
) -> Channel:
    cfg = config if config is not None else ChannelConfig()

    try:
        hello = ChannelHello.decode(
            stream.open_payload,
            registry=cfg.hello_registry,
        )
    except ProtocolError:
        with contextlib.suppress(Exception):
            stream.cancel("bad_hello")
        raise

    if deadline_at is None:
        deadline_at = _hello_deadline(hello)

    return Channel(
        stream,
        hello,
        role=Role.ACCEPTOR,
        config=cfg,
        deadline_at=deadline_at,
    )
