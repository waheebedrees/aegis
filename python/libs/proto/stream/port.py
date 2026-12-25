from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, runtime_checkable, Protocol


from libs.proto.errors import TransportError, Status
from libs.transport.frame import Frame
from libs.proto.tls import TlsConnection

if TYPE_CHECKING:
    from libs.proto.stream.session import Session
    from libs.proto.stream.stream import Stream


@runtime_checkable
class SessionHost(Protocol):
    """Shared bridge from session subcomponents (ControlPlane, StreamMultiplexer,
    Stream) back into Session."""

    @property
    def peer_max_frame(self) -> int: ...

    @property
    def op_timeout(self) -> float: ...

    @property
    def ping_interval(self) -> float: ...

    @property
    def stream_idle_timeout(self) -> float: ...

    @property
    def skew(self) -> float: ...

    @property
    def not_after(self) -> float: ...

    @property
    def tag(self) -> str: ...

    @property
    def stop_event(self) -> asyncio.Event: ...

    @property
    def is_stopping(self) -> bool: ...

    @property
    def close_error(self) -> TransportError | None: ...

    async def write_frame(self, frame: Frame) -> bool: ...

    def request_stop(self, err: TransportError) -> None: ...

    def grant_window(self, stream: Stream, credits: int) -> None: ...

    def on_progress(self, stream: Stream) -> None: ...

    def reset(self, stream: Stream, status: Status, reason: str, *, notify: bool) -> None: ...

    def sweep_idle(self) -> bool: ...
    def refuse_stream(self, stream_id: int, reason: str) -> None:
        """Refuse a peer-opened stream without killing the session.

        Enqueues a CANCEL for ``stream_id``.  Does not block, does not raise,
        must be idempotent against a repeated SID (tombstone ensures that)."""



@dataclass(frozen=True, slots=True)
class HostOps:
    """Every callable here MUST be a closure or lambda, never a bound method.
    A bound method exposes its owner through `__self__`, which is exactly the
    Session back-reference `Host` exists to prevent.
    """

    tag: str
    stop_event: asyncio.Event

    peer_max_frame: Callable[[], int]
    op_timeout: Callable[[], float]
    ping_interval: Callable[[], float]
    stream_idle_timeout: Callable[[], float]
    skew: Callable[[], float]
    not_after: Callable[[], float]
    close_error: Callable[[], TransportError | None]

    write_frame: Callable[[Frame], Awaitable[bool]]
    request_stop: Callable[[TransportError], None]

    grant_window: Callable[[Stream, int], None]
    on_progress: Callable[[Stream], None]
    refuse_stream: Callable[[int, str], None]

    # notify is positional here and keyword-only at Host.reset — see below.
    reset: Callable[[Stream, Status, str, bool], None]
    sweep_idle: Callable[[], bool]

    def __post_init__(self) -> None:
        # 1. Cert expiry must be a positive POSIX timestamp. A 0.0 (or
        #    anything ≤ 0) silently disables expiry_loop. Never allow that.
        na = self.not_after()
        if type(na) not in (int, float) or not (na > 0.0):
            raise ValueError(
                "HostOps.not_after() must return a positive POSIX timestamp; "
                "a session with no cert expiry will never fire CERT_EXPIRED"
            )

        # 2. Refuse bound methods. This is the security invariant.
        for name in (
            "peer_max_frame",
            "op_timeout",
            "ping_interval",
            "stream_idle_timeout",
            "skew",
            "not_after",
            "close_error",
            "write_frame",
            "request_stop",
            "grant_window",
            "on_progress",
            "reset",
            "sweep_idle",
        ):
            fn = getattr(self, name)
            if not callable(fn):
                raise TypeError(f"HostOps.{name} must be callable")
            if getattr(fn, "__self__", None) is not None:
                raise TypeError(
                    f"HostOps.{name} must be a closure/lambda, not a bound "
                    f"method — a bound method leaks its owner via __self__"
                )


class Host:
    """Host backed by Session closures. No Session reference stored.

    Invariants enforced *here*, not by the wiring:
      * not_after is positive (HostOps.__post_init__)
      * grant_window skips reset/stopping streams
      * reset notifies the peer only when notify=True
    """

    __slots__ = ("_ops",)

    def __init__(self, ops: HostOps) -> None:
        self._ops = ops

    @property
    def peer_max_frame(self) -> int:
        return self._ops.peer_max_frame()

    @property
    def op_timeout(self) -> float:
        return self._ops.op_timeout()

    @property
    def ping_interval(self) -> float:
        return self._ops.ping_interval()

    @property
    def stream_idle_timeout(self) -> float:
        return self._ops.stream_idle_timeout()

    @property
    def skew(self) -> float:
        return self._ops.skew()

    @property
    def not_after(self) -> float:
        return self._ops.not_after()

    @property
    def tag(self) -> str:
        return self._ops.tag

    @property
    def stop_event(self) -> asyncio.Event:
        return self._ops.stop_event

    @property
    def is_stopping(self) -> bool:
        return self._ops.stop_event.is_set()

    @property
    def close_error(self) -> TransportError | None:
        return self._ops.close_error()

    async def write_frame(self, frame: Frame) -> bool:
        return await self._ops.write_frame(frame)

    def request_stop(self, err: TransportError) -> None:
        self._ops.request_stop(err)

    def grant_window(self, stream: Stream, credits: int) -> None:
        if not stream.is_reset and not self.is_stopping:
            self._ops.grant_window(stream, credits)

    def on_progress(self, stream: Stream) -> None:
        self._ops.on_progress(stream)

    def reset(self, stream: Stream, status: Status, reason: str, *, notify: bool) -> None:
        self._ops.reset(stream, status, reason, notify)

    def sweep_idle(self) -> bool:
        return self._ops.sweep_idle()

    def refuse_stream(self, stream_id: int, reason: str) -> None:
        """Refuse a peer-opened stream without killing the session.

        Enqueues a CANCEL for ``stream_id``.  Does not block, does not raise,
        must be idempotent against a repeated SID (tombstone ensures that)."""

        self._ops.refuse_stream(stream_id, reason)
    
def setup_port(session: Session, tls: TlsConnection) -> Host:
    return Host(
        HostOps(
            tag=session._tag,
            stop_event=session._stop_ev,
            peer_max_frame=lambda: session._peer_max_frame,
            op_timeout=lambda: session._config.op_timeout,
            ping_interval=lambda: session._config.ping_interval,
            stream_idle_timeout=lambda: session._config.stream_idle_timeout,
            skew=lambda: session._config.skew,
            not_after=lambda: tls.not_after,
            close_error=lambda: session._close_error,
            write_frame=lambda f: session._write(f),
            request_stop=lambda e: session._request_stop(e),
            grant_window=lambda st, n: session._ctl.enqueue_credit(st._stream_id, n),
            on_progress=lambda st: (
                session._ctl.drop_credits(st._stream_id)
                if session._mux.retire_if_done(st)
                else None
            ),
            reset=lambda st, s, r, n: session._reset_stream(st, s, r, notify=n),
            sweep_idle=lambda: session._sweep_idle(),
            refuse_stream=session.refuse_stream,
        )
    )
