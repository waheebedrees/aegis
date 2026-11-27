"""Fragmentation and bounded reassembly (spec §3.2)."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from libs.proto.channel.envelope import (
    MAX_ENVELOPE_BYTES,
    MAX_HDR_BYTES,
    MESSAGE_REGISTRY,
    PREFIX_LEN,
    Envelope,
    MsgFlag,
    MsgType,
)
from libs.proto.channel.headers import HeaderRegistry, HeaderScope
from libs.proto.channel.tlv import TLVEntry
from libs.proto.errors import ProtocolError, Status, malformed

__all__ = [
    "DEFAULT_MAX_FRAGMENTS",
    "DEFAULT_MAX_MESSAGE_BYTES",
    "HARD_MAX_MESSAGE_BYTES",
    "Fragmenter",
    "Message",
    "Reassembler",
]

DEFAULT_MAX_MESSAGE_BYTES = 4 * 1024 * 1024
HARD_MAX_MESSAGE_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_FRAGMENTS = 1024


@dataclass(frozen=True, slots=True)
class Message:
    data: bytes
    headers: tuple[TLVEntry, ...] = ()


class Fragmenter:
    """Splits a logical message into DATA envelopes with upfront validation."""

    __slots__ = (
        "max_chunk_bytes",
        "max_fragments",
        "max_header_bytes",
        "max_header_fields",
        "registry",
    )

    def __init__(
        self,
        max_chunk_bytes: int,
        *,
        registry: HeaderRegistry = MESSAGE_REGISTRY,
        max_header_bytes: int = MAX_HDR_BYTES,
        max_header_fields: int = 32,
        max_fragments: int = DEFAULT_MAX_FRAGMENTS,
    ) -> None:
        if not PREFIX_LEN + 64 <= max_chunk_bytes <= MAX_ENVELOPE_BYTES:
            raise ValueError("max_chunk_bytes out of bounds")
        if type(max_fragments) is not int or not 1 <= max_fragments <= 65536:
            raise ValueError("max_fragments out of bounds")
        self.max_chunk_bytes = max_chunk_bytes
        self.max_fragments = max_fragments
        self.registry = registry
        self.max_header_bytes = max_header_bytes
        self.max_header_fields = max_header_fields

    @staticmethod
    def count(data_len: int, first_cap: int, subseq_cap: int) -> int:
        if data_len <= first_cap:
            return 1
        return 1 + -(-(data_len - first_cap) // subseq_cap)

    def fragment(
        self,
        data: bytes,
        headers: tuple[TLVEntry, ...] = (),
    ) -> Iterator[Envelope]:
        if type(data) is not bytes:
            raise ProtocolError(Status.INVALID_ARGUMENT, "data must be bytes")
        if not isinstance(headers, tuple):
            raise ProtocolError(Status.INVALID_ARGUMENT, "headers must be a tuple")

        ordered_headers = tuple(sorted(headers, key=lambda e: int(e.tag)))
        hdr_bytes = (
            self.registry.encode(
                ordered_headers,
                max_bytes=self.max_header_bytes,
                max_fields=self.max_header_fields,
                scope=HeaderScope.MESSAGE,
                context=int(MsgType.DATA),
                inbound=False,
            )
            if ordered_headers
            else b""
        )
        first_overhead = PREFIX_LEN + len(hdr_bytes)
        if first_overhead >= self.max_chunk_bytes:
            raise ProtocolError(Status.INVALID_ARGUMENT, "headers too large for chunk")

        first_cap = self.max_chunk_bytes - first_overhead
        subseq_cap = self.max_chunk_bytes - PREFIX_LEN

        n = self.count(len(data), first_cap, subseq_cap)
        if n > self.max_fragments:
            raise ProtocolError(
                Status.RESOURCE_EXHAUSTED,
                f"message requires {n} fragments, limit is {self.max_fragments}",
            )

        return self._iter(data, ordered_headers, first_cap, subseq_cap)

    @staticmethod
    def _iter(
        data: bytes,
        headers: tuple[TLVEntry, ...],
        first_cap: int,
        subseq_cap: int,
    ) -> Iterator[Envelope]:
        if len(data) <= first_cap:
            yield Envelope(MsgType.DATA, headers=headers, payload=data)
            return

        yield Envelope(
            MsgType.DATA,
            headers=headers,
            payload=data[:first_cap],
            flags=MsgFlag.FRAG_MORE,
        )

        offset = first_cap
        while offset < len(data):
            end = min(offset + subseq_cap, len(data))
            more = end < len(data)
            yield Envelope(
                MsgType.DATA,
                headers=(),
                payload=data[offset:end],
                flags=MsgFlag.FRAG_MORE if more else MsgFlag.NONE,
            )
            offset = end


class Reassembler:
    """Bounded, fail-closed reassembler for one logical message."""

    __slots__ = (
        "_buf",
        "_count",
        "_headers",
        "_poisoned",
        "max_fragments",
        "max_message_bytes",
    )

    def __init__(
        self,
        max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
        max_fragments: int = DEFAULT_MAX_FRAGMENTS,
    ) -> None:
        if not 1 <= max_message_bytes <= HARD_MAX_MESSAGE_BYTES:
            raise ValueError("max_message_bytes out of bounds")
        if not 1 <= max_fragments <= 65536:
            raise ValueError("max_fragments out of bounds")
        self.max_message_bytes = max_message_bytes
        self.max_fragments = max_fragments
        self._buf = bytearray()
        self._headers: tuple[TLVEntry, ...] = ()
        self._count = 0
        self._poisoned = False

    @property
    def in_progress(self) -> bool:
        return self._count > 0

    def _fail(self, status: Status, detail: str) -> None:
        self._buf.clear()
        self._headers = ()
        self._count = 0
        self._poisoned = True
        raise ProtocolError(status, detail)

    def check_no_partial(self, context: str = "non-DATA envelope") -> None:
        if self._poisoned:
            raise malformed("reassembler poisoned")
        if self._count > 0:
            self._fail(Status.MALFORMED, f"partial interrupted by {context}")

    def feed(self, env: Envelope) -> Message | None:
        if self._poisoned:
            raise malformed("reassembler poisoned")
        if env.type is not MsgType.DATA:
            self._fail(Status.MALFORMED, f"expected DATA, got {env.type.name}")
        if env.flags & MsgFlag.COMPRESSED:
            self._fail(Status.UNIMPLEMENTED, "COMPRESSED unsupported")

        more = bool(env.flags & MsgFlag.FRAG_MORE)

        if self._count == 0:
            if len(env.payload) > self.max_message_bytes:
                self._fail(Status.RESOURCE_EXHAUSTED, "message too large")
            if not more:
                return Message(env.payload, env.headers)
            if self.max_fragments < 2:
                self._fail(Status.RESOURCE_EXHAUSTED, "fragment count exceeded")
            if not env.payload:
                self._fail(Status.MALFORMED, "empty intermediate fragment")
            self._count = 1
            self._headers = env.headers
            self._buf.extend(env.payload)
            return None

        if env.headers:
            self._fail(Status.MALFORMED, "continuation with headers")
        if more and not env.payload:
            self._fail(Status.MALFORMED, "empty intermediate fragment")

        self._count += 1
        if self._count > self.max_fragments:
            self._fail(Status.RESOURCE_EXHAUSTED, "fragment count exceeded")
        if len(self._buf) + len(env.payload) > self.max_message_bytes:
            self._fail(Status.RESOURCE_EXHAUSTED, "message too large")

        self._buf.extend(env.payload)
        if more:
            return None

        data = bytes(self._buf)
        headers = self._headers
        self._buf.clear()
        self._headers = ()
        self._count = 0
        return Message(data, headers)
