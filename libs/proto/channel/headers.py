from __future__ import annotations


import enum
import struct
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType

from libs.proto.channel.tlv import TLV_CRITICAL, TLV_NONE, TLVEntry
from libs.proto.errors import Status, error, malformed

__all__ = [
    "APP_TAG_MIN",
    "HeaderRegistry",
    "HeaderSpec",
    "HeaderScope",
]

_TLV = struct.Struct(">HBH")
APP_TAG_MIN = 0x1000


class HeaderScope(enum.Flag):
    """Where a header is allowed to appear.

    HELLO    — ChannelHello extension block (open payload)
    MESSAGE  — DATA envelopes
    TRAILER  — END / ERROR envelopes
    CONTROL  — CREDIT / CONTROL envelopes
    """

    HELLO = enum.auto()
    MESSAGE = enum.auto()
    TRAILER = enum.auto()
    CONTROL = enum.auto()


@dataclass(frozen=True, slots=True)
class HeaderSpec:
    tag: int
    min_bytes: int = 0
    max_bytes: int = 0xFFFF
    must_be_critical: bool = False
    scope: HeaderScope | None = None
    contexts: frozenset[int] | None = None
    validate: Callable[[bytes], None] | None = None
    name: str = ""

    def __post_init__(self) -> None:
        if not 1 <= int(self.tag) <= 0xFFFF:
            raise ValueError(f"tag {self.tag} out of range (1..65535)")
        if not 0 <= self.min_bytes <= self.max_bytes <= 0xFFFF:
            raise ValueError(f"invalid length bounds [{self.min_bytes}..{self.max_bytes}]")
        if self.validate is not None and not callable(self.validate):
            raise TypeError("validate must be callable")
        if not isinstance(self.name, str):
            raise TypeError("name must be str")

    @property
    def display_name(self) -> str:
        return self.name or f"0x{int(self.tag):04x}"


class HeaderRegistry:
    """Immutable mapping of tag => HeaderSpec. Extendable via extend()."""

    __slots__ = ("_specs",)

    def __init__(self, specs: Iterable[HeaderSpec] = ()) -> None:
        by_tag: dict[int, HeaderSpec] = {}
        for spec in specs:
            if not isinstance(spec, HeaderSpec) or int(spec.tag) in by_tag:
                raise ValueError("invalid or duplicate HeaderSpec")
            by_tag[int(spec.tag)] = spec
        self._specs: Mapping[int, HeaderSpec] = MappingProxyType(by_tag)

    def __contains__(self, tag: object) -> bool:
        return isinstance(tag, int) and int(tag) in self._specs

    def __len__(self) -> int:
        return len(self._specs)

    def get(self, tag: int) -> HeaderSpec | None:
        return self._specs.get(int(tag))

    @property
    def specs(self) -> Mapping[int, HeaderSpec]:
        return self._specs

    def extend(self, *specs: HeaderSpec) -> HeaderRegistry:
        for spec in specs:
            if not isinstance(spec, HeaderSpec):
                raise TypeError("HeaderSpec required")
            if int(spec.tag) < APP_TAG_MIN:
                raise ValueError(f"application tag 0x{int(spec.tag):04x} must be >= 0x1000")
            if int(spec.tag) in self._specs:
                raise ValueError(f"duplicate tag 0x{int(spec.tag):04x}")
        return HeaderRegistry((*self._specs.values(), *specs))

    def _validate(
        self,
        entry: TLVEntry,
        *,
        scope: HeaderScope | None,
        context: int | None,
        inbound: bool,
    ) -> None:
        bad = Status.MALFORMED if inbound else Status.INVALID_ARGUMENT
        tag = int(entry.tag)
        spec = self._specs.get(tag)

        if spec is None:
            # Closed-world core range: unknown tags < 0x1000 are never allowed.
            if tag < APP_TAG_MIN:
                raise error(bad, f"unknown core header 0x{tag:04x}")
            if entry.critical:
                raise error(
                    Status.UNIMPLEMENTED if inbound else Status.INVALID_ARGUMENT,
                    f"unknown critical header 0x{tag:04x}",
                )
            return

        if scope is not None and spec.scope is not None and not (spec.scope & scope):
            raise error(
                bad,
                f"header {spec.display_name} not allowed in {scope!r}",
            )

        if spec.contexts is not None and context is not None and context not in spec.contexts:
            raise error(
                bad,
                f"header {spec.display_name} not allowed on MsgType {context}",
            )

        if spec.must_be_critical and not entry.critical:
            raise error(bad, f"header {spec.display_name} must be marked critical")

        if not spec.min_bytes <= len(entry.value) <= spec.max_bytes:
            raise error(
                bad,
                f"header {spec.display_name} length {len(entry.value)}B "
                f"outside [{spec.min_bytes}..{spec.max_bytes}]",
            )

        if spec.validate is not None:
            try:
                spec.validate(entry.value)
            except Exception as exc:
                raise error(
                    bad,
                    f"header {spec.display_name}: {type(exc).__name__}",
                ) from None

    def encode(
        self,
        fields: Iterable[TLVEntry],
        *,
        max_bytes: int,
        max_fields: int,
        scope: HeaderScope | None = None,
        context: int | None = None,
        inbound: bool = False,
    ) -> bytes:
        bad = Status.MALFORMED if inbound else Status.INVALID_ARGUMENT

        entries = tuple(fields)
        for entry in entries:
            if not isinstance(entry, TLVEntry):
                raise error(bad, "TLVEntry required")
        if len(entries) > max_fields:
            raise error(bad, f"too many headers ({len(entries)} > {max_fields})")

        ordered = sorted(entries, key=lambda e: int(e.tag))
        raw = bytearray()
        previous = 0
        for entry in ordered:
            tag = int(entry.tag)
            if tag <= previous:
                raise error(bad, f"duplicate or invalid header tag 0x{tag:04x}")
            previous = tag
            if len(entry.value) > 0xFFFF:
                raise error(bad, f"header 0x{tag:04x} value exceeds 65535B")

            self._validate(entry, scope=scope, context=context, inbound=inbound)
            raw += _TLV.pack(
                tag,
                TLV_CRITICAL if entry.critical else TLV_NONE,
                len(entry.value),
            )
            raw += entry.value
            if len(raw) > max_bytes:
                raise error(bad, f"header section exceeds limit ({len(raw)}B > {max_bytes}B)")

        return bytes(raw)

    def decode(
        self,
        raw: bytes,
        *,
        max_bytes: int,
        max_fields: int,
        scope: HeaderScope | None = None,
        context: int | None = None,
    ) -> tuple[TLVEntry, ...]:
        if type(raw) is not bytes or len(raw) > max_bytes:
            raise malformed("header section too large")

        out: list[TLVEntry] = []
        previous = 0
        offset = 0
        while offset < len(raw):
            if len(raw) - offset < _TLV.size:
                raise malformed("truncated TLV header")

            tag, flags, length = _TLV.unpack_from(raw, offset)
            offset += _TLV.size

            if flags & ~TLV_CRITICAL:
                raise malformed(f"undefined TLV flags 0x{flags:02x} on tag 0x{tag:04x}")
            if tag <= previous:
                raise malformed(f"duplicate or unsorted header tag 0x{tag:04x}")
            previous = tag

            if length > len(raw) - offset:
                raise malformed(f"truncated TLV value for tag 0x{tag:04x}")

            entry = TLVEntry(
                tag,
                raw[offset : offset + length],
                bool(flags & TLV_CRITICAL),
            )
            offset += length

            self._validate(entry, scope=scope, context=context, inbound=True)
            out.append(entry)
            if len(out) > max_fields:
                raise malformed(f"too many headers ({len(out)} > {max_fields})")

        return tuple(out)
