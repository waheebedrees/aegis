"""TLV codec and header registry (spec §4 axis 3).

Wire form: u16 tag | u8 flags | u16 len | value
  tag   0x0001..0xFFFF (0 reserved)
  flags bit 0 = CRITICAL; other bits reserved
  TLVs on the wire must be strictly ascending by tag

HeaderSpec gives every known tag a length bound, optional criticality,
and optional envelope-context set. Unknown non-critical tags are
preserved; unknown critical tags fail closed. Apps extend a registry
with HeaderRegistry.extend() using tags >= 0x1000.
"""

from __future__ import annotations

import struct
from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass

from libs.proto.errors import Status, error

__all__ = [
    "TLV_CRITICAL",
    "TLV_NONE",
    "TLVEntry",
]

_TLV = struct.Struct(">HBH")
TLV_HEADER_LEN = _TLV.size  # 5

TLV_CRITICAL = 0x01
TLV_NONE = 0x00

_MAX_VALUE = 0xFFFF


@dataclass(frozen=True, slots=True)
class TLVEntry:
    tag: int
    value: bytes
    critical: bool = False

    def __post_init__(self) -> None:
        # Accept integer enums, but reject bools, floats, and numeric strings.
        if (
            not isinstance(self.tag, int)
            or isinstance(self.tag, bool)
            or not 1 <= self.tag <= 0xFFFF
        ):
            raise ValueError("tag must be an integer in 1..65535")

        object.__setattr__(self, "tag", int(self.tag))

        if type(self.value) is not bytes:
            raise ValueError("value must be bytes")
        if len(self.value) > _MAX_VALUE:
            raise ValueError("value must be <= 65535 bytes")
        if type(self.critical) is not bool:
            raise ValueError("critical must be bool")

    @property
    def flags(self) -> int:
        return TLV_CRITICAL if self.critical else TLV_NONE


def make_tlv(
    tag: int,
    value: bytes,
    *,
    critical: bool = False,
) -> TLVEntry:
    # Do not silently coerce malformed inputs.
    return TLVEntry(tag=tag, value=value, critical=critical)


def encode_tlvs(entries: Mapping[int, TLVEntry] | Sequence[TLVEntry]) -> bytes:
    items = list(entries.values()) if isinstance(entries, Mapping) else list(entries)
    if not items:
        return b""

    norm: list[tuple[int, int, bytes]] = []
    for e in items:
        if not isinstance(e, TLVEntry):
            raise error(Status.INTERNAL, "TLVEntry required")
        tag = int(e.tag)
        if not 1 <= tag <= 0xFFFF:
            raise error(Status.MALFORMED, f"invalid tag {tag}")
        flags = int(e.flags)
        if flags & ~TLV_CRITICAL:
            raise error(Status.MALFORMED, f"bad flags on 0x{tag:04x}")
        if type(e.value) is not bytes:
            raise error(Status.MALFORMED, f"tag 0x{tag:04x} value must be bytes")
        if len(e.value) > _MAX_VALUE:
            raise error(Status.OUT_OF_RANGE, f"tag 0x{tag:04x} value too large")
        norm.append((tag, flags, e.value))

    norm.sort(key=lambda x: x[0])
    seen: set[int] = set()
    out: list[bytes] = []
    for tag, flags, value in norm:
        if tag in seen:
            raise error(Status.MALFORMED, f"duplicate tag 0x{tag:04x}")
        seen.add(tag)
        out.append(_TLV.pack(tag, flags, len(value)))
        out.append(value)
    return b"".join(out)


def decode_tlvs(
    data: bytes,
    *,
    known_tags: AbstractSet[int] = frozenset(),
) -> dict[int, TLVEntry]:
    if type(data) is not bytes:
        raise error(Status.MALFORMED, "TLV data must be bytes")

    out: dict[int, TLVEntry] = {}
    prev_tag = -1
    i, n = 0, len(data)
    while i < n:
        if i + TLV_HEADER_LEN > n:
            raise error(Status.MALFORMED, "truncated TLV header")
        tag, flags, length = _TLV.unpack_from(data, i)
        i += TLV_HEADER_LEN

        if tag == 0:
            raise error(Status.MALFORMED, "reserved tag 0x0000")
        if flags & ~TLV_CRITICAL:
            raise error(
                Status.MALFORMED,
                f"tag 0x{tag:04x} has unknown flags 0x{flags:02x}",
            )
        if length > n - i:
            raise error(Status.MALFORMED, f"truncated value for tag 0x{tag:04x}")
        if tag <= prev_tag:
            raise error(Status.MALFORMED, f"tag 0x{tag:04x} out of order")
        prev_tag = tag

        value = data[i : i + length]
        i += length

        is_crit = bool(flags & TLV_CRITICAL)
        if is_crit and tag not in known_tags:
            raise error(Status.UNIMPLEMENTED, f"unknown critical tag 0x{tag:04x}")
        out[tag] = TLVEntry(
            tag=tag,
            value=value,
            critical=is_crit,
        )
    return out
