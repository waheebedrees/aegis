"""Canonical TTLV wire codec. Python stdlib only.

Header (8 bytes, KMIP-style):
    +--------+--------+--------+--------+--------+--------+--------+--------+
    |        tag (3 bytes)     |  type  |            length (4 bytes)       |
    +--------+--------+--------+--------+--------+--------+--------+--------+

Every item occupies HEADER + length + pad, padded to a multiple of 8 bytes.
Encoding is canonical: one value has exactly one byte representation, so
decode(encode(x)) == x and encode(decode(b)) == b for every accepted b.
"""

from __future__ import annotations

from collections.abc import Mapping
import enum
import struct
import unicodedata
from dataclasses import dataclass
from typing import Any, Final

__all__ = [
    "ALIGN",
    "DEFAULT_LIMITS",
    "ENVELOPE_LIMITS",
    "HEADER_SIZE",
    "MAX_COMBINING_RUN",
    "MAX_EPOCH_US",
    "OPTIONAL_TAG_BIT",
    "STRICT_LIMITS",
    "CodecLimits",
    "Item",
    "TTLVError",
    "Type",
    "decode",
    "encode",
    "is_comprehension_optional",
    "is_valid_tag",
]

# ─────────────────────────────────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────────────────────────────────

HEADER_SIZE: Final[int] = 8
ALIGN: Final[int] = 8
OPTIONAL_TAG_BIT: Final[int] = 0x800000          # bit 23 = comprehension-optional
MAX_EPOCH_US: Final[int] = 253_402_300_799_999_999   # 9999-12-31T23:59:59.999999Z
MAX_COMBINING_RUN: Final[int] = 30               # UAX #15 stream-safe

_INT32_MIN: Final[int] = -(1 << 31)
_INT32_MAX: Final[int] = (1 << 31) - 1
_INT64_MIN: Final[int] = -(1 << 63)
_INT64_MAX: Final[int] = (1 << 63) - 1
_UINT32_MAX: Final[int] = (1 << 32) - 1

_HDR = struct.Struct(">II")      # (tag<<8 | type), length
_I32 = struct.Struct(">i")
_U32 = struct.Struct(">I")
_I64 = struct.Struct(">q")

_PAD = b"\x00" * ALIGN
_BOOL_FALSE: Final[bytes] = b"\x00" * 8
_BOOL_TRUE: Final[bytes] = b"\x00" * 7 + b"\x01"


class TTLVError(ValueError):
    """Wire/codec failure. `public_message` is safe to send to a peer."""

    public_message: str = "malformed_ttlv"

    def __init__(self, message: str, *, offset: int | None = None,
                 tag_path: tuple[int, ...] = ()) -> None:
        self.reason = message
        self.offset = offset
        self.tag_path = tag_path
        bits = []
        if tag_path:
            bits.append("path=" + "/".join(f"0x{t:06x}" for t in tag_path))
        if offset is not None:
            bits.append(f"offset={offset}")
        suffix = f" ({', '.join(bits)})" if bits else ""
        super().__init__(f"{message}{suffix}")


class Type(enum.IntEnum):
    STRUCTURE    = 0x01   # children, body already 8-aligned
    INTEGER      = 0x02   # int32,  len=4, + 4 zero pad
    LONG_INTEGER = 0x03   # int64,  len=8
    BIG_INTEGER  = 0x04   # minimal two's complement, len = multiple of 8
    ENUMERATION  = 0x05   # uint32, len=4, + 4 zero pad
    BOOLEAN      = 0x06   # len=8, 7 zeros + 00|01
    TEXT_STRING  = 0x07   # UTF-8, NFC, no NUL, stream-safe
    BYTE_STRING  = 0x08   # raw octets
    DATE_TIME    = 0x09   # int64 epoch microseconds, 0..MAX_EPOCH_US
    DURATION_US  = 0x0A   # int64 microseconds, >= 0


_TYPE_VALUES: Final[frozenset[int]] = frozenset(int(t) for t in Type)


# ─────────────────────────────────────────────────────────────────────────
# Limits
# ─────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True, slots=True)
class CodecLimits:
    max_total_bytes: int = 1 << 20          # whole message
    max_value_bytes: int = 1 << 20          # one scalar value
    max_depth: int = 16                     # STRUCTURE nesting
    max_items: int = 4096                   # children in one STRUCTURE
    max_materialized_slots: int = 16384     # total Items in the tree

    def __post_init__(self) -> None:
        for name in self.__slots__:
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, int) or v < 1:
                raise ValueError(f"CodecLimits.{name} must be a positive int")


DEFAULT_LIMITS: Final[CodecLimits] = CodecLimits()

# For untrusted outer envelopes parsed BEFORE a signature check.
ENVELOPE_LIMITS: Final[CodecLimits] = CodecLimits(
    max_total_bytes=256 * 1024,
    max_value_bytes=128 * 1024,
    max_depth=3,
    max_items=16,
    max_materialized_slots=64,
)

# For small control frames (hello, trailers).
STRICT_LIMITS: Final[CodecLimits] = CodecLimits(
    max_total_bytes=16 * 1024,
    max_value_bytes=8 * 1024,
    max_depth=4,
    max_items=64,
    max_materialized_slots=256,
)


# ─────────────────────────────────────────────────────────────────────────
# Tag helpers
# ─────────────────────────────────────────────────────────────────────────

def is_valid_tag(tag: Any) -> bool:
    """24-bit tag, non-zero, and not the bare optional bit."""
    return (
        not isinstance(tag, bool)
        and isinstance(tag, int)
        and 0x000001 <= tag <= 0xFFFFFF
        and (tag & 0x7FFFFF) != 0
    )


def is_comprehension_optional(tag: int) -> bool:
    """True iff bit 23 marks this tag skippable by an older reader."""
    return bool(tag & OPTIONAL_TAG_BIT)


def _pad_len(n: int) -> int:
    return (-n) % ALIGN


# ─────────────────────────────────────────────────────────────────────────
# Text validation
# ─────────────────────────────────────────────────────────────────────────

def _check_text(s: str, tag: int) -> bytes:
    if not isinstance(s, str):
        raise TTLVError(f"TEXT_STRING needs str, got {type(s).__name__}",
                        tag_path=(tag,))
    if "\x00" in s:
        raise TTLVError("TEXT_STRING must not contain NUL", tag_path=(tag,))
    if unicodedata.normalize("NFC", s) != s:
        raise TTLVError("TEXT_STRING must be NFC-normalized", tag_path=(tag,))
    run = 0
    for ch in s:
        if unicodedata.combining(ch):
            run += 1
            if run > MAX_COMBINING_RUN:
                raise TTLVError(
                    f"combining run exceeds {MAX_COMBINING_RUN} (not stream-safe)",
                    tag_path=(tag,),
                )
        else:
            run = 0
    try:
        return s.encode("utf-8", "strict")
    except UnicodeEncodeError:
        raise TTLVError("TEXT_STRING is not encodable UTF-8",
                        tag_path=(tag,)) from None


def _decode_text(raw: bytes, tag: int, offset: int) -> str:
    try:
        s = raw.decode("utf-8", "strict")
    except UnicodeDecodeError:
        raise TTLVError("TEXT_STRING is not valid UTF-8",
                        offset=offset, tag_path=(tag,)) from None
    if "\x00" in s:
        raise TTLVError("TEXT_STRING must not contain NUL",
                        offset=offset, tag_path=(tag,))
    if unicodedata.normalize("NFC", s) != s:
        raise TTLVError("TEXT_STRING must be NFC-normalized",
                        offset=offset, tag_path=(tag,))
    run = 0
    for ch in s:
        if unicodedata.combining(ch):
            run += 1
            if run > MAX_COMBINING_RUN:
                raise TTLVError(
                    f"combining run exceeds {MAX_COMBINING_RUN}",
                    offset=offset, tag_path=(tag,),
                )
        else:
            run = 0
    return s


# ─────────────────────────────────────────────────────────────────────────
# BIG_INTEGER canonical form
# ─────────────────────────────────────────────────────────────────────────

def _bigint_bytes(v: int) -> bytes:
    """Minimal two's complement, sign-extended to a multiple of 8 bytes."""
    if v == 0:
        return _PAD
    if v > 0:
        n = (v.bit_length() + 8) // 8
    else:
        n = ((-v - 1).bit_length() + 8) // 8
    n8 = ((n + ALIGN - 1) // ALIGN) * ALIGN
    return v.to_bytes(n8, "big", signed=True)


# ─────────────────────────────────────────────────────────────────────────
# Item
# ─────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True, slots=True)
class Item:
    tag: int
    type: Type
    value: Any

    def __post_init__(self) -> None:
        if not is_valid_tag(self.tag):
            raise TTLVError(f"invalid 24-bit tag: {self.tag!r}")
        if not isinstance(self.type, Type):
            try:
                object.__setattr__(self, "type", Type(self.type))
            except ValueError:
                raise TTLVError(f"unknown TTLV type: {self.type!r}") from None
        if self.type is Type.STRUCTURE:
            if not isinstance(self.value, (tuple, list)):
                raise TTLVError("STRUCTURE value must be a sequence of Items",
                                tag_path=(self.tag,))
            kids = tuple(self.value)
            for k in kids:
                if not isinstance(k, Item):
                    raise TTLVError(
                        f"STRUCTURE child must be Item, got {type(k).__name__}",
                        tag_path=(self.tag,),
                    )
            object.__setattr__(self, "value", kids)

    # ── constructors ────────────────────────────────────────────────
    @classmethod
    def struct(cls, tag: int, *children: "Item") -> "Item":
        return cls(tag, Type.STRUCTURE, children)

    @classmethod
    def i32(cls, tag: int, v: int) -> "Item":
        return cls(tag, Type.INTEGER, v)

    @classmethod
    def i64(cls, tag: int, v: int) -> "Item":
        return cls(tag, Type.LONG_INTEGER, v)

    @classmethod
    def bigint(cls, tag: int, v: int) -> "Item":
        return cls(tag, Type.BIG_INTEGER, v)

    @classmethod
    def enum(cls, tag: int, v: int) -> "Item":
        return cls(tag, Type.ENUMERATION, v)

    @classmethod
    def boolean(cls, tag: int, v: bool) -> "Item":
        return cls(tag, Type.BOOLEAN, v)

    @classmethod
    def text(cls, tag: int, v: str) -> "Item":
        return cls(tag, Type.TEXT_STRING, v)

    @classmethod
    def blob(cls, tag: int, v: bytes) -> "Item":
        return cls(tag, Type.BYTE_STRING, v)

    @classmethod
    def datetime_us(cls, tag: int, v: int) -> "Item":
        return cls(tag, Type.DATE_TIME, v)

    @classmethod
    def duration_us(cls, tag: int, v: int) -> "Item":
        return cls(tag, Type.DURATION_US, v)

    # ── accessors ───────────────────────────────────────────────────
    def require_type(self, expected: Type) -> "Item":
        if self.type is not expected:
            raise TTLVError(
                f"tag 0x{self.tag:06x}: expected {expected.name}, got {self.type.name}",
                tag_path=(self.tag,),
            )
        return self

    def children(self, tag: int | None = None) -> tuple["Item", ...]:
        if self.type is not Type.STRUCTURE:
            raise TTLVError(
                f"tag 0x{self.tag:06x}: expected STRUCTURE, got {self.type.name}",
                tag_path=(self.tag,),
            )
        if tag is None:
            return self.value
        return tuple(c for c in self.value if c.tag == tag)

    def child(self, tag: int, expected: Type | None = None, *,
              required: bool = True) -> "Item | None":
        hits = self.children(tag)
        if len(hits) > 1:
            raise TTLVError(f"duplicate singleton tag 0x{tag:06x}",
                            tag_path=(self.tag, tag))
        if not hits:
            if required:
                raise TTLVError(f"missing required child 0x{tag:06x}",
                                tag_path=(self.tag, tag))
            return None
        out = hits[0]
        if expected is not None:
            out.require_type(expected)
        return out

    def value_of(self, tag: int, expected: Type, *,
                 required: bool = True, default: Any = None) -> Any:
        c = self.child(tag, expected, required=required)
        return default if c is None else c.value


# ─────────────────────────────────────────────────────────────────────────
# Encode
# ─────────────────────────────────────────────────────────────────────────

def encode(item: Item, *, limits: CodecLimits = DEFAULT_LIMITS) -> bytes:
    """Serialize one Item tree to canonical bytes."""
    if not isinstance(item, Item):
        raise TTLVError(f"encode() needs an Item, got {type(item).__name__}")
    out = bytearray()
    budget = [limits.max_materialized_slots]
    _encode_into(out, item, 0, limits, budget)
    if len(out) > limits.max_total_bytes:
        raise TTLVError(
            f"encoded {len(out)}B exceeds max_total_bytes {limits.max_total_bytes}"
        )
    return bytes(out)


def _encode_into(out: bytearray, item: Item, depth: int,
                 limits: CodecLimits, budget: list[int]) -> None:
    budget[0] -= 1
    if budget[0] < 0:
        raise TTLVError("max_materialized_slots exceeded", tag_path=(item.tag,))
    if depth > limits.max_depth:
        raise TTLVError(f"depth exceeds max_depth {limits.max_depth}",
                        tag_path=(item.tag,))

    t, tag, v = item.type, item.tag, item.value

    if t is Type.STRUCTURE:
        if len(v) > limits.max_items:
            raise TTLVError(
                f"{len(v)} children exceeds max_items {limits.max_items}",
                tag_path=(tag,),
            )
        head = len(out)
        out += _HDR.pack((tag << 8) | int(t), 0)   # patch length after
        body = len(out)
        for kid in v:
            _encode_into(out, kid, depth + 1, limits, budget)
        _HDR.pack_into(out, head, (tag << 8) | int(t), len(out) - body)
        return

    body = _encode_scalar(t, tag, v, limits)
    out += _HDR.pack((tag << 8) | int(t), len(body))
    out += body
    out += _PAD[: _pad_len(len(body))]


def _encode_scalar(t: Type, tag: int, v: Any, limits: CodecLimits) -> bytes:
    if t is Type.INTEGER:
        if isinstance(v, bool) or not isinstance(v, int):
            raise TTLVError("INTEGER needs int", tag_path=(tag,))
        if not _INT32_MIN <= v <= _INT32_MAX:
            raise TTLVError(f"INTEGER {v} out of int32 range", tag_path=(tag,))
        return _I32.pack(v)

    if t is Type.LONG_INTEGER:
        if isinstance(v, bool) or not isinstance(v, int):
            raise TTLVError("LONG_INTEGER needs int", tag_path=(tag,))
        if not _INT64_MIN <= v <= _INT64_MAX:
            raise TTLVError(f"LONG_INTEGER {v} out of int64 range", tag_path=(tag,))
        return _I64.pack(v)

    if t is Type.BIG_INTEGER:
        if isinstance(v, bool) or not isinstance(v, int):
            raise TTLVError("BIG_INTEGER needs int", tag_path=(tag,))
        raw = _bigint_bytes(v)
        if len(raw) > limits.max_value_bytes:
            raise TTLVError("BIG_INTEGER exceeds max_value_bytes", tag_path=(tag,))
        return raw

    if t is Type.ENUMERATION:
        if isinstance(v, bool) or not isinstance(v, int):
            raise TTLVError("ENUMERATION needs int", tag_path=(tag,))
        if not 0 <= v <= _UINT32_MAX:
            raise TTLVError(f"ENUMERATION {v} out of uint32 range", tag_path=(tag,))
        return _U32.pack(v)

    if t is Type.BOOLEAN:
        if not isinstance(v, bool):
            raise TTLVError("BOOLEAN needs bool", tag_path=(tag,))
        return _BOOL_TRUE if v else _BOOL_FALSE

    if t is Type.TEXT_STRING:
        raw = _check_text(v, tag)
        if len(raw) > limits.max_value_bytes:
            raise TTLVError("TEXT_STRING exceeds max_value_bytes", tag_path=(tag,))
        return raw

    if t is Type.BYTE_STRING:
        if not isinstance(v, (bytes, bytearray, memoryview)):
            raise TTLVError("BYTE_STRING needs bytes", tag_path=(tag,))
        raw = bytes(v)
        if len(raw) > limits.max_value_bytes:
            raise TTLVError("BYTE_STRING exceeds max_value_bytes", tag_path=(tag,))
        return raw

    if t is Type.DATE_TIME:
        if isinstance(v, bool) or not isinstance(v, int):
            raise TTLVError("DATE_TIME needs int microseconds", tag_path=(tag,))
        if not 0 <= v <= MAX_EPOCH_US:
            raise TTLVError(f"DATE_TIME {v} out of range", tag_path=(tag,))
        return _I64.pack(v)

    if t is Type.DURATION_US:
        if isinstance(v, bool) or not isinstance(v, int):
            raise TTLVError("DURATION_US needs int microseconds", tag_path=(tag,))
        if not 0 <= v <= _INT64_MAX:
            raise TTLVError(f"DURATION_US {v} out of range", tag_path=(tag,))
        return _I64.pack(v)

    raise TTLVError(f"unencodable type {t!r}", tag_path=(tag,))


# ─────────────────────────────────────────────────────────────────────────
# Decode
# ─────────────────────────────────────────────────────────────────────────

def decode(raw: bytes | bytearray | memoryview, *,
           limits: CodecLimits = DEFAULT_LIMITS) -> Item:
    """Parse canonical bytes into one Item tree. Rejects trailing bytes."""
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise TTLVError(f"decode() needs bytes, got {type(raw).__name__}")
    buf = memoryview(raw).toreadonly()
    if len(buf) > limits.max_total_bytes:
        raise TTLVError(
            f"message {len(buf)}B exceeds max_total_bytes {limits.max_total_bytes}"
        )
    budget = [limits.max_materialized_slots]
    item, used = _decode_at(buf, 0, 0, limits, budget, ())
    if used != len(buf):
        raise TTLVError(f"{len(buf) - used} trailing bytes after root item",
                        offset=used)
    return item


def _decode_at(buf: memoryview, off: int, depth: int, limits: CodecLimits,
               budget: list[int], path: tuple[int, ...]) -> tuple[Item, int]:
    budget[0] -= 1
    if budget[0] < 0:
        raise TTLVError("max_materialized_slots exceeded", offset=off, tag_path=path)
    if depth > limits.max_depth:
        raise TTLVError(f"depth exceeds max_depth {limits.max_depth}",
                        offset=off, tag_path=path)
    if off + HEADER_SIZE > len(buf):
        raise TTLVError("truncated item header", offset=off, tag_path=path)

    word, length = _HDR.unpack_from(buf, off)
    tag = word >> 8
    type_code = word & 0xFF

    if not is_valid_tag(tag):
        raise TTLVError(f"invalid tag 0x{tag:06x}", offset=off, tag_path=path)
    if type_code not in _TYPE_VALUES:
        raise TTLVError(f"unknown type 0x{type_code:02x}", offset=off,
                        tag_path=path + (tag,))
    t = Type(type_code)
    here = path + (tag,)

    body = off + HEADER_SIZE
    if length > limits.max_value_bytes:
        raise TTLVError(f"value {length}B exceeds max_value_bytes",
                        offset=off, tag_path=here)
    if body + length > len(buf):
        raise TTLVError("truncated item body", offset=body, tag_path=here)

    pad = _pad_len(length)
    end = body + length + pad
    if end > len(buf):
        raise TTLVError("truncated item padding", offset=body + length, tag_path=here)
    if pad and bytes(buf[body + length: end]) != _PAD[:pad]:
        raise TTLVError("non-zero padding", offset=body + length, tag_path=here)

    if t is Type.STRUCTURE:
        if length % ALIGN:
            raise TTLVError("STRUCTURE length must be a multiple of 8",
                            offset=off, tag_path=here)
        kids: list[Item] = []
        cur = body
        stop = body + length
        while cur < stop:
            if len(kids) >= limits.max_items:
                raise TTLVError(f"children exceed max_items {limits.max_items}",
                                offset=cur, tag_path=here)
            kid, used = _decode_at(buf, cur, depth + 1, limits, budget, here)
            kids.append(kid)
            cur += used
        if cur != stop:
            raise TTLVError("child overruns STRUCTURE body", offset=cur, tag_path=here)
        return Item(tag, Type.STRUCTURE, tuple(kids)), end - off

    value = _decode_scalar(t, buf, body, length, tag, here)
    return Item(tag, t, value), end - off


def _decode_scalar(t: Type, buf: memoryview, body: int, length: int,
                   tag: int, path: tuple[int, ...]) -> Any:
    if t is Type.INTEGER:
        if length != 4:
            raise TTLVError(f"INTEGER length {length} != 4", offset=body, tag_path=path)
        return _I32.unpack_from(buf, body)[0]

    if t is Type.LONG_INTEGER:
        if length != 8:
            raise TTLVError(f"LONG_INTEGER length {length} != 8",
                            offset=body, tag_path=path)
        return _I64.unpack_from(buf, body)[0]

    if t is Type.BIG_INTEGER:
        if length == 0 or length % ALIGN:
            raise TTLVError("BIG_INTEGER length must be a positive multiple of 8",
                            offset=body, tag_path=path)
        raw = bytes(buf[body: body + length])
        v = int.from_bytes(raw, "big", signed=True)
        if _bigint_bytes(v) != raw:
            raise TTLVError("BIG_INTEGER is not minimally encoded",
                            offset=body, tag_path=path)
        return v

    if t is Type.ENUMERATION:
        if length != 4:
            raise TTLVError(f"ENUMERATION length {length} != 4",
                            offset=body, tag_path=path)
        return _U32.unpack_from(buf, body)[0]

    if t is Type.BOOLEAN:
        if length != 8:
            raise TTLVError(f"BOOLEAN length {length} != 8",
                            offset=body, tag_path=path)
        raw = bytes(buf[body: body + 8])
        if raw == _BOOL_FALSE:
            return False
        if raw == _BOOL_TRUE:
            return True
        raise TTLVError("BOOLEAN must be 7 zero bytes then 0x00 or 0x01",
                        offset=body, tag_path=path)

    if t is Type.TEXT_STRING:
        return _decode_text(bytes(buf[body: body + length]), tag, body)

    if t is Type.BYTE_STRING:
        return bytes(buf[body: body + length])

    if t is Type.DATE_TIME:
        if length != 8:
            raise TTLVError(f"DATE_TIME length {length} != 8",
                            offset=body, tag_path=path)
        v = _I64.unpack_from(buf, body)[0]
        if not 0 <= v <= MAX_EPOCH_US:
            raise TTLVError(f"DATE_TIME {v} out of range", offset=body, tag_path=path)
        return v

    if t is Type.DURATION_US:
        if length != 8:
            raise TTLVError(f"DURATION_US length {length} != 8",
                            offset=body, tag_path=path)
        v = _I64.unpack_from(buf, body)[0]
        if v < 0:
            raise TTLVError("DURATION_US must be non-negative",
                            offset=body, tag_path=path)
        return v

    raise TTLVError(f"undecodable type {t!r}", offset=body, tag_path=path)


# ─────────────────────────────────────────────────────────────────────────
# Self-test
# ─────────────────────────────────────────────────────────────────────────

def _selftest() -> None:
    def fails(fn, label):
        try:
            fn()
        except TTLVError:
            return
        raise AssertionError(f"expected TTLVError: {label}")

    # round-trip every type
    root = Item.struct(
        0x020001,
        Item.i32(0x000001, -2_000_000_000),
        Item.i64(0x000002, -9_000_000_000_000_000_000),
        Item.bigint(0x000003, 2**200 + 7),
        Item.bigint(0x000004, -(2**200)),
        Item.bigint(0x000005, 0),
        Item.enum(0x000006, 4_000_000_000),
        Item.boolean(0x000007, True),
        Item.boolean(0x000008, False),
        Item.text(0x000009, "héllo wörld ✓"),
        Item.blob(0x00000A, b"\x00\xff\x7f" * 5),
        Item.datetime_us(0x00000B, MAX_EPOCH_US),
        Item.duration_us(0x00000C, 0),
        Item.struct(0x00000D, Item.text(0x000001, "nested")),
    )
    raw = encode(root)
    assert len(raw) % ALIGN == 0, "message must be 8-aligned"
    back = decode(raw)
    assert back == root, "round-trip mismatch"
    assert encode(back) == raw, "not canonical"
    print(f"[ok] round-trip 13 fields, {len(raw)}B")

    # accessors
    assert back.value_of(0x000009, Type.TEXT_STRING) == "héllo wörld ✓"
    assert back.child(0x00000D).value_of(0x000001, Type.TEXT_STRING) == "nested" # type: ignore
    assert back.child(0x00FFFF, required=False) is None
    print("[ok] accessors")

    # canonical rejections
    bad = bytearray(encode(Item.text(0x000001, "ab")))
    bad[-1] = 0x01
    fails(lambda: decode(bytes(bad)), "non-zero padding")

    nonmin = bytearray()
    nonmin += _HDR.pack((0x000001 << 8) | int(Type.BIG_INTEGER), 16)
    nonmin += (1).to_bytes(16, "big")
    fails(lambda: decode(bytes(nonmin)), "non-minimal BIG_INTEGER")

    badbool = bytearray(encode(Item.boolean(0x000001, True)))
    badbool[-1] = 0x02
    fails(lambda: decode(bytes(badbool)), "BOOLEAN not 0/1")

    fails(lambda: decode(encode(Item.text(0x000001, "x")) + b"\x00" * 8), "trailing")
    fails(lambda: decode(encode(Item.text(0x000001, "x"))[:-1]), "truncated")
    print("[ok] canonical rejections")

    # value rejections
    fails(lambda: Item(0, Type.INTEGER, 1), "zero tag")
    fails(lambda: Item(OPTIONAL_TAG_BIT, Type.INTEGER, 1), "bare optional bit")
    fails(lambda: encode(Item.i32(1, 1 << 31)), "int32 overflow")
    fails(lambda: encode(Item.enum(1, -1)), "negative enum")
    fails(lambda: encode(Item.boolean(1, 1)), "int as bool") # type: ignore
    fails(lambda: encode(Item.i32(1, True)), "bool as int")
    fails(lambda: encode(Item.text(1, "a\x00b")), "NUL in text")
    fails(lambda: encode(Item.text(1, "e\u0301")), "non-NFC text")
    fails(lambda: encode(Item.text(1, "a" + "\u0301" * 31)), "combining run")
    fails(lambda: encode(Item.datetime_us(1, MAX_EPOCH_US + 1)), "datetime range")
    fails(lambda: encode(Item.duration_us(1, -1)), "negative duration")
    print("[ok] value rejections")

    # limits
    deep = Item.text(0x000001, "x")
    for _ in range(20):
        deep = Item.struct(0x020001, deep)
    fails(lambda: encode(deep), "encode depth")

    wide = Item.struct(0x020001, *(Item.i32(0x000001, i) for i in range(100)))
    fails(lambda: encode(wide, limits=CodecLimits(max_items=64)), "max_items")
    fails(lambda: encode(wide, limits=CodecLimits(max_materialized_slots=10)), "slots")
    fails(lambda: decode(encode(wide), limits=CodecLimits(max_total_bytes=64)),
          "max_total_bytes")
    fails(lambda: encode(Item.blob(1, b"x" * 100),
                         limits=CodecLimits(max_value_bytes=50)), "max_value_bytes")
    print("[ok] limits")

    # optional-tag helper
    assert is_comprehension_optional(0x800001)
    assert not is_comprehension_optional(0x000001)
    assert is_valid_tag(0x800001) and not is_valid_tag(0x800000)
    print("[ok] tag helpers")

    print("\nall tests passed")


if __name__ == "__main__":
    _selftest()