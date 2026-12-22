
"""Canonical CBOR codec (RFC 8949 deterministic profile). Python stdlib only.

Values:
    int    major 0/1 for -2**64 .. 2**64-1, bignum tags 2/3 beyond that
    bool   0xf4 / 0xf5
    bytes  major 2
    str    major 3: UTF-8, NFC, no NUL, at most 30 combining marks in a row
    tuple  definite-length array
    dict   definite-length map, uint64 keys in ascending order

Everything else is rejected on encode and decode: floats, null, undefined,
other tags, indefinite lengths, non-shortest heads, non-minimal bignums,
duplicate or unsorted keys, trailing bytes. The encoding depends only on the
value, so encode(decode(b)) == b for every accepted b.
"""

from __future__ import annotations
from typing import Any, Final
import unicodedata

from libs.proto.codecs import CodecError, CodecLimits, DEFAULT_LIMITS

__all__ = [
    "DEFAULT_LIMITS",
    "MAX_COMBINING_RUN",
    "CBORError",
    "CodecLimits",
    "decode",
    "encode",
    "text_error",
]

MAX_COMBINING_RUN: Final[int] = 30
_U64: Final[int] = 1 << 64

# (exclusive upper bound, additional-info code, argument width in bytes)
_HEAD_FORMS: Final[tuple[tuple[int, int, int], ...]] = (
    (1 << 8, 24, 1),
    (1 << 16, 25, 2),
    (1 << 32, 26, 4),
    (_U64, 27, 8),
)
# Smallest argument allowed in each multi-byte form (shortest-form rule).
_MIN_ARG: Final[tuple[int, ...]] = (24, 1 << 8, 1 << 16, 1 << 32)


class CBORError(CodecError):
    pass

def text_error(s: str) -> str | None:
    """Return why `s` is not a valid protocol string, or None if it is valid."""
    if "\x00" in s:
        return "text must not contain NUL"
    if s.isascii():
        return None
    try:
        s.encode("utf-8", "strict")
    except UnicodeEncodeError:
        return "text is not encodable as UTF-8"
    if not unicodedata.is_normalized("NFC", s):
        return "text must be NFC-normalized"
    run = 0
    for ch in s:
        if unicodedata.combining(ch):
            run += 1
            if run > MAX_COMBINING_RUN:
                return f"combining run exceeds {MAX_COMBINING_RUN} (not stream-safe)"
        else:
            run = 0
    return None


# ─────────────────────────────────────────────────────────────────────────
# Encoder
# ─────────────────────────────────────────────────────────────────────────


class _Encoder:
    __slots__ = ("_limits", "_out", "_slots")

    def __init__(self, limits: CodecLimits) -> None:
        self._limits = limits
        self._out = bytearray()
        self._slots = limits.max_slots

    def run(self, value: Any) -> bytes:
        self._value(value, 0, ())
        return bytes(self._out)

    def _emit(self, data: bytes) -> None:
        if len(data) > self._limits.max_total_bytes - len(self._out):
            raise CBORError(
                f"message exceeds max_total_bytes {self._limits.max_total_bytes}"
            )
        self._out += data

    def _head(self, major: int, n: int) -> None:
        if n < 24:
            self._emit(bytes(((major << 5) | n,)))
            return
        for bound, info, width in _HEAD_FORMS:
            if n < bound:
                self._emit(bytes(((major << 5) | info,)) + n.to_bytes(width, "big"))
                return
        raise CBORError("CBOR argument exceeds uint64")

    def _check_count(self, n: int, path: tuple[int, ...]) -> None:
        if n > self._limits.max_items:
            raise CBORError(
                f"{n} entries exceed max_items {self._limits.max_items}", path=path
            )
        if n > self._slots:
            raise CBORError("max_slots exceeded", path=path)

    def _integer(self, v: int, path: tuple[int, ...]) -> None:
        negative = v < 0
        mag = -1 - v if negative else v
        if mag < _U64:
            self._head(1 if negative else 0, mag)
            return
        size = (mag.bit_length() + 7) // 8
        if size > self._limits.max_value_bytes:
            raise CBORError("integer exceeds max_value_bytes", path=path)
        self._head(6, 3 if negative else 2)
        self._head(2, size)
        self._emit(mag.to_bytes(size, "big"))

    def _value(self, v: Any, depth: int, path: tuple[int, ...]) -> None:
        lim = self._limits
        if depth > lim.max_depth:
            raise CBORError(f"depth exceeds max_depth {lim.max_depth}", path=path)
        self._slots -= 1
        if self._slots < 0:
            raise CBORError("max_slots exceeded", path=path)

        if v is True:
            self._emit(b"\xf5")
            return
        if v is False:
            self._emit(b"\xf4")
            return

        kind = type(v)
        if kind is int:
            self._integer(v, path)
        elif kind is bytes:
            if len(v) > lim.max_value_bytes:
                raise CBORError("bytes exceed max_value_bytes", path=path)
            self._head(2, len(v))
            self._emit(v)
        elif kind is str:
            problem = text_error(v)
            if problem is not None:
                raise CBORError(problem, path=path)
            raw = v.encode("utf-8")
            if len(raw) > lim.max_value_bytes:
                raise CBORError("text exceeds max_value_bytes", path=path)
            self._head(3, len(raw))
            self._emit(raw)
        elif kind is tuple:
            self._check_count(len(v), path)
            self._head(4, len(v))
            for elem in v:
                self._value(elem, depth + 1, path)
        elif kind is dict:
            self._check_count(len(v), path)
            for k in v:
                if type(k) is not int or not 0 <= k < _U64:
                    raise CBORError(f"map key must be uint64, got {k!r}", path=path)
            self._head(5, len(v))
            for k in sorted(v):
                self._head(0, k)
                self._value(v[k], depth + 1, path + (k,))
        else:
            raise CBORError(f"unsupported value type {kind.__name__}", path=path)


# ─────────────────────────────────────────────────────────────────────────
# Decoder
# ─────────────────────────────────────────────────────────────────────────


class _Decoder:
    __slots__ = ("_data", "_limits", "_pos", "_slots", "_path")

    def __init__(self, data: bytes, limits: CodecLimits) -> None:
        self._data = data
        self._limits = limits
        self._pos = 0
        self._slots = limits.max_slots
        self._path: list[int] = []

    def run(self) -> Any:
        value = self._item(0)
        if self._pos != len(self._data):
            raise self._error(
                f"{len(self._data) - self._pos} trailing bytes after root value"
            )
        return value

    def _error(self, message: str, offset: int | None = None) -> CBORError:
        return CBORError(
            message,
            offset=self._pos if offset is None else offset,
            path=tuple(self._path),
        )

    def _take(self, n: int) -> bytes:
        if n > len(self._data) - self._pos:
            raise self._error("truncated CBOR input")
        start = self._pos
        self._pos += n
        return self._data[start:self._pos]

    def _head(self) -> tuple[int, int]:
        start = self._pos
        first = self._take(1)[0]
        major, info = first >> 5, first & 0x1F
        if info < 24:
            return major, info
        if major == 7:
            raise self._error("floats and simple values are not allowed", start)
        if info > 27:
            raise self._error("indefinite-length or reserved CBOR item", start)
        n = int.from_bytes(self._take(1 << (info - 24)), "big")
        if n < _MIN_ARG[info - 24]:
            raise self._error("non-minimal CBOR integer encoding", start)
        return major, n

    def _bounded(self, n: int, limit: int, what: str, start: int) -> int:
        if n > limit:
            raise self._error(f"{what} of {n} exceeds limit {limit}", start)
        return n

    def _reserve(self, n: int, start: int) -> None:
        self._bounded(n, self._limits.max_items, "entry count", start)
        if n > self._slots:
            raise self._error("max_slots exceeded", start)

    def _bignum(self, tag: int, start: int) -> int:
        if tag not in (2, 3):
            raise self._error(f"unsupported CBOR tag {tag}", start)
        inner = self._pos
        major, size = self._head()
        if major != 2:
            raise self._error("bignum tag must wrap a byte string", inner)
        self._bounded(size, self._limits.max_value_bytes, "bignum", inner)
        if size <= 8:
            raise self._error("non-minimal bignum (fits in uint64)", inner)
        raw = self._take(size)
        if raw[0] == 0:
            raise self._error("bignum has a leading zero byte", inner)
        magnitude = int.from_bytes(raw, "big")
        return magnitude if tag == 2 else -1 - magnitude

    def _item(self, depth: int) -> Any:
        lim = self._limits
        if depth > lim.max_depth:
            raise self._error(f"depth exceeds max_depth {lim.max_depth}")
        self._slots -= 1
        if self._slots < 0:
            raise self._error("max_slots exceeded")

        start = self._pos
        major, n = self._head()

        if major == 0:
            return n
        if major == 1:
            return -1 - n
        if major == 2:
            return self._take(self._bounded(n, lim.max_value_bytes, "byte string", start))
        if major == 3:
            raw = self._take(self._bounded(n, lim.max_value_bytes, "text", start))
            try:
                text = raw.decode("utf-8", "strict")
            except UnicodeDecodeError:
                raise self._error("text is not valid UTF-8", start) from None
            problem = text_error(text)
            if problem is not None:
                raise self._error(problem, start)
            return text
        if major == 4:
            self._reserve(n, start)
            return tuple(self._item(depth + 1) for _ in range(n))
        if major == 5:
            self._reserve(n, start)
            out: dict[int, Any] = {}
            prev = -1
            for _ in range(n):
                key_start = self._pos
                key_major, key = self._head()
                if key_major != 0:
                    raise self._error("map key must be an unsigned integer", key_start)
                if key <= prev:
                    raise self._error(
                        "map keys must be unique and strictly ascending", key_start
                    )
                prev = key
                self._path.append(key)
                out[key] = self._item(depth + 1)
                self._path.pop()
            return out
        if major == 6:
            return self._bignum(n, start)
        # Major 7 with info < 24: false (20), true (21); null/undefined rejected.
        if n == 20:
            return False
        if n == 21:
            return True
        raise self._error(f"unsupported simple value {n}", start)


# ─────────────────────────────────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────────────────────────────────


def encode(value: Any, *, limits: CodecLimits = DEFAULT_LIMITS) -> bytes:
    """Serialize one value to canonical CBOR bytes."""
    return _Encoder(limits).run(value)


def decode(
    raw: bytes | bytearray | memoryview,
    *,
    limits: CodecLimits = DEFAULT_LIMITS,
) -> Any:
    """Parse exactly one canonical CBOR value."""
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise CBORError(f"decode() needs bytes, got {type(raw).__name__}")
    size = memoryview(raw).nbytes
    if size > limits.max_total_bytes:
        raise CBORError(
            f"message of {size} bytes exceeds max_total_bytes {limits.max_total_bytes}"
        )
    data = raw if type(raw) is bytes else bytes(raw)
    return _Decoder(data, limits).run()