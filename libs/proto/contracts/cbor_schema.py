
"""Typed, closed messages over the canonical CBOR codec. Python stdlib only.

A Struct declares fields with annotations plus field(tag, ...). On the wire a
struct is a CBOR map {tag: value}. Absent optionals and empty repeated fields
are omitted, so every value has exactly one encoding.

    T                    required
    T | None             optional   (give it default=None)
    tuple[T, ...]        repeated   (required iff min_items >= 1; else default=())
"""

from __future__ import annotations

from collections.abc import Iterable
import dataclasses
from dataclasses import MISSING, dataclass, field as dc_field
import enum
from typing import dataclass_transform

import hashlib
import re
import types
from typing import (
    Annotated,
    Any,
    ClassVar,
    Final,
    TypeAlias,
    TypeVar,
    Union,
    get_args,
    get_origin,
    get_type_hints,
)

from libs.proto.codecs import cbor, SchemaError
from libs.proto.codecs.cbor import DEFAULT_LIMITS, CBORError, CodecLimits, text_error

__all__ = [
    "MAX_EPOCH_US",
    "MAX_FIELD_TAG",
    "SCHEMA_DIGEST_DOMAIN",
    "UINT32_MAX",
    "BigInt",
    "DateTimeUs",
    "DurationUs",
    "FieldSpec",
    "Int32",
    "Int64",
    "Items",
    "Kind",
    "Len",
    "Range",
    "Struct",
    "StructSpec",
    "check_struct_name",
    "field",
    "is_concrete_struct",
    "schema_digest",
]

SCHEMA_DIGEST_DOMAIN: Final[bytes] = b"aegis.schema.cbor.v1\x00"
MAX_FIELD_TAG: Final[int] = 0xFFFF
UINT32_MAX: Final[int] = (1 << 32) - 1
MAX_EPOCH_US: Final[int] = 253_402_300_799_999_999   # 9999-12-31T23:59:59.999999Z

# ─────────────────────────────────────────────────────────────────────────
# Specs (canonical maps, used only for digests)
# ─────────────────────────────────────────────────────────────────────────

# These keys are part of every digest. Never renumber them.
_FK_NAME, _FK_TAG, _FK_KIND, _FK_REQUIRED, _FK_REPEATED, _FK_STRUCT = 1, 2, 3, 4, 5, 6
_FK_MIN_INT, _FK_MAX_INT, _FK_MIN_LEN, _FK_MAX_LEN = 7, 8, 9, 10
_FK_MIN_ITEMS, _FK_MAX_ITEMS, _FK_ENUM = 11, 12, 13
_SK_NAME, _SK_FIELDS, _SK_RESERVED_TAGS, _SK_RESERVED_NAMES = 1, 2, 3, 4

_STRUCT_NAME_RE: Final[re.Pattern[str]] = re.compile(r"[a-z][a-z0-9_]*(?:[./][a-z0-9_]+)+")
_FIELD_NAME_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")
_RESERVED_ATTRS: Final[frozenset[str]] = frozenset({
    "validate", "to_cbor", "from_cbor", "encode", "decode",
    "struct_spec", "schema_digest",
})


def check_struct_name(name: str) -> str:
    if type(name) is not str or len(name) > 128 or not _STRUCT_NAME_RE.fullmatch(name):
        raise SchemaError(f"invalid struct name {name!r}")
    return name


def _check_int_arg(name: str, v: Any, *, non_negative: bool) -> None:
    if v is None:
        return
    if type(v) is not int or (non_negative and v < 0):
        want = "a non-negative int" if non_negative else "an int"
        raise SchemaError(f"{name} must be {want}, got {v!r}")


def _check_range(
    label: str, val: int, lo: int | None, hi: int | None, path: tuple[int, ...]
) -> None:
    if lo is not None and val < lo:
        raise SchemaError(f"{label}: {val} < minimum {lo}", path=path)
    if hi is not None and val > hi:
        raise SchemaError(f"{label}: {val} > maximum {hi}", path=path)


def _check_order(
    label: str, lo_name: str, hi_name: str, lo: int | None, hi: int | None
) -> None:
    if lo is not None and hi is not None and lo > hi:
        raise SchemaError(f"{label}: {lo_name} > {hi_name}")


def _tighter_lo(values: Iterable[int | None]) -> int | None:
    present = [v for v in values if v is not None]
    return max(present) if present else None


def _tighter_hi(values: Iterable[int | None]) -> int | None:
    present = [v for v in values if v is not None]
    return min(present) if present else None


# ─────────────────────────────────────────────────────────────────────────
# Wire kinds, annotation aliases, constraints
# ─────────────────────────────────────────────────────────────────────────


class Kind(enum.Enum):
    """Meaning of a field on the wire. Values appear in the schema digest."""

    BOOL = "bool"
    TEXT = "text"
    BYTES = "bytes"
    INT32 = "int32"
    INT64 = "int64"
    BIGINT = "bigint"
    DATETIME_US = "datetime_us"
    DURATION_US = "duration_us"
    ENUM = "enum"
    STRUCT = "struct"


Int32: TypeAlias = Annotated[int, Kind.INT32]
Int64: TypeAlias = Annotated[int, Kind.INT64]
BigInt: TypeAlias = Annotated[int, Kind.BIGINT]
DateTimeUs: TypeAlias = Annotated[int, Kind.DATETIME_US]
DurationUs: TypeAlias = Annotated[int, Kind.DURATION_US]

_INT_BOUNDS: Final[dict[Kind, tuple[int | None, int | None]]] = {
    Kind.INT32: (-(1 << 31), (1 << 31) - 1),
    Kind.INT64: (-(1 << 63), (1 << 63) - 1),
    Kind.BIGINT: (None, None),
    Kind.DATETIME_US: (0, MAX_EPOCH_US),
    Kind.DURATION_US: (0, (1 << 63) - 1),
}
_INT_KINDS: Final[frozenset[Kind]] = frozenset(_INT_BOUNDS)
_LEN_KINDS: Final[frozenset[Kind]] = frozenset({Kind.TEXT, Kind.BYTES})


@dataclass(frozen=True, slots=True)
class Range:
    """Inclusive integer bounds, usable inside Annotated[...]."""

    min: int | None = None
    max: int | None = None

    def __post_init__(self) -> None:
        _check_int_arg("Range.min", self.min, non_negative=False)
        _check_int_arg("Range.max", self.max, non_negative=False)


@dataclass(frozen=True, slots=True)
class Len:
    """Inclusive length bounds (UTF-8 bytes for text), usable inside Annotated[...]."""

    min: int | None = None
    max: int | None = None

    def __post_init__(self) -> None:
        _check_int_arg("Len.min", self.min, non_negative=True)
        _check_int_arg("Len.max", self.max, non_negative=True)

    @classmethod
    def exact(cls, n: int) -> Len:
        return cls(n, n)


@dataclass(frozen=True, slots=True)
class Items:
    """Inclusive element-count bounds for tuple[T, ...] fields."""

    min: int | None = None
    max: int | None = None

    def __post_init__(self) -> None:
        _check_int_arg("Items.min", self.min, non_negative=True)
        _check_int_arg("Items.max", self.max, non_negative=True)


# ─────────────────────────────────────────────────────────────────────────
# Field declaration
# ─────────────────────────────────────────────────────────────────────────

_META_KEY: Final[str] = "aegis_field"


@dataclass(frozen=True, slots=True)
class _FieldMeta:
    tag: int
    min_int: int | None
    max_int: int | None
    min_len: int | None
    max_len: int | None
    min_items: int | None
    max_items: int | None
    enum_values: frozenset[int] | None


@dataclass_transform(frozen_default=True)
class Struct:
    """Base class for closed, canonically encoded messages.

        class LineItem(Struct, name="inventory.line_item.v1", reserved_tags=(7,)):
            sku: Annotated[str, Len(1, 64)] = field(1)
            qty: Int32 = field(2, min_int=1)

    A subclass with `name` is concrete and usable as a message or field type.
    A subclass without `name` is an abstract base that only contributes fields.
    Override validate() for cross-field rules.
    """

    _struct_name: ClassVar[str | None] = None
    _reserved_tags: ClassVar[frozenset[int]] = frozenset()
    _reserved_names: ClassVar[frozenset[str]] = frozenset()
    _compiled: ClassVar[_Compiled | None] = None

    def __init_subclass__(
        cls,
        *,
        name: str | None = None,
        reserved_tags: Iterable[int] = (),
        reserved_names: Iterable[str] = (),
        **kwargs: Any,
    ) -> None:
        super().__init_subclass__(**kwargs)
        if "__post_init__" in cls.__dict__:
            raise SchemaError(f"{cls.__name__}: override validate(), not __post_init__")
        for base in cls.__bases__:
            if is_concrete_struct(base):
                raise SchemaError(
                    f"{cls.__name__}: cannot subclass concrete struct {base.__name__}"
                )
        cls._struct_name = None if name is None else check_struct_name(name)
        cls._reserved_tags = _tag_set(reserved_tags)
        cls._reserved_names = _name_set(reserved_names)
        cls._compiled = None
        dataclass(frozen=True, kw_only=True)(cls)
        if cls._struct_name is not None:
            try:
                _compile(cls)
            except NameError:
                pass  # forward reference; compiled on first use

    def __post_init__(self) -> None:
        comp = _compile(type(self))
        for f in comp.fields:
            _validate_field(comp.spec.name, f, getattr(self, f.attr))
        self.validate()

    def validate(self) -> None:
        """Cross-field rules. Override and raise SchemaError on failure."""

    @classmethod
    def struct_spec(cls) -> StructSpec:
        return _compile(cls).spec

    @classmethod
    def content_type(cls) -> str: return "application/cbor"

    @classmethod
    def schema_digest(cls) -> bytes:
        return schema_digest(cls)

    # ── wire conversion ──────────────────────────────────────────────

    def to_cbor(self) -> dict[int, Any]:
        out: dict[int, Any] = {}
        for f in _compile(type(self)).fields:
            val = getattr(self, f.attr)
            if f.spec.repeated:
                if val:
                    out[f.spec.tag] = tuple(_to_wire(f, e) for e in val)
            elif val is not None:
                out[f.spec.tag] = _to_wire(f, val)
        return out

    @classmethod
    def from_cbor(cls: type[_S], raw: Any, *, path: tuple[int, ...] = ()) -> _S:
        comp = _compile(cls)
        owner = comp.spec.name
        if type(raw) is not dict:
            raise SchemaError(f"{owner}: expected map, got {type(raw).__name__}", path=path)

        kwargs: dict[str, Any] = {}
        for key, wire in raw.items():
            f = comp.by_tag.get(key) if type(key) is int else None
            if f is None:
                raise SchemaError(f"{owner}: unknown field key {key!r}", path=path)
            here = path + (key,)
            if f.spec.repeated:
                if type(wire) is not tuple:
                    raise SchemaError(f"{owner}.{f.attr}: expected array", path=here)
                if not wire:
                    raise SchemaError(
                        f"{owner}.{f.attr}: empty array must be omitted", path=here
                    )
                kwargs[f.attr] = tuple(_from_wire(f, e, here) for e in wire)
            else:
                kwargs[f.attr] = _from_wire(f, wire, here)

        for f in comp.fields:
            if f.attr in kwargs:
                continue
            if f.spec.repeated:
                kwargs[f.attr] = ()          # min_items is enforced by the constructor
            elif f.spec.required:
                raise SchemaError(
                    f"{owner}.{f.attr}: missing required field",
                    path=path + (f.spec.tag,),
                )
            else:
                kwargs[f.attr] = None
        return cls(**kwargs)

    def encode(self, *, limits: CodecLimits = DEFAULT_LIMITS) -> bytes:
        return cbor.encode(self.to_cbor(), limits=limits)

    @classmethod
    def decode(
        cls: type[_S],
        raw: bytes | bytearray | memoryview,
        *,
        limits: CodecLimits = DEFAULT_LIMITS,
    ) -> _S:
        return cls.from_cbor(cbor.decode(raw, limits=limits))



def field(
    tag: int,
    *,
    default: Any = MISSING,
    default_factory: Any = MISSING,
    min_int: int | None = None,
    max_int: int | None = None,
    min_len: int | None = None,
    max_len: int | None = None,
    exact_len: int | None = None,
    min_items: int | None = None,
    max_items: int | None = None,
    enum_values: Iterable[int] | None = None,
) -> Any:
    """Declare a wire field. Optionality and repetition come from the annotation."""
    if type(tag) is not int or not 1 <= tag <= MAX_FIELD_TAG:
        raise SchemaError(f"field tag must be an int in 1..{MAX_FIELD_TAG:#x}, got {tag!r}")
    if default is not MISSING and default_factory is not MISSING:
        raise SchemaError("field() takes default or default_factory, not both")
    if exact_len is not None:
        if min_len is not None or max_len is not None:
            raise SchemaError("exact_len cannot be combined with min_len or max_len")
        min_len = max_len = exact_len
    _check_int_arg("min_int", min_int, non_negative=False)
    _check_int_arg("max_int", max_int, non_negative=False)
    for name, v in (("min_len", min_len), ("max_len", max_len),
                    ("min_items", min_items), ("max_items", max_items)):
        _check_int_arg(name, v, non_negative=True)

    enums: frozenset[int] | None = None
    if enum_values is not None:
        enums = frozenset(enum_values)
        if not all(type(v) is int for v in enums):
            raise SchemaError("enum_values must be ints")

    meta = _FieldMeta(tag, min_int, max_int, min_len, max_len, min_items, max_items, enums)
    kwargs: dict[str, Any] = {"metadata": {_META_KEY: meta}}
    if default is not MISSING:
        kwargs["default"] = default
    if default_factory is not MISSING:
        kwargs["default_factory"] = default_factory
    return dc_field(**kwargs)



@dataclass(frozen=True, slots=True)
class FieldSpec:
    name: str
    tag: int
    kind: Kind
    required: bool
    repeated: bool
    struct_ref: str | None = None
    min_int: int | None = None
    max_int: int | None = None
    min_len: int | None = None
    max_len: int | None = None
    min_items: int | None = None
    max_items: int | None = None
    enum_values: tuple[int, ...] = ()

    def to_cbor(self) -> dict[int, Any]:
        out: dict[int, Any] = {
            _FK_NAME: self.name,
            _FK_TAG: self.tag,
            _FK_KIND: self.kind.value,
            _FK_REQUIRED: self.required,
            _FK_REPEATED: self.repeated,
        }
        optional: dict[int, Any] = {
            _FK_STRUCT: self.struct_ref,
            _FK_MIN_INT: self.min_int,
            _FK_MAX_INT: self.max_int,
            _FK_MIN_LEN: self.min_len,
            _FK_MAX_LEN: self.max_len,
            _FK_MIN_ITEMS: self.min_items,
            _FK_MAX_ITEMS: self.max_items,
            _FK_ENUM: self.enum_values or None,
        }
        out.update({k: v for k, v in optional.items() if v is not None})
        return out


@dataclass(frozen=True, slots=True)
class StructSpec:
    name: str
    fields: tuple[FieldSpec, ...]
    reserved_tags: tuple[int, ...] = ()
    reserved_names: tuple[str, ...] = ()

    def to_cbor(self) -> dict[int, Any]:
        out: dict[int, Any] = {
            _SK_NAME: self.name,
            _SK_FIELDS: tuple(f.to_cbor() for f in self.fields),
        }
        if self.reserved_tags:
            out[_SK_RESERVED_TAGS] = self.reserved_tags
        if self.reserved_names:
            out[_SK_RESERVED_NAMES] = self.reserved_names
        return out


@dataclass(frozen=True, slots=True)
class _Field:
    attr: str
    spec: FieldSpec
    enum_cls: type[enum.IntEnum] | None
    struct_cls: type[Struct] | None


@dataclass(frozen=True, slots=True)
class _Compiled:
    spec: StructSpec
    fields: tuple[_Field, ...]          # sorted by tag
    by_tag: dict[int, _Field]


# ─────────────────────────────────────────────────────────────────────────
# Struct
# ─────────────────────────────────────────────────────────────────────────

_S = TypeVar("_S", bound="Struct")


def is_concrete_struct(tp: Any) -> bool:
    """True for a Struct subclass that has a name (usable as a message)."""
    return isinstance(tp, type) and issubclass(tp, Struct) and tp._struct_name is not None


def _tag_set(tags: Iterable[int]) -> frozenset[int]:
    out = frozenset(tags)
    for t in out:
        if type(t) is not int or not 1 <= t <= MAX_FIELD_TAG:
            raise SchemaError(f"reserved tag {t!r} out of range")
    return out


def _name_set(names: Iterable[str]) -> frozenset[str]:
    out = frozenset(names)
    for n in out:
        if type(n) is not str or not _FIELD_NAME_RE.fullmatch(n):
            raise SchemaError(f"reserved name {n!r} is not a valid field name")
    return out



# ─────────────────────────────────────────────────────────────────────────
# Compilation: annotations -> FieldSpec / StructSpec
# ─────────────────────────────────────────────────────────────────────────


def _compile(cls: type[Struct]) -> _Compiled:
    cached = cls.__dict__.get("_compiled")
    if cached is not None:
        return cached
    owner = cls._struct_name
    if owner is None:
        raise SchemaError(f"{cls.__name__}: abstract struct cannot be used as a message")

    hints = get_type_hints(cls, include_extras=True)
    compiled: list[_Field] = []
    tags: set[int] = set()
    for f in dataclasses.fields(cls): # type: ignore
        meta = f.metadata.get(_META_KEY)
        if not isinstance(meta, _FieldMeta):
            raise SchemaError(f"{owner}.{f.name}: declare fields with field(tag, ...)")
        if f.name in _RESERVED_ATTRS or not _FIELD_NAME_RE.fullmatch(f.name):
            raise SchemaError(f"{owner}.{f.name}: invalid or reserved field name")
        if meta.tag in tags:
            raise SchemaError(f"{owner}.{f.name}: duplicate tag {meta.tag}")
        if meta.tag in cls._reserved_tags or f.name in cls._reserved_names:
            raise SchemaError(f"{owner}.{f.name}: reuses a reserved tag or name")
        tags.add(meta.tag)
        compiled.append(_compile_field(owner, f.name, hints[f.name], meta))

    compiled.sort(key=lambda c: c.spec.tag)
    result = _Compiled(
        spec=StructSpec(
            name=owner,
            fields=tuple(c.spec for c in compiled),
            reserved_tags=tuple(sorted(cls._reserved_tags)),
            reserved_names=tuple(sorted(cls._reserved_names)),
        ),
        fields=tuple(compiled),
        by_tag={c.spec.tag: c for c in compiled},
    )
    cls._compiled = result
    return result


def _unwrap(tp: Any) -> tuple[Any, list[Any]]:
    extras: list[Any] = []
    while get_origin(tp) is Annotated:
        args = get_args(tp)
        tp = args[0]
        extras.extend(args[1:])
    return tp, extras


def _native_kind(
    label: str, tp: Any
) -> tuple[Kind, type[enum.IntEnum] | None, type[Struct] | None]:
    if tp is bool:
        return Kind.BOOL, None, None
    if tp is str:
        return Kind.TEXT, None, None
    if tp is bytes:
        return Kind.BYTES, None, None
    if isinstance(tp, type) and issubclass(tp, enum.IntEnum):
        return Kind.ENUM, tp, None
    if is_concrete_struct(tp):
        return Kind.STRUCT, None, tp
    if isinstance(tp, type) and issubclass(tp, Struct):
        raise SchemaError(f"{label}: cannot reference abstract struct {tp.__name__}")
    raise SchemaError(f"{label}: unsupported field type {tp!r}")


def _compile_field(owner: str, attr: str, annotation: Any, meta: _FieldMeta) -> _Field:
    label = f"{owner}.{attr}"
    tp, extras = _unwrap(annotation)

    optional = False
    if get_origin(tp) in (Union, types.UnionType):
        args = get_args(tp)
        non_none = [a for a in args if a is not type(None)]
        if len(args) != 2 or len(non_none) != 1:
            raise SchemaError(f"{label}: only 'T | None' unions are supported")
        optional = True
        tp, more = _unwrap(non_none[0])
        extras.extend(more)

    repeated = False
    if get_origin(tp) is tuple:
        args = get_args(tp)
        if len(args) != 2 or args[1] is not Ellipsis:
            raise SchemaError(f"{label}: sequences must be written tuple[T, ...]")
        if optional:
            raise SchemaError(f"{label}: use tuple[T, ...] with default=(), not 'T | None'")
        repeated = True
        tp, more = _unwrap(args[0])
        extras.extend(more)
    if get_origin(tp) is not None:
        raise SchemaError(f"{label}: unsupported type {annotation!r}")

    kind: Kind | None = None
    int_lo, int_hi = [meta.min_int], [meta.max_int]
    len_lo, len_hi = [meta.min_len], [meta.max_len]
    item_lo, item_hi = [meta.min_items], [meta.max_items]
    for ex in extras:
        if isinstance(ex, Kind):
            if kind is not None and kind is not ex:
                raise SchemaError(f"{label}: conflicting wire kinds {kind.name} and {ex.name}")
            kind = ex
        elif isinstance(ex, Range):
            int_lo.append(ex.min)
            int_hi.append(ex.max)
        elif isinstance(ex, Len):
            len_lo.append(ex.min)
            len_hi.append(ex.max)
        elif isinstance(ex, Items):
            item_lo.append(ex.min)
            item_hi.append(ex.max)
        else:
            raise SchemaError(f"{label}: unsupported Annotated metadata {ex!r}")

    min_int, max_int = _tighter_lo(int_lo), _tighter_hi(int_hi)
    min_len, max_len = _tighter_lo(len_lo), _tighter_hi(len_hi)
    min_items, max_items = _tighter_lo(item_lo), _tighter_hi(item_hi)

    enum_cls: type[enum.IntEnum] | None = None
    struct_cls: type[Struct] | None = None
    if tp is int:
        if kind not in _INT_KINDS:
            raise SchemaError(
                f"{label}: bare 'int' is ambiguous; use Int32, Int64, BigInt, "
                f"DateTimeUs or DurationUs"
            )
        wire: Kind = kind  # type: ignore[assignment]
    else:
        wire, enum_cls, struct_cls = _native_kind(label, tp)
        if kind is not None and kind is not wire:
            raise SchemaError(f"{label}: annotation {kind.name} conflicts with {tp!r}")

    if min_int is not None or max_int is not None:
        if wire not in _INT_KINDS:
            raise SchemaError(f"{label}: int bounds do not apply to {wire.value}")
        wire_lo, wire_hi = _INT_BOUNDS[wire]
        for name, bound in (("min_int", min_int), ("max_int", max_int)):
            if bound is not None:
                _check_range(f"{label}.{name}", bound, wire_lo, wire_hi, ())
        _check_order(label, "min_int", "max_int", min_int, max_int)
    if min_len is not None or max_len is not None:
        if wire not in _LEN_KINDS:
            raise SchemaError(f"{label}: length bounds do not apply to {wire.value}")
        _check_order(label, "min_len", "max_len", min_len, max_len)
    if min_items is not None or max_items is not None:
        if not repeated:
            raise SchemaError(f"{label}: item bounds require tuple[T, ...]")
        _check_order(label, "min_items", "max_items", min_items, max_items)

    enum_values: tuple[int, ...] = ()
    if wire is Kind.ENUM:
        members = frozenset(int(m) for m in enum_cls)  # type: ignore[union-attr]
        if not members or not all(0 <= v <= UINT32_MAX for v in members):
            raise SchemaError(f"{label}: enum values must be non-empty uint32s")
        allowed = members if meta.enum_values is None else meta.enum_values
        if not allowed or not allowed <= members:
            raise SchemaError(f"{label}: enum_values must be members of the enum")
        enum_values = tuple(sorted(allowed))
    elif meta.enum_values is not None:
        raise SchemaError(f"{label}: enum_values only apply to IntEnum fields")

    required = (min_items is not None and min_items >= 1) if repeated else not optional

    spec = FieldSpec(
        name=attr,
        tag=meta.tag,
        kind=wire,
        required=required,
        repeated=repeated,
        struct_ref=None if struct_cls is None else struct_cls._struct_name,
        min_int=min_int,
        max_int=max_int,
        min_len=min_len,
        max_len=max_len,
        min_items=min_items,
        max_items=max_items,
        enum_values=enum_values,
    )
    return _Field(attr=attr, spec=spec, enum_cls=enum_cls, struct_cls=struct_cls)


# ─────────────────────────────────────────────────────────────────────────
# Validation and wire conversion helpers
# ─────────────────────────────────────────────────────────────────────────


def _validate_field(owner: str, f: _Field, val: Any) -> None:
    spec = f.spec
    label = f"{owner}.{f.attr}"
    path = (spec.tag,)
    if spec.repeated:
        if type(val) is not tuple:
            raise SchemaError(f"{label}: expected tuple, got {type(val).__name__}", path=path)
        _check_range(f"{label} item count", len(val), spec.min_items, spec.max_items, path)
        for elem in val:
            _validate_elem(f, elem, label, path)
    elif val is None:
        if spec.required:
            raise SchemaError(f"{label}: required field is None", path=path)
    else:
        _validate_elem(f, val, label, path)


def _validate_elem(f: _Field, val: Any, label: str, path: tuple[int, ...]) -> None:
    spec = f.spec
    kind = spec.kind
    if kind is Kind.STRUCT:
        if not isinstance(val, f.struct_cls):  # type: ignore[arg-type]
            raise SchemaError(
                f"{label}: expected {f.struct_cls.__name__}, "  # type: ignore[union-attr]
                f"got {type(val).__name__}",
                path=path,
            )
    elif kind is Kind.ENUM:
        if not isinstance(val, f.enum_cls):  # type: ignore[arg-type]
            raise SchemaError(
                f"{label}: expected {f.enum_cls.__name__}, "  # type: ignore[union-attr]
                f"got {type(val).__name__}",
                path=path,
            )
        if int(val) not in spec.enum_values:
            raise SchemaError(f"{label}: enum value {int(val)} not allowed", path=path)
    elif kind is Kind.BOOL:
        if type(val) is not bool:
            raise SchemaError(f"{label}: expected bool, got {type(val).__name__}", path=path)
    elif kind is Kind.TEXT:
        if type(val) is not str:
            raise SchemaError(f"{label}: expected str, got {type(val).__name__}", path=path)
        problem = text_error(val)
        if problem is not None:
            raise SchemaError(f"{label}: {problem}", path=path)
        _check_range(
            f"{label} byte length", len(val.encode("utf-8")),
            spec.min_len, spec.max_len, path,
        )
    elif kind is Kind.BYTES:
        if type(val) is not bytes:
            raise SchemaError(f"{label}: expected bytes, got {type(val).__name__}", path=path)
        _check_range(f"{label} length", len(val), spec.min_len, spec.max_len, path)
    else:
        if type(val) is not int:
            raise SchemaError(f"{label}: expected int, got {type(val).__name__}", path=path)
        lo, hi = _INT_BOUNDS[kind]
        _check_range(label, val, lo, hi, path)
        _check_range(label, val, spec.min_int, spec.max_int, path)


def _to_wire(f: _Field, val: Any) -> Any:
    if f.struct_cls is not None:
        return val.to_cbor()
    if f.enum_cls is not None:
        return int(val)
    return val


def _from_wire(f: _Field, wire: Any, path: tuple[int, ...]) -> Any:
    if f.struct_cls is not None:
        return f.struct_cls.from_cbor(wire, path=path)
    if f.enum_cls is not None:
        if type(wire) is not int or wire not in f.spec.enum_values:
            raise SchemaError(f"{f.attr}: enum value {wire!r} not allowed", path=path)
        return f.enum_cls(wire)
    return wire


# ─────────────────────────────────────────────────────────────────────────
# Schema digest
# ─────────────────────────────────────────────────────────────────────────


def _collect(root: type[Struct]) -> dict[str, StructSpec]:
    specs: dict[str, StructSpec] = {}
    pending: list[type[Struct]] = [root]
    while pending:
        cls = pending.pop()
        spec = cls.struct_spec()
        seen = specs.get(spec.name)
        if seen is not None:
            if seen != spec:
                raise SchemaError(f"conflicting definitions for struct {spec.name!r}")
            continue
        specs[spec.name] = spec
        for f in _compile(cls).fields:
            if f.struct_cls is not None:
                pending.append(f.struct_cls)
    return specs


def schema_digest(root: type[Struct]) -> bytes:
    """SHA-256 over the root struct name and every nested StructSpec, in name order."""
    if not is_concrete_struct(root):
        raise SchemaError(f"schema_digest needs a concrete Struct class, got {root!r}")
    specs = _collect(root)
    h = hashlib.sha256(SCHEMA_DIGEST_DOMAIN)
    h.update(root.struct_spec().name.encode("ascii") + b"\x00")
    for name in sorted(specs):
        raw = cbor.encode(specs[name].to_cbor())
        h.update(len(raw).to_bytes(4, "big"))
        h.update(raw)
    return h.digest()