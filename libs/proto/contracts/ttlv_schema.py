"""TTLV Schema layer: FieldSpec, StructSpec, TTLVStruct, SchemaRegistry. Stdlib only."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import MISSING, dataclass, field as dc_field, fields as dc_fields
import enum
import hashlib
import re
import sys
import types
from typing import (
    Annotated,
    Any,
    Final,
    TypeAlias,
    TypeVar,
    Union,
    get_args,
    get_origin,
    get_type_hints,
)
import unicodedata

from typing import dataclass_transform

from libs.proto.codecs.ttlv import (
    DEFAULT_LIMITS,
    MAX_COMBINING_RUN,
    MAX_EPOCH_US,
    OPTIONAL_TAG_BIT,
    CodecLimits,
    Item,
    TTLVError,
    Type,
    decode,
    encode,
    is_comprehension_optional,
)
from libs.proto.contracts.metatags import MetaTag, opt_child, partition_children, req_child

__all__ = [
    "SCHEMA_DIGEST_DOMAIN",
    "BigInt",
    "DateTimeUs",
    "DurationUs",
    "FieldSpec",
    "Int32",
    "Int64",
    "Items",
    "Len",
    "Range",
    "SchemaError",
    "StructSpec",
    "TTLVStruct",
    "check_ident",
    "field",
    "schema_digest",
]

SCHEMA_DIGEST_DOMAIN: Final[bytes] = b"aegis.schema.v1\x00"

_IDENT_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z][A-Za-z0-9_.]{0,127}")
_INT_TYPES: Final[frozenset[Type]] = frozenset(
    {Type.INTEGER, Type.LONG_INTEGER, Type.BIG_INTEGER, Type.DATE_TIME, Type.DURATION_US}
)
_LEN_TYPES: Final[frozenset[Type]] = frozenset({Type.TEXT_STRING, Type.BYTE_STRING})
UINT32_MAX: Final[int] = (1 << 32) - 1

_INT_WIRE_BOUNDS: Final[dict[Type, tuple[int | None, int | None]]] = {
    Type.INTEGER: (-(1 << 31), (1 << 31) - 1),
    Type.LONG_INTEGER: (-(1 << 63), (1 << 63) - 1),
    Type.BIG_INTEGER: (None, None),
    Type.DATE_TIME: (0, MAX_EPOCH_US),
    Type.DURATION_US: (0, (1 << 63) - 1),
}

_FIELD_SPEC_TAGS: Final[frozenset[int]] = frozenset(
    int(t) for t in (
        MetaTag.FIELD_NAME, MetaTag.FIELD_TAG, MetaTag.FIELD_TYPE,
        MetaTag.FIELD_REQUIRED, MetaTag.FIELD_REPEATED, MetaTag.FIELD_REF_NAME,
        MetaTag.FIELD_MIN_INT, MetaTag.FIELD_MAX_INT,
        MetaTag.FIELD_MIN_LEN, MetaTag.FIELD_MAX_LEN,
        MetaTag.FIELD_MIN_ITEMS, MetaTag.FIELD_MAX_ITEMS,
        MetaTag.FIELD_ENUM_VAL,
    )
)
_STRUCT_SPEC_TAGS: Final[frozenset[int]] = frozenset(
    int(t) for t in (
        MetaTag.STRUCT_NAME, MetaTag.STRUCT_TAG,
        MetaTag.STRUCT_EXTENSIBLE, MetaTag.MAX_UNKNOWN_FIELDS,
        MetaTag.RESERVED_TAG, MetaTag.RESERVED_NAME, MetaTag.FIELD_SPEC,
    )
)

# ─────────────────────────────────────────────────────────────────────────
# Wire type aliases & reusable Annotated constraints
# ─────────────────────────────────────────────────────────────────────────

Int32: TypeAlias = Annotated[int, Type.INTEGER]
Int64: TypeAlias = Annotated[int, Type.LONG_INTEGER]
BigInt: TypeAlias = Annotated[int, Type.BIG_INTEGER]
DateTimeUs: TypeAlias = Annotated[int, Type.DATE_TIME]
DurationUs: TypeAlias = Annotated[int, Type.DURATION_US]


@dataclass(frozen=True, slots=True)
class Range:
    min: int | None = None
    max: int | None = None


@dataclass(frozen=True, slots=True)
class Len:
    min: int | None = None
    max: int | None = None

    @classmethod
    def exact(cls, n: int) -> Len:
        return cls(n, n)


@dataclass(frozen=True, slots=True)
class Items:
    min: int | None = None
    max: int | None = None


# ─────────────────────────────────────────────────────────────────────────
# Errors & validation helpers
# ─────────────────────────────────────────────────────────────────────────

class SchemaError(TTLVError):
    public_message: str = "schema_violation"


def check_ident(name: str, kind: str) -> str:
    if not isinstance(name, str) or not _IDENT_RE.fullmatch(name):
        raise SchemaError(f"invalid {kind} identifier: {name!r}")
    return name


def is_strict_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _check_field_tag(tag: int) -> int:
    if not is_strict_int(tag):
        raise SchemaError(f"field tag must be int, got {tag!r}")
    t = int(tag)
    base = t & ~OPTIONAL_TAG_BIT
    if not (0x000001 <= base <= 0x00FFFF):
        raise SchemaError(f"field tag 0x{t:06x} outside 0x000001..0x00FFFF")
    return t


def _check_u32_bound(label: str, val: int | None) -> None:
    if val is None:
        return
    if not is_strict_int(val) or not (0 <= val <= UINT32_MAX):
        raise SchemaError(f"{label} must be uint32, got {val!r}")


def _check_range(
    label: str,
    val: int,
    lo: int | None,
    hi: int | None,
    *,
    tag_path: tuple[int, ...] = (),
) -> None:
    if lo is not None and val < lo:
        raise SchemaError(f"{label}: {val} < minimum {lo}", tag_path=tag_path)
    if hi is not None and val > hi:
        raise SchemaError(f"{label}: {val} > maximum {hi}", tag_path=tag_path)


def _validate_text_bytes(val: str, label: str, tag_path: tuple[int, ...]) -> bytes:
    if "\x00" in val:
        raise SchemaError(f"{label}: TEXT_STRING must not contain NUL", tag_path=tag_path)
    try:
        raw = val.encode("utf-8", "strict")
    except UnicodeEncodeError:
        raise SchemaError(f"{label}: TEXT_STRING is not valid UTF-8", tag_path=tag_path) from None
    if unicodedata.normalize("NFC", val) != val:
        raise SchemaError(f"{label}: TEXT_STRING must be NFC-normalized", tag_path=tag_path)
    run = 0
    for ch in val:
        if unicodedata.combining(ch):
            run += 1
            if run > MAX_COMBINING_RUN:
                raise SchemaError(
                    f"{label}: combining run exceeds {MAX_COMBINING_RUN}",
                    tag_path=tag_path,
                )
        else:
            run = 0
    return raw


def _validate_scalar(
    spec: FieldSpec,
    val: Any,
    label: str,
    tag_path: tuple[int, ...] = (),
) -> None:
    t = spec.type
    if t in _INT_TYPES:
        if not is_strict_int(val):
            raise SchemaError(f"{label}: expected int, got {type(val).__name__}", tag_path=tag_path)
        w_lo, w_hi = _INT_WIRE_BOUNDS[t]
        _check_range(label, val, w_lo, w_hi, tag_path=tag_path)
        _check_range(label, val, spec.min_int, spec.max_int, tag_path=tag_path)
        return
    if t is Type.ENUMERATION:
        if not is_strict_int(val):
            raise SchemaError(f"{label}: expected int/IntEnum, got {type(val).__name__}", tag_path=tag_path)
        if int(val) not in spec.enum_values:
            raise SchemaError(f"{label}: enum value {int(val)} not allowed", tag_path=tag_path)
        return
    if t is Type.BOOLEAN:
        if not isinstance(val, bool):
            raise SchemaError(f"{label}: expected bool, got {type(val).__name__}", tag_path=tag_path)
        return
    if t is Type.TEXT_STRING:
        if not isinstance(val, str):
            raise SchemaError(f"{label}: expected str, got {type(val).__name__}", tag_path=tag_path)
        raw = _validate_text_bytes(val, label, tag_path)
        _check_range(f"{label} byte length", len(raw), spec.min_len, spec.max_len, tag_path=tag_path)
        return
    if t is Type.BYTE_STRING:
        if type(val) is not bytes:
            raise SchemaError(f"{label}: expected bytes, got {type(val).__name__}", tag_path=tag_path)
        _check_range(f"{label} length", len(val), spec.min_len, spec.max_len, tag_path=tag_path)
        return
    raise SchemaError(f"{label}: unexpected scalar type {t.name}", tag_path=tag_path)



@dataclass(frozen=True, slots=True)
class FieldSpec:
    name: str
    tag: int
    type: Type
    required: bool = True
    repeated: bool = False
    struct_ref: str | None = None
    min_int: int | None = None
    max_int: int | None = None
    min_len: int | None = None
    max_len: int | None = None
    min_items: int | None = None
    max_items: int | None = None
    enum_values: frozenset[int] = frozenset()

    def __post_init__(self) -> None:
        check_ident(self.name, "field")
        object.__setattr__(self, "tag", _check_field_tag(self.tag))
        if not isinstance(self.type, Type):
            raise SchemaError(f"{self.name}: invalid Type {self.type!r}")
        if not isinstance(self.required, bool) or not isinstance(self.repeated, bool):
            raise SchemaError(f"{self.name}: required and repeated must be bool")
        if is_comprehension_optional(self.tag) and self.required:
            raise SchemaError(f"{self.name}: comprehension-optional tag cannot be required")

        if self.type is Type.STRUCTURE:
            if not self.struct_ref:
                raise SchemaError(f"{self.name}: STRUCTURE requires struct_ref")
            check_ident(self.struct_ref, "struct_ref")
        elif self.struct_ref is not None:
            raise SchemaError(f"{self.name}: struct_ref only valid on STRUCTURE")

        if self.min_int is not None or self.max_int is not None:
            if self.type not in _INT_TYPES:
                raise SchemaError(f"{self.name}: int bounds invalid for {self.type.name}")
            w_lo, w_hi = _INT_WIRE_BOUNDS[self.type]
            for label, bound in (("min_int", self.min_int), ("max_int", self.max_int)):
                if bound is not None:
                    if not is_strict_int(bound):
                        raise SchemaError(f"{self.name}: {label} must be int")
                    _check_range(f"{self.name}.{label}", bound, w_lo, w_hi)
            if self.min_int is not None and self.max_int is not None and self.min_int > self.max_int:
                raise SchemaError(f"{self.name}: min_int > max_int")

        if self.min_len is not None or self.max_len is not None:
            if self.type not in _LEN_TYPES:
                raise SchemaError(f"{self.name}: len bounds invalid for {self.type.name}")
            _check_u32_bound(f"{self.name}.min_len", self.min_len)
            _check_u32_bound(f"{self.name}.max_len", self.max_len)
            if self.min_len is not None and self.max_len is not None and self.min_len > self.max_len:
                raise SchemaError(f"{self.name}: min_len > max_len")

        if self.min_items is not None or self.max_items is not None:
            if not self.repeated:
                raise SchemaError(f"{self.name}: item bounds require repeated=True")
            _check_u32_bound(f"{self.name}.min_items", self.min_items)
            _check_u32_bound(f"{self.name}.max_items", self.max_items)
            if self.min_items is not None and self.max_items is not None and self.min_items > self.max_items:
                raise SchemaError(f"{self.name}: min_items > max_items")
            if self.required and (self.min_items == 0 or self.max_items == 0):
                raise SchemaError(f"{self.name}: required repeated field cannot have 0 item bound")

        if self.type is Type.ENUMERATION:
            if not self.enum_values:
                raise SchemaError(f"{self.name}: ENUMERATION requires non-empty enum_values")
            clean: list[int] = []
            for ev in self.enum_values:
                if not is_strict_int(ev) or not (0 <= ev <= UINT32_MAX):
                    raise SchemaError(f"{self.name}: invalid enum value {ev!r}")
                clean.append(int(ev))
            object.__setattr__(self, "enum_values", frozenset(clean))
        elif self.enum_values:
            raise SchemaError(f"{self.name}: enum_values only valid on ENUMERATION")

    def to_item(self) -> Item:
        ch: list[Item] = [
            Item.text(MetaTag.FIELD_NAME, self.name),
            Item.enum(MetaTag.FIELD_TAG, self.tag),
            Item.enum(MetaTag.FIELD_TYPE, int(self.type)),
            Item.boolean(MetaTag.FIELD_REQUIRED, self.required),
            Item.boolean(MetaTag.FIELD_REPEATED, self.repeated),
        ]
        if self.struct_ref is not None:
            ch.append(Item.text(MetaTag.FIELD_REF_NAME, self.struct_ref))
        if self.min_int is not None:
            ch.append(Item.bigint(MetaTag.FIELD_MIN_INT, self.min_int))
        if self.max_int is not None:
            ch.append(Item.bigint(MetaTag.FIELD_MAX_INT, self.max_int))
        if self.min_len is not None:
            ch.append(Item.enum(MetaTag.FIELD_MIN_LEN, self.min_len))
        if self.max_len is not None:
            ch.append(Item.enum(MetaTag.FIELD_MAX_LEN, self.max_len))
        if self.min_items is not None:
            ch.append(Item.enum(MetaTag.FIELD_MIN_ITEMS, self.min_items))
        if self.max_items is not None:
            ch.append(Item.enum(MetaTag.FIELD_MAX_ITEMS, self.max_items))
        for ev in sorted(self.enum_values):
            ch.append(Item.enum(MetaTag.FIELD_ENUM_VAL, ev))
        return Item.struct(MetaTag.FIELD_SPEC, *ch)

    @classmethod
    def from_item(cls, item: Item) -> FieldSpec:
        s, rep = partition_children(
            item,
            MetaTag.FIELD_SPEC,
            allowed=_FIELD_SPEC_TAGS,
            repeatable=frozenset({int(MetaTag.FIELD_ENUM_VAL)}),
        )
        raw_type = req_child(s, MetaTag.FIELD_TYPE, Type.ENUMERATION)
        try:
            wire_type = Type(raw_type)
        except ValueError:
            raise SchemaError(f"unknown field type code 0x{raw_type:02x}") from None

        evs = frozenset(
            it.require_type(Type.ENUMERATION).value
            for it in rep.get(int(MetaTag.FIELD_ENUM_VAL), ())
        )
        spec = cls(
            name=req_child(s, MetaTag.FIELD_NAME, Type.TEXT_STRING),
            tag=req_child(s, MetaTag.FIELD_TAG, Type.ENUMERATION),
            type=wire_type,
            required=req_child(s, MetaTag.FIELD_REQUIRED, Type.BOOLEAN),
            repeated=req_child(s, MetaTag.FIELD_REPEATED, Type.BOOLEAN),
            struct_ref=opt_child(s, MetaTag.FIELD_REF_NAME, Type.TEXT_STRING),
            min_int=opt_child(s, MetaTag.FIELD_MIN_INT, Type.BIG_INTEGER),
            max_int=opt_child(s, MetaTag.FIELD_MAX_INT, Type.BIG_INTEGER),
            min_len=opt_child(s, MetaTag.FIELD_MIN_LEN, Type.ENUMERATION),
            max_len=opt_child(s, MetaTag.FIELD_MAX_LEN, Type.ENUMERATION),
            min_items=opt_child(s, MetaTag.FIELD_MIN_ITEMS, Type.ENUMERATION),
            max_items=opt_child(s, MetaTag.FIELD_MAX_ITEMS, Type.ENUMERATION),
            enum_values=evs,
        )
        if spec.to_item() != item:
            raise SchemaError(f"{spec.name}: non-canonical FIELD_SPEC encoding")
        return spec


@dataclass(frozen=True, slots=True)
class StructSpec:
    name: str
    tag: int  # 0x020000..0x7FFFFF
    fields: tuple[FieldSpec, ...]
    extensible: bool = False
    max_unknown_fields: int = 0
    reserved_tags: frozenset[int] = frozenset()
    reserved_names: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        check_ident(self.name, "struct")
        if not is_strict_int(self.tag) or not (0x020000 <= self.tag <= 0x7FFFFF):
            raise SchemaError(f"{self.name}: struct tag must be in 0x020000..0x7FFFFF")
        object.__setattr__(self, "tag", int(self.tag))
        if not isinstance(self.extensible, bool):
            raise SchemaError(f"{self.name}: extensible must be bool")
        if not is_strict_int(self.max_unknown_fields) or not (0 <= self.max_unknown_fields <= 64):
            raise SchemaError(f"{self.name}: max_unknown_fields must be in 0..64")
        if not self.extensible and self.max_unknown_fields != 0:
            raise SchemaError(f"{self.name}: closed struct must have max_unknown_fields=0")

        clean_rtags: list[int] = []
        rtag_bases: set[int] = set()
        for rt in self.reserved_tags:
            t = _check_field_tag(rt)
            base = t & ~OPTIONAL_TAG_BIT
            if base in rtag_bases:
                raise SchemaError(f"{self.name}: duplicate reserved base tag 0x{base:06x}")
            rtag_bases.add(base)
            clean_rtags.append(t)
        object.__setattr__(self, "reserved_tags", frozenset(clean_rtags))

        for rn in self.reserved_names:
            check_ident(rn, "reserved_name")

        names: set[str] = set()
        bases: set[int] = set()
        for f in self.fields:
            if not isinstance(f, FieldSpec):
                raise SchemaError(f"{self.name}: expected FieldSpec, got {type(f).__name__}")
            base = f.tag & ~OPTIONAL_TAG_BIT
            if f.name in names or base in bases:
                raise SchemaError(f"{self.name}: duplicate field {f.name!r} / base tag 0x{base:06x}")
            if base in rtag_bases or f.name in self.reserved_names:
                raise SchemaError(f"{self.name}: field {f.name!r} reuses tombstone")
            names.add(f.name)
            bases.add(base)

        object.__setattr__(self, "fields", tuple(sorted(self.fields, key=lambda x: x.tag)))

    def to_item(self) -> Item:
        return Item.struct(
            MetaTag.STRUCT_SPEC,
            Item.text(MetaTag.STRUCT_NAME, self.name),
            Item.enum(MetaTag.STRUCT_TAG, self.tag),
            Item.boolean(MetaTag.STRUCT_EXTENSIBLE, self.extensible),
            Item.enum(MetaTag.MAX_UNKNOWN_FIELDS, self.max_unknown_fields),
            *(Item.enum(MetaTag.RESERVED_TAG, rt) for rt in sorted(self.reserved_tags)),
            *(Item.text(MetaTag.RESERVED_NAME, rn) for rn in sorted(self.reserved_names)),
            *(f.to_item() for f in self.fields),
        )

    @classmethod
    def from_item(cls, item: Item) -> StructSpec:
        s, rep = partition_children(
            item,
            MetaTag.STRUCT_SPEC,
            allowed=_STRUCT_SPEC_TAGS,
            repeatable=frozenset(
                {int(MetaTag.RESERVED_TAG), int(MetaTag.RESERVED_NAME), int(MetaTag.FIELD_SPEC)}
            ),
        )
        spec = cls(
            name=req_child(s, MetaTag.STRUCT_NAME, Type.TEXT_STRING),
            tag=req_child(s, MetaTag.STRUCT_TAG, Type.ENUMERATION),
            extensible=req_child(s, MetaTag.STRUCT_EXTENSIBLE, Type.BOOLEAN),
            max_unknown_fields=req_child(s, MetaTag.MAX_UNKNOWN_FIELDS, Type.ENUMERATION),
            reserved_tags=frozenset(
                it.require_type(Type.ENUMERATION).value
                for it in rep.get(int(MetaTag.RESERVED_TAG), ())
            ),
            reserved_names=frozenset(
                it.require_type(Type.TEXT_STRING).value
                for it in rep.get(int(MetaTag.RESERVED_NAME), ())
            ),
            fields=tuple(FieldSpec.from_item(it) for it in rep.get(int(MetaTag.FIELD_SPEC), ())),
        )
        if spec.to_item() != item:
            raise SchemaError(f"{spec.name}: non-canonical STRUCT_SPEC encoding")
        return spec


# Declarative TTLVStruct API (strictly canonical, closed structs)

_RESERVED_METHOD_NAMES: Final[frozenset[str]] = frozenset(
    {
        "validate",
        "to_item",
        "from_item",
        "encode",
        "decode",
        "struct_spec",
        "all_specs",
        "schema_digest",
    }
)


@dataclass(frozen=True, slots=True)
class _FieldMeta:
    tag: int
    required: bool | None = None
    min_int: int | None = None
    max_int: int | None = None
    min_len: int | None = None
    max_len: int | None = None
    exact_len: int | None = None
    min_items: int | None = None
    max_items: int | None = None
    enum_values: tuple[int, ...] | None = None


@dataclass(frozen=True, slots=True)
class _StructOpts:
    tag: int
    name: str
    reserved_tags: frozenset[int]
    reserved_names: frozenset[str]


@dataclass(frozen=True, slots=True)
class _CompiledField:
    attr: str
    spec: FieldSpec
    enum_cls: type[enum.IntEnum] | None
    struct_cls: type[TTLVStruct] | None


def field(
    tag: int,
    *,
    default: Any = MISSING,
    default_factory: Any = MISSING,
    required: bool | None = None,
    min_int: int | None = None,
    max_int: int | None = None,
    min_len: int | None = None,
    max_len: int | None = None,
    exact_len: int | None = None,
    min_items: int | None = None,
    max_items: int | None = None,
    enum_values: Iterable[int] | None = None,
    kw_only: Any = MISSING,
    repr: bool = True,
    compare: bool = True,
) -> Any:
    """Declare a canonical TTLV field on a TTLVStruct subclass."""
    if default is not MISSING and default_factory is not MISSING:
        raise SchemaError("field() cannot set both default and default_factory")
    if exact_len is not None and (min_len is not None or max_len is not None):
        raise SchemaError("field() cannot combine exact_len with min_len/max_len")
    if not is_strict_int(tag):
        raise SchemaError(f"field tag must be int, got {tag!r}")
    if is_comprehension_optional(int(tag)):
        raise SchemaError(
            f"field tag 0x{int(tag):06x}: RPC TTLVStructs are closed; "
            f"evolve schemas via a new MethodContract digest"
        )

    meta = _FieldMeta(
        tag=int(tag),
        required=required,
        min_int=min_int,
        max_int=max_int,
        min_len=min_len,
        max_len=max_len,
        exact_len=exact_len,
        min_items=min_items,
        max_items=max_items,
        enum_values=None if enum_values is None else tuple(int(v) for v in enum_values),
    )
    kwargs: dict[str, Any] = {
        "repr": repr,
        "compare": compare,
        "metadata": {"ttlv": meta},
    }
    if default is not MISSING:
        kwargs["default"] = default
    if default_factory is not MISSING:
        kwargs["default_factory"] = default_factory
    if kw_only is not MISSING:
        kwargs["kw_only"] = kw_only
    return dc_field(**kwargs)


def _narrow_min(cur: int | None, new: int | None, label: str) -> int | None:
    if new is None:
        return cur
    if cur is not None and new < cur:
        raise SchemaError(f"{label}: cannot widen minimum from {cur} to {new}")
    return new


def _narrow_max(cur: int | None, new: int | None, label: str) -> int | None:
    if new is None:
        return cur
    if cur is not None and new > cur:
        raise SchemaError(f"{label}: cannot widen maximum from {cur} to {new}")
    return new


def _unwrap_annotated(tp: Any) -> tuple[Any, list[Any]]:
    extras: list[Any] = []
    while get_origin(tp) is Annotated:
        args = get_args(tp)
        tp = args[0]
        extras.extend(args[1:])
    return tp, extras


def _compile_field(
    struct_name: str,
    attr_name: str,
    annotation: Any,
    meta: _FieldMeta,
) -> _CompiledField:
    label = f"{struct_name}.{attr_name}"
    tp, extras = _unwrap_annotated(annotation)
    origin = get_origin(tp)

    is_optional = False
    if origin is Union or origin is types.UnionType:
        args = get_args(tp)
        non_none = [a for a in args if a is not type(None)]
        if len(args) != 2 or len(non_none) != 1:
            raise SchemaError(f"{label}: only 'T | None' unions are supported, got {annotation!r}")
        is_optional = True
        tp, inner_extras = _unwrap_annotated(non_none[0])
        extras.extend(inner_extras)
        origin = get_origin(tp)

    is_repeated = False
    if origin is tuple:
        args = get_args(tp)
        if len(args) != 2 or args[1] is not Ellipsis:
            raise SchemaError(f"{label}: repeated fields must be tuple[T, ...], got {annotation!r}")
        if is_optional:
            raise SchemaError(f"{label}: use tuple[T, ...] with default=(), not tuple[...] | None")
        is_repeated = True
        elem_tp, elem_extras = _unwrap_annotated(args[0])
        elem_origin = get_origin(elem_tp)
        if elem_origin is Union or elem_origin is types.UnionType:
            raise SchemaError(f"{label}: repeated elements cannot be optional/Union")
        if elem_origin is tuple:
            raise SchemaError(f"{label}: nested tuples require an intermediate TTLVStruct")
        tp = elem_tp
        extras.extend(elem_extras)
    elif origin in (list, set, frozenset):
        raise SchemaError(f"{label}: repeated fields must use tuple[T, ...]")

    explicit_type: Type | None = None
    min_int = max_int = min_len = max_len = min_items = max_items = None

    for ex in extras:
        if isinstance(ex, Type):
            if explicit_type is not None and explicit_type is not ex:
                raise SchemaError(f"{label}: conflicting wire types {explicit_type.name} and {ex.name}")
            explicit_type = ex
        elif isinstance(ex, Range):
            min_int = _narrow_min(min_int, ex.min, f"{label}.min_int")
            max_int = _narrow_max(max_int, ex.max, f"{label}.max_int")
        elif isinstance(ex, Len):
            min_len = _narrow_min(min_len, ex.min, f"{label}.min_len")
            max_len = _narrow_max(max_len, ex.max, f"{label}.max_len")
        elif isinstance(ex, Items):
            min_items = _narrow_min(min_items, ex.min, f"{label}.min_items")
            max_items = _narrow_max(max_items, ex.max, f"{label}.max_items")
        else:
            raise SchemaError(f"{label}: unsupported Annotated metadata {ex!r}")

    f_min_len = meta.exact_len if meta.exact_len is not None else meta.min_len
    f_max_len = meta.exact_len if meta.exact_len is not None else meta.max_len
    min_int = _narrow_min(min_int, meta.min_int, f"{label}.min_int")
    max_int = _narrow_max(max_int, meta.max_int, f"{label}.max_int")
    min_len = _narrow_min(min_len, f_min_len, f"{label}.min_len")
    max_len = _narrow_max(max_len, f_max_len, f"{label}.max_len")
    min_items = _narrow_min(min_items, meta.min_items, f"{label}.min_items")
    max_items = _narrow_max(max_items, meta.max_items, f"{label}.max_items")

    enum_cls: type[enum.IntEnum] | None = None
    struct_cls: type[TTLVStruct] | None = None
    struct_ref: str | None = None

    if tp is bool:
        wire_type = Type.BOOLEAN
    elif tp is str:
        wire_type = Type.TEXT_STRING
    elif tp is bytes:
        wire_type = Type.BYTE_STRING
    elif isinstance(tp, type) and issubclass(tp, enum.IntEnum):
        wire_type = Type.ENUMERATION
        enum_cls = tp
    elif isinstance(tp, type) and issubclass(tp, TTLVStruct):
        if tp._ttlv_abstract:
            raise SchemaError(f"{label}: cannot reference abstract TTLVStruct {tp.__name__}")
        wire_type = Type.STRUCTURE
        struct_cls = tp
        struct_ref = tp._ttlv_opts.name
    elif tp is int:
        if explicit_type in _INT_TYPES:
            wire_type = explicit_type
        else:
            raise SchemaError(
                f"{label}: bare 'int' is ambiguous; use Int32, Int64, BigInt, "
                f"DateTimeUs, DurationUs, or an IntEnum"
            )
    else:
        raise SchemaError(f"{label}: unsupported TTLV field type {tp!r}")

    if explicit_type is not None and explicit_type is not wire_type:
        raise SchemaError(f"{label}: annotation type {tp} conflicts with wire type {explicit_type.name}")

    if is_repeated:
        required = (min_items is not None and min_items >= 1) if meta.required is None else meta.required
    else:
        if is_optional:
            if meta.required is True:
                raise SchemaError(f"{label}: 'T | None' field cannot set required=True")
            required = False
        else:
            if meta.required is False:
                raise SchemaError(f"{label}: non-optional field cannot set required=False; use 'T | None'")
            required = True

    if enum_cls is not None:
        all_vals = frozenset(int(m) for m in enum_cls)
        if meta.enum_values is not None:
            subset = frozenset(meta.enum_values)
            bad = subset - all_vals
            if bad:
                raise SchemaError(f"{label}: enum_values {sorted(bad)} not in {enum_cls.__name__}")
            enum_vals = subset
        else:
            enum_vals = all_vals
    elif meta.enum_values is not None:
        enum_vals = frozenset(meta.enum_values)
    else:
        enum_vals = frozenset()

    spec = FieldSpec(
        name=attr_name,
        tag=meta.tag,
        type=wire_type, # type: ignore
        required=required,
        repeated=is_repeated,
        struct_ref=struct_ref,
        min_int=min_int,
        max_int=max_int,
        min_len=min_len,
        max_len=max_len,
        min_items=min_items,
        max_items=max_items,
        enum_values=enum_vals,
    )
    return _CompiledField(attr=attr_name, spec=spec, enum_cls=enum_cls, struct_cls=struct_cls)


def _capture_useful_locals() -> dict[str, Any]:
    if not hasattr(sys, "_getframe"):
        return {}
    try:
        frame = sys._getframe(2)
    except ValueError:
        return {}
    out: dict[str, Any] = {}
    for k, v in frame.f_locals.items():
        if (
            (isinstance(v, type) and issubclass(v, (TTLVStruct, enum.IntEnum)))
            or get_origin(v) is Annotated
        ):
            out[k] = v
    return out


class _TTLVStructMeta(type):
    def __new__(
        mcls,
        cls_name: str,
        bases: tuple[type, ...],
        namespace: dict[str, Any],
        *,
        tag: int | None = None,
        name: str | None = None,
        reserved_tags: Iterable[int] = (),
        reserved_names: Iterable[str] = (),
        kw_only: bool = False,
        abstract: bool = False,
    ) -> type:
        if namespace.pop("_ttlv_slotted_recreate", False):
            return super().__new__(mcls, cls_name, bases, namespace)

        if not bases:
            namespace["_ttlv_abstract"] = True
            return super().__new__(mcls, cls_name, bases, namespace)

        for b in bases:
            if isinstance(b, _TTLVStructMeta) and not b._ttlv_abstract: # type: ignore
                raise SchemaError(
                    f"{cls_name}: cannot subclass concrete TTLVStruct {b.__name__}; "
                    f"use composition or an abstract=True base"
                )

        if abstract:
            if tag is not None:
                raise SchemaError(f"{cls_name}: abstract TTLVStruct cannot set tag")
            namespace["_ttlv_abstract"] = True
            cls = super().__new__(mcls, cls_name, bases, namespace)
            cls._ttlv_slotted_recreate = True # type: ignore
            return dataclass(frozen=True, slots=True, kw_only=kw_only)(cls)

        if tag is None:
            raise SchemaError(f"{cls_name}: concrete TTLVStruct must specify tag=0x020000..0x7FFFFF")
        if "__slots__" in namespace:
            raise SchemaError(f"{cls_name}: do not define __slots__ manually on TTLVStruct")
        if "__post_init__" in namespace:
            raise SchemaError(f"{cls_name}: override validate(self) instead of __post_init__")

        ann = namespace.get("__annotations__", {})
        for fname in ann:
            if fname in _RESERVED_METHOD_NAMES:
                raise SchemaError(f"{cls_name}.{fname}: field name shadows TTLVStruct method")

        opts = _StructOpts(
            tag=int(tag) if is_strict_int(tag) else tag,
            name=cls_name if name is None else name,
            reserved_tags=frozenset(int(t) if is_strict_int(t) else t for t in reserved_tags),
            reserved_names=frozenset(reserved_names),
        )
        # Validate struct metadata immediately
        StructSpec(
            name=opts.name,
            tag=opts.tag,
            fields=(),
            extensible=False,
            max_unknown_fields=0,
            reserved_tags=opts.reserved_tags,
            reserved_names=opts.reserved_names,
        )

        namespace["_ttlv_abstract"] = False
        namespace["_ttlv_opts"] = opts
        namespace["_ttlv_resolved"] = False
        namespace["_ttlv_spec"] = None
        namespace["_ttlv_compiled"] = ()
        namespace["_ttlv_wire_fields"] = ()
        namespace["_ttlv_by_tag"] = {}

        cls = super().__new__(mcls, cls_name, bases, namespace)
        cls._ttlv_slotted_recreate = True # type: ignore
        cls = dataclass(frozen=True, slots=True, kw_only=kw_only)(cls)

        saved_locals = _capture_useful_locals()
        cls._ttlv_saved_locals = saved_locals # type: ignore
        try:
            cls._ttlv_resolve(saved_locals) # type: ignore
        except NameError:
            pass  # Forward reference; resolves on first use
        return cls


_S = TypeVar("_S", bound="TTLVStruct")


@dataclass_transform(frozen_default=True, field_specifiers=(field,))
class TTLVStruct(metaclass=_TTLVStructMeta):
    """Base class for strictly canonical, closed TTLV RPC structs."""

    __slots__ = ()

    _ttlv_abstract: bool
    _ttlv_opts: _StructOpts
    _ttlv_resolved: bool
    _ttlv_spec: StructSpec | None
    _ttlv_compiled: tuple[_CompiledField, ...]
    _ttlv_wire_fields: tuple[_CompiledField, ...]
    _ttlv_by_tag: dict[int, _CompiledField]
    _ttlv_saved_locals: dict[str, Any]

    
    def __post_init__(self) -> None:
        self._ttlv_validate_self()
        self.validate()

    def validate(self) -> None:
        """Override in subclasses for cross-field invariants (raise SchemaError on failure)."""

    @classmethod
    def _ttlv_resolve(cls, extra_ns: Mapping[str, Any] | None = None) -> None:
        if cls._ttlv_resolved:
            return
        localns: dict[str, Any] = dict(cls._ttlv_saved_locals)
        if extra_ns:
            localns.update(extra_ns)
        localns[cls.__name__] = cls

        hints = get_type_hints(cls, localns=localns, include_extras=True)
        compiled: list[_CompiledField] = []
        for f in dc_fields(cls): # type: ignore
            meta = f.metadata.get("ttlv")
            if not isinstance(meta, _FieldMeta):
                raise SchemaError(f"{cls.__name__}.{f.name}: must be declared with field(tag=...)")
            compiled.append(_compile_field(cls._ttlv_opts.name, f.name, hints[f.name], meta))

        opts = cls._ttlv_opts
        spec = StructSpec(
            name=opts.name,
            tag=opts.tag,
            fields=tuple(c.spec for c in compiled),
            extensible=False,
            max_unknown_fields=0,
            reserved_tags=opts.reserved_tags,
            reserved_names=opts.reserved_names,
        )
        wire_fields = tuple(sorted(compiled, key=lambda c: c.spec.tag))
        cls._ttlv_spec = spec
        cls._ttlv_compiled = tuple(compiled)
        cls._ttlv_wire_fields = wire_fields
        cls._ttlv_by_tag = {c.spec.tag: c for c in wire_fields}
        cls._ttlv_resolved = True

    def _ttlv_validate_self(self) -> None:
        cls = type(self)
        cls._ttlv_resolve()
        sname = cls._ttlv_opts.name
        root_tag = cls._ttlv_opts.tag
        for cf in cls._ttlv_compiled:
            val = getattr(self, cf.attr)
            label = f"{sname}.{cf.attr}"
            path = (root_tag, cf.spec.tag)
            if cf.spec.repeated:
                if not isinstance(val, tuple):
                    raise SchemaError(f"{label}: expected tuple, got {type(val).__name__}", tag_path=path)
                if cf.spec.required and not val:
                    raise SchemaError(f"{label}: required repeated field cannot be empty", tag_path=path)
                _check_range(f"{label} count", len(val), cf.spec.min_items, cf.spec.max_items, tag_path=path)
                for elem in val:
                    _validate_typed_elem(cf, elem, label, path)
            else:
                if val is None:
                    if cf.spec.required:
                        raise SchemaError(f"{label}: required field cannot be None", tag_path=path)
                    continue
                _validate_typed_elem(cf, val, label, path)

    @classmethod
    def struct_spec(cls) -> StructSpec:
        cls._ttlv_resolve()
        assert cls._ttlv_spec is not None
        return cls._ttlv_spec

    @classmethod
    def all_specs(cls) -> tuple[StructSpec, ...]:
        """Return this struct and all transitively referenced StructSpecs, sorted by name."""
        by_name = _collect_transitive_specs(cls)
        return tuple(by_name[k] for k in sorted(by_name))

    @classmethod
    def schema_digest(cls) -> bytes:
        """Deterministic 32-byte SHA-256 over this struct and all nested StructSpecs."""
        return schema_digest(cls)

    def to_item(self, *, tag: int | None = None) -> Item:
        cls = type(self)
        spec = cls.struct_spec()
        root_tag = spec.tag if tag is None else int(tag)
        children: list[Item] = []
        for cf in cls._ttlv_wire_fields:
            val = getattr(self, cf.attr)
            if cf.spec.repeated:
                for elem in val:
                    children.append(_encode_elem(cf, elem))
            elif val is not None:
                children.append(_encode_elem(cf, val))
        return Item(root_tag, Type.STRUCTURE, tuple(children))

    def encode(self, *, limits: CodecLimits = DEFAULT_LIMITS) -> bytes:
        return encode(self.to_item(), limits=limits)

    @classmethod
    def from_item(cls: type[_S], item: Item, *, expected_tag: int | None = None) -> _S:
        return cls._from_item_at(item, expected_tag=expected_tag, path=())

    @classmethod
    def _from_item_at(
        cls: type[_S],
        item: Item,
        *,
        expected_tag: int | None,
        path: tuple[int, ...],
    ) -> _S:
        spec = cls.struct_spec()
        want_tag = spec.tag if expected_tag is None else int(expected_tag)
        here = path + (item.tag,)
        if item.type is not Type.STRUCTURE or item.tag != want_tag:
            raise SchemaError(
                f"{spec.name}: expected STRUCTURE tag 0x{want_tag:06x}, "
                f"got {item.type.name} 0x{item.tag:06x}",
                tag_path=here,
            )

        by_tag = cls._ttlv_by_tag
        singletons: dict[str, Any] = {}
        buckets: dict[str, list[Any]] = {}
        prev_tag = -1

        for child in item.value:
            cpath = here + (child.tag,)
            if child.tag < prev_tag:
                raise SchemaError(
                    f"{spec.name}: tag 0x{child.tag:06x} out of canonical order after 0x{prev_tag:06x}",
                    tag_path=cpath,
                )
            prev_tag = child.tag

            cf = by_tag.get(child.tag)
            if cf is None:
                raise SchemaError(f"{spec.name}: unknown tag 0x{child.tag:06x}", tag_path=cpath)

            if child.type is not cf.spec.type:
                raise SchemaError(
                    f"{spec.name}.{cf.attr}: expected {cf.spec.type.name}, got {child.type.name}",
                    tag_path=cpath,
                )

            if cf.struct_cls is not None:
                val: Any = cf.struct_cls._from_item_at(child, expected_tag=child.tag, path=here)
            elif cf.enum_cls is not None:
                if child.value not in cf.spec.enum_values:
                    raise SchemaError(
                        f"{spec.name}.{cf.attr}: enum value {child.value} not allowed",
                        tag_path=cpath,
                    )
                val = cf.enum_cls(child.value)
            else:
                val = child.value

            if cf.spec.repeated:
                bucket = buckets.setdefault(cf.attr, [])
                bucket.append(val)
                if cf.spec.max_items is not None and len(bucket) > cf.spec.max_items:
                    raise SchemaError(
                        f"{spec.name}.{cf.attr}: exceeds max_items {cf.spec.max_items}",
                        tag_path=cpath,
                    )
            else:
                if cf.attr in singletons:
                    raise SchemaError(
                        f"{spec.name}.{cf.attr}: duplicate singleton tag 0x{child.tag:06x}",
                        tag_path=cpath,
                    )
                singletons[cf.attr] = val

        kwargs: dict[str, Any] = {}
        for cf in cls._ttlv_compiled:
            cpath = here + (cf.spec.tag,)
            if cf.spec.repeated:
                items = tuple(buckets.get(cf.attr, ()))
                if cf.spec.required and not items:
                    raise SchemaError(f"{spec.name}.{cf.attr}: missing required repeated field", tag_path=cpath)
                kwargs[cf.attr] = items
            else:
                if cf.attr not in singletons:
                    if cf.spec.required:
                        raise SchemaError(f"{spec.name}.{cf.attr}: missing required field", tag_path=cpath)
                    kwargs[cf.attr] = None
                else:
                    kwargs[cf.attr] = singletons[cf.attr]

        return cls(**kwargs)

    @classmethod
    def decode(
        cls: type[_S],
        raw: bytes | bytearray | memoryview,
        *,
        limits: CodecLimits = DEFAULT_LIMITS,
    ) -> _S:
        return cls.from_item(decode(raw, limits=limits))


def _validate_typed_elem(cf: _CompiledField, val: Any, label: str, path: tuple[int, ...]) -> None:
    if cf.struct_cls is not None:
        if not isinstance(val, cf.struct_cls):
            raise SchemaError(
                f"{label}: expected {cf.struct_cls.__name__}, got {type(val).__name__}",
                tag_path=path,
            )
        return
    if cf.enum_cls is not None:
        if not isinstance(val, cf.enum_cls):
            raise SchemaError(
                f"{label}: expected {cf.enum_cls.__name__}, got {type(val).__name__}",
                tag_path=path,
            )
    _validate_scalar(cf.spec, val, label, path)


def _encode_elem(cf: _CompiledField, val: Any) -> Item:
    if cf.struct_cls is not None:
        return val.to_item(tag=cf.spec.tag)
    if cf.spec.type is Type.ENUMERATION:
        return Item(cf.spec.tag, Type.ENUMERATION, int(val))
    return Item(cf.spec.tag, cf.spec.type, val)


def _collect_transitive_specs(root: type[TTLVStruct]) -> dict[str, StructSpec]:
    specs: dict[str, StructSpec] = {}
    stack: list[type[TTLVStruct]] = [root]
    while stack:
        cur = stack.pop()
        spec = cur.struct_spec()
        if spec.name in specs:
            if specs[spec.name] != spec:
                raise SchemaError(f"conflicting StructSpec definitions for {spec.name!r}")
            continue
        specs[spec.name] = spec
        for cf in cur._ttlv_compiled:
            if cf.struct_cls is not None:
                stack.append(cf.struct_cls)
    return specs


def schema_digest(root: type[TTLVStruct]) -> bytes:
    """Compute the deterministic SHA-256 digest of a TTLVStruct and all nested StructSpecs."""
    if not (isinstance(root, type) and issubclass(root, TTLVStruct) and not root._ttlv_abstract):
        raise SchemaError(f"expected concrete TTLVStruct subclass, got {root!r}")
    specs = _collect_transitive_specs(root)
    root_name = root.struct_spec().name
    h = hashlib.sha256(SCHEMA_DIGEST_DOMAIN)
    h.update(root_name.encode("utf-8") + b"\x00")
    for name in sorted(specs):
        raw = encode(specs[name].to_item())
        h.update(len(raw).to_bytes(4, "big"))
        h.update(raw)
    return h.digest()
