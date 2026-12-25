"""Unified TTLV MetaTag partition (0x010001..0x01007F). Stdlib only."""

from collections.abc import Mapping
import enum
from typing import Any, Final

from libs.proto.codecs.ttlv import Item, TTLVError, Type

__all__ = [
    "ALL_META_TAGS",
    "MetaTag",
    "opt_child",
    "partition_children",
    "req_child",
]


@enum.unique
class MetaTag(enum.IntEnum):
    # Outer untrusted signed advertisement envelope
    SIGNED_CATALOG        = 0x010001
    SIGNER_ID             = 0x010002
    CERT_DER              = 0x010003
    TBS_BYTES             = 0x010004
    SIGNATURE             = 0x010005

    # Authenticated advertisement body (TBS)
    CATALOG_TBS           = 0x010008
    CATALOG_VER           = 0x010009
    NODE_ID               = 0x01000A
    ISSUED_AT_US          = 0x01000C
    EXPIRES_AT_US         = 0x01000D
    DRAINING              = 0x01000E
    ENDPOINT_REF          = 0x01000F  # (METHOD_NAME, METHOD_DIGEST) pair in ads
    ROUTE_SPEC            = 0x010010
    ROUTE_KIND            = 0x010011
    ROUTE_TARGET          = 0x010012
    ROUTE_PRIORITY        = 0x010013
    ENDPOINT_DIGEST       = 0x010014

    # Schema: Struct & Field specs
    STRUCT_SPEC           = 0x010020
    STRUCT_NAME           = 0x010021
    STRUCT_TAG            = 0x010022
    STRUCT_EXTENSIBLE     = 0x010023
    MAX_UNKNOWN_FIELDS    = 0x010024
    RESERVED_TAG          = 0x010025
    RESERVED_NAME         = 0x010026

    FIELD_SPEC            = 0x010030
    FIELD_NAME            = 0x010031
    FIELD_TAG             = 0x010032
    FIELD_TYPE            = 0x010033
    FIELD_REQUIRED        = 0x010034
    FIELD_REPEATED        = 0x010035
    FIELD_REF_NAME        = 0x010036
    FIELD_MIN_INT         = 0x010037
    FIELD_MAX_INT         = 0x010038
    FIELD_MIN_LEN         = 0x010039
    FIELD_MAX_LEN         = 0x01003A
    FIELD_MIN_ITEMS       = 0x01003B
    FIELD_MAX_ITEMS       = 0x01003C
    FIELD_ENUM_VAL        = 0x01003D

    # Contract: Auth & Method specs
    AUTH_SPEC             = 0x010050
    AUTH_KIND             = 0x010051
    AUTH_CAPABILITY       = 0x010052
    AUTH_REQUIRE_POP      = 0x010053
    AUTH_FORBID_ROOT      = 0x010054

    METHOD_SPEC           = 0x010060
    METHOD_NAME           = 0x010061
    METHOD_MODE           = 0x010062
    REQ_STRUCT            = 0x010063
    REQ_DIGEST            = 0x010064
    RESP_STRUCT           = 0x010065
    RESP_DIGEST           = 0x010066
    METHOD_AUTH           = 0x010067
    METHOD_EFFECT         = 0x010068
    METHOD_IDEMPOTENCY    = 0x010069
    METHOD_MAX_REQ        = 0x01006A
    METHOD_MAX_RSP        = 0x01006B
    METHOD_DEADLINE_MS    = 0x01006C
    METHOD_SCOPE          = 0x01006D
    METHOD_INITIAL_CREDIT = 0x01006E


ALL_META_TAGS: Final[frozenset[int]] = frozenset(int(t) for t in MetaTag)


def partition_children(
    item: Item,
    expected_root: MetaTag,
    *,
    allowed: frozenset[int],
    repeatable: frozenset[int] = frozenset(),
) -> tuple[dict[int, Item], dict[int, list[Item]]]:
    """Partition STRUCTURE children into singletons and repeated lists, rejecting disallowed tags."""
    if item.tag != int(expected_root) or item.type is not Type.STRUCTURE:
        raise TTLVError(f"expected {expected_root.name} STRUCTURE", tag_path=(item.tag,))
    singletons: dict[int, Item] = {}
    repeated: dict[int, list[Item]] = {}
    for child in item.value:
        if child.tag not in allowed:
            raise TTLVError(
                f"disallowed meta-tag 0x{child.tag:06x} in {expected_root.name}",
                tag_path=(item.tag, child.tag),
            )
        if child.tag in repeatable:
            repeated.setdefault(child.tag, []).append(child)
        else:
            if child.tag in singletons:
                raise TTLVError(
                    f"duplicate singleton {MetaTag(child.tag).name}",
                    tag_path=(item.tag, child.tag),
                )
            singletons[child.tag] = child
    return singletons, repeated


def req_child(m: Mapping[int, Item], tag: MetaTag, expected: Type) -> Any:
    it = m.get(int(tag))
    if it is None:
        raise TTLVError(f"missing required meta-field {tag.name}", tag_path=(int(tag),))
    if it.type is not expected:
        raise TTLVError(
            f"{tag.name}: expected {expected.name}, got {it.type.name}",
            tag_path=(int(tag),),
        )
    return it.value


def opt_child(m: Mapping[int, Item], tag: MetaTag, expected: Type, default: Any = None) -> Any:
    it = m.get(int(tag))
    if it is None:
        return default
    if it.type is not expected:
        raise TTLVError(
            f"{tag.name}: expected {expected.name}, got {it.type.name}",
            tag_path=(int(tag),),
        )
    return it.value



