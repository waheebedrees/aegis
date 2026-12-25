"""

Each test corresponds to an attack class that applies to Aegis's TLV.
These do NOT mirror HTTP attacks — they mirror the *logical* classes
that survive TLV's structural defenses.
"""

import pytest

from libs.proto.channel.headers import HeaderRegistry, HeaderSpec, HeaderScope as Scope
from libs.proto.channel.tlv import TLVEntry, TLV_CRITICAL
from libs.proto.errors import ProtocolError, Status


# ── Attack A: cross-scope tag confusion ─────────────────────────────


def test_hello_tag_rejected_in_message_scope():
    """A HELLO-only tag sent as an envelope header must fail closed."""
    reg = HeaderRegistry(
        [
            HeaderSpec(0x1000, min_bytes=1, max_bytes=64, scope=Scope.HELLO, name="AUTH_TOKEN"),
        ]
    )
    # Same registry used for MESSAGE decode (or a buggy caller passes it)
    raw = _tlv(0x1000, b"token", critical=True)
    with pytest.raises(ProtocolError) as ei:
        reg.decode(raw, max_bytes=4096, max_fields=32, scope=Scope.MESSAGE, context=1)
    assert "AUTH_TOKEN" in str(ei.value) or "not allowed" in str(ei.value)


def test_message_tag_rejected_in_hello_scope():
    """A MESSAGE-only tag sent in a HELLO extension must fail closed."""
    reg = HeaderRegistry(
        [
            HeaderSpec(0x1001, min_bytes=1, max_bytes=16, scope=Scope.MESSAGE, name="TRACE_ID"),
        ]
    )
    raw = _tlv(0x1001, b"trace", critical=True)
    with pytest.raises(ProtocolError):
        reg.decode(raw, max_bytes=4096, max_fields=32, scope=Scope.HELLO, context=None)


def test_same_tag_different_scope_different_spec():
    """The same numeric tag may carry different semantics in different
    scopes. Scope must be enforced at decode time."""
    hello_reg = HeaderRegistry(
        [
            HeaderSpec(0x1000, min_bytes=1, max_bytes=2048, scope=Scope.HELLO),
        ]
    )
    msg_reg = HeaderRegistry(
        [
            HeaderSpec(0x1000, min_bytes=1, max_bytes=16, scope=Scope.MESSAGE),
        ]
    )
    # 2000-byte value is valid in HELLO but not MESSAGE
    big = _tlv(0x1000, b"x" * 2000, critical=False)
    hello_reg.decode(big, max_bytes=4096, max_fields=32, scope=Scope.HELLO, context=None)  # OK
    with pytest.raises(ProtocolError):
        msg_reg.decode(big, max_bytes=4096, max_fields=32, scope=Scope.MESSAGE, context=1)


# ── Attack B: multi-entry validation completeness ───────────────────


def test_all_entries_validated_not_just_first():
    """A buggy validator that returns after the first entry would let
    malformed entries 2..N pass. Guard against regression."""
    reg = HeaderRegistry(
        [
            HeaderSpec(0x0001, min_bytes=2, max_bytes=2, name="STATUS"),
            HeaderSpec(0x0002, min_bytes=1, max_bytes=256, name="MESSAGE"),
            HeaderSpec(0x0003, min_bytes=1, max_bytes=128, name="SCHEMA_ID"),
        ]
    )
    # First entry valid; second entry TOO LONG
    raw = _tlv(0x0001, b"\x00\x00") + _tlv(0x0002, b"x" * 300) + _tlv(0x0003, b"schema")
    with pytest.raises(ProtocolError) as ei:
        reg.decode(raw, max_bytes=4096, max_fields=32, scope=Scope.TRAILER, context=2)
    assert "MESSAGE" in str(ei.value)


def test_first_entry_malformed_still_rejects():
    """If the first entry is invalid, later valid entries must not
    mask the failure."""
    reg = HeaderRegistry([HeaderSpec(0x0001, min_bytes=2, max_bytes=2)])
    raw = _tlv(0x0001, b"x") + _tlv(0x0002, b"ok")
    with pytest.raises(ProtocolError):
        reg.decode(raw, max_bytes=4096, max_fields=32)


# ── Attack C: empty vs absent ambiguity ─────────────────────────────


def test_core_tag_empty_value_rejected():
    """Core tags have min_bytes > 0, so empty is distinguishable from absent."""
    reg = HeaderRegistry([HeaderSpec(0x0001, min_bytes=2, max_bytes=2)])
    raw = _tlv(0x0001, b"")  # present but empty
    with pytest.raises(ProtocolError):
        reg.decode(raw, max_bytes=4096, max_fields=32)


# ── Attack D: reserved-as-known regression ──────────────────────────


def test_reserved_tags_not_in_default_message_registry():
    """Every tag marked 'reserved' must NOT be in MESSAGE_REGISTRY."""
    from libs.proto.channel.envelope import (
        MESSAGE_REGISTRY,
        _RESERVED_HEADER_TAGS,
    )

    for tag in _RESERVED_HEADER_TAGS:
        assert tag not in MESSAGE_REGISTRY, (
            f"{tag.name} is reserved but registered; critical uses would "
            "pass validation instead of failing closed"
        )


# ── Attack E: value validator enforced ──────────────────────────────


def test_validator_callable_rejects_bad_value():
    def _u16(value):
        if len(value) != 2:
            raise ValueError("u16")

    reg = HeaderRegistry(
        [
            HeaderSpec(0x0001, min_bytes=2, max_bytes=2, validate=_u16, name="STATUS"),
        ]
    )
    raw = _tlv(0x0001, b"\x00\x00\x00")  # 3 bytes; length bound catches it
    with pytest.raises(ProtocolError):
        reg.decode(raw, max_bytes=4096, max_fields=32)


def test_validator_exception_wrapped_as_protocol_error():
    def _always_fails(value):
        raise RuntimeError("intentional")

    reg = HeaderRegistry(
        [
            HeaderSpec(0x0001, min_bytes=0, max_bytes=10, validate=_always_fails),
        ]
    )
    raw = _tlv(0x0001, b"x")
    with pytest.raises(ProtocolError) as ei:
        reg.decode(raw, max_bytes=4096, max_fields=32)
    assert "RuntimeError" in str(ei.value)


# ── Attack F: outbound vs inbound status ────────────────────────────


def test_outbound_bad_header_is_invalid_argument():
    """Caller bug → INVALID_ARGUMENT. Peer bug → MALFORMED. Never mix."""
    reg = HeaderRegistry([HeaderSpec(0x0001, min_bytes=2, max_bytes=2)])
    bad = TLVEntry(0x0001, b"x")  # 1 byte, too short
    with pytest.raises(ProtocolError) as ei:
        reg.encode([bad], max_bytes=4096, max_fields=32, inbound=False)
    assert ei.value.status is Status.INVALID_ARGUMENT


def test_inbound_bad_header_is_malformed():
    reg = HeaderRegistry([HeaderSpec(0x0001, min_bytes=2, max_bytes=2)])
    raw = _tlv(0x0001, b"x")  # 1 byte, too short
    with pytest.raises(ProtocolError) as ei:
        reg.decode(raw, max_bytes=4096, max_fields=32)
    assert ei.value.status is Status.MALFORMED


# ── Attack G: ordering / duplicate ──────────────────────────────────


def test_duplicate_tag_rejected():
    reg = HeaderRegistry([HeaderSpec(0x0001, min_bytes=1, max_bytes=10)])
    raw = _tlv(0x0001, b"a") + _tlv(0x0001, b"b")
    with pytest.raises(ProtocolError):
        reg.decode(raw, max_bytes=4096, max_fields=32)


def test_out_of_order_tag_rejected():
    reg = HeaderRegistry(
        [
            HeaderSpec(0x0001, min_bytes=1, max_bytes=10),
            HeaderSpec(0x0002, min_bytes=1, max_bytes=10),
        ]
    )
    raw = _tlv(0x0002, b"b") + _tlv(0x0001, b"a")  # descending
    with pytest.raises(ProtocolError):
        reg.decode(raw, max_bytes=4096, max_fields=32)


# ── helper ──────────────────────────────────────────────────────────

import struct

_TLV = struct.Struct(">HBH")


def _tlv(tag: int, value: bytes, *, critical: bool = False) -> bytes:
    flags = TLV_CRITICAL if critical else 0
    return _TLV.pack(tag, flags, len(value)) + value


def test_scope_mismatch_fails_closed():
    """A TRAILER-scoped header must be rejected in a MESSAGE decode."""
    from libs.proto.channel.envelope import MESSAGE_REGISTRY, MsgType

    status = TLVEntry(0x0001, b"\x00\x00", critical=True)  # STATUS, TRAILER
    with pytest.raises(ProtocolError) as ei:
        MESSAGE_REGISTRY.encode(
            [status],
            max_bytes=4096,
            max_fields=32,
            scope=Scope.MESSAGE,  # wrong scope
            context=int(MsgType.DATA),
        )
    assert "TRAILER" in str(ei.value) or "STATUS" in str(ei.value)


def test_hello_scope_rejects_envelope_headers():
    """A HELLO_REGISTRY entry must not validate in a MESSAGE scope."""
    import struct
    from libs.proto.channel.tlv import TLV_CRITICAL
    from libs.proto.errors import ProtocolError

    hello_only = HeaderRegistry(
        [
            HeaderSpec(0x1000, 1, 64, scope=Scope.HELLO, name="HELLO_ONLY"),
        ]
    )

    # Raw TLV: tag=0x1000, flags=CRITICAL, length=1, value=b"x"
    raw = struct.pack(">HBH", 0x1000, TLV_CRITICAL, 1) + b"x"

    with pytest.raises(ProtocolError) as ei:
        hello_only.decode(
            raw,  # ← actual entry, not b""
            max_bytes=4096,
            max_fields=32,
            scope=Scope.MESSAGE,  # ← wrong scope for 0x1000
        )
    assert "HELLO_ONLY" in str(ei.value) or "not allowed" in str(ei.value)


def test_validator_rejects_non_ascii_message():
    """MESSAGE validator rejects non-ASCII before it hits the wire."""
    from libs.proto.channel.envelope import (
        MESSAGE_REGISTRY,
        MsgType,
        make_end_headers,
    )

    # make_end_headers sanitizes to ASCII, so build a raw entry.
    bad = TLVEntry(0x0002, b"\xc3\xa9", critical=False)  # "é" in UTF-8
    with pytest.raises(ProtocolError):
        MESSAGE_REGISTRY.encode(
            [bad],
            max_bytes=4096,
            max_fields=32,
            scope=Scope.TRAILER,
            context=int(MsgType.END),
        )
