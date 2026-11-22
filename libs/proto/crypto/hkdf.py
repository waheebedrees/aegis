"""RFC 5869 HKDF primitives.

HKDF-Extract and HKDF-Expand are independent primitives. This module
contains no protocol-specific key derivation; callers supply their own
salt and info.
"""

from __future__ import annotations

import hashlib
import hmac


def _resolve_hash(hash_name: str) -> tuple[str, int]:
    """Validate a hash algorithm name and return (normalized_name, digest_size)."""
    if not isinstance(hash_name, str) or not hash_name:
        raise TypeError("hash_name must be a non-empty str")

    try:
        probe = hashlib.new(hash_name)
    except ValueError as exc:
        raise ValueError(f"unsupported hash algorithm: {hash_name!r}") from exc

    digest_size = probe.digest_size
    if type(digest_size) is not int or digest_size <= 0:
        raise ValueError(
            f"hash algorithm does not produce a fixed positive digest: {hash_name!r}"
        )

    return hash_name, digest_size


def hkdf_extract(
    ikm: bytes | bytearray | memoryview,
    salt: bytes | bytearray | memoryview | None = None,
    *,
    hash_name: str = "sha256",
) -> bytes:
    """HKDF-Extract(salt, IKM) -> PRK per RFC 5869 Section 2.2."""
    if not isinstance(ikm, (bytes, bytearray, memoryview)):
        raise TypeError("ikm must be bytes, bytearray, or memoryview")
    if salt is not None and not isinstance(salt, (bytes, bytearray, memoryview)):
        raise TypeError("salt must be bytes, bytearray, memoryview, or None")

    resolved_name, digest_size = _resolve_hash(hash_name)
    effective_salt = bytes(digest_size) if salt is None else bytes(salt)
    return hmac.new(effective_salt, ikm, resolved_name).digest()


def hkdf_expand(
    prk: bytes,
    info: bytes,
    length: int,
    *,
    hash_name: str = "sha256",
) -> bytes:
    """HKDF-Expand(PRK, info, L) -> OKM per RFC 5869 Section 2.3."""
    if not isinstance(prk, bytes):
        raise TypeError("prk must be bytes")
    if not isinstance(info, bytes):
        raise TypeError("info must be bytes")
    if type(length) is not int:
        raise TypeError("length must be an int")
    if length < 0:
        raise ValueError("length must be non-negative")

    resolved_name, hash_len = _resolve_hash(hash_name)
    max_len = 255 * hash_len
    if length > max_len:
        raise ValueError(f"length {length} exceeds RFC 5869 maximum {max_len}")

    if length == 0:
        return b""
    if not prk:
        raise ValueError("prk must not be empty")

    okm = bytearray()
    previous = b""
    blocks = (length + hash_len - 1) // hash_len

    for counter in range(1, blocks + 1):
        previous = hmac.new(
            prk,
            previous + info + bytes((counter,)),
            resolved_name,
        ).digest()
        okm.extend(previous)

    return bytes(okm[:length])


def hkdf(
    ikm: bytes,
    *,
    salt: bytes | None = None,
    info: bytes = b"",
    length: int,
    hash_name: str = "sha256",
) -> bytes:
    """Run HKDF-Extract followed by HKDF-Expand."""
    prk = hkdf_extract(ikm, salt=salt, hash_name=hash_name)
    return hkdf_expand(prk, info=info, length=length, hash_name=hash_name)
