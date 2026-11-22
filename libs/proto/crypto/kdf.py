"""Aegis session and stream key derivation built on RFC 5869 HKDF.

Protocol-specific. Consumes the 32-byte TLS exporter (via
libs.transport._exporter.derive_session_secrets) and produces the
per-purpose secrets Aegis streams use.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from libs.proto.crypto.hkdf import hkdf_expand, hkdf_extract

PROTOCOL_NAME = b"aegis"
KEY_SCHEDULE_VERSION = 1
HASH_NAME = "sha256"
SECRET_LENGTH = 32


@dataclass(frozen=True, slots=True)
class SessionSecrets:
    """Domain-separated session secrets derived from TLS exporter material."""

    channel_binding: bytes = field(repr=False)
    stream_ikm_c2s: bytes = field(repr=False)
    stream_ikm_s2c: bytes = field(repr=False)

    def for_role(self, is_client: bool) -> tuple[bytes, bytes]:
        """Return (send_ikm, recv_ikm) for this endpoint."""
        if type(is_client) is not bool:
            raise TypeError("is_client must be a bool")
        if is_client:
            return self.stream_ikm_c2s, self.stream_ikm_s2c
        return self.stream_ikm_s2c, self.stream_ikm_c2s


def _encode_session_info(purpose: bytes, alpn: bytes) -> bytes:
    """Encode length-prefixed, domain-separated HKDF info for session secrets."""
    if not isinstance(purpose, bytes):
        raise TypeError("purpose must be bytes")
    if not isinstance(alpn, bytes):
        raise TypeError("alpn must be bytes")
    if not purpose:
        raise ValueError("purpose must not be empty")
    if not alpn:
        raise ValueError("alpn must not be empty")
    if len(purpose) > 255 or len(alpn) > 255:
        raise ValueError("session info field exceeds 255 bytes")

    return (
        PROTOCOL_NAME
        + bytes((KEY_SCHEDULE_VERSION,))
        + bytes((len(alpn),))
        + alpn
        + bytes((len(purpose),))
        + purpose
    )


def derive_session_secrets(
    exporter_material: bytes | bytearray,
    *,
    alpn: str,
) -> SessionSecrets:
    """Derive independent channel-binding and directional stream IKMs."""
    if not isinstance(exporter_material, (bytes, bytearray)):
        raise TypeError("exporter_material must be bytes, bytearray, or memoryview")
    if len(exporter_material) != SECRET_LENGTH:
        raise ValueError(f"exporter_material must be exactly {SECRET_LENGTH} bytes")
    if not isinstance(alpn, str):
        raise TypeError("alpn must be a str")
    if not alpn or not alpn.isascii():
        raise ValueError("alpn must be a non-empty ASCII string")

    alpn_bytes = alpn.encode("ascii")
    salt = b"aegis-session-v1:" + alpn_bytes
    prk = hkdf_extract(exporter_material, salt=salt, hash_name=HASH_NAME)

    return SessionSecrets(
        channel_binding=hkdf_expand(
            prk,
            info=_encode_session_info(b"channel-binding", alpn_bytes),
            length=SECRET_LENGTH,
            hash_name=HASH_NAME,
        ),
        stream_ikm_c2s=hkdf_expand(
            prk,
            info=_encode_session_info(b"stream-ikm-c2s", alpn_bytes),
            length=SECRET_LENGTH,
            hash_name=HASH_NAME,
        ),
        stream_ikm_s2c=hkdf_expand(
            prk,
            info=_encode_session_info(b"stream-ikm-s2c", alpn_bytes),
            length=SECRET_LENGTH,
            hash_name=HASH_NAME,
        ),
    )
