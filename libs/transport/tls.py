"""mTLS handshake verification, SPIFFE identity,
and one-way separation of the TLS exporter into independent secrets.

Fail-closed rules:
  * TLS 1.3 only. The RFC 9266 exporter binding is only sound on 1.2 with
    extended master secret, which cannot be verified from Python, so 1.2 is
    not offered as an option at all.
  * The SSLObject's context must be inspectable AND CERT_REQUIRED, and the
    stack must report a verified peer certificate. Neither check degrades to
    "skip" when an attribute is missing.
  * Separate stream secrets per direction, so a peer cannot replay our own
    chunks back at us.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import ssl
import time
from dataclasses import dataclass, field
from datetime import UTC
from typing import Protocol, runtime_checkable

from cryptography import x509
from libs.proto.crypto.kdf import SessionSecrets, derive_session_secrets
from libs.proto.errors import TLSSetupError
from libs.transport.identity import DEFAULT_TRUST_DOMAIN, SPIFFE_PREFIX

__all__ = [
    "ALPN",
    "DEFAULT_TLS_POLICY",
    "EXPORTER_CONTEXT",
    "EXPORTER_LABEL",
    "EXPORTER_LENGTH",
    "SUPPORTED_TLS_VERSIONS",
    "TRUST_DOMAIN",
    "URI_PREFIX",
    "PeerVerifier",
    "SessionSecrets",
    "TlsConnection",
    "TlsPolicy",
    "cert_validity",
    "split_exporter",
]


# ALPN is a *string*. set_alpn_protocols() requires Iterable[str] and
# selected_alpn_protocol() returns str | None. Never make this bytes.
ALPN = "aegis/v1"
TRUST_DOMAIN = DEFAULT_TRUST_DOMAIN
URI_PREFIX = SPIFFE_PREFIX

# RFC 9266 section 3 channel-binding exporter parameters.
EXPORTER_LABEL = b"EXPORTER-Channel-Binding"
EXPORTER_CONTEXT = b""  # RFC 9266: empty context, use_context=1
EXPORTER_LENGTH = 32

SUPPORTED_TLS_VERSIONS: frozenset[str] = frozenset({"TLSv1.3"})
_FORBIDDEN_CIPHER_TOKENS = (
    "NULL",
    "ANON",
    "EXPORT",
    "RC4",
    "3DES",
    "DES",
    "MD5",
    "CBC",
)


@dataclass(frozen=True, slots=True)
class TlsPolicy:
    """Immutable local transport policy."""

    allowed_versions: frozenset[str] = SUPPORTED_TLS_VERSIONS
    allowed_alpns: tuple[str, ...] = (ALPN,)
    exporter_label: bytes = EXPORTER_LABEL
    exporter_context: bytes = EXPORTER_CONTEXT
    clock_skew_s: float = 30.0

    def __post_init__(self) -> None:
        if not self.allowed_versions or not (
            self.allowed_versions <= SUPPORTED_TLS_VERSIONS
        ):
            raise ValueError(
                f"only {sorted(SUPPORTED_TLS_VERSIONS)} are supported; "
                f"got {sorted(self.allowed_versions)!r}"
            )
        if not self.allowed_alpns or any(
            not isinstance(a, str) or not a or not a.isascii() or len(a) > 255
            for a in self.allowed_alpns
        ):
            raise ValueError("allowed_alpns must be non-empty ASCII strings")
        if not isinstance(self.exporter_label, bytes) or not self.exporter_label:
            raise ValueError("exporter_label must be non-empty bytes")
        if not isinstance(self.exporter_context, bytes):
            raise ValueError("exporter_context must be bytes")
        if (
            type(self.clock_skew_s) not in (int, float)
            or not 0 <= self.clock_skew_s <= 300
        ):
            raise ValueError("clock_skew_s must be a number in 0..300")


DEFAULT_TLS_POLICY = TlsPolicy()


@runtime_checkable
class PeerVerifier(Protocol):
    """Local peer-certificate verifier."""

    def verify_peer(self, cert: x509.Certificate) -> str: ...


def cert_validity(cert: x509.Certificate) -> tuple[float, float]:
    """Return (not_before, not_after) as POSIX UTC seconds."""
    try:
        nb = cert.not_valid_before_utc
        na = cert.not_valid_after_utc
    except AttributeError:
        nb = cert.not_valid_before.replace(tzinfo=UTC)
        na = cert.not_valid_after.replace(tzinfo=UTC)
    return nb.timestamp(), na.timestamp()


def split_exporter(raw_exporter: bytes, *, alpn: str = ALPN) -> SessionSecrets:
    """HKDF-style split of the raw 32-byte exporter into three secrets.
    One-way domain separation: recording channel_binding in PoPs or audit logs
    reveals nothing about either stream secret, and the two directions are
    independent so chunks cannot be reflected.
    this method Deprecated so we keep if as references
    """
    if (
        not isinstance(raw_exporter, (bytes, bytearray))
        or len(raw_exporter) != EXPORTER_LENGTH
    ):
        raise TLSSetupError("raw exporter must be exactly 32 bytes")
    if not isinstance(alpn, str) or not alpn.isascii() or not alpn:
        raise TLSSetupError("alpn must be a non-empty ASCII string")
    salt = b"aegis-exporter-root-v4:" + alpn.encode("ascii")
    prk = hmac.new(salt, bytes(raw_exporter), hashlib.sha256).digest()
    return SessionSecrets(
        channel_binding=hmac.new(prk, b"aegis-cb-v4\x01", hashlib.sha256).digest(),
        stream_ikm_c2s=hmac.new(
            prk, b"aegis-stream-c2s-v4\x02", hashlib.sha256
        ).digest(),
        stream_ikm_s2c=hmac.new(
            prk, b"aegis-stream-s2c-v4\x03", hashlib.sha256
        ).digest(),
    )


def _derive_session_secrets(
    sslsock: ssl.SSLObject,
    policy: TlsPolicy,
    alpn: str,
) -> SessionSecrets:
    """Derive and immediately consume the TLS exporter.

    The raw 32-byte exporter is never returned, stored, or passed across an
    API boundary. It lives only inside this function as a mutable buffer,
    which is zeroed in `finally` before the function returns.

    CPython limitation: `native_exporter` returns an immutable `bytes`
    object, which may remain in memory until garbage collection. The
    `bytearray` we control is scrubbed, but the caller of `native_exporter`
    cannot zero the original `bytes`. If the threat model requires strict
    zeroization, change `native_exporter` to write into a caller-supplied
    `bytearray` and call it with `bytearray(EXPORTER_LENGTH)`.
    """
    from libs.proto.crypto._exporter import ChannelBindingError, native_exporter

    try:
        raw = native_exporter(
            sslsock,
            EXPORTER_LENGTH,
            policy.exporter_label,
            context=policy.exporter_context,
        )
    except ChannelBindingError as exc:
        raise TLSSetupError(code=exc.code, detail=exc.detail) from exc

    if not isinstance(raw, (bytes, bytearray)) or len(raw) != EXPORTER_LENGTH:
        raise TLSSetupError("exporter must return exactly 32 raw bytes")

    # Copy into a scrubable buffer, then drop the last reference to the
    # immutable original. From this point on, the only reachable copy is
    # `scratch`, which we zero in `finally`.
    scratch = bytearray(raw)
    del raw
    try:
        return derive_session_secrets(scratch, alpn=alpn)
    finally:
        # Zero the buffer we own. `prk` is `bytes` and cannot be scrubbed,
        # but it goes out of scope when this frame exits. The three derived
        # outputs are the only secrets that leave this function.
        scratch[:] = b"\x00" * EXPORTER_LENGTH


@dataclass(frozen=True, slots=True)
class TlsConnection:
    """Immutable snapshot of a verified peer identity and separated secrets."""

    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    tls_object: object = field(repr=False)
    peer_id: str
    alpn: str
    tls_version: str
    secrets: SessionSecrets = field(repr=False)
    not_before: float
    not_after: float

    @property
    def channel_binding(self) -> bytes:
        """Public channel-binding bytes. Never exposes a stream secret."""
        return self.secrets.channel_binding

    @classmethod
    def wrap(
        cls,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        adapter: PeerVerifier,
        policy: TlsPolicy = DEFAULT_TLS_POLICY,
        now: float | None = None,
    ) -> TlsConnection:
        """Verify a completed TLS handshake; close the writer on any failure."""
        try:
            return cls._verify(
                reader,
                writer,
                adapter=adapter,
                policy=policy,
                now=time.time() if now is None else now,
            )
        except TLSSetupError:
            writer.close()
            raise
        except BaseException as exc:
            writer.close()
            if isinstance(exc, Exception):
                raise TLSSetupError(type(exc).__name__) from exc
            raise

    @classmethod
    async def awrap(
        cls,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        adapter: PeerVerifier,
        policy: TlsPolicy = DEFAULT_TLS_POLICY,
        now: float | None = None,
    ) -> TlsConnection:
        """Async variant of wrap that also awaits transport close on failure."""
        try:
            return cls.wrap(
                reader,
                writer,
                adapter=adapter,
                policy=policy,
                now=now,
            )
        except BaseException:
            with contextlib.suppress(Exception):
                await writer.wait_closed()
            raise

    @classmethod
    def _verify(
        cls,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        adapter: PeerVerifier,
        policy: TlsPolicy,
        now: float,
    ) -> TlsConnection:
        """Check order, cheapest first, no fail-open branch:
        1. TLS present and a cipher negotiated (handshake complete)
        2. Cipher not on the forbidden list
        3. TLS version in the allowed set
        4. ALPN negotiated and allowed
        5. Context inspectable AND CERT_REQUIRED
        6. Stack reports a verified peer certificate (dict + DER)
        7. Certificate validity window with bounded skew
        8. Peer identity, trust domain, ACL, expected-peer pin
        9. Exporter extraction and one-way split; raw exporter discarded
        """
        if not isinstance(adapter, PeerVerifier):
            raise TLSSetupError("adapter must implement verify_peer")

        sslsock = writer.get_extra_info("ssl_object")
        if not isinstance(sslsock, ssl.SSLObject):
            raise TLSSetupError(code="SOCKET_NOT_TLS", detail="socket is not TLS")

        # 1-2. Handshake complete and acceptable cipher.
        cipher_info = sslsock.cipher()
        if not cipher_info or not cipher_info[0]:
            raise TLSSetupError("NO_CIPHER", "no cipher negotiated")
        cipher_upper = str(cipher_info[0]).upper()
        if any(tok in cipher_upper for tok in _FORBIDDEN_CIPHER_TOKENS):
            raise TLSSetupError(
                "FORBIDDEN_CIPHER", f"forbidden cipher: {cipher_info[0]}"
            )

        # 3. TLS version.
        version = sslsock.version()
        if version not in policy.allowed_versions:
            raise TLSSetupError(
                "TLS_VERSION",
                f"TLS version {version!r} not in {sorted(policy.allowed_versions)}",
            )

        # 4. ALPN.
        negotiated_alpn = sslsock.selected_alpn_protocol()
        if negotiated_alpn is None or negotiated_alpn not in policy.allowed_alpns:
            raise TLSSetupError(
                "ALPN",
                f"ALPN mismatch: got {negotiated_alpn!r}, allowed {policy.allowed_alpns!r}",
            )

        # 5. Strict mTLS context mode. Missing context is fatal, not skipped:
        #    getpeercert() returns an attacker-supplied cert under CERT_NONE.
        ctx = getattr(sslsock, "context", None)
        if not isinstance(ctx, ssl.SSLContext):
            raise TLSSetupError("TLS_CONTEXT", "TLS context is not inspectable")
        if ctx.verify_mode != ssl.CERT_REQUIRED:
            raise TLSSetupError(
                "VERIFY_MODE", "SSLContext.verify_mode must be CERT_REQUIRED"
            )
        if ctx.check_hostname:
            # SPIFFE identity is URI-SAN based; DNS hostname checking must be
            # off, and leaving it on silently changes which SANs matter.
            raise TLSSetupError(
                "CHECK_HOSTNAME", "check_hostname must be False for SPIFFE mTLS"
            )

        # 6. Verified peer certificate. The dict form is empty unless OpenSSL
        #    actually completed chain verification; the DER form is not.
        if not sslsock.getpeercert():
            raise TLSSetupError(
                "PEER_NOT_VERIFIED", "peer certificate not verified by TLS stack"
            )
        der = sslsock.getpeercert(binary_form=True)
        if not der:
            raise TLSSetupError("PEER_NO_CERT", "no peer certificate presented")
        try:
            cert = x509.load_der_x509_certificate(der)
        except Exception as exc:
            raise TLSSetupError(
                "CERT_PARSE", f"peer certificate DER parse failed: {type(exc).__name__}"
            ) from None

        # 7. Validity window.
        not_before, not_after = cert_validity(cert)
        if not_after <= not_before:
            raise TLSSetupError(
                "CERT_EMPTY_VALIDITY", "peer certificate has an empty validity window"
            )
        if now + policy.clock_skew_s < not_before:
            raise TLSSetupError("CERT_NOT_YET_VALID", "peer certificate not yet valid")
        if now - policy.clock_skew_s > not_after:
            raise TLSSetupError("CERT_EXPIRED", "peer certificate expired")

        # 8. Identity and authorization.
        peer_id = adapter.verify_peer(cert)
        if not isinstance(peer_id, str) or not peer_id:
            raise TLSSetupError("SAN_MISSING", "verifier returned an invalid peer id")
        # 9. Exporter split. The raw exporter never leaves this frame.
        secrets_ = _derive_session_secrets(sslsock, policy, negotiated_alpn)

        return cls(
            reader=reader,
            writer=writer,
            tls_object=sslsock,
            peer_id=peer_id,
            alpn=negotiated_alpn,
            tls_version=version,
            secrets=secrets_,
            not_before=not_before,
            not_after=not_after,
        )
