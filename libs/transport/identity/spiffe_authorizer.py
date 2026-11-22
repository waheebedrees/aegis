"""SPIFFE identity authorization — ACL factories.

An `Authorizer` answers one question: "given a peer whose identity has
*already been certified*, is that identity allowed?" It does not verify
certs, check chain, or extract the SPIFFE URI — the TLS stack and
`SpiffeAdapter` do that.

Design rules:
  * Fail-closed. Only `True` (identity check, not truthiness) accepts.
  * Validate at construction. A typo in an allowlist must fail at
    startup, not silently deny (or silently allow) at runtime.
  * No I/O, no exceptions. Factories raise `ValueError` for bad input;
    the returned callable only returns `bool`.


SPIFFE peer verification for mTLS sessions.

`SpiffeAdapter` implements `PeerVerifier` from `libs.transport.tls`. It
runs *after* the TLS stack has verified the chain and validity window,
so its job is only identity + policy:

    1. Cert carries exactly one SPIFFE URI SAN.
    2. That SAN is structurally valid.
    3. It belongs to our trust domain.
    4. It is not our own identity (no self-loop).
    5. If a target is pinned, it matches.
    6. The Authorizer accepts it.

Every step fails closed. There is no branch where a malformed cert or a
denied identity is treated as "probably fine".
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from cryptography import x509
from libs.proto.errors import TLSSetupError

__all__ = [
    "DENY_ALL",
    "SPIFFE_PREFIX",
    "Authorizer",
    "SpiffeAdapter",
    "authorize_id",
    "authorize_member_of",
    "authorize_one_of",
    "extract_spiffe_id",
    "make_adapter",
    "validate_spiffe_id",
    "validate_trust_domain",
]
SPIFFE_PREFIX = "spiffe://"
DEFAULT_TRUST_DOMAIN = "aegis"
_MAX_SPIFFE_URI = 2048
_MAX_TRUST_DOMAIN = 255


Authorizer = Callable[[str], bool]


def _reject_bad_chars(uri: str) -> None:
    if len(uri) > _MAX_SPIFFE_URI:
        raise ValueError(f"SPIFFE ID exceeds {_MAX_SPIFFE_URI} bytes")
    for c in uri:
        o = ord(c)
        if o <= 0x20 or o >= 0x7F:
            raise ValueError("SPIFFE ID must contain only printable ASCII")
    for bad in ("?", "#", "@", "%"):
        if bad in uri:
            raise ValueError(
                f"SPIFFE ID must not contain {bad!r} (userinfo, escapes, query, or fragment)"
            )


def _split_spiffe(uri: str) -> tuple[str, str]:
    if not isinstance(uri, str) or not uri.startswith(SPIFFE_PREFIX):
        raise ValueError(f"not a SPIFFE ID: {uri!r}")
    _reject_bad_chars(uri)
    rest = uri[len(SPIFFE_PREFIX) :]
    trust_domain, sep, path = rest.partition("/")
    if not trust_domain or len(trust_domain) > _MAX_TRUST_DOMAIN:
        raise ValueError("SPIFFE ID trust domain missing or too long")
    if not sep or not path:
        raise ValueError("SPIFFE ID requires a workload path")
    if trust_domain != trust_domain.lower():
        raise ValueError("SPIFFE trust domain must be lowercase")
    for seg in path.split("/"):
        if seg in ("", ".", ".."):
            raise ValueError(f"SPIFFE ID has invalid path segment: {seg!r}")
    return trust_domain, path


def validate_spiffe_id(uri: str) -> str:
    """Return `uri` unchanged if it is a well-formed SPIFFE ID, else raise.

    Raising `ValueError` here means the caller's configuration is wrong —
    this is not a peer error.
    """
    _split_spiffe(uri)
    return uri


def validate_trust_domain(td: str) -> str:
    """Return `td` if it is a bare lowercase authority, else raise.

    A trust domain is the authority part *only*: no scheme, no path, no
    trailing slash. Pass `"aegis"` or `"aegis.example"`, not
    `"spiffe://aegis"` — that would silently produce a prefix that never
    matches any real peer.
    """
    if not isinstance(td, str) or not td:
        raise ValueError("trust domain must be a non-empty string")
    if "/" in td:
        raise ValueError("trust domain must not contain '/'")
    if td != td.lower():
        raise ValueError("trust domain must be lowercase")
    if len(td) > _MAX_TRUST_DOMAIN:
        raise ValueError(f"trust domain exceeds {_MAX_TRUST_DOMAIN} bytes")
    for c in td:
        o = ord(c)
        if o <= 0x20 or o >= 0x7F:
            raise ValueError("trust domain must be printable ASCII")
    return td


def authorize_id(spiffe_id: str) -> Authorizer:
    """Accept exactly one SPIFFE ID.

    Use this on a client that dials one known server, or on a server
    that admits a single peer. The typo case is fatal at construction:
    a malformed `spiffe_id` raises here rather than producing an
    Authorizer that silently denies every real peer.
    """
    validate_spiffe_id(spiffe_id)
    return lambda peer: peer == spiffe_id


def authorize_one_of(ids: Iterable[str]) -> Authorizer:
    """Accept any of a fixed set of SPIFFE IDs.

    Empty input is an error, not "deny all" — use `DENY_ALL` if that is
    actually what you mean. Every entry is validated at construction so
    one bad entry cannot silently disable the rest.
    """
    try:
        raw = list(ids)
    except TypeError:
        raise ValueError("ids must be an iterable of SPIFFE ID strings") from None
    if not raw:
        raise ValueError(
            "empty allowlist; use authorize_member_of or DENY_ALL explicitly"
        )
    allowed: frozenset[str] = frozenset()
    for i in raw:
        if not isinstance(i, str):
            raise ValueError(f"SPIFFE ID must be str, got {type(i).__name__}")
        validate_spiffe_id(i)
        allowed = allowed | {i}
    return lambda peer: peer in allowed


def authorize_member_of(trust_domain: str) -> Authorizer:
    """Accept any workload in a trust domain.

    `trust_domain` must be a bare authority. The scheme-and-path typo
    (`"spiffe://aegis"`) that a reader is tempted to write is rejected at
    construction — otherwise it would produce a prefix
    (`"spiffe://spiffe://aegis/"`) that never matches and deny every
    peer forever.
    """
    validate_trust_domain(trust_domain)
    prefix = SPIFFE_PREFIX + trust_domain + "/"
    return lambda peer: peer.startswith(prefix)


def DENY_ALL(_peer: str) -> bool:
    """Explicit deny. Useful as a fail-closed default and in tests."""
    return False


def extract_spiffe_id(cert: x509.Certificate) -> str:
    """Extract the single SPIFFE URI SAN from an already-verified cert.

    "Already verified" means the TLS stack has done chain and validity
    checks; this function does not re-verify the cert. It only extracts
    and structurally validates the SAN. Non-SPIFFE URI SANs are ignored;
    every other SAN type is ignored.
    """
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        uris = san.value.get_values_for_type(x509.UniformResourceIdentifier)
    except x509.ExtensionNotFound:
        raise TLSSetupError(
            "SAN_MISSING", "peer certificate has no SAN extension"
        ) from None
    except Exception as exc:
        raise TLSSetupError("SAN_PARSE_FAILED", type(exc).__name__) from None

    spiffe = [u for u in uris if isinstance(u, str) and u.startswith(SPIFFE_PREFIX)]
    if len(spiffe) != 1:
        raise TLSSetupError(
            "SPIFFE_SAN_COUNT",
            f"expected exactly 1 SPIFFE URI SAN, got {len(spiffe)}",
        )
    try:
        validate_spiffe_id(spiffe[0])
    except ValueError as e:
        raise TLSSetupError("SPIFFE_SAN_INVALID", str(e)) from None
    return spiffe[0]


@dataclass(frozen=True, slots=True)
class SpiffeAdapter:
    """SPIFFE peer verifier. Frozen and slot-bound: safe to share
    across tasks and threads without locks. Construct once per expected
    peer identity and reuse across connections."""

    peer_id: str
    """Our own SPIFFE ID. Used only for the self-loop check."""

    authorize: Authorizer
    """Policy: given a verified peer SPIFFE ID, is it allowed?"""

    target_node_id: str | None = None
    """If set, the peer's ID must equal this exactly. Use on clients
    that dial one specific server. The target must lie inside
    `trust_domain`; otherwise no peer could ever satisfy both checks."""

    trust_domain: str = field(default=DEFAULT_TRUST_DOMAIN)
    """Bare lowercase authority. No scheme, no path, no trailing slash."""

    def __post_init__(self) -> None:
        # Reject misconfigured local identity at construction. If
        # `peer_id` were malformed, the self-loop check below could
        # never match a real peer and the session would silently admit
        # its own identity.
        try:
            validate_spiffe_id(self.peer_id)
        except ValueError as e:
            raise ValueError(f"peer_id: {e}") from None

        if not callable(self.authorize):
            raise TypeError("authorize must be callable")

        try:
            validate_trust_domain(self.trust_domain)
        except ValueError as e:
            raise ValueError(f"trust_domain: {e}") from None

        if self.target_node_id is not None:
            try:
                validate_spiffe_id(self.target_node_id)
            except ValueError as e:
                raise ValueError(f"target_node_id: {e}") from None

            # A target outside our trust domain can never match at
            # runtime (the trust-domain check fires first). Rejecting
            # here turns a "session always fails" mystery into a
            # startup-time ValueError.
            prefix = SPIFFE_PREFIX + self.trust_domain + "/"
            if not self.target_node_id.startswith(prefix):
                raise ValueError(
                    f"target_node_id {self.target_node_id!r} is outside "
                    f"trust_domain {self.trust_domain!r}"
                )

            # A target that equals our own ID is either misconfiguration
            # or a self-loop setup. The runtime self-loop check would
            # only fire *after* a successful handshake; catch it at
            # construction so no bytes go on the wire.
            if self.target_node_id == self.peer_id:
                raise ValueError(
                    "target_node_id equals peer_id; a session cannot connect to itself"
                )

    def verify_peer(self, cert: x509.Certificate) -> str:
        spiffe_id = extract_spiffe_id(cert)

        prefix = SPIFFE_PREFIX + self.trust_domain + "/"
        if not spiffe_id.startswith(prefix):
            raise TLSSetupError(
                "TRUST_DOMAIN",
                f"peer {spiffe_id!r} is outside trust domain {self.trust_domain!r}",
            )

        if spiffe_id == self.peer_id:
            raise TLSSetupError("SELF_LOOP", "peer SPIFFE ID equals our own")

        if self.target_node_id is not None and spiffe_id != self.target_node_id:
            raise TLSSetupError(
                "TARGET_MISMATCH",
                f"expected {self.target_node_id!r}, got {spiffe_id!r}",
            )

        try:
            allowed = self.authorize(spiffe_id)
        except Exception as exc:
            # Authorizer bugs are our bugs, not the peer's. Fail closed
            # and surface the type so a log grep finds the source.
            raise TLSSetupError("AUTHORIZER_RAISED", type(exc).__name__) from None
        if allowed is not True:
            # `is not True` — not `if not allowed`. An authorizer that
            # returns 1, "yes", or a truthy object is a bug; treat it as
            # a deny, not as an accept.
            raise TLSSetupError("NOT_AUTHORIZED", spiffe_id)

        return spiffe_id


def make_adapter(
    peer_id: str,
    authorize: Authorizer,
    target_node_id: str | None = None,
    *,
    trust_domain: str = DEFAULT_TRUST_DOMAIN,
) -> SpiffeAdapter:
    """Convenience wrapper mirroring the pre-split signature."""
    return SpiffeAdapter(
        peer_id=peer_id,
        authorize=authorize,
        target_node_id=target_node_id,
        trust_domain=trust_domain,
    )
