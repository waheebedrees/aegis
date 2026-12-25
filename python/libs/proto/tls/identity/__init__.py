"""SPIFFE identity verification and authorization for mTLS peers."""

from libs.proto.tls.identity.spiffe_authorizer import (
    DEFAULT_TRUST_DOMAIN,
    DENY_ALL,
    SPIFFE_PREFIX,
    Authorizer,
    SpiffeAdapter,
    authorize_id,
    authorize_member_of,
    authorize_one_of,
    extract_spiffe_id,
    make_adapter,
    validate_spiffe_id,
    validate_trust_domain,
)

__all__ = [
    "DEFAULT_TRUST_DOMAIN",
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
