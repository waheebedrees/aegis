//! SPIFFE URI parsing, authorizers, and X.509-SVID SAN extraction.

use core::fmt;
use rustls::NamedGroup;
use std::{
    collections::{BTreeSet, HashSet},
    sync::Arc,
    time::Duration,
};

use aegis_crypto::Role;
use aegis_types::error::{AegisError, ErrorCode};
use rustls::CertificateError;

/// SPIFFE URI scheme prefix.
pub const SPIFFE_URI_PREFIX: &str = "spiffe://";

const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MIN_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(100);
const MAX_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_SESSION_LIFETIME: Duration = Duration::from_secs(86_400);

const MAX_SPIFFE_URI: usize = 2_048;
const MAX_TRUST_DOMAIN: usize = 255;
const MAX_CERT_DER_BYTES: usize = 16_384;
const MAX_KEY_DER_BYTES: usize = 16_384;
const MAX_ROOT_CERTS: usize = 64;
const MAX_CERT_CHAIN_LEN: usize = 8;
const MAX_ALLOWED_ALPNS: usize = 16;
const MAX_EXPORTER_LABEL_BYTES: usize = 255;
const MAX_EXPORTER_CONTEXT_BYTES: usize = 1_024;
const MAX_HANDSHAKE_IO_BYTES: usize = 65_536;
const MAX_ALLOWLIST_LEN: usize = 512;
const MAX_PEM_BYTES: usize = 524_288;
const MAX_ALLOWLIST: usize = 64;

/// Hop-mode ALPN.
pub const HOP_ALPN: &str = "aegis/v4-hop";
/// E2E-mode ALPN.
pub const E2E_ALPN: &str = "aegis/v4-e2e";
/// Hop-mode exporter label.
pub const HOP_EXPORTER_LABEL: &[u8] = b"EXPORTER-aegis-hop-v1";
/// E2E-mode exporter label.
pub const E2E_EXPORTER_LABEL: &[u8] = b"EXPORTER-aegis-e2e-v1";

// ECDSA-with-SHA256, ECDSA-with-SHA384, Ed25519.
const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_ED25519: &str = "1.3.101.112";

// id-ecPublicKey, curve OIDs.
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_CURVE_P256: &str = "1.2.840.10045.3.1.7";
const OID_CURVE_P384: &str = "1.3.132.0.34";

fn unauth(code: &'static str, msg: &'static str) -> AegisError {
    AegisError::msg(ErrorCode::UNAUTHENTICATED, format!("{code}:{msg}"))
}

fn is_valid_trust_domain_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
}

fn is_valid_trust_domain(td: &str) -> bool {
    !td.is_empty()
        && td.len() <= MAX_TRUST_DOMAIN
        && td.bytes().all(is_valid_trust_domain_byte)
        && !td.starts_with(['.', '-', '_'])
        && !td.ends_with(['.', '-', '_'])
        && !td.split('.').any(str::is_empty)
}

fn is_valid_path_segment_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')
}

/// Parse a bare `spiffe://<trust_domain>` (optional trailing `/`).
///
/// Rejects path-bearing URIs — `spiffe://td/prod` is an error, not a silent
/// widening to `spiffe://td/*`.
pub fn parse_spiffe_trust_domain_uri(uri: &str) -> Result<&str, AegisError> {
    let bad = || {
        unauth(
            "BAD_TRUST_DOMAIN",
            "expected bare spiffe://<trust_domain> URI",
        )
    };
    let rest = uri.strip_prefix(SPIFFE_URI_PREFIX).ok_or_else(bad)?;
    let td = rest.strip_suffix('/').unwrap_or(rest);
    if !is_valid_trust_domain(td) {
        return Err(bad());
    }
    Ok(td)
}

/// Strictly parse a SPIFFE workload ID into `(trust_domain, path)`.
pub fn parse_spiffe_workload_id(uri: &str) -> Result<(&str, &str), AegisError> {
    if !uri.starts_with(SPIFFE_URI_PREFIX) || uri.len() > MAX_SPIFFE_URI {
        return Err(unauth("BAD_SPIFFE", "invalid SPIFFE URI scheme or length"));
    }
    let rest = uri
        .strip_prefix(SPIFFE_URI_PREFIX)
        .ok_or_else(|| unauth("BAD_SPIFFE", "missing prefix"))?;
    let (td, path) = rest
        .split_once('/')
        .ok_or_else(|| unauth("BAD_SPIFFE", "missing workload path"))?;
    if !is_valid_trust_domain(td) {
        return Err(unauth("BAD_SPIFFE", "invalid trust domain"));
    }
    if path.is_empty() {
        return Err(unauth("BAD_SPIFFE", "empty workload path"));
    }
    for seg in path.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || !seg.bytes().all(is_valid_path_segment_byte)
        {
            return Err(unauth("BAD_SPIFFE", "invalid path segment"));
        }
    }
    Ok((td, path))
}

/// Closed, deterministic, callback-free peer authorization policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Authorizer(PolicyRule);

#[derive(Clone, Debug, Eq, PartialEq)]
enum PolicyRule {
    Exact(String),
    OneOf(BTreeSet<String>),
    TrustDomain(String),
}

impl Authorizer {
    /// Whether `peer_id` is permitted. Never panics or blocks.
    #[must_use]
    pub fn permits(&self, peer_id: &str) -> bool {
        let Ok((td, _)) = parse_spiffe_workload_id(peer_id) else {
            return false;
        };
        match &self.0 {
            PolicyRule::Exact(expected) => peer_id == expected.as_str(),
            PolicyRule::OneOf(set) => set.contains(peer_id),
            PolicyRule::TrustDomain(expected_td) => td == expected_td.as_str(),
        }
    }
}

/// Authorize exactly one SPIFFE workload ID.
pub fn authorize_id(spiffe_id: &str) -> Result<Authorizer, AegisError> {
    parse_spiffe_workload_id(spiffe_id)?;
    Ok(Authorizer(PolicyRule::Exact(spiffe_id.to_owned())))
}

/// Authorize a bounded, non-empty set of SPIFFE workload IDs.
pub fn authorize_one_of<'a>(
    ids: impl IntoIterator<Item = &'a str>,
) -> Result<Authorizer, AegisError> {
    let mut allowed = BTreeSet::new();
    for id in ids {
        if allowed.len() >= MAX_ALLOWLIST {
            return Err(AegisError::caller(
                "ALLOWLIST_TOO_LARGE:allowlist exceeds MAX_ALLOWLIST_LEN",
            ));
        }
        parse_spiffe_workload_id(id)?;
        allowed.insert(id.to_owned());
    }
    if allowed.is_empty() {
        return Err(AegisError::caller(
            "EMPTY_ALLOWLIST:allowlist must not be empty",
        ));
    }
    Ok(Authorizer(PolicyRule::OneOf(allowed)))
}

/// Authorize any workload in a bare trust domain. Rejects path-bearing URIs.
pub fn authorize_member_of(trust_domain_uri: &str) -> Result<Authorizer, AegisError> {
    let td = parse_spiffe_trust_domain_uri(trust_domain_uri)?;
    Ok(Authorizer(PolicyRule::TrustDomain(td.to_owned())))
}

// ============================================================================
// Certificate algorithm & profile checks
// ============================================================================

/// OID of the certificate's signature algorithm, subject public key, and
/// (when EC) the named curve.
fn allowed_certificate_algorithms(cert: &x509_parser::prelude::X509Certificate<'_>) -> bool {
    let sig_oid = cert.signature_algorithm.oid().to_id_string();
    let pk_oid = cert.public_key().algorithm.oid().to_id_string();

    let sig_ok = matches!(
        sig_oid.as_str(),
        OID_ECDSA_SHA256 | OID_ECDSA_SHA384 | OID_ED25519
    );

    let pk_ok = match pk_oid.as_str() {
        OID_ED25519 => true,
        OID_EC_PUBLIC_KEY => {
            // EC key: parameters must name P-256 or P-384.
            let curve_oid = cert
                .public_key()
                .algorithm
                .parameters
                .as_ref()
                .and_then(|any| any.as_oid().ok())
                .map(|oid| oid.to_id_string());
            matches!(
                curve_oid.as_deref(),
                Some(OID_CURVE_P256) | Some(OID_CURVE_P384)
            )
        }
        _ => false,
    };

    sig_ok && pk_ok
}

/// Parse and check an intermediate certificate against the Aegis profile.
fn check_intermediate(der: &[u8]) -> Result<(), rustls::Error> {
    let bad = || rustls::Error::InvalidCertificate(CertificateError::BadEncoding);
    if der.is_empty() || der.len() > MAX_CERT_DER_BYTES {
        return Err(bad());
    }
    let (remaining, cert) = x509_parser::parse_x509_certificate(der).map_err(|_| bad())?;
    if !remaining.is_empty() || !allowed_certificate_algorithms(&cert) {
        return Err(rustls::Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ));
    }
    Ok(())
}

/// Extract and strictly validate a SPIFFE X.509-SVID from DER bytes.
///
/// Enforces: DER size, zero trailing bytes, X.509 v3, no issuer/subject unique
/// IDs, pinned signature and public-key algorithms (ECDSA P-256/P-384 or
/// Ed25519, never RSA), `cA` forbidden, `KeyUsage` requires `digitalSignature`
/// and forbids `keyCertSign`/`cRLSign`, role-specific EKU, unknown critical
/// extensions rejected, exactly one SAN extension, exactly one `GeneralName`
/// inside it which must be a strict `spiffe://` URI.
pub fn extract_spiffe_id(
    cert_der: &[u8],
    expected_role: Role,
) -> Result<(String, i64, i64), AegisError> {
    use x509_parser::extensions::{GeneralName, ParsedExtension};
    use x509_parser::prelude::{ExtendedKeyUsage, X509Version};

    let invalid = || unauth("BAD_SVID", "certificate violates the Aegis SVID profile");

    if cert_der.is_empty() || cert_der.len() > MAX_CERT_DER_BYTES {
        return Err(invalid());
    }
    let (remaining, cert) = x509_parser::parse_x509_certificate(cert_der).map_err(|_| invalid())?;
    if !remaining.is_empty()
        || cert.version() != X509Version::V3
        || cert.tbs_certificate.issuer_uid.is_some()
        || cert.tbs_certificate.subject_uid.is_some()
        || !allowed_certificate_algorithms(&cert)
    {
        return Err(invalid());
    }

    let mut bc_seen = false;
    let mut ku_seen = false;
    let mut eku: Option<&ExtendedKeyUsage<'_>> = None;
    let mut san_count: usize = 0;

    for ext in cert.extensions() {
        match ext.parsed_extension() {
            ParsedExtension::BasicConstraints(bc) => {
                if bc_seen || bc.ca {
                    return Err(invalid());
                }
                bc_seen = true;
            }
            ParsedExtension::KeyUsage(ku) => {
                if ku_seen || !ku.digital_signature() || ku.key_cert_sign() || ku.crl_sign() {
                    return Err(invalid());
                }
                ku_seen = true;
            }
            ParsedExtension::ExtendedKeyUsage(parsed) => {
                if parsed.any || eku.replace(parsed).is_some() {
                    return Err(invalid());
                }
            }
            ParsedExtension::SubjectAlternativeName(_) => {
                san_count = san_count.checked_add(1).ok_or_else(invalid)?;
                if san_count > 1 {
                    return Err(unauth("DUPLICATE_SAN", "multiple SAN extensions"));
                }
            }
            ParsedExtension::AuthorityKeyIdentifier(_)
            | ParsedExtension::SubjectKeyIdentifier(_) => {
                if ext.critical {
                    return Err(invalid());
                }
            }
            _ if ext.critical => return Err(invalid()),
            _ => {}
        }
    }

    if !bc_seen || !ku_seen {
        return Err(invalid());
    }
    let parsed_eku = eku.ok_or_else(invalid)?;
    let role_ok = match expected_role {
        Role::Client => parsed_eku.client_auth,
        Role::Server => parsed_eku.server_auth,
    };
    if !role_ok {
        return Err(invalid());
    }
    if san_count != 1 {
        return Err(unauth(
            "SAN_COUNT",
            "certificate must contain exactly one SAN extension",
        ));
    }

    let san = cert
        .subject_alternative_name()
        .map_err(|_| invalid())?
        .ok_or_else(invalid)?;

    let mut names = san.value.general_names.iter();
    let Some(GeneralName::URI(uri)) = names.next() else {
        return Err(unauth(
            "SPIFFE_SAN_KIND",
            "SAN must contain a single URI entry",
        ));
    };
    if names.next().is_some() {
        return Err(unauth(
            "SPIFFE_SAN_COUNT",
            "SVID must not contain multiple SAN entries",
        ));
    }
    parse_spiffe_workload_id(uri)?;

    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();
    if not_after <= not_before {
        return Err(unauth("CERT_WINDOW", "empty or inverted validity window"));
    }

    Ok(((*uri).to_owned(), not_before, not_after))
}

// ============================================================================
// KX policy, TLS policy, adapter
// ============================================================================

/// Key-exchange policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KxPolicy {
    /// Offer only `X25519MLKEM768`.
    HybridRequired,
    /// Lead with `X25519MLKEM768`; fall back to X25519 or P-256 only.
    HybridFirst,
}

impl KxPolicy {
    /// Build a hardened `aws-lc-rs` provider: TLS 1.3 256-bit AEAD suites
    /// only, explicit KX group lists.
    pub fn provider(self) -> Arc<rustls::crypto::CryptoProvider> {
        let mut base = rustls::crypto::aws_lc_rs::default_provider();
        base.cipher_suites = vec![
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ];
        use rustls::crypto::SupportedKxGroup;
        let pq: &'static dyn SupportedKxGroup = rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
        let x25519: &'static dyn SupportedKxGroup = rustls::crypto::aws_lc_rs::kx_group::X25519;
        let p256: &'static dyn SupportedKxGroup = rustls::crypto::aws_lc_rs::kx_group::SECP256R1;
        base.kx_groups = match self {
            KxPolicy::HybridRequired => vec![pq],
            KxPolicy::HybridFirst => vec![pq, x25519, p256],
        };
        Arc::new(base)
    }

    /// Whether a negotiated group satisfies this policy.
    pub fn permits(self, negotiated: Option<rustls::NamedGroup>) -> bool {
        match self {
            KxPolicy::HybridRequired => matches!(negotiated, Some(NamedGroup::X25519MLKEM768)),
            KxPolicy::HybridFirst => matches!(
                negotiated,
                Some(NamedGroup::X25519MLKEM768 | NamedGroup::X25519 | NamedGroup::secp256r1)
            ),
        }
    }
}

fn is_approved_cipher_suite(suite: rustls::CipherSuite) -> bool {
    matches!(
        suite,
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
            | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
    )
}

/// Per-endpoint TLS policy.
#[derive(Clone, Debug)]
pub struct TlsPolicy {
    /// Accepted ALPN values (1..=16 unique printable ASCII).
    pub allowed_alpns: Vec<String>,
    /// TLS exporter label. Must match peer.
    pub exporter_label: Vec<u8>,
    /// TLS exporter context. Must match peer.
    pub exporter_context: Vec<u8>,
    /// KX policy.
    pub kx_policy: KxPolicy,
    /// Handshake timeout.
    pub handshake_timeout: Duration,
}

impl TlsPolicy {
    /// Hardened hop-mode policy.
    pub fn hop() -> Self {
        Self {
            allowed_alpns: vec![HOP_ALPN.to_owned()],
            exporter_label: HOP_EXPORTER_LABEL.to_vec(),
            exporter_context: Vec::new(),
            kx_policy: KxPolicy::HybridRequired,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }

    /// Hardened E2E-mode policy.
    pub fn e2e() -> Self {
        Self {
            allowed_alpns: vec![E2E_ALPN.to_owned()],
            exporter_label: E2E_EXPORTER_LABEL.to_vec(),
            exporter_context: Vec::new(),
            kx_policy: KxPolicy::HybridRequired,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }

    /// Override the KX policy.
    pub fn with_kx_policy(mut self, kx_policy: KxPolicy) -> Self {
        self.kx_policy = kx_policy;
        self
    }

    /// Override the handshake timeout.
    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Validate policy invariants.
    pub fn validate(&self) -> Result<(), AegisError> {
        if self.allowed_alpns.is_empty() || self.allowed_alpns.len() > MAX_ALLOWED_ALPNS {
            return Err(AegisError::caller(
                "BAD_POLICY:allowed_alpns count out of bounds",
            ));
        }
        let mut seen = HashSet::with_capacity(self.allowed_alpns.len());
        for alpn in &self.allowed_alpns {
            let b = alpn.as_bytes();
            if b.is_empty()
                || b.len() > 255
                || !b.iter().all(|x| (0x21..=0x7E).contains(x))
                || !seen.insert(alpn)
            {
                return Err(AegisError::caller("BAD_POLICY:invalid allowed_alpns"));
            }
        }
        if self.exporter_label.is_empty()
            || self.exporter_label.len() > MAX_EXPORTER_LABEL_BYTES
            || !self
                .exporter_label
                .iter()
                .all(|x| (0x21..=0x7E).contains(x))
        {
            return Err(AegisError::caller("BAD_POLICY:invalid exporter_label"));
        }
        if self.exporter_context.len() > MAX_EXPORTER_CONTEXT_BYTES {
            return Err(AegisError::caller("BAD_POLICY:exporter_context too large"));
        }
        if self.handshake_timeout < MIN_HANDSHAKE_TIMEOUT
            || self.handshake_timeout > MAX_HANDSHAKE_TIMEOUT
        {
            return Err(AegisError::caller(
                "BAD_POLICY:handshake_timeout out of bounds",
            ));
        }
        Ok(())
    }
}

/// SPIFFE identity configuration for one endpoint.
#[derive(Clone)]
pub struct SpiffeAdapter {
    local_peer_id: String,
    trust_domain: String,
    target_node_id: Option<String>,
    authorize: Authorizer,
    local_role: Role,
}

impl fmt::Debug for SpiffeAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpiffeAdapter")
            .field("local_peer_id", &self.local_peer_id)
            .field("trust_domain", &self.trust_domain)
            .field("local_role", &self.local_role)
            .finish_non_exhaustive()
    }
}

impl SpiffeAdapter {
    /// Construct and validate an adapter.
    pub fn new(
        local_role: Role,
        local_peer_id: impl Into<String>,
        trust_domain: impl Into<String>,
        target_node_id: Option<String>,
        authorize: Authorizer,
    ) -> Result<Self, AegisError> {
        let local_peer_id = local_peer_id.into();
        let trust_domain = trust_domain.into();

        let (local_td, _) = parse_spiffe_workload_id(&local_peer_id)?;
        let probe = format!("{SPIFFE_URI_PREFIX}{trust_domain}/_");
        let (parsed_td, _) = parse_spiffe_workload_id(&probe)?;
        if parsed_td != trust_domain || local_td != trust_domain {
            return Err(AegisError::caller(
                "BAD_TRUST_DOMAIN:local SPIFFE ID does not match configured trust domain",
            ));
        }
        if let Some(ref target) = target_node_id {
            let (target_td, _) = parse_spiffe_workload_id(target)?;
            if target_td != trust_domain {
                return Err(AegisError::caller(
                    "BAD_TARGET_TRUST_DOMAIN:target SPIFFE ID trust domain mismatch",
                ));
            }
            if target == &local_peer_id {
                return Err(AegisError::caller(
                    "BAD_TARGET_SELF:target_node_id cannot equal local_peer_id",
                ));
            }
        }

        Ok(Self {
            local_peer_id,
            trust_domain,
            target_node_id,
            authorize,
            local_role,
        })
    }

    /// This endpoint's SPIFFE ID.
    pub fn local_peer_id(&self) -> &str {
        &self.local_peer_id
    }

    /// This endpoint's trust domain.
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// This endpoint's role.
    pub fn local_role(&self) -> Role {
        self.local_role
    }

    /// The peer's expected role.
    pub fn peer_role(&self) -> Role {
        self.local_role.peer()
    }

    /// Verify a peer leaf certificate against this adapter.
    pub fn verify_peer_cert(&self, cert_der: &[u8]) -> Result<(String, i64, i64), AegisError> {
        let (spiffe_id, nb, na) = extract_spiffe_id(cert_der, self.local_role.peer())?;
        let (td, _) = parse_spiffe_workload_id(&spiffe_id)?;

        if td != self.trust_domain {
            return Err(unauth(
                "TRUST_DOMAIN_MISMATCH",
                "peer trust domain mismatch",
            ));
        }
        if spiffe_id == self.local_peer_id {
            return Err(unauth("SELF_CONNECTION", "self-connection rejected"));
        }
        if let Some(ref target) = self.target_node_id {
            if &spiffe_id != target {
                return Err(unauth("PEER_MISMATCH", "peer identity mismatch"));
            }
        }
        if !self.authorize.permits(&spiffe_id) {
            return Err(unauth("UNAUTHORIZED_PEER", "peer not permitted by policy"));
        }
        Ok((spiffe_id, nb, na))
    }
}

const PINNED_SIG_SCHEMES: &[rustls::SignatureScheme] = &[
    rustls::SignatureScheme::ED25519,
    rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
    rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
];

struct SpiffeServerCertVerifier {
    roots: Arc<rustls::RootCertStore>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    adapter: Arc<SpiffeAdapter>,
}

impl fmt::Debug for SpiffeServerCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpiffeServerCertVerifier")
            .field("roots", &self.roots.len())
            .finish_non_exhaustive()
    }
}

impl rustls::client::danger::ServerCertVerifier for SpiffeServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use rustls::client::verify_server_cert_signed_by_trust_anchor;
        use rustls::server::ParsedCertificate;

        if end_entity.as_ref().len() > MAX_CERT_DER_BYTES
            || intermediates.len() >= MAX_CERT_CHAIN_LEN
        {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        let parsed = ParsedCertificate::try_from(end_entity)?;
        verify_server_cert_signed_by_trust_anchor(
            &parsed,
            &self.roots,
            intermediates,
            now,
            self.provider.signature_verification_algorithms.all,
        )?;
        for intermediate in intermediates {
            check_intermediate(intermediate.as_ref())?;
        }
        self.adapter
            .verify_peer_cert(end_entity.as_ref())
            .map_err(|_| {
                rustls::Error::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                )
            })?;
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        if !PINNED_SIG_SCHEMES.contains(&dss.scheme) {
            return Err(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::NoSignatureSchemesInCommon,
            ));
        }
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        PINNED_SIG_SCHEMES.to_vec()
    }
}

struct SpiffeClientCertVerifier {
    inner: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    adapter: Arc<SpiffeAdapter>,
}

impl fmt::Debug for SpiffeClientCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpiffeClientCertVerifier")
            .finish_non_exhaustive()
    }
}

impl rustls::server::danger::ClientCertVerifier for SpiffeClientCertVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.inner.root_hint_subjects()
    }
    fn offer_client_auth(&self) -> bool {
        true
    }
    fn client_auth_mandatory(&self) -> bool {
        true
    }
    fn verify_client_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        if end_entity.as_ref().len() > MAX_CERT_DER_BYTES
            || intermediates.len() >= MAX_CERT_CHAIN_LEN
        {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        for intermediate in intermediates {
            check_intermediate(intermediate.as_ref())?;
        }
        self.adapter
            .verify_peer_cert(end_entity.as_ref())
            .map_err(|_| {
                rustls::Error::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                )
            })?;
        Ok(verified)
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        if !PINNED_SIG_SCHEMES.contains(&dss.scheme) {
            return Err(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::NoSignatureSchemesInCommon,
            ));
        }
        self.inner.verify_tls13_signature(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        PINNED_SIG_SCHEMES.to_vec()
    }
}

#[derive(Debug)]
struct DisabledTicketer;

impl rustls::server::ProducesTickets for DisabledTicketer {
    fn enabled(&self) -> bool {
        false
    }
    fn lifetime(&self) -> u32 {
        0
    }
    fn encrypt(&self, _plain: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn decrypt(&self, _cipher: &[u8]) -> Option<Vec<u8>> {
        None
    }
}
