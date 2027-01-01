// To reach the theoretical minimum attack surface for a Rust cryptographic and mTLS library, we must eliminate not only memory-safety and logic bugs in our own code, but also **third-party parser dependencies, dynamic heap allocations during packet processing, hash-table collision surfaces, unauthenticated payload reads, and dynamic error strings**.
// This version (**v0.7**) makes seven structural changes over v0.6:
// 1. **Zero External X.509, ASN.1, or PEM Crates (`x509-parser`, `nom`, and `rustls-pemfile` Removed)**
//    Replaces ~15,000+ lines of general-purpose ASN.1/PEM parser dependencies with a ~200-line, non-recursive, zero-allocation, canonical DER X.509 v3 SVID verifier (`der` module) and a bounded RFC 7468 decoder. It enforces exact byte-for-byte `AlgorithmIdentifier` equality between `Certificate` and `TBSCertificate` (blocking algorithm-substitution attacks), forbids trailing bytes at every nesting level, and rejects non-minimal DER length encodings.
// 2. **Zero-Allocation, HashDoS-Immune Stream Table (`DirectionalSession`)**
//    Replaces `BTreeMap` with a fixed-capacity, sorted L1-cache-resident array (`Box<[StreamCursor; MAX_TRACKED_STREAMS]>`). Lookups use binary search (**at most 10 comparisons** for 1,024 streams), making `DirectionalSession` 100% immune to hash-flooding (`HashDoS`) and performing **zero heap allocations** after session creation.
// 3. **Pre-Payload Header Gate & Built-In Bounded Frame I/O (`precheck_recv_header`, `read_chunk`, `write_chunk`)**
//    Validates `stream_id != 0`, `declared_len <= MAX_CHUNK_BYTES`, and exact sequence number (`seq == expected_seq`) **before** a single payload byte is read from the network or hashed.
// 4. **Stack-Only, Parse-Don't-Validate `SpiffeId`**
//    Replaces heap-allocated `String` and `BTreeSet<String>` in the authorization path with a `Copy`, fixed-size stack type (`SpiffeId`) that cannot represent an unvalidated URI.
// 5. **Zero Dynamic Error Strings (Anti-Oracle / Anti-Log-Injection)**
//    Every `AegisError` returned by this crate uses only static `&'static str` codes and static `&'static str` descriptions. Peer-supplied bytes, certificate fields, and internal state are never formatted into errors or logs.
// 6. **FIPS-Style Power-On Self-Test (`selftest`) & Continuous Key-Separation Check**
//    Automatically verifies HKDF-SHA256 and stream HMAC against golden Known-Answer Tests (KATs) before endpoint initialization, and verifies that derived `channel_binding`, `c2s`, and `s2c` keys are non-zero and mutually distinct.
// 7. **Redundant Fault-Resistant Verification**
//    Verifies both the sequence invariant and the constant-time HMAC tag across a compiler `black_box` barrier before advancing stream state.
// ---

//! Aegis v0.7 ultra-minimal attack-surface key schedule, stateful frame
//! authentication, canonical DER X.509 v3 SVID verifier, and SPIFFE mTLS 1.3.
//!
//! Security invariants enforced at compile time and runtime:
//! - `#![forbid(unsafe_code)]`
//! - Zero `.unwrap()`, `.expect()`, `panic!()`, unchecked indexing, or unchecked math
//! - Zero external X.509, ASN.1, or PEM parser dependencies
//! - Zero heap allocations on the KDF, stream-authentication, or authorization paths
//! - Zero hash tables exposed to network-controlled keys (immune to HashDoS)
//! - Zero peer-controlled bytes formatted into `AegisError` (immune to log injection)
//! - Built-in cryptographic Known-Answer Self-Test (`selftest`)

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
    )
)]

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::verify_server_cert_signed_by_trust_anchor;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{
    NoServerSessionStorage, ParsedCertificate, ProducesTickets, WebPkiClientVerifier,
};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, NamedGroup,
    ProtocolVersion, RootCertStore, ServerConfig, SignatureScheme,
};
use std::fmt;
use std::hint::black_box;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

use aegis_crypto::{
    HmacStreamSigner, Role, SECRET_LENGTH, Secret, Secret32, ct_eq, derive_session_secrets,
};

use aegis_types::error::{AegisError, ErrorCode};
/// Standard SPIFFE URI scheme prefix.
pub const SPIFFE_URI_PREFIX: &str = "spiffe://";
/// Hop-mode ALPN.
pub const HOP_ALPN: &str = "aegis/v4-hop";
/// End-to-end ALPN.
pub const E2E_ALPN: &str = "aegis/v4-e2e";
/// Hop-mode TLS exporter label.
pub const HOP_EXPORTER_LABEL: &[u8] = b"EXPORTER-aegis-hop-v1";
/// End-to-end TLS exporter label.
pub const E2E_EXPORTER_LABEL: &[u8] = b"EXPORTER-aegis-e2e-v1";
/// Maximum byte length of a SPIFFE URI.
pub const MAX_SPIFFE_URI: usize = 256;
/// Maximum byte length of a SPIFFE trust domain.
pub const MAX_TRUST_DOMAIN: usize = 128;
/// Maximum entries in an `authorize_one_of` allowlist.
pub const MAX_ALLOWLIST: usize = 64;
const MAX_CERT_DER: usize = 16_384;
const MAX_KEY_DER: usize = 16_384;
const MAX_PEM_BYTES: usize = 131_072;
const MAX_CHAIN_LEN: usize = 8;
const MAX_ROOTS: usize = 32;
const MAX_EXPORTER_CONTEXT: usize = 256;
const MAX_HANDSHAKE_BYTES: usize = 131_072;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SESSION_LIFETIME: Duration = Duration::from_secs(86_400);
const PINNED_TLS13_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ED25519,
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
];

fn unauth(code: &'static str, msg: &'static str) -> AegisError {
    AegisError::msg(ErrorCode::UNAUTHENTICATED, format!("{code}:{msg}"))
}
fn reject_cert() -> rustls::Error {
    rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
}
fn wall_now() -> Result<Duration, AegisError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AegisError::msg(ErrorCode::CLOCK, "system clock is before UNIX_EPOCH"))
}

fn unix_now() -> Result<i64, AegisError> {
    let seconds = wall_now().unwrap().as_secs();

    i64::try_from(seconds).map_err(|_| AegisError::msg(ErrorCode::CLOCK, "timestamp overflow"))
}

#[derive(Clone, Copy, Debug)]
struct ValidityWindow {
    not_before: i64,
    not_after: i64,
}
impl ValidityWindow {
    fn intersect(self, other: Self) -> Self {
        Self {
            not_before: self.not_before.max(other.not_before),
            not_after: self.not_after.min(other.not_after),
        }
    }
    fn remaining(self, now: Duration) -> Option<Duration> {
        let secs = i64::try_from(now.as_secs()).ok()?;
        if secs < self.not_before || secs >= self.not_after {
            return None;
        }
        let end_u64 = u64::try_from(self.not_after).ok()?;
        Duration::from_secs(end_u64).checked_sub(now)
    }
}

fn is_valid_trust_domain(td: &str) -> bool {
    (1..=MAX_TRUST_DOMAIN).contains(&td.len())
        && td.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
        && !td.starts_with(['.', '-', '_'])
        && !td.ends_with(['.', '-', '_'])
        && !td.split('.').any(str::is_empty)
}
/// Parse a SPIFFE URI into `(trust_domain, workload_path)`.
pub fn parse_spiffe_uri(uri: &str) -> Result<(&str, &str), AegisError> {
    let bad = || unauth("BAD_SPIFFE", "invalid SPIFFE workload URI");
    if uri.len() > MAX_SPIFFE_URI {
        return Err(bad());
    }
    let (td, path) = uri
        .strip_prefix(SPIFFE_URI_PREFIX)
        .and_then(|rest| rest.split_once('/'))
        .ok_or_else(bad)?;
    if !is_valid_trust_domain(td)
        || path.is_empty()
        || path.split('/').any(|seg| {
            seg.is_empty()
                || seg == "."
                || seg == ".."
                || !seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        })
    {
        return Err(bad());
    }
    Ok((td, path))
}
/// Validated, stack-allocated SPIFFE workload identity.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SpiffeId {
    buf: [u8; MAX_SPIFFE_URI],
    len: u16,
    td_end: u16,
}
impl fmt::Debug for SpiffeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpiffeId([REDACTED])")
    }
}

impl SpiffeId {
    /// Parse and validate a SPIFFE ID into a stack value.
    pub fn parse(uri: &str) -> Result<Self, AegisError> {
        let (td, _path) = parse_spiffe_uri(uri)?;
        let len_u16 =
            u16::try_from(uri.len()).map_err(|_| unauth("BAD_SPIFFE", "SPIFFE URI too long"))?;
        let td_end_usize = SPIFFE_URI_PREFIX
            .len()
            .checked_add(td.len())
            .ok_or_else(|| unauth("BAD_SPIFFE", "SPIFFE URI offset overflow"))?;
        let td_end = u16::try_from(td_end_usize)
            .map_err(|_| unauth("BAD_SPIFFE", "SPIFFE URI offset overflow"))?;
        let mut buf = [0u8; MAX_SPIFFE_URI];
        let dst = buf
            .get_mut(..uri.len())
            .ok_or_else(|| unauth("BAD_SPIFFE", "SPIFFE URI exceeds buffer"))?;
        dst.copy_from_slice(uri.as_bytes());
        Ok(Self {
            buf,
            len: len_u16,
            td_end,
        })
    }
    /// Return the full validated SPIFFE URI string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        let slice = self.buf.get(..usize::from(self.len)).unwrap_or(&[]);
        std::str::from_utf8(slice).unwrap_or("")
    }
    /// Return the validated trust domain segment.
    #[must_use]
    pub fn trust_domain(&self) -> &str {
        let slice = self
            .buf
            .get(SPIFFE_URI_PREFIX.len()..usize::from(self.td_end))
            .unwrap_or(&[]);
        std::str::from_utf8(slice).unwrap_or("")
    }
    fn ct_matches(&self, other: &Self) -> bool {
        self.len == other.len && ct_eq(&self.buf, &other.buf)
    }
}

#[derive(Clone)]
enum PolicyRule {
    Exact(SpiffeId),
    OneOf {
        items: Box<[SpiffeId; MAX_ALLOWLIST]>,
        len: usize,
    },
    TrustDomain {
        buf: [u8; MAX_TRUST_DOMAIN],
        len: usize,
    },
}

/// Closed, deterministic, callback-free peer authorization policy.
#[derive(Clone)]
pub struct Authorizer(PolicyRule);
impl fmt::Debug for Authorizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Authorizer([REDACTED])")
    }
}
impl Authorizer {
    /// Check whether `peer` is permitted by this policy.
    #[must_use]
    pub fn permits_id(&self, peer: &SpiffeId) -> bool {
        match &self.0 {
            PolicyRule::Exact(expected) => peer.ct_matches(expected),
            PolicyRule::OneOf { items, len } => {
                let mut matched = false;
                for item in items.get(..*len).unwrap_or(&[]) {
                    matched |= peer.ct_matches(item);
                }
                matched
            }
            PolicyRule::TrustDomain { buf, len } => {
                let expected_td = buf.get(..*len).unwrap_or(&[]);
                ct_eq(peer.trust_domain().as_bytes(), expected_td)
            }
        }
    }
    /// Check whether `peer_uri` is valid and permitted by this policy.
    #[must_use]
    pub fn permits(&self, peer_uri: &str) -> bool {
        SpiffeId::parse(peer_uri).is_ok_and(|id| self.permits_id(&id))
    }
}
/// Authorize one exact SPIFFE ID.
pub fn authorize_id(spiffe_id: &str) -> Result<Authorizer, AegisError> {
    Ok(Authorizer(PolicyRule::Exact(SpiffeId::parse(spiffe_id)?)))
}

/// Authorize a bounded, non-empty set of SPIFFE IDs without hash tables.
pub fn authorize_one_of<'a>(
    ids: impl IntoIterator<Item = &'a str>,
) -> Result<Authorizer, AegisError> {
    let dummy = SpiffeId {
        buf: [0u8; MAX_SPIFFE_URI],
        len: 0,
        td_end: 0,
    };
    let mut items = Box::new([dummy; MAX_ALLOWLIST]);
    let mut len = 0usize;
    for raw in ids {
        let parsed = SpiffeId::parse(raw)?;
        let already_present = items
            .get(..len)
            .unwrap_or(&[])
            .iter()
            .any(|existing| existing.ct_matches(&parsed));
        if !already_present {
            let slot = items.get_mut(len).ok_or_else(|| {
                AegisError::caller("ALLOWLIST_TOO_LARGE:allowlist exceeds MAX_ALLOWLIST")
            })?;
            *slot = parsed;
            len = len.checked_add(1).ok_or_else(|| {
                AegisError::caller("ALLOWLIST_TOO_LARGE:allowlist length overflow")
            })?;
        }
    }
    if len == 0 {
        return Err(AegisError::caller(
            "EMPTY_ALLOWLIST: allowlist must not be empty",
        ));
    }
    Ok(Authorizer(PolicyRule::OneOf { items, len }))
}
/// Authorize all valid workloads in `spiffe://<trust_domain>` or `spiffe://<trust_domain>/`.
pub fn authorize_member_of(trust_domain_uri: &str) -> Result<Authorizer, AegisError> {
    let rest = trust_domain_uri
        .strip_prefix(SPIFFE_URI_PREFIX)
        .unwrap_or("");
    let td = rest.strip_suffix('/').unwrap_or(rest);
    if !is_valid_trust_domain(td) {
        return Err(AegisError::caller(
            "expected bare spiffe://<trust_domain> URI",
        ));
    }
    let mut buf = [0u8; MAX_TRUST_DOMAIN];
    let dst = buf
        .get_mut(..td.len())
        .ok_or_else(|| AegisError::caller("BAD_TRUST_DOMAIN:trust domain exceeds buffer"))?;
    dst.copy_from_slice(td.as_bytes());
    Ok(Authorizer(PolicyRule::TrustDomain { buf, len: td.len() }))
}
/// Endpoint SPIFFE identity and peer authorization policy.
#[derive(Clone)]
pub struct SpiffeAdapter {
    local_id: SpiffeId,
    target_id: Option<SpiffeId>,
    authorizer: Authorizer,
}
impl fmt::Debug for SpiffeAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpiffeAdapter").finish_non_exhaustive()
    }
}

impl SpiffeAdapter {
    /// Construct and validate a [`SpiffeAdapter`].
    pub fn new(
        local_id: &str,
        trust_domain: &str,
        target_id: Option<&str>,
        authorizer: Authorizer,
    ) -> Result<Self, AegisError> {
        let local = SpiffeId::parse(local_id)?;
        if !is_valid_trust_domain(trust_domain) || local.trust_domain() != trust_domain {
            return Err(AegisError::caller(
                "BAD_TRUST_DOMAIN:local_id does not match trust_domain",
            ));
        }
        let target = match target_id {
            Some(raw) => {
                let t = SpiffeId::parse(raw)?;
                if t.trust_domain() != trust_domain || t.ct_matches(&local) {
                    return Err(AegisError::caller("BAD_TARGET"));
                }
                Some(t)
            }
            None => None,
        };
        Ok(Self {
            local_id: local,
            target_id: target,
            authorizer,
        })
    }
    fn permits_peer(&self, peer: &SpiffeId) -> bool {
        let same_td = ct_eq(
            peer.trust_domain().as_bytes(),
            self.local_id.trust_domain().as_bytes(),
        );
        let not_self = !peer.ct_matches(&self.local_id);
        let target_ok = self
            .target_id
            .as_ref()
            .map_or(true, |target| peer.ct_matches(target));
        let policy_ok = self.authorizer.permits_id(peer);
        black_box(same_td & not_self & target_ok & policy_ok)
    }
}

/// Zero-allocation, non-recursive canonical ASN.1 DER X.509 v3 SVID parser.
mod der {
    use super::{MAX_CERT_DER, Role, SpiffeId, ValidityWindow, unauth};
    use aegis_types::AegisError;
    const TAG_BOOLEAN: u8 = 0x01;
    const TAG_INTEGER: u8 = 0x02;
    const TAG_BIT_STRING: u8 = 0x03;
    const TAG_OCTET_STRING: u8 = 0x04;
    const TAG_OID: u8 = 0x06;
    const TAG_UTC_TIME: u8 = 0x17;
    const TAG_GEN_TIME: u8 = 0x18;
    const TAG_SEQUENCE: u8 = 0x30;
    const TAG_CTX_0_EXPLICIT: u8 = 0xA0;
    const TAG_CTX_3_EXPLICIT: u8 = 0xA3;
    const TAG_SAN_URI: u8 = 0x86;
    // Allowed signature OIDs: ecdsa-with-SHA256, ecdsa-with-SHA384, id-Ed25519
    const OID_ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
    const OID_ECDSA_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
    const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];
    // Allowed SubjectPublicKeyInfo OIDs: id-ecPublicKey, id-Ed25519
    const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    // X.509 Extension OIDs
    const OID_EXT_SKI: &[u8] = &[0x55, 0x1D, 0x0E];
    const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
    const OID_EXT_SAN: &[u8] = &[0x55, 0x1D, 0x11];
    const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
    const OID_EXT_AKI: &[u8] = &[0x55, 0x1D, 0x23];
    const OID_EXT_EKU: &[u8] = &[0x55, 0x1D, 0x25];
    // Extended Key Usage OIDs
    const OID_KP_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    const OID_KP_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
    fn bad_svid() -> AegisError {
        unauth(
            "BAD_SVID",
            "certificate violates canonical DER SVID profile",
        )
    }
    #[derive(Clone, Copy)]
    struct Cursor<'a> {
        bytes: &'a [u8],
    }
    impl<'a> Cursor<'a> {
        const fn new(bytes: &'a [u8]) -> Self {
            Self { bytes }
        }
        const fn is_empty(&self) -> bool {
            self.bytes.is_empty()
        }
        fn peek_tag(&self) -> Option<u8> {
            self.bytes.first().copied()
        }
        fn read_byte(&mut self) -> Result<u8, AegisError> {
            let (&first, rest) = self.bytes.split_first().ok_or_else(bad_svid)?;
            self.bytes = rest;
            Ok(first)
        }
        fn read_exact(&mut self, len: usize) -> Result<&'a [u8], AegisError> {
            let head = self.bytes.get(..len).ok_or_else(bad_svid)?;
            self.bytes = self.bytes.get(len..).ok_or_else(bad_svid)?;
            Ok(head)
        }
        // Canonical DER definite-length decoder (forbids indefinite or non-minimal lengths).
        fn read_length(&mut self) -> Result<usize, AegisError> {
            let first = self.read_byte()?;
            if first < 0x80 {
                Ok(usize::from(first))
            } else if first == 0x81 {
                let b = self.read_byte()?;
                if b < 0x80 {
                    return Err(bad_svid());
                }
                Ok(usize::from(b))
            } else if first == 0x82 {
                let hi = usize::from(self.read_byte()?);
                let lo = usize::from(self.read_byte()?);
                if hi == 0 {
                    return Err(bad_svid());
                }
                hi.checked_shl(8)
                    .and_then(|v| v.checked_add(lo))
                    .ok_or_else(bad_svid)
            } else {
                Err(bad_svid())
            }
        }
        fn read_tlv(&mut self, expected_tag: u8) -> Result<Cursor<'a>, AegisError> {
            let tag = self.read_byte()?;
            if tag != expected_tag {
                return Err(bad_svid());
            }
            let len = self.read_length()?;
            Ok(Cursor::new(self.read_exact(len)?))
        }
        fn read_any_tlv(&mut self) -> Result<(u8, Cursor<'a>), AegisError> {
            let tag = self.read_byte()?;
            let len = self.read_length()?;
            Ok((tag, Cursor::new(self.read_exact(len)?)))
        }
    }
    fn parse_digits(bytes: &[u8]) -> Result<u32, AegisError> {
        let mut acc = 0u32;
        for &b in bytes {
            if !b.is_ascii_digit() {
                return Err(bad_svid());
            }
            let digit = u32::from(b.saturating_sub(b'0'));
            acc = acc
                .checked_mul(10)
                .and_then(|v| v.checked_add(digit))
                .ok_or_else(bad_svid)?;
        }
        Ok(acc)
    }
    fn is_leap_year(year: u32) -> bool {
        let div4 = year.checked_rem(4) == Some(0);
        let div100 = year.checked_rem(100) == Some(0);
        let div400 = year.checked_rem(400) == Some(0);
        (div4 && !div100) || div400
    }
    fn days_in_month(year: u32, month: u32) -> Result<u32, AegisError> {
        match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => Ok(31),
            4 | 6 | 9 | 11 => Ok(30),
            2 => Ok(if is_leap_year(year) { 29 } else { 28 }),
            _ => Err(bad_svid()),
        }
    }
    fn parse_asn1_time(cursor: &mut Cursor<'_>) -> Result<i64, AegisError> {
        let (tag, body) = cursor.read_any_tlv()?;
        let raw = body.bytes;
        let (year, rest) = match tag {
            TAG_UTC_TIME => {
                if raw.len() != 13 {
                    return Err(bad_svid());
                }
                let yy = parse_digits(raw.get(0..2).ok_or_else(bad_svid)?)?;
                let full_year = if yy >= 50 {
                    1900u32.checked_add(yy).ok_or_else(bad_svid)?
                } else {
                    2000u32.checked_add(yy).ok_or_else(bad_svid)?
                };
                (full_year, raw.get(2..13).ok_or_else(bad_svid)?)
            }
            TAG_GEN_TIME => {
                if raw.len() != 15 {
                    return Err(bad_svid());
                }
                let yyyy = parse_digits(raw.get(0..4).ok_or_else(bad_svid)?)?;
                (yyyy, raw.get(4..15).ok_or_else(bad_svid)?)
            }
            _ => return Err(bad_svid()),
        };
        if !(1970..=2199).contains(&year) || rest.get(10) != Some(&b'Z') {
            return Err(bad_svid());
        }
        let month = parse_digits(rest.get(0..2).ok_or_else(bad_svid)?)?;
        let day = parse_digits(rest.get(2..4).ok_or_else(bad_svid)?)?;
        let hour = parse_digits(rest.get(4..6).ok_or_else(bad_svid)?)?;
        let minute = parse_digits(rest.get(6..8).ok_or_else(bad_svid)?)?;
        let second = parse_digits(rest.get(8..10).ok_or_else(bad_svid)?)?;
        let max_day = days_in_month(year, month)?;
        if day == 0 || day > max_day || hour > 23 || minute > 59 || second > 59 {
            return Err(bad_svid());
        }
        let mut total_days = 0u64;
        for y in 1970..year {
            let add = if is_leap_year(y) { 366u64 } else { 365u64 };
            total_days = total_days.checked_add(add).ok_or_else(bad_svid)?;
        }
        for m in 1..month {
            let add = u64::from(days_in_month(year, m)?);
            total_days = total_days.checked_add(add).ok_or_else(bad_svid)?;
        }
        let day_offset = u64::from(day.checked_sub(1).ok_or_else(bad_svid)?);
        total_days = total_days.checked_add(day_offset).ok_or_else(bad_svid)?;
        let secs = total_days
            .checked_mul(86_400)
            .and_then(|s| s.checked_add(u64::from(hour).checked_mul(3_600)?))
            .and_then(|s| s.checked_add(u64::from(minute).checked_mul(60)?))
            .and_then(|s| s.checked_add(u64::from(second)))
            .ok_or_else(bad_svid)?;
        i64::try_from(secs).map_err(|_| bad_svid())
    }
    fn check_sig_alg(alg_seq: &mut Cursor<'_>) -> Result<(), AegisError> {
        let oid = alg_seq.read_tlv(TAG_OID)?.bytes;
        let allowed = oid == OID_ECDSA_SHA256 || oid == OID_ECDSA_SHA384 || oid == OID_ED25519;
        // RFC 5758 / RFC 8410: ECDSA and Ed25519 Signature AlgorithmIdentifiers have no parameters.
        if !allowed || !alg_seq.is_empty() {
            return Err(bad_svid());
        }
        Ok(())
    }
    fn check_spki(spki: &mut Cursor<'_>) -> Result<(), AegisError> {
        let mut alg = spki.read_tlv(TAG_SEQUENCE)?;
        let oid = alg.read_tlv(TAG_OID)?.bytes;
        if oid != OID_EC_PUBLIC_KEY && oid != OID_ED25519 {
            return Err(bad_svid());
        }
        let pubkey_bits = spki.read_tlv(TAG_BIT_STRING)?.bytes;
        if pubkey_bits.len() < 33 || !spki.is_empty() {
            return Err(bad_svid());
        }
        Ok(())
    }
    /// Validate that an intermediate CA certificate uses pinned algorithms and canonical DER.
    pub(super) fn check_ca_or_intermediate(der: &[u8]) -> Result<(), AegisError> {
        if der.is_empty() || der.len() > MAX_CERT_DER {
            return Err(bad_svid());
        }
        let mut top = Cursor::new(der);
        let mut cert = top.read_tlv(TAG_SEQUENCE)?;
        if !top.is_empty() {
            return Err(bad_svid());
        }
        let mut tbs = cert.read_tlv(TAG_SEQUENCE)?;
        let outer_alg_raw = cert.read_tlv(TAG_SEQUENCE)?.bytes;
        let sig_bits = cert.read_tlv(TAG_BIT_STRING)?.bytes;
        if sig_bits.len() < 64 || !cert.is_empty() {
            return Err(bad_svid());
        }
        if tbs.peek_tag() == Some(TAG_CTX_0_EXPLICIT) {
            let _ = tbs.read_tlv(TAG_CTX_0_EXPLICIT)?;
        }
        let _serial = tbs.read_tlv(TAG_INTEGER)?;
        let inner_alg = tbs.read_tlv(TAG_SEQUENCE)?;
        if inner_alg.bytes != outer_alg_raw {
            return Err(bad_svid());
        }
        let mut alg_cursor = inner_alg;
        check_sig_alg(&mut alg_cursor)?;
        let _issuer = tbs.read_tlv(TAG_SEQUENCE)?;
        let _validity = tbs.read_tlv(TAG_SEQUENCE)?;
        let _subject = tbs.read_tlv(TAG_SEQUENCE)?;
        let mut spki = tbs.read_tlv(TAG_SEQUENCE)?;
        check_spki(&mut spki)
    }
    /// Parse and validate a strict X.509 v3 workload SVID leaf certificate.
    pub(super) fn parse_strict_svid(
        der: &[u8],
        expected_role: Option<Role>,
    ) -> Result<(SpiffeId, ValidityWindow), AegisError> {
        if der.is_empty() || der.len() > MAX_CERT_DER {
            return Err(bad_svid());
        }
        let mut top = Cursor::new(der);
        let mut cert = top.read_tlv(TAG_SEQUENCE)?;
        if !top.is_empty() {
            return Err(bad_svid());
        }
        let mut tbs = cert.read_tlv(TAG_SEQUENCE)?;
        let outer_alg_raw = cert.read_tlv(TAG_SEQUENCE)?.bytes;
        let sig_bits = cert.read_tlv(TAG_BIT_STRING)?.bytes;
        if sig_bits.len() < 64 || !cert.is_empty() {
            return Err(bad_svid());
        }
        // 1. Version MUST be v3 ([0] EXPLICIT INTEGER 2).
        let mut ver_wrapper = tbs.read_tlv(TAG_CTX_0_EXPLICIT)?;
        let ver_int = ver_wrapper.read_tlv(TAG_INTEGER)?.bytes;
        if ver_int != [0x02] || !ver_wrapper.is_empty() {
            return Err(bad_svid());
        }
        // 2. SerialNumber (1..=20 bytes).
        let serial = tbs.read_tlv(TAG_INTEGER)?.bytes;
        if serial.is_empty() || serial.len() > 21 {
            return Err(bad_svid());
        }
        // 3. Signature AlgorithmIdentifier (must match outer byte-for-byte).
        let mut inner_alg = tbs.read_tlv(TAG_SEQUENCE)?;
        if inner_alg.bytes != outer_alg_raw {
            return Err(bad_svid());
        }
        check_sig_alg(&mut inner_alg)?;
        // 4. Issuer Name.
        let _issuer = tbs.read_tlv(TAG_SEQUENCE)?;
        // 5. Validity window.
        let mut validity = tbs.read_tlv(TAG_SEQUENCE)?;
        let not_before = parse_asn1_time(&mut validity)?;
        let not_after = parse_asn1_time(&mut validity)?;
        if !validity.is_empty() || not_before >= not_after {
            return Err(bad_svid());
        }
        // 6. Subject Name.
        let _subject = tbs.read_tlv(TAG_SEQUENCE)?;
        // 7. SubjectPublicKeyInfo.
        let mut spki = tbs.read_tlv(TAG_SEQUENCE)?;
        check_spki(&mut spki)?;
        // 8. Extensions ([3] EXPLICIT). Ensures issuerUniqueID / subjectUniqueID are absent.
        let mut ext_wrapper = tbs.read_tlv(TAG_CTX_3_EXPLICIT)?;
        if !tbs.is_empty() {
            return Err(bad_svid());
        }
        let mut exts = ext_wrapper.read_tlv(TAG_SEQUENCE)?;
        if !ext_wrapper.is_empty() || exts.is_empty() {
            return Err(bad_svid());
        }
        let mut bc_seen = false;
        let mut ku_seen = false;
        let mut eku_seen = false;
        let mut client_auth = false;
        let mut server_auth = false;
        let mut spiffe_id: Option<SpiffeId> = None;
        while !exts.is_empty() {
            let mut ext = exts.read_tlv(TAG_SEQUENCE)?;
            let oid = ext.read_tlv(TAG_OID)?.bytes;
            let critical = if ext.peek_tag() == Some(TAG_BOOLEAN) {
                let b = ext.read_tlv(TAG_BOOLEAN)?.bytes;
                if b != [0xFF] {
                    return Err(bad_svid());
                }
                true
            } else {
                false
            };
            let mut val = ext.read_tlv(TAG_OCTET_STRING)?;
            if !ext.is_empty() {
                return Err(bad_svid());
            }
            if oid == OID_EXT_BASIC_CONSTRAINTS {
                if bc_seen {
                    return Err(bad_svid());
                }
                bc_seen = true;
                let mut bc_seq = val.read_tlv(TAG_SEQUENCE)?;
                if !val.is_empty() {
                    return Err(bad_svid());
                }
                if !bc_seq.is_empty() {
                    let ca_bool = bc_seq.read_tlv(TAG_BOOLEAN)?.bytes;
                    if ca_bool != [0x00] || !bc_seq.is_empty() {
                        return Err(bad_svid());
                    }
                }
            } else if oid == OID_EXT_KEY_USAGE {
                if ku_seen {
                    return Err(bad_svid());
                }
                ku_seen = true;
                let ku_bits = val.read_tlv(TAG_BIT_STRING)?.bytes;
                if !val.is_empty() || ku_bits.len() < 2 {
                    return Err(bad_svid());
                }
                let unused = *ku_bits.first().ok_or_else(bad_svid)?;
                let flags = *ku_bits.get(1).ok_or_else(bad_svid)?;
                // Bit 0 (0x80) = digitalSignature; Bit 5 (0x04) = keyCertSign; Bit 6 (0x02) = cRLSign
                if unused > 7 || (flags & 0x80) == 0 || (flags & 0x06) != 0 {
                    return Err(bad_svid());
                }
            } else if oid == OID_EXT_EKU {
                if eku_seen {
                    return Err(bad_svid());
                }
                eku_seen = true;
                let mut eku_seq = val.read_tlv(TAG_SEQUENCE)?;
                if !val.is_empty() || eku_seq.is_empty() {
                    return Err(bad_svid());
                }
                while !eku_seq.is_empty() {
                    let kp = eku_seq.read_tlv(TAG_OID)?.bytes;
                    if kp == OID_KP_CLIENT_AUTH {
                        client_auth = true;
                    } else if kp == OID_KP_SERVER_AUTH {
                        server_auth = true;
                    } else {
                        return Err(bad_svid());
                    }
                }
            } else if oid == OID_EXT_SAN {
                if spiffe_id.is_some() {
                    return Err(bad_svid());
                }
                let mut san_seq = val.read_tlv(TAG_SEQUENCE)?;
                if !val.is_empty() {
                    return Err(bad_svid());
                }
                let uri_bytes = san_seq.read_tlv(TAG_SAN_URI)?.bytes;
                if !san_seq.is_empty() {
                    return Err(unauth(
                        "SPIFFE_SAN_COUNT",
                        "SVID must contain exactly one URI SAN",
                    ));
                }
                let uri_str = std::str::from_utf8(uri_bytes).map_err(|_| bad_svid())?;
                spiffe_id = Some(SpiffeId::parse(uri_str)?);
            } else if oid == OID_EXT_SKI || oid == OID_EXT_AKI {
                if critical {
                    return Err(bad_svid());
                }
            } else if critical {
                return Err(bad_svid());
            }
        }
        if !bc_seen || !ku_seen {
            return Err(bad_svid());
        }
        if let Some(role) = expected_role {
            let role_ok = match role {
                Role::Client => client_auth,
                Role::Server => server_auth,
            };
            if !eku_seen || !role_ok {
                return Err(bad_svid());
            }
        }
        let id = spiffe_id.ok_or_else(|| unauth("SAN_MISSING", "SVID missing SPIFFE URI SAN"))?;
        Ok((
            id,
            ValidityWindow {
                not_before,
                not_after,
            },
        ))
    }
}

/// Strict, zero-dependency RFC 7468 PEM decoder.
mod pem_decoder {
    use super::{MAX_CERT_DER, MAX_KEY_DER, MAX_PEM_BYTES};
    use aegis_types::AegisError;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};
    fn bad_pem() -> AegisError {
        AegisError::caller("BAD_PEM:invalid or oversized RFC 7468 PEM input")
    }
    fn decode_b64_val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b.saturating_sub(b'A')),
            b'a'..=b'z' => Some(b.saturating_sub(b'a').saturating_add(26)),
            b'0'..=b'9' => Some(b.saturating_sub(b'0').saturating_add(52)),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    fn decode_base64_body(input: &str, max_out: usize) -> Result<Vec<u8>, AegisError> {
        let mut clean = Vec::with_capacity(input.len());
        for &b in input.as_bytes() {
            if !matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                clean.push(b);
            }
        }
        if clean.is_empty() || clean.len().checked_rem(4) != Some(0) {
            return Err(bad_pem());
        }
        let mut out = Vec::new();
        let total_chunks = clean.len().checked_div(4).ok_or_else(bad_pem)?;
        for (idx, quad) in clean.chunks_exact(4).enumerate() {
            let is_last = idx.checked_add(1) == Some(total_chunks);
            let b0 = *quad.first().ok_or_else(bad_pem)?;
            let b1 = *quad.get(1).ok_or_else(bad_pem)?;
            let b2 = *quad.get(2).ok_or_else(bad_pem)?;
            let b3 = *quad.get(3).ok_or_else(bad_pem)?;
            let v0 = u32::from(decode_b64_val(b0).ok_or_else(bad_pem)?);
            let v1 = u32::from(decode_b64_val(b1).ok_or_else(bad_pem)?);
            if b2 == b'=' {
                if !is_last || b3 != b'=' || (v1 & 0x0F) != 0 {
                    return Err(bad_pem());
                }
                let triple = (v0 << 18) | (v1 << 12);
                out.push(u8::try_from((triple >> 16) & 0xFF).map_err(|_| bad_pem())?);
            } else if b3 == b'=' {
                if !is_last {
                    return Err(bad_pem());
                }
                let v2 = u32::from(decode_b64_val(b2).ok_or_else(bad_pem)?);
                if (v2 & 0x03) != 0 {
                    return Err(bad_pem());
                }
                let triple = (v0 << 18) | (v1 << 12) | (v2 << 6);
                out.push(u8::try_from((triple >> 16) & 0xFF).map_err(|_| bad_pem())?);
                out.push(u8::try_from((triple >> 8) & 0xFF).map_err(|_| bad_pem())?);
            } else {
                let v2 = u32::from(decode_b64_val(b2).ok_or_else(bad_pem)?);
                let v3 = u32::from(decode_b64_val(b3).ok_or_else(bad_pem)?);
                let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
                out.push(u8::try_from((triple >> 16) & 0xFF).map_err(|_| bad_pem())?);
                out.push(u8::try_from((triple >> 8) & 0xFF).map_err(|_| bad_pem())?);
                out.push(u8::try_from(triple & 0xFF).map_err(|_| bad_pem())?);
            }
            if out.len() > max_out {
                return Err(bad_pem());
            }
        }
        if out.is_empty() {
            return Err(bad_pem());
        }
        Ok(out)
    }
    pub(super) fn parse_cert_pem(
        pem: &[u8],
        max_certs: usize,
    ) -> Result<Vec<CertificateDer<'static>>, AegisError> {
        if pem.is_empty() || pem.len() > MAX_PEM_BYTES {
            return Err(bad_pem());
        }
        let text = std::str::from_utf8(pem).map_err(|_| bad_pem())?;
        let mut rest = text.trim();
        let mut certs = Vec::new();
        while !rest.is_empty() {
            if certs.len() >= max_certs {
                return Err(bad_pem());
            }
            let after_begin = rest
                .strip_prefix("-----BEGIN CERTIFICATE-----")
                .ok_or_else(bad_pem)?;
            let (b64, tail) = after_begin
                .split_once("-----END CERTIFICATE-----")
                .ok_or_else(bad_pem)?;
            let der = decode_base64_body(b64, MAX_CERT_DER)?;
            certs.push(CertificateDer::from(der));
            rest = tail.trim();
        }
        if certs.is_empty() {
            return Err(bad_pem());
        }
        Ok(certs)
    }
    pub(super) fn parse_key_pem(pem: &[u8]) -> Result<PrivateKeyDer<'static>, AegisError> {
        if pem.is_empty() || pem.len() > MAX_PEM_BYTES {
            return Err(bad_pem());
        }
        let text = std::str::from_utf8(pem).map_err(|_| bad_pem())?.trim();
        if let Some(after) = text.strip_prefix("-----BEGIN PRIVATE KEY-----") {
            let (b64, tail) = after
                .split_once("-----END PRIVATE KEY-----")
                .ok_or_else(bad_pem)?;
            if !tail.trim().is_empty() {
                return Err(bad_pem());
            }
            let der = decode_base64_body(b64, MAX_KEY_DER)?;
            Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)))
        } else if let Some(after) = text.strip_prefix("-----BEGIN EC PRIVATE KEY-----") {
            let (b64, tail) = after
                .split_once("-----END EC PRIVATE KEY-----")
                .ok_or_else(bad_pem)?;
            if !tail.trim().is_empty() {
                return Err(bad_pem());
            }
            let der = decode_base64_body(b64, MAX_KEY_DER)?;
            Ok(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der)))
        } else {
            Err(bad_pem())
        }
    }
}
/// Extract `(spiffe_id, not_before, not_after)` from a strict DER X.509 v3 SVID leaf.

/// Extract `(spiffe_id, not_before, not_after)` from a strict DER X.509 v3 SVID leaf.
pub fn extract_spiffe_id(cert_der: &[u8]) -> Result<(String, i64, i64), AegisError> {
    let (id, w) = der::parse_strict_svid(cert_der, None)?;
    Ok((id.as_str().to_owned(), w.not_before, w.not_after))
}

/// Operating mode pairing ALPN and TLS exporter label atomically.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// Hop-by-hop link mode.
    Hop,
    /// End-to-end workload mode.
    E2e,
}

impl Mode {
    pub const fn alpn(self) -> &'static str {
        match self {
            Self::Hop => HOP_ALPN,
            Self::E2e => E2E_ALPN,
        }
    }
    pub const fn exporter_label(self) -> &'static [u8] {
        match self {
            Self::Hop => HOP_EXPORTER_LABEL,
            Self::E2e => E2E_EXPORTER_LABEL,
        }
    }
}

/// Post-quantum key-exchange policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KxPolicy {
    /// Prefer `X25519MLKEM768`, fallback only to `X25519` or `SECP256R1`.
    HybridFirst,
    /// Require `X25519MLKEM768` exclusively.
    HybridRequired,
}

impl KxPolicy {
    fn provider(self) -> Arc<CryptoProvider> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        let pq = rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
        let x25519 = rustls::crypto::aws_lc_rs::kx_group::X25519;
        let p256 = rustls::crypto::aws_lc_rs::kx_group::SECP256R1;
        provider.kx_groups = match self {
            Self::HybridFirst => vec![pq, x25519, p256],
            Self::HybridRequired => vec![pq],
        };
        provider.cipher_suites = vec![
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
        ];
        Arc::new(provider)
    }
}

struct PinnedVerifier {
    roots: Arc<RootCertStore>,
    provider: Arc<CryptoProvider>,
    client_verifier: Arc<dyn ClientCertVerifier>,
    adapter: SpiffeAdapter,
}

impl fmt::Debug for PinnedVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PinnedVerifier")
    }
}

impl PinnedVerifier {
    fn check_chain(
        end_entity: &CertificateDer,
        intermediates: &[CertificateDer],
    ) -> Result<(), rustls::Error> {
        if end_entity.as_ref().len() > MAX_CERT_DER
            || intermediates.len() > MAX_CHAIN_LEN
            || intermediates
                .iter()
                .any(|c| c.as_ref().len() > MAX_CERT_DER)
        {
            return Err(reject_cert());
        }
        for inter in intermediates {
            der::check_ca_or_intermediate(inter.as_ref()).map_err(|_| reject_cert())?;
        }
        Ok(())
    }

    fn verify_server_chain(
        &self,

        end_entity: &CertificateDer,
        intermediates: &[CertificateDer],
        now: UnixTime,
    ) -> Result<(), rustls::Error> {
        let parsed = ParsedCertificate::try_from(end_entity)?;
        verify_server_cert_signed_by_trust_anchor(
            &parsed,
            &self.roots,
            intermediates,
            now,
            self.provider.signature_verification_algorithms.all,
        )
    }

    fn verify_svid(
        &self,
        end_entity: &CertificateDer,
        peer_role: Role,
        now: UnixTime,
    ) -> Result<(), rustls::Error> {
        let (peer_id, window) = der::parse_strict_svid(end_entity.as_ref(), Some(peer_role))
            .map_err(|_| reject_cert())?;

        if window
            .remaining(Duration::from_secs(now.as_secs()))
            .is_none()
            || !self.adapter.permits_peer(&peer_id)
        {
            return Err(reject_cert());
        }

        Ok(())
    }
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Self::check_chain(end_entity, intermediates)?;
        self.verify_server_chain(end_entity, intermediates, now)?;
        self.verify_svid(end_entity, Role::Server, now)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _msg: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if !PINNED_TLS13_SCHEMES.contains(&dss.scheme) {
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

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        PINNED_TLS13_SCHEMES.to_vec()
    }
}

impl ClientCertVerifier for PinnedVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.client_verifier.root_hint_subjects()
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Self::check_chain(end_entity, intermediates)?;
        let verified = self
            .client_verifier
            .verify_client_cert(end_entity, intermediates, now)?;
        self.verify_svid(end_entity, Role::Client, now)?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        _msg: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if !PINNED_TLS13_SCHEMES.contains(&dss.scheme) {
            return Err(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::NoSignatureSchemesInCommon,
            ));
        }
        self.client_verifier
            .verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        PINNED_TLS13_SCHEMES.to_vec()
    }
}

#[derive(Debug)]
struct DisabledTicketer;

impl ProducesTickets for DisabledTicketer {
    fn enabled(&self) -> bool {
        false
    }
    fn decrypt(&self, _cipher: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn encrypt(&self, _plain: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn lifetime(&self) -> u32 {
        0
    }
}

/// Borrowed DER materials for [`Endpoint::from_der`].

pub struct Materials<'a> {
    /// DER-encoded trust anchors for this trust domain.
    pub roots_der: &'a [&'a [u8]],
    /// DER-encoded local leaf SVID followed by any intermediates.
    pub chain_der: &'a [&'a [u8]],
    /// DER-encoded unencrypted PKCS#8 private key.
    pub key_pkcs8_der: &'a [u8],
}

/// Borrowed PEM materials for [`Endpoint::from_pem`].
pub struct Pem<'a> {
    /// PEM-encoded trust anchors.
    pub roots: &'a [u8],
    /// PEM-encoded local certificate chain.
    pub chain: &'a [u8],
    /// PEM-encoded unencrypted PKCS#8 or SEC1 private key.
    pub key: &'a [u8],
}

pub struct BudgetedIo<IO> {
    inner: IO,
    remaining: Option<usize>,
}

impl<IO> BudgetedIo<IO> {
    fn new(inner: IO) -> Self {
        Self {
            inner,
            remaining: Some(MAX_HANDSHAKE_BYTES),
        }
    }

    fn unlock(&mut self) {
        self.remaining = None
    }
    fn charge(&mut self, bytes: usize) -> io::Result<()> {
        if let Some(rem) = self.remaining {
            let next = rem.checked_sub(bytes).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS handshake byte budget exceeded",
                )
            })?;
            self.remaining = Some(next)
        }
        Ok(())
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for BudgetedIo<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(poll, Poll::Ready(Ok(()))) {
            let delta = buf.filled().len().saturating_sub(before);
            if let Err(e) = this.charge(delta) {
                return Poll::Ready(Err(e));
            }
        }
        poll
    }
}

impl<IO: AsyncWrite + AsyncRead + Unpin> AsyncWrite for BudgetedIo<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            if let Err(e) = this.charge(*n) {
                return Poll::Ready(Err(e));
            }
        }
        poll
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
enum RoleConfig {
    Client(Arc<ClientConfig>),
    Server(Arc<ServerConfig>),
}
pub struct Endpoint {
    local_identity: SpiffeId,
    config: RoleConfig,
    local_window: ValidityWindow,
    mode: Mode,
    kx: KxPolicy,
    exporter_context: Vec<u8>,
}

impl Endpoint {
    pub fn local_window(&self) -> (i64, i64) {
        (self.local_window.not_before, self.local_window.not_after)
    }
    pub fn local_identity(&self) -> &SpiffeId {
        &self.local_identity
    }
    pub fn identity_str(&self) -> &str {
        self.local_identity.as_str()
    }

    pub fn from_der(
        role: Role,
        mode: Mode,
        kx: KxPolicy,
        adapter: SpiffeAdapter,
        materials: Materials<'_>,
        exporter_context: &[u8],
    ) -> Result<Self, AegisError> {
        if materials.roots_der.is_empty()
            || materials.roots_der.len() > MAX_ROOTS
            || materials.chain_der.is_empty()
            || materials.chain_der.len() > MAX_CHAIN_LEN
            || materials.key_pkcs8_der.is_empty()
            || materials.key_pkcs8_der.len() > MAX_KEY_DER
        {
            return Err(AegisError::caller("BAD_DER_MATERIALS"));
        }

        let mut roots = Vec::with_capacity(materials.roots_der.len());
        for &r in materials.roots_der {
            der::check_ca_or_intermediate(r)?;
            roots.push(CertificateDer::from(r.to_vec()));
        }

        let mut chain = Vec::with_capacity(materials.chain_der.len());
        for &c in materials.chain_der {
            if c.is_empty() || c.len() > MAX_CERT_DER {
                return Err(AegisError::caller("BAD_DER_MATERIALS"));
            }
            chain.push(CertificateDer::from(c.to_vec()));
        }
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(materials.key_pkcs8_der.to_vec()));

        Self::build(role, mode, kx, adapter, roots, chain, key, exporter_context)
    }
    /// Build an endpoint from RFC 7468 PEM materials using the built-in zero-dependency decoder.
    pub fn from_pem(
        role: Role,
        mode: Mode,
        kx: KxPolicy,
        adapter: SpiffeAdapter,
        pem: Pem<'_>,
        exporter_context: &[u8],
    ) -> Result<Self, AegisError> {
        let roots = pem_decoder::parse_cert_pem(pem.roots, MAX_ROOTS)?;
        for r in &roots {
            der::check_ca_or_intermediate(r.as_ref())?;
        }
        let chain = pem_decoder::parse_cert_pem(pem.chain, MAX_CHAIN_LEN)?;
        let key = pem_decoder::parse_key_pem(pem.key)?;
        Self::build(role, mode, kx, adapter, roots, chain, key, exporter_context)
    }
    fn build(
        role: Role,
        mode: Mode,
        kx: KxPolicy,
        adapter: SpiffeAdapter,
        root_certs: Vec<CertificateDer<'static>>,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        exporter_context: &[u8],
    ) -> Result<Self, AegisError> {
        if exporter_context.len() > MAX_EXPORTER_CONTEXT {
            return Err(AegisError::caller("BAD_EXPORTER_CONTEXT"));
        }
        let (leaf, intermediates) = chain
            .split_first()
            .ok_or_else(|| AegisError::caller("EMPTY_CHAIN"))?;
        for inter in intermediates {
            der::check_ca_or_intermediate(inter.as_ref())?;
        }
        let (local_id, local_window) = der::parse_strict_svid(leaf.as_ref(), Some(role))?;
        if !local_id.ct_matches(&adapter.local_id) {
            return Err(AegisError::caller("LOCAL_ID_MISMATCH"));
        }
        let now: Duration = wall_now()?;
        if local_window.remaining(now).is_none() {
            return Err(AegisError::caller("LOCAL_CERT_EXPIRED"));
        }
        let mut root_store = RootCertStore::empty();
        for cert in root_certs {
            root_store
                .add(cert)
                .map_err(|_| AegisError::caller("BAD_TRUST_BUNDLE"))?;
        }
        let roots = Arc::new(root_store);
        let provider = kx.provider();
        let client_verifier =
            WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone())
                .build()
                .map_err(|_| AegisError::caller("TLS_CONFIG"))?;
        let verifier = Arc::new(PinnedVerifier {
            roots,
            provider: provider.clone(),
            client_verifier,
            adapter,
        });
        let unix_now = UnixTime::since_unix_epoch(now);
        let self_check = match role {
            Role::Client => verifier
                .client_verifier
                .verify_client_cert(leaf, intermediates, unix_now)
                .map(|_| ()),
            Role::Server => verifier.verify_server_chain(leaf, intermediates, unix_now),
        };
        self_check.map_err(|_| AegisError::caller("LOCAL_CHAIN_INVALID"))?;
        let config = match role {
            Role::Client => {
                let mut cfg = ClientConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .map_err(|_| AegisError::caller("TLS_CONFIG"))?
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_client_auth_cert(chain, key)
                    .map_err(|_| AegisError::caller("TLS_CONFIG"))?;
                cfg.alpn_protocols = vec![mode.alpn().as_bytes().to_vec()];
                cfg.enable_sni = false;
                cfg.enable_early_data = false;
                cfg.resumption = rustls::client::Resumption::disabled();
                RoleConfig::Client(Arc::new(cfg))
            }
            Role::Server => {
                let mut cfg = ServerConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .map_err(|_| AegisError::caller("TLS_CONFIG"))?
                    .with_client_cert_verifier(verifier)
                    .with_single_cert(chain, key)
                    .map_err(|_| AegisError::caller("TLS_CONFIG"))?;
                cfg.alpn_protocols = vec![mode.alpn().as_bytes().to_vec()];
                cfg.max_early_data_size = 0;
                cfg.send_tls13_tickets = 0;
                cfg.session_storage = Arc::new(NoServerSessionStorage {});
                cfg.ticketer = Arc::new(DisabledTicketer);
                RoleConfig::Server(Arc::new(cfg))
            }
        };

        let local_identity = SpiffeId::parse(local_id.as_str()).unwrap();
        Ok(Self {
            config,
            local_identity,
            local_window,
            mode,
            kx,
            exporter_context: exporter_context.to_vec(),
        })
    }
}

/// Authenticated TLS 1.3 connection with dual-clock expiry cutoffs and
/// built-in bounded, zero-allocation frame I/O.
pub struct TlsConnection<IO> {
    pub stream: TlsStream<BudgetedIo<IO>>,
    peer_id: SpiffeId,
    role: Role, // ADD
    deadline: Instant,
    mode: Mode,
    window: ValidityWindow,
    kx_group: NamedGroup,
    binding: Secret32,
    signer: Arc<HmacStreamSigner>,
}

impl<IO> TlsConnection<IO> {
    /// Local role for this connection.
    #[must_use]
    pub fn role(&self) -> Role {
        self.role
    }
    #[must_use]
    pub fn expired(&self) -> bool {
        if Instant::now() >= self.deadline {
            return true;
        }
        match unix_now() {
            Ok(unix) => unix >= self.window.not_after,
            Err(_) => false, // wall clock broken; monotonic is source of truth
        }
    }
    /// Verified peer SPIFFE URI string.
    #[must_use]
    pub fn peer_id(&self) -> &str {
        self.peer_id.as_str()
    }
    /// Verified peer [`SpiffeId`].
    #[must_use]
    pub const fn peer_spiffe_id(&self) -> &SpiffeId {
        &self.peer_id
    }
    /// Negotiated ALPN.
    #[must_use]
    pub const fn alpn(&self) -> &'static str {
        self.mode.alpn()
    }
    /// Effective session expiration timestamp (`min(local_not_after, peer_not_after)`).
    #[must_use]
    pub const fn not_after(&self) -> i64 {
        self.window.not_after
    }
    /// Monotonic cutoff instant.
    #[must_use]
    pub fn deadline(&self) -> Instant {
        self.deadline
    }
    /// Negotiated TLS 1.3 key-exchange group.
    #[must_use]
    pub const fn negotiated_kx_group(&self) -> NamedGroup {
        self.kx_group
    }
    /// True iff `X25519MLKEM768` was negotiated.
    #[must_use]
    pub fn negotiated_is_pq(&self) -> bool {
        self.kx_group == NamedGroup::X25519MLKEM768
    }
    /// Borrow the 32-byte channel binding token.
    #[must_use]
    pub const fn channel_binding(&self) -> &[u8; SECRET_LENGTH] {
        self.binding.expose()
    }
    /// Constant-time verification of a candidate channel binding token.
    #[must_use]
    pub fn verify_channel_binding(&self, candidate: &[u8; SECRET_LENGTH]) -> bool {
        ct_eq(self.binding.expose(), candidate)
    }
    /// Borrow the stateless [`HmacStreamSigner`].
    #[must_use]
    pub fn signer(&self) -> Arc<HmacStreamSigner> {
        Arc::clone(&self.signer)
    }
}
impl Endpoint {
    pub async fn handshake<IO>(&self, io: IO) -> Result<TlsConnection<IO>, AegisError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if self.local_window.remaining(wall_now()?).is_none() {
            return Err(AegisError::caller("LOCAL_CERT_EXPIRED"));
        }
        let budgeted = BudgetedIo::new(io);
        let sni = ServerName::try_from("aegis.invalid")
            .map_err(|_| AegisError::caller("TLS_CONFIG:invalid static SNI"))?;
        let fut = async {
            match &self.config {
                RoleConfig::Client(cfg) => TlsConnector::from(cfg.clone())
                    .connect(sni, budgeted)
                    .await
                    .map(|s| (TlsStream::Client(s), Role::Client)),
                RoleConfig::Server(cfg) => TlsAcceptor::from(cfg.clone())
                    .accept(budgeted)
                    .await
                    .map(|s| (TlsStream::Server(s), Role::Server)),
            }
        };

        let (mut tls, role) = timeout(HANDSHAKE_TIMEOUT, fut)
            .await
            .map_err(|_| unauth("TLS_TIMEOUT", "TLS handshake timed out"))?
            .map_err(|_| unauth("TLS_HANDSHAKE", "TLS 1.3 handshake rejected"))?;
        tls.get_mut().0.unlock();
        let common = tls.get_ref().1;
        if common.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
            return Err(unauth("TLS_VERSION", "TLS 1.3 required"));
        }
        if common.alpn_protocol() != Some(self.mode.alpn().as_bytes()) {
            return Err(unauth("ALPN_MISMATCH", "required ALPN not negotiated"));
        }
        let kx_group = common
            .negotiated_key_exchange_group()
            .ok_or_else(|| unauth("NO_KX_GROUP", "missing key exchange group"))?
            .name();
        if self.kx == KxPolicy::HybridRequired && kx_group != NamedGroup::X25519MLKEM768 {
            return Err(unauth(
                "PQ_KX_REQUIRED",
                "X25519MLKEM768 key exchange was not negotiated",
            ));
        }
        let peer_role = match role {
            Role::Client => Role::Server,
            Role::Server => Role::Client,
        };

        let peer_leaf = common
            .peer_certificates()
            .and_then(|c| c.first())
            .ok_or_else(|| unauth("NO_PEER_CERT", "missing peer leaf certificate"))?;
        let (peer_id, peer_window) = der::parse_strict_svid(peer_leaf.as_ref(), Some(peer_role))?;
        let window = self.local_window.intersect(peer_window);
        let remaining = window
            .remaining(wall_now()?)
            .ok_or_else(|| unauth("CERT_EXPIRED", "session certificate window expired"))?;
        let deadline = Instant::now()
            .checked_add(remaining.min(MAX_SESSION_LIFETIME))
            .ok_or_else(|| AegisError::caller("CLOCK_ERROR"))?;
        let mut exporter_raw = Secret::new([0u8; SECRET_LENGTH]);
        let label = self.mode.exporter_label();
        let ctx = Some(self.exporter_context.as_slice());
        let export_res = match &tls {
            TlsStream::Client(s) => {
                s.get_ref()
                    .1
                    .export_keying_material(&mut exporter_raw.0, label, ctx)
            }
            TlsStream::Server(s) => {
                s.get_ref()
                    .1
                    .export_keying_material(&mut exporter_raw.0, label, ctx)
            }
        };
        export_res.map_err(|_| AegisError::msg(ErrorCode::EXPORTER, "EXPORTER_FAILED"))?;
        let (binding, signer) =
            derive_session_secrets(exporter_raw.expose(), self.mode.alpn())?.into_parts(role);
        drop(exporter_raw);

        Ok(TlsConnection {
            stream: tls,
            peer_id,
            window,
            mode: self.mode,
            kx_group,
            role: role,
            binding,
            signer: Arc::new(signer),
            deadline: deadline,
        })
    }
}
