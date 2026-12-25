//! Canonical byte encoder/decoder and frozen wire error contract for `aegis-types`.

use std::fmt;
use std::io;

// ══════════════════════════════════════════════════════════════════════════
// Canonical Writer
// ══════════════════════════════════════════════════════════════════════════

/// Canonical byte encoder. Every type in `aegis-types` uses this.
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// Start with a versioned domain separator.
    pub fn new(domain: &'static [u8]) -> Self {
        let mut buf = Vec::with_capacity(256);
        let len = domain.len() as u64;
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(domain);
        Self { buf }
    }

    /// Variable-length field. Format: `[tag_len: u8][tag][value_len: u64][value]`.
    ///
    /// Tags are programmer-controlled `&'static str` — never peer-controlled.
    /// Panics if `tag` is empty, non-ASCII, or longer than 255 bytes.
    pub fn field(&mut self, tag: &'static str, value: &[u8]) {
            debug_assert!(!tag.is_empty(), "empty tag");
            debug_assert!(tag.is_ascii(), "non-ASCII tag: {:?}", tag);
            debug_assert!(tag.len() <= u8::MAX as usize, "tag too long: {}", tag.len());
            let Ok(tag_len) = u8::try_from(tag.len()) else {
                return;
            };

            self.buf.push(tag_len);
            self.buf.extend_from_slice(tag.as_bytes());
            let value_len = value.len() as u64;
            self.buf.extend_from_slice(&value_len.to_le_bytes());
            self.buf.extend_from_slice(value);
        }
        
    /// Encode a boolean presence flag (`0` or `1`).
    pub fn presence(&mut self, tag: &'static str, present: bool) {
        self.field(tag, &[u8::from(present)]);
    }

    /// Encode a single byte.
    pub fn u8(&mut self, tag: &'static str, v: u8) {
        self.field(tag, &[v]);
    }

    /// Encode a little-endian `u16`.
    pub fn u16(&mut self, tag: &'static str, v: u16) {
        self.field(tag, &v.to_le_bytes());
    }

    /// Encode a little-endian `u32`.
    pub fn u32(&mut self, tag: &'static str, v: u32) {
        self.field(tag, &v.to_le_bytes());
    }

    /// Encode a little-endian `u64`.
    pub fn u64(&mut self, tag: &'static str, v: u64) {
        self.field(tag, &v.to_le_bytes());
    }

    /// Encode a little-endian `i64`.
    pub fn i64(&mut self, tag: &'static str, v: i64) {
        self.field(tag, &v.to_le_bytes());
    }

    /// Encode a 32-byte digest.
    pub fn digest(&mut self, tag: &'static str, v: &[u8; 32]) {
        self.field(tag, v);
    }

    /// Variable-length byte array (raw, no length prefix — use `field` instead).
    /// Preserved for compatibility with `aegis-abi` stream chunks.
    pub fn raw(&mut self, value: &[u8]) {
        self.buf.extend_from_slice(value);
    }

    /// Consume the writer and return the encoded bytes.
    pub fn finish_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// Types with a canonical encoding.
pub trait Canonical {
    /// Versioned domain separator. **Never change once set.**
    const DOMAIN: &'static [u8];

    /// Write all fields.
    fn encode(&self, w: &mut Writer);

    /// Canonical bytes — everything.
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new(Self::DOMAIN);
        self.encode(&mut w);
        w.finish_bytes()
    }
}

// ══════════════════════════════════════════════════════════════════════════
// Canonical Reader
// ══════════════════════════════════════════════════════════════════════════

/// Errors from decoding.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// Input ended before the expected byte count.
    #[error("truncated input at byte {pos}")]
    Truncated {
        /// Byte offset where truncation occurred.
        pos: usize,
    },

    /// Field tag did not match the expected static tag.
    #[error("wrong tag: expected {expected:?}, got {actual:?}")]
    BadTag {
        /// Expected tag.
        expected: &'static str,
        /// Actual tag bytes from input.
        actual: Vec<u8>,
    },

    /// Domain separator did not match the expected domain.
    #[error("wrong domain: expected {expected:?}, got {actual:?}")]
    DomainMismatch {
        /// Expected domain separator.
        expected: &'static [u8],
        /// Actual domain bytes from input.
        actual: Vec<u8>,
    },

    /// Field length exceeded the allowed maximum.
    #[error("field {tag:?} is too long: {actual} > {max}")]
    FieldTooLarge {
        /// Field tag.
        tag: &'static str,
        /// Actual length reported by input.
        actual: u64,
        /// Maximum allowed length.
        max: u64,
    },

    /// Unconsumed trailing bytes remained after decoding.
    #[error("trailing {remaining} bytes after message")]
    TrailingBytes {
        /// Number of leftover bytes.
        remaining: usize,
    },

    /// Field bytes were not valid UTF-8.
    #[error("invalid utf-8 in {tag:?}")]
    InvalidUtf8 {
        /// Field tag.
        tag: &'static str,
    },

    /// Field value failed validation.
    #[error("invalid value for {tag:?}: {reason}")]
    InvalidValue {
        /// Field tag.
        tag: &'static str,
        /// Human-readable validation failure reason.
        reason: String,
    },
}

/// Canonical byte decoder. Mirror of [`Writer`].
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Create a new reader over `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Verify the domain separator. Must be called before any `field`.
    pub fn verify_domain(&mut self, expected: &'static [u8]) -> std::result::Result<(), DecodeError> {
        let len_bytes = self.read_n(8)?;
        let len_arr: [u8; 8] = len_bytes
            .try_into()
            .map_err(|_| DecodeError::Truncated { pos: self.pos })?;
        let domain_len_u64 = u64::from_le_bytes(len_arr);

        // Bound before conversion/allocation: domain is at most 256 bytes.
        if domain_len_u64 > 256 {
            return Err(DecodeError::FieldTooLarge {
                tag: "domain",
                actual: domain_len_u64,
                max: 256,
            });
        }
        let domain_len = usize::try_from(domain_len_u64).map_err(|_| DecodeError::FieldTooLarge {
            tag: "domain",
            actual: domain_len_u64,
            max: 256,
        })?;

        let domain = self.read_n(domain_len)?;
        if domain != expected {
            return Err(DecodeError::DomainMismatch {
                expected,
                actual: domain.to_vec(),
            });
        }
        Ok(())
    }

    /// Read a tagged, length-prefixed field. Mirrors `Writer::field`.
    pub fn field(&mut self, expected: &'static str) -> std::result::Result<&'a [u8], DecodeError> {
        let tag_len_byte = *self
            .read_n(1)?
            .first()
            .ok_or(DecodeError::Truncated { pos: self.pos })?;
        let tag_len = usize::from(tag_len_byte);
        let tag = self.read_n(tag_len)?;

        if tag != expected.as_bytes() {
            return Err(DecodeError::BadTag {
                expected,
                actual: tag.to_vec(),
            });
        }

        let len_bytes = self.read_n(8)?;
        let len_arr: [u8; 8] = len_bytes
            .try_into()
            .map_err(|_| DecodeError::Truncated { pos: self.pos })?;
        let value_len_u64 = u64::from_le_bytes(len_arr);
        let value_len = usize::try_from(value_len_u64).map_err(|_| DecodeError::FieldTooLarge {
            tag: expected,
            actual: value_len_u64,
            max: self.buf.len() as u64,
        })?;

        let end = self
            .pos
            .checked_add(value_len)
            .ok_or(DecodeError::FieldTooLarge {
                tag: expected,
                actual: value_len_u64,
                max: self.buf.len() as u64,
            })?;

        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(DecodeError::Truncated { pos: self.pos })?;
        self.pos = end;
        Ok(slice)
    }

    /// Read a boolean presence flag (`0` or `1`).
    pub fn presence(&mut self, tag: &'static str) -> std::result::Result<bool, DecodeError> {
        let b = self.field(tag)?;
        match b {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(DecodeError::InvalidValue {
                tag,
                reason: format!("presence must be 0 or 1, got {} bytes", b.len()),
            }),
        }
    }

    /// Read a `u8`.
    pub fn u8(&mut self, tag: &'static str) -> std::result::Result<u8, DecodeError> {
        let b = self.field(tag)?;
        b.try_into()
            .map(|arr: [u8; 1]| arr[0])
            .map_err(|_| DecodeError::InvalidValue {
                tag,
                reason: format!("expected 1 byte, got {}", b.len()),
            })
    }

    /// Read a little-endian `u16`.
    pub fn u16(&mut self, tag: &'static str) -> std::result::Result<u16, DecodeError> {
        let b = self.field(tag)?;
        b.try_into()
            .map(u16::from_le_bytes)
            .map_err(|_| DecodeError::InvalidValue {
                tag,
                reason: format!("expected 2 bytes, got {}", b.len()),
            })
    }

    /// Read a little-endian `u32`.
    pub fn u32(&mut self, tag: &'static str) -> std::result::Result<u32, DecodeError> {
        let b = self.field(tag)?;
        b.try_into()
            .map(u32::from_le_bytes)
            .map_err(|_| DecodeError::InvalidValue {
                tag,
                reason: format!("expected 4 bytes, got {}", b.len()),
            })
    }

    /// Read a little-endian `u64`.
    pub fn u64(&mut self, tag: &'static str) -> std::result::Result<u64, DecodeError> {
        let b = self.field(tag)?;
        b.try_into()
            .map(u64::from_le_bytes)
            .map_err(|_| DecodeError::InvalidValue {
                tag,
                reason: format!("expected 8 bytes, got {}", b.len()),
            })
    }

    /// Read a little-endian `i64`.
    pub fn i64(&mut self, tag: &'static str) -> std::result::Result<i64, DecodeError> {
        let b = self.field(tag)?;
        b.try_into()
            .map(i64::from_le_bytes)
            .map_err(|_| DecodeError::InvalidValue {
                tag,
                reason: format!("expected 8 bytes, got {}", b.len()),
            })
    }

    /// Read a 32-byte digest.
    pub fn digest(&mut self, tag: &'static str) -> std::result::Result<[u8; 32], DecodeError> {
        let b = self.field(tag)?;
        b.try_into().map_err(|_| DecodeError::InvalidValue {
            tag,
            reason: format!("expected 32 bytes, got {}", b.len()),
        })
    }

    /// Read a UTF-8 string.
    pub fn utf8(&mut self, tag: &'static str) -> std::result::Result<String, DecodeError> {
        let b = self.field(tag)?;
        std::str::from_utf8(b)
            .map(ToOwned::to_owned)
            .map_err(|_| DecodeError::InvalidUtf8 { tag })
    }

    /// Reject trailing bytes. Call at the end of `decode_all`.
    pub fn finish(self) -> std::result::Result<(), DecodeError> {
        if self.pos != self.buf.len() {
            return Err(DecodeError::TrailingBytes {
                remaining: self.buf.len().saturating_sub(self.pos),
            });
        }
        Ok(())
    }

    /// Remaining bytes (for incremental parse). Use with `finish`.
    pub fn remaining(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or(&[])
    }

    fn read_n(&mut self, n: usize) -> std::result::Result<&'a [u8], DecodeError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(DecodeError::Truncated { pos: self.pos })?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(DecodeError::Truncated { pos: self.pos })?;
        self.pos = end;
        Ok(slice)
    }
}

/// Mirror of `Canonical`. Every type that has `encode` has `decode`.
pub trait Decode: Canonical + Sized {
    /// Decode `Self` from `r`.
    fn decode(r: &mut Reader<'_>) -> std::result::Result<Self, DecodeError>;
}

/// Decode a complete message. Verifies domain, reads fields, rejects trailing.
pub fn decode_all<T: Decode>(bytes: &[u8]) -> std::result::Result<T, DecodeError> {
    let mut r = Reader::new(bytes);
    r.verify_domain(T::DOMAIN)?;
    let v = T::decode(&mut r)?;
    r.finish()?;
    Ok(v)
}

// ══════════════════════════════════════════════════════════════════════════
// Limits & Sanitizer
// ══════════════════════════════════════════════════════════════════════════

/// Max bytes in any error message string. Bounded because peers send them.
pub const MAX_MESSAGE: usize = 128;

/// Minimum canonical bytes of a `WireError`.
///
/// Domain prefix: `8 + 20` (`"aegis-wire-error/v1\0"`), `code` field: `1 + 4 + 8 + 4`,
/// `detail` field header: `1 + 6 + 8` + minimal encoded `ErrorDetail`.
pub const MIN_ERROR_FRAME: usize = 59;

/// Maximum canonical bytes of a `WireError`. `MAX_MESSAGE` plus framing
/// overhead plus the largest detail variant.
pub const MAX_ERROR_FRAME: usize = 512;

/// Lossy-map to printable ASCII excluding `"` and `\`, truncated to `limit`.
///
/// Single sanitizer for peer-controlled strings that go onto the wire or logs.
pub fn safe_text(text: &str, limit: usize) -> String {
    text.chars()
        .take(limit)
        .map(|c| {
            if (0x20..0x7F).contains(&(c as u32)) && c != '"' && c != '\\' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Which subsystem produced the error. Derived from the code's high byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer {
    /// Frame encode/decode and I/O.
    Framing,
    /// TLS handshake, certs, exporter.
    Tls,
    /// SPIFFE identity, keys, reload.
    Identity,
    /// Wire HELLO handshake.
    Handshake,
    /// Stream state machine.
    Stream,
    /// Connection lifecycle.
    Connection,
    /// Local programmer/config errors.
    Local,
    /// Wire-level protocol payload issues.
    Protocol,
    /// Delegation, grants, PoP.
    Authority,
    /// Application-level AEGIS outcomes.
    Aegis,
    /// Idempotency checks.
    Idempotency,
    /// Unrecognized subsystem.
    Unknown,
}

/// How the caller should respond to the error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    /// Connection is dead. Do not retry.
    Fatal,
    /// Retry with backoff. Only if the operation is idempotent.
    Transient,
    /// Request is dead; connection alive. Do not retry this request.
    Terminal,
    /// Caller must change state (new grant, re-enroll, approve) before retrying.
    Recoverable,
}

/// Retry advice derived from `Severity`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryAdvice {
    /// Safe to retry with backoff if idempotent.
    RetryWithBackoff,
    /// Retry only after taking corrective action.
    RetryAfterAction,
    /// Do not retry.
    DoNotRetry,
}

// ══════════════════════════════════════════════════════════════════════════
// ErrorCode — frozen table
// ══════════════════════════════════════════════════════════════════════════

/// A frozen error code. Numeric values are permanent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ErrorCode(pub u32);

#[allow(non_upper_case_globals)]
impl ErrorCode {
    // ── 0x01xx: Framing ──
    pub const BAD_FRAME_LENGTH: Self = Self(0x0101);
    pub const UNKNOWN_FRAME_TYPE: Self = Self(0x0102);
    pub const BAD_STREAM_ID: Self = Self(0x0103);
    pub const BAD_FLAGS: Self = Self(0x0104);
    pub const BAD_TOKEN_LENGTH: Self = Self(0x0105);
    pub const BAD_POP_LENGTH: Self = Self(0x0106);
    pub const BAD_BODY_LENGTH: Self = Self(0x0107);
    pub const BAD_PAYLOAD_LENGTH: Self = Self(0x0108);
    pub const BAD_KIND: Self = Self(0x0109);
    pub const OPEN_TOO_LARGE: Self = Self(0x010a);
    pub const BAD_CHUNK: Self = Self(0x010b);
    pub const BAD_CREDIT: Self = Self(0x010c);
    pub const BAD_REASON: Self = Self(0x010d);

    // ── 0x02xx: Framing I/O ──
    pub const TRUNCATED: Self = Self(0x0201);
    pub const TRUNCATED_TOKEN: Self = Self(0x0202);
    pub const FRAME_TIMEOUT: Self = Self(0x0203);
    pub const IDLE_TIMEOUT: Self = Self(0x0204);
    pub const READ_TIMEOUT: Self = Self(0x0205);
    pub const WRITE_TIMEOUT: Self = Self(0x0206);

    // ── 0x03xx: TLS ──
    pub const TLS_HANDSHAKE: Self = Self(0x0301);
    pub const TLS_TIMEOUT: Self = Self(0x0302);
    pub const TLS_POLICY: Self = Self(0x0303);
    pub const TLS_CONFIG: Self = Self(0x0304);
    pub const TLS_NAME: Self = Self(0x0305);
    pub const CERTIFICATE: Self = Self(0x0306);
    pub const CERT_EXPIRED: Self = Self(0x0307);
    pub const CERT_NOT_YET_VALID: Self = Self(0x0308);
    pub const CERT_WRONG_EKU: Self = Self(0x0309);
    pub const CERT_MULTIPLE_SAN: Self = Self(0x030a);
    pub const EXPORTER: Self = Self(0x030b);

    // ── 0x04xx: Identity ──
    pub const SPIFFE_INVALID: Self = Self(0x0401);
    pub const PEER_ID_MISMATCH: Self = Self(0x0402);
    pub const IDENTITY_POLICY: Self = Self(0x0403);
    pub const LOCAL_ID_MISMATCH: Self = Self(0x0404);
    pub const PRIVATE_KEY: Self = Self(0x0405);
    pub const CA_EMPTY: Self = Self(0x0406);
    pub const CA_TRUST_FAILED: Self = Self(0x0407);
    pub const CERT_RELOAD_FAILED: Self = Self(0x0408);

    // ── 0x05xx: Handshake ──
    pub const BAD_HELLO: Self = Self(0x0501);
    pub const VERSION_MISMATCH: Self = Self(0x0502);
    pub const HANDSHAKE_EOF: Self = Self(0x0503);
    pub const HANDSHAKE_TIMEOUT: Self = Self(0x0504);
    pub const DUPLICATE_HELLO: Self = Self(0x0505);
    pub const UNEXPECTED_OPEN: Self = Self(0x0506);
    pub const OVERLOADED: Self = Self(0x0507);

    // ── 0x06xx: Stream ──
    pub const UNKNOWN_STREAM: Self = Self(0x0601);
    pub const STREAM_CLOSED: Self = Self(0x0602);
    pub const STREAM_LIMIT: Self = Self(0x0603);
    pub const STREAM_ID_EXHAUSTED: Self = Self(0x0604);
    pub const SEQ_EXHAUSTED: Self = Self(0x0605);
    pub const COUNTER_EXHAUSTED: Self = Self(0x0606);
    pub const BAD_SEQUENCE: Self = Self(0x0607);
    pub const FLOW_CONTROL: Self = Self(0x0608);
    pub const CREDIT_OVERRUN: Self = Self(0x0609);
    pub const SEND_BUSY: Self = Self(0x060a);
    pub const MAC_MISMATCH: Self = Self(0x060b);
    pub const RESET: Self = Self(0x060c);

    // ── 0x07xx: Connection ──
    pub const PEER_CLOSE: Self = Self(0x0701);
    pub const PEER_ERROR: Self = Self(0x0702);
    pub const PEER_EOF: Self = Self(0x0703);
    pub const WRITER_EXITED: Self = Self(0x0704);
    pub const CONNECTION_CLOSED: Self = Self(0x0705);
    pub const CONNECT_TIMEOUT: Self = Self(0x0706);
    pub const SERVER_CLOSED: Self = Self(0x0707);
    pub const RATE_LIMIT: Self = Self(0x0708);
    pub const PING_TIMEOUT: Self = Self(0x0709);
    pub const UNSOLICITED_PONG: Self = Self(0x070a);
    pub const BACKPRESSURE: Self = Self(0x070b);

    // ── 0x08xx: Local ──
    pub const LOCAL_ACCOUNTING: Self = Self(0x0801);
    pub const LOCAL_DISPATCH: Self = Self(0x0802);
    pub const CLOCK: Self = Self(0x0803);
    pub const BAD_CONFIG: Self = Self(0x0804);
    pub const BAD_ADMISSION: Self = Self(0x0805);
    pub const BAD_TIMEOUT: Self = Self(0x0806);

    // ── 0x09xx: Protocol ──
    pub const PAYLOAD_INVALID: Self = Self(0x0901);
    pub const UNKNOWN_OPERATION: Self = Self(0x0902);
    pub const UNKNOWN_MESSAGE_KIND: Self = Self(0x0903);

    // ── 0x0Axx: Authority ──
    pub const GRANT_REVOKED: Self = Self(0x0a01);
    pub const GRANT_EXPIRED: Self = Self(0x0a02);
    pub const GRANT_NOT_YET_VALID: Self = Self(0x0a03);
    pub const GRANT_NOT_ACCEPTED: Self = Self(0x0a04);
    pub const GRANT_DEPTH_EXCEEDED: Self = Self(0x0a05);
    pub const GRANT_WORKFLOW_MISMATCH: Self = Self(0x0a06);
    pub const GRANT_CAPABILITY_EXCEEDED: Self = Self(0x0a07);
    pub const GRANT_LABEL_EXCEEDED: Self = Self(0x0a08);
    pub const EPOCH_STALE: Self = Self(0x0a09);
    pub const SIGNATURE_INVALID: Self = Self(0x0a0a);
    pub const POP_INVALID: Self = Self(0x0a0b);
    pub const CHANNEL_BINDING_MISMATCH: Self = Self(0x0a0c);
    pub const REPLAY: Self = Self(0x0a0d);
    pub const INPUT_DIGEST_MISMATCH: Self = Self(0x0a0e);
    pub const RECEIPT_INVALID: Self = Self(0x0a0f);
    pub const NOT_ENROLLED: Self = Self(0x0a10);
    pub const OPERATOR_UNAUTHORIZED: Self = Self(0x0a11);

    // ── 0x0Bxx: Aegis ──
    pub const DENIED: Self = Self(0x0b01);
    pub const NEEDS_APPROVAL: Self = Self(0x0b02);
    pub const BUDGET_EXCEEDED: Self = Self(0x0b03);
    pub const UNAVAILABLE: Self = Self(0x0b04);
    pub const UNKNOWN_OUTCOME: Self = Self(0x0b05);
    pub const AEGIS_TIMEOUT: Self = Self(0x0b06);
    pub const INVALID: Self = Self(0x0b07);
    pub const BUSY: Self = Self(0x0b08);
    pub const CONFLICT: Self = Self(0x0b09);
    pub const NO_TASK: Self = Self(0x0b0a);
    pub const CLOSED: Self = Self(0x0b0b);
    pub const AMBIGUOUS_ENDPOINT: Self = Self(0x0b0c);
    pub const ERASED: Self = Self(0x0b0d);
    pub const UNABLE_TO_SATISFY_RECALL: Self = Self(0x0b0e);
    pub const VERSION_MISMATCH_AEGIS: Self = Self(0x0b0f);
    pub const PROFILE_DEGRADED: Self = Self(0x0b10);

    // ── 0x0Cxx: Idempotency ──
    pub const IDEMPOTENCY_CONFLICT: Self = Self(0x0c01);
    pub const IDEMPOTENCY_IN_FLIGHT: Self = Self(0x0c02);

    /// Every code this build recognizes.
    pub const ALL: &'static [ErrorCode] = &[
        Self::BAD_FRAME_LENGTH, Self::UNKNOWN_FRAME_TYPE, Self::BAD_STREAM_ID,
        Self::BAD_FLAGS, Self::BAD_TOKEN_LENGTH, Self::BAD_POP_LENGTH,
        Self::BAD_BODY_LENGTH, Self::BAD_PAYLOAD_LENGTH, Self::BAD_KIND,
        Self::OPEN_TOO_LARGE, Self::BAD_CHUNK, Self::BAD_CREDIT, Self::BAD_REASON,
        Self::TRUNCATED, Self::TRUNCATED_TOKEN, Self::FRAME_TIMEOUT,
        Self::IDLE_TIMEOUT, Self::READ_TIMEOUT, Self::WRITE_TIMEOUT,
        Self::TLS_HANDSHAKE, Self::TLS_TIMEOUT, Self::TLS_POLICY, Self::TLS_CONFIG,
        Self::TLS_NAME, Self::CERTIFICATE, Self::CERT_EXPIRED,
        Self::CERT_NOT_YET_VALID, Self::CERT_WRONG_EKU, Self::CERT_MULTIPLE_SAN,
        Self::EXPORTER, Self::SPIFFE_INVALID, Self::PEER_ID_MISMATCH,
        Self::IDENTITY_POLICY, Self::LOCAL_ID_MISMATCH, Self::PRIVATE_KEY,
        Self::CA_EMPTY, Self::CA_TRUST_FAILED, Self::CERT_RELOAD_FAILED,
        Self::BAD_HELLO, Self::VERSION_MISMATCH, Self::HANDSHAKE_EOF,
        Self::HANDSHAKE_TIMEOUT, Self::DUPLICATE_HELLO, Self::UNEXPECTED_OPEN,
        Self::OVERLOADED, Self::UNKNOWN_STREAM, Self::STREAM_CLOSED,
        Self::STREAM_LIMIT, Self::STREAM_ID_EXHAUSTED, Self::SEQ_EXHAUSTED,
        Self::COUNTER_EXHAUSTED, Self::BAD_SEQUENCE, Self::FLOW_CONTROL,
        Self::CREDIT_OVERRUN, Self::SEND_BUSY, Self::MAC_MISMATCH, Self::RESET,
        Self::PEER_CLOSE, Self::PEER_ERROR, Self::PEER_EOF, Self::WRITER_EXITED,
        Self::CONNECTION_CLOSED, Self::CONNECT_TIMEOUT, Self::SERVER_CLOSED,
        Self::RATE_LIMIT, Self::PING_TIMEOUT, Self::UNSOLICITED_PONG,
        Self::BACKPRESSURE, Self::LOCAL_ACCOUNTING, Self::LOCAL_DISPATCH,
        Self::CLOCK, Self::BAD_CONFIG, Self::BAD_ADMISSION, Self::BAD_TIMEOUT,
        Self::PAYLOAD_INVALID, Self::UNKNOWN_OPERATION, Self::UNKNOWN_MESSAGE_KIND,
        Self::GRANT_REVOKED, Self::GRANT_EXPIRED, Self::GRANT_NOT_YET_VALID,
        Self::GRANT_NOT_ACCEPTED, Self::GRANT_DEPTH_EXCEEDED,
        Self::GRANT_WORKFLOW_MISMATCH, Self::GRANT_CAPABILITY_EXCEEDED,
        Self::GRANT_LABEL_EXCEEDED, Self::EPOCH_STALE, Self::SIGNATURE_INVALID,
        Self::POP_INVALID, Self::CHANNEL_BINDING_MISMATCH, Self::REPLAY,
        Self::INPUT_DIGEST_MISMATCH, Self::RECEIPT_INVALID, Self::NOT_ENROLLED,
        Self::OPERATOR_UNAUTHORIZED, Self::DENIED, Self::NEEDS_APPROVAL,
        Self::BUDGET_EXCEEDED, Self::UNAVAILABLE, Self::UNKNOWN_OUTCOME,
        Self::AEGIS_TIMEOUT, Self::INVALID, Self::BUSY, Self::CONFLICT,
        Self::NO_TASK, Self::CLOSED, Self::AMBIGUOUS_ENDPOINT, Self::ERASED,
        Self::UNABLE_TO_SATISFY_RECALL, Self::VERSION_MISMATCH_AEGIS,
        Self::PROFILE_DEGRADED, Self::IDEMPOTENCY_CONFLICT,
        Self::IDEMPOTENCY_IN_FLIGHT,
    ];

    /// Frozen human-readable name.
    pub fn name(self) -> &'static str {
        match self.0 {
            0x0101 => "BAD_FRAME_LENGTH",
            0x0102 => "UNKNOWN_FRAME_TYPE",
            0x0103 => "BAD_STREAM_ID",
            0x0104 => "BAD_FLAGS",
            0x0105 => "BAD_TOKEN_LENGTH",
            0x0106 => "BAD_POP_LENGTH",
            0x0107 => "BAD_BODY_LENGTH",
            0x0108 => "BAD_PAYLOAD_LENGTH",
            0x0109 => "BAD_KIND",
            0x010a => "OPEN_TOO_LARGE",
            0x010b => "BAD_CHUNK",
            0x010c => "BAD_CREDIT",
            0x010d => "BAD_REASON",
            0x0201 => "TRUNCATED",
            0x0202 => "TRUNCATED_TOKEN",
            0x0203 => "FRAME_TIMEOUT",
            0x0204 => "IDLE_TIMEOUT",
            0x0205 => "READ_TIMEOUT",
            0x0206 => "WRITE_TIMEOUT",
            0x0301 => "TLS_HANDSHAKE",
            0x0302 => "TLS_TIMEOUT",
            0x0303 => "TLS_POLICY",
            0x0304 => "TLS_CONFIG",
            0x0305 => "TLS_NAME",
            0x0306 => "CERTIFICATE",
            0x0307 => "CERT_EXPIRED",
            0x0308 => "CERT_NOT_YET_VALID",
            0x0309 => "CERT_WRONG_EKU",
            0x030a => "CERT_MULTIPLE_SAN",
            0x030b => "EXPORTER",
            0x0401 => "SPIFFE_INVALID",
            0x0402 => "PEER_ID_MISMATCH",
            0x0403 => "IDENTITY_POLICY",
            0x0404 => "LOCAL_ID_MISMATCH",
            0x0405 => "PRIVATE_KEY",
            0x0406 => "CA_EMPTY",
            0x0407 => "CA_TRUST_FAILED",
            0x0408 => "CERT_RELOAD_FAILED",
            0x0501 => "BAD_HELLO",
            0x0502 => "VERSION_MISMATCH",
            0x0503 => "HANDSHAKE_EOF",
            0x0504 => "HANDSHAKE_TIMEOUT",
            0x0505 => "DUPLICATE_HELLO",
            0x0506 => "UNEXPECTED_OPEN",
            0x0507 => "OVERLOADED",
            0x0601 => "UNKNOWN_STREAM",
            0x0602 => "STREAM_CLOSED",
            0x0603 => "STREAM_LIMIT",
            0x0604 => "STREAM_ID_EXHAUSTED",
            0x0605 => "SEQ_EXHAUSTED",
            0x0606 => "COUNTER_EXHAUSTED",
            0x0607 => "BAD_SEQUENCE",
            0x0608 => "FLOW_CONTROL",
            0x0609 => "CREDIT_OVERRUN",
            0x060a => "SEND_BUSY",
            0x060b => "MAC_MISMATCH",
            0x060c => "RESET",
            0x0701 => "PEER_CLOSE",
            0x0702 => "PEER_ERROR",
            0x0703 => "PEER_EOF",
            0x0704 => "WRITER_EXITED",
            0x0705 => "CONNECTION_CLOSED",
            0x0706 => "CONNECT_TIMEOUT",
            0x0707 => "SERVER_CLOSED",
            0x0708 => "RATE_LIMIT",
            0x0709 => "PING_TIMEOUT",
            0x070a => "UNSOLICITED_PONG",
            0x070b => "BACKPRESSURE",
            0x0801 => "LOCAL_ACCOUNTING",
            0x0802 => "LOCAL_DISPATCH",
            0x0803 => "CLOCK",
            0x0804 => "BAD_CONFIG",
            0x0805 => "BAD_ADMISSION",
            0x0806 => "BAD_TIMEOUT",
            0x0901 => "PAYLOAD_INVALID",
            0x0902 => "UNKNOWN_OPERATION",
            0x0903 => "UNKNOWN_MESSAGE_KIND",
            0x0a01 => "GRANT_REVOKED",
            0x0a02 => "GRANT_EXPIRED",
            0x0a03 => "GRANT_NOT_YET_VALID",
            0x0a04 => "GRANT_NOT_ACCEPTED",
            0x0a05 => "GRANT_DEPTH_EXCEEDED",
            0x0a06 => "GRANT_WORKFLOW_MISMATCH",
            0x0a07 => "GRANT_CAPABILITY_EXCEEDED",
            0x0a08 => "GRANT_LABEL_EXCEEDED",
            0x0a09 => "EPOCH_STALE",
            0x0a0a => "SIGNATURE_INVALID",
            0x0a0b => "POP_INVALID",
            0x0a0c => "CHANNEL_BINDING_MISMATCH",
            0x0a0d => "REPLAY",
            0x0a0e => "INPUT_DIGEST_MISMATCH",
            0x0a0f => "RECEIPT_INVALID",
            0x0a10 => "NOT_ENROLLED",
            0x0a11 => "OPERATOR_UNAUTHORIZED",
            0x0b01 => "DENIED",
            0x0b02 => "NEEDS_APPROVAL",
            0x0b03 => "BUDGET_EXCEEDED",
            0x0b04 => "UNAVAILABLE",
            0x0b05 => "UNKNOWN_OUTCOME",
            0x0b06 => "AEGIS_TIMEOUT",
            0x0b07 => "INVALID",
            0x0b08 => "BUSY",
            0x0b09 => "CONFLICT",
            0x0b0a => "NO_TASK",
            0x0b0b => "CLOSED",
            0x0b0c => "AMBIGUOUS_ENDPOINT",
            0x0b0d => "ERASED",
            0x0b0e => "UNABLE_TO_SATISFY_RECALL",
            0x0b0f => "VERSION_MISMATCH_AEGIS",
            0x0b10 => "PROFILE_DEGRADED",
            0x0c01 => "IDEMPOTENCY_CONFLICT",
            0x0c02 => "IDEMPOTENCY_IN_FLIGHT",
            _ => "UNKNOWN",
        }
    }

    /// Layer, derived from the high byte.
    pub fn layer(self) -> Layer {
        match self.0 >> 8 {
            0x01 | 0x02 => Layer::Framing,
            0x03 => Layer::Tls,
            0x04 => Layer::Identity,
            0x05 => Layer::Handshake,
            0x06 => Layer::Stream,
            0x07 => Layer::Connection,
            0x08 => Layer::Local,
            0x09 => Layer::Protocol,
            0x0a => Layer::Authority,
            0x0b => Layer::Aegis,
            0x0c => Layer::Idempotency,
            _ => Layer::Unknown,
        }
    }

    /// Severity. Unknown codes fail closed to `Fatal`.
    pub fn severity(self) -> Severity {
        use ErrorCode as E;
        match self {
            E::TLS_HANDSHAKE | E::TLS_TIMEOUT | E::TLS_POLICY | E::TLS_CONFIG
            | E::TLS_NAME | E::CERTIFICATE | E::CERT_EXPIRED | E::CERT_NOT_YET_VALID
            | E::CERT_WRONG_EKU | E::CERT_MULTIPLE_SAN | E::EXPORTER
            | E::SPIFFE_INVALID | E::PEER_ID_MISMATCH | E::IDENTITY_POLICY
            | E::LOCAL_ID_MISMATCH | E::PRIVATE_KEY | E::CA_EMPTY | E::CA_TRUST_FAILED
            | E::CERT_RELOAD_FAILED | E::PEER_CLOSE | E::PEER_ERROR | E::PEER_EOF
            | E::WRITER_EXITED | E::CONNECTION_CLOSED | E::SERVER_CLOSED
            | E::PING_TIMEOUT | E::LOCAL_ACCOUNTING | E::LOCAL_DISPATCH | E::CLOCK
            | E::BAD_CONFIG | E::BAD_ADMISSION | E::BAD_TIMEOUT | E::HANDSHAKE_TIMEOUT
            | E::BAD_HELLO | E::VERSION_MISMATCH | E::HANDSHAKE_EOF
            | E::DUPLICATE_HELLO | E::UNEXPECTED_OPEN | E::MAC_MISMATCH => Severity::Fatal,

            E::IDLE_TIMEOUT | E::FRAME_TIMEOUT | E::READ_TIMEOUT | E::WRITE_TIMEOUT
            | E::TRUNCATED | E::TRUNCATED_TOKEN | E::SEND_BUSY | E::OVERLOADED
            | E::BACKPRESSURE | E::RATE_LIMIT | E::CONNECT_TIMEOUT
            | E::UNSOLICITED_PONG | E::BUSY | E::UNAVAILABLE | E::UNKNOWN_OUTCOME
            | E::CONFLICT | E::IDEMPOTENCY_IN_FLIGHT | E::AEGIS_TIMEOUT => Severity::Transient,

            E::GRANT_REVOKED | E::GRANT_EXPIRED | E::GRANT_NOT_YET_VALID
            | E::GRANT_NOT_ACCEPTED | E::EPOCH_STALE | E::SIGNATURE_INVALID
            | E::POP_INVALID | E::CHANNEL_BINDING_MISMATCH | E::REPLAY
            | E::RECEIPT_INVALID | E::NOT_ENROLLED | E::OPERATOR_UNAUTHORIZED
            | E::NEEDS_APPROVAL | E::AMBIGUOUS_ENDPOINT
            | E::UNABLE_TO_SATISFY_RECALL | E::VERSION_MISMATCH_AEGIS
            | E::PROFILE_DEGRADED => Severity::Recoverable,

            E::BAD_FRAME_LENGTH | E::UNKNOWN_FRAME_TYPE | E::BAD_STREAM_ID
            | E::BAD_FLAGS | E::BAD_TOKEN_LENGTH | E::BAD_POP_LENGTH
            | E::BAD_BODY_LENGTH | E::BAD_PAYLOAD_LENGTH | E::BAD_KIND
            | E::OPEN_TOO_LARGE | E::BAD_CHUNK | E::BAD_CREDIT | E::BAD_REASON
            | E::UNKNOWN_STREAM | E::STREAM_CLOSED | E::STREAM_LIMIT
            | E::STREAM_ID_EXHAUSTED | E::SEQ_EXHAUSTED | E::COUNTER_EXHAUSTED
            | E::BAD_SEQUENCE | E::FLOW_CONTROL | E::CREDIT_OVERRUN | E::RESET
            | E::PAYLOAD_INVALID | E::UNKNOWN_OPERATION | E::UNKNOWN_MESSAGE_KIND
            | E::GRANT_CAPABILITY_EXCEEDED | E::GRANT_LABEL_EXCEEDED
            | E::GRANT_WORKFLOW_MISMATCH | E::GRANT_DEPTH_EXCEEDED
            | E::INPUT_DIGEST_MISMATCH | E::DENIED | E::BUDGET_EXCEEDED
            | E::INVALID | E::NO_TASK | E::CLOSED | E::ERASED
            | E::IDEMPOTENCY_CONFLICT => Severity::Terminal,

            _ => Severity::Fatal,
        }
    }

    /// Retry advice derived from severity.
    pub fn retry(self) -> RetryAdvice {
        match self.severity() {
            Severity::Transient => RetryAdvice::RetryWithBackoff,
            Severity::Recoverable => RetryAdvice::RetryAfterAction,
            Severity::Terminal | Severity::Fatal => RetryAdvice::DoNotRetry,
        }
    }

    /// Parse a known error code.
    pub fn try_from_u32(v: u32) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.0 == v)
    }

    /// Wrap an unrecognized code for round-tripping.
    pub fn unknown(v: u32) -> Self {
        Self(v)
    }
}

// ══════════════════════════════════════════════════════════════════════════
// BoundedString & ErrorDetail
// ══════════════════════════════════════════════════════════════════════════

/// String bounded to `MAX_MESSAGE` bytes and sanitized via `safe_text`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BoundedString(String);

impl BoundedString {
    /// Construct a sanitized, bounded string.
    pub fn new(s: &str) -> Self {
        Self(safe_text(s, MAX_MESSAGE))
    }

    /// Borrow as `&str`.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume and return the inner `String`.
    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Display for BoundedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Canonical for BoundedString {
    const DOMAIN: &'static [u8] = b"aegis-bounded-string/v1\0";
    fn encode(&self, w: &mut Writer) {
        w.field("s", self.0.as_bytes());
    }
}

impl Decode for BoundedString {
    fn decode(r: &mut Reader<'_>) -> std::result::Result<Self, DecodeError> {
        let bytes = r.field("s")?;
        if bytes.len() > MAX_MESSAGE {
            return Err(DecodeError::FieldTooLarge {
                tag: "s",
                actual: bytes.len() as u64,
                max: MAX_MESSAGE as u64,
            });
        }
        let s = std::str::from_utf8(bytes).map_err(|_| DecodeError::InvalidUtf8 { tag: "s" })?;
        Ok(Self(safe_text(s, MAX_MESSAGE)))
    }
}

/// Structured error detail. Bounded and sanitized at construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ErrorDetail {
    /// No detail. Just the code.
    None,
    /// Free-form message, bounded to `MAX_MESSAGE` bytes.
    Message(String),
    /// A specific stream.
    Stream {
        /// Stream identifier.
        sid: u32,
    },
    /// Sequence mismatch.
    Seq {
        /// Stream identifier.
        sid: u32,
        /// Expected sequence number.
        expected: u64,
        /// Actual sequence number.
        got: u64,
    },
    /// Size exceeded.
    Length {
        /// Actual length.
        actual: u64,
        /// Maximum allowed length.
        max: u64,
    },
    /// Version negotiation failure.
    Version {
        /// Local version.
        ours: u16,
        /// Peer version.
        theirs: u16,
    },
    /// A specific grant.
    Grant {
        /// Grant ID bytes.
        id: [u8; 16],
    },
    /// A specific resource (capability selector, path, etc.).
    Resource(String),
    /// Raw numeric code from peer.
    Code {
        /// Raw code value.
        raw: u32,
    },
}

impl ErrorDetail {
    fn message(s: impl Into<String>) -> Self {
        Self::Message(safe_text(&s.into(), MAX_MESSAGE))
    }

    fn resource(s: impl Into<String>) -> Self {
        Self::Resource(safe_text(&s.into(), MAX_MESSAGE))
    }
}

impl Canonical for ErrorDetail {
    const DOMAIN: &'static [u8] = b"aegis-error-detail/v1\0";

    fn encode(&self, w: &mut Writer) {
        match self {
            Self::None => w.u32("k", 0),
            Self::Message(m) => {
                w.u32("k", 1);
                w.field("m", m.as_bytes());
            }
            Self::Stream { sid } => {
                w.u32("k", 2);
                w.u32("sid", *sid);
            }
            Self::Seq { sid, expected, got } => {
                w.u32("k", 3);
                w.u32("sid", *sid);
                w.u64("exp", *expected);
                w.u64("got", *got);
            }
            Self::Length { actual, max } => {
                w.u32("k", 4);
                w.u64("act", *actual);
                w.u64("max", *max);
            }
            Self::Version { ours, theirs } => {
                w.u32("k", 5);
                w.u32("ours", u32::from(*ours));
                w.u32("theirs", u32::from(*theirs));
            }
            Self::Grant { id } => {
                w.u32("k", 6);
                w.field("id", id);
            }
            Self::Resource(r) => {
                w.u32("k", 7);
                w.field("r", r.as_bytes());
            }
            Self::Code { raw } => {
                w.u32("k", 8);
                w.u32("raw", *raw);
            }
        }
    }
}

impl Decode for ErrorDetail {
    fn decode(r: &mut Reader<'_>) -> std::result::Result<Self, DecodeError> {
        match r.u32("k")? {
            0 => Ok(Self::None),
            1 => {
                let bytes = r.field("m")?;
                if bytes.len() > MAX_MESSAGE {
                    return Err(DecodeError::FieldTooLarge {
                        tag: "m",
                        actual: bytes.len() as u64,
                        max: MAX_MESSAGE as u64,
                    });
                }
                let s = std::str::from_utf8(bytes)
                    .map_err(|_| DecodeError::InvalidUtf8 { tag: "m" })?;
                Ok(Self::Message(safe_text(s, MAX_MESSAGE)))
            }
            2 => Ok(Self::Stream { sid: r.u32("sid")? }),
            3 => Ok(Self::Seq {
                sid: r.u32("sid")?,
                expected: r.u64("exp")?,
                got: r.u64("got")?,
            }),
            4 => Ok(Self::Length {
                actual: r.u64("act")?,
                max: r.u64("max")?,
            }),
            5 => Ok(Self::Version {
                ours: u16::try_from(r.u32("ours")?).map_err(|_| DecodeError::InvalidValue {
                    tag: "ours",
                    reason: "exceeds u16".into(),
                })?,
                theirs: u16::try_from(r.u32("theirs")?).map_err(|_| DecodeError::InvalidValue {
                    tag: "theirs",
                    reason: "exceeds u16".into(),
                })?,
            }),
            6 => {
                let bytes = r.field("id")?;
                let id: [u8; 16] = bytes.try_into().map_err(|_| DecodeError::InvalidValue {
                    tag: "id",
                    reason: "expected 16 bytes".into(),
                })?;
                Ok(Self::Grant { id })
            }
            7 => {
                let bytes = r.field("r")?;
                if bytes.len() > MAX_MESSAGE {
                    return Err(DecodeError::FieldTooLarge {
                        tag: "r",
                        actual: bytes.len() as u64,
                        max: MAX_MESSAGE as u64,
                    });
                }
                let s = std::str::from_utf8(bytes)
                    .map_err(|_| DecodeError::InvalidUtf8 { tag: "r" })?;
                Ok(Self::Resource(safe_text(s, MAX_MESSAGE)))
            }
            8 => Ok(Self::Code { raw: r.u32("raw")? }),
            other => Err(DecodeError::InvalidValue {
                tag: "k",
                reason: format!("unknown variant {other}"),
            }),
        }
    }
}

// ══════════════════════════════════════════════════════════════════════════
// WireError
// ══════════════════════════════════════════════════════════════════════════

/// The canonical error type. Every operation in AEGIS returns this.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireError {
    /// Frozen numeric error code.
    pub code: ErrorCode,
    /// Structured error detail.
    pub detail: ErrorDetail,
}

impl WireError {
    /// Full constructor.
    pub fn new(code: ErrorCode, detail: ErrorDetail) -> Self {
        Self { code, detail }
    }

    /// No detail.
    pub fn bare(code: ErrorCode) -> Self {
        Self {
            code,
            detail: ErrorDetail::None,
        }
    }

    /// With a bounded, sanitized message.
    pub fn msg(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            detail: ErrorDetail::message(message),
        }
    }

    /// With a stream ID.
    pub fn stream(code: ErrorCode, sid: u32) -> Self {
        Self {
            code,
            detail: ErrorDetail::Stream { sid },
        }
    }

    /// With a sanitized resource name.
    pub fn resource(code: ErrorCode, name: impl Into<String>) -> Self {
        Self {
            code,
            detail: ErrorDetail::resource(name),
        }
    }

    /// Subsystem layer derived from `code`.
    pub fn layer(&self) -> Layer {
        self.code.layer()
    }

    /// Severity derived from `code`.
    pub fn severity(&self) -> Severity {
        self.code.severity()
    }

    /// Retry advice derived from `code`.
    pub fn retry(&self) -> RetryAdvice {
        self.code.retry()
    }

    /// Size exceeded (or below minimum).
    pub fn length(code: ErrorCode, actual: u64, max: u64) -> Self {
        Self {
            code,
            detail: ErrorDetail::Length { actual, max },
        }
    }

    /// Sequence mismatch.
    pub fn seq(code: ErrorCode, sid: u32, expected: u64, got: u64) -> Self {
        Self {
            code,
            detail: ErrorDetail::Seq { sid, expected, got },
        }
    }

    /// Version negotiation failure.
    pub fn version(code: ErrorCode, ours: u16, theirs: u16) -> Self {
        Self {
            code,
            detail: ErrorDetail::Version { ours, theirs },
        }
    }

    /// Specific grant.
    pub fn grant(code: ErrorCode, id: [u8; 16]) -> Self {
        Self {
            code,
            detail: ErrorDetail::Grant { id },
        }
    }

    /// Raw numeric value from peer.
    pub fn code_raw(code: ErrorCode, raw: u32) -> Self {
        Self {
            code,
            detail: ErrorDetail::Code { raw },
        }
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({:#06x})", self.code.name(), self.code.0)?;
        match &self.detail {
            ErrorDetail::None => Ok(()),
            ErrorDetail::Message(m) => write!(f, ": {m}"),
            ErrorDetail::Stream { sid } => write!(f, ": sid={sid}"),
            ErrorDetail::Seq { sid, expected, got } => {
                write!(f, ": sid={sid} expected={expected} got={got}")
            }
            ErrorDetail::Length { actual, max } => write!(f, ": {actual} > {max}"),
            ErrorDetail::Version { ours, theirs } => {
                write!(f, ": ours={ours:#06x} theirs={theirs:#06x}")
            }
            ErrorDetail::Grant { id } => write!(f, ": grant={}", hex::encode(id)),
            ErrorDetail::Resource(r) => write!(f, ": {r}"),
            ErrorDetail::Code { raw } => write!(f, ": raw={raw:#x}"),
        }
    }
}

impl std::error::Error for WireError {}

impl Canonical for WireError {
    const DOMAIN: &'static [u8] = b"aegis-wire-error/v1\0";

    fn encode(&self, w: &mut Writer) {
        w.u32("code", self.code.0);
        w.field("detail", &self.detail.canonical_bytes());
    }
}

impl Decode for WireError {
    fn decode(r: &mut Reader<'_>) -> std::result::Result<Self, DecodeError> {
        let raw = r.u32("code")?;
        let code = ErrorCode::try_from_u32(raw).unwrap_or_else(|| ErrorCode::unknown(raw));
        let detail_bytes = r.field("detail")?;

        if ErrorCode::try_from_u32(code.0).is_none() {
            return Ok(Self {
                code,
                detail: ErrorDetail::Message("unknown error code".into()),
            });
        }

        let detail =
            decode_all::<ErrorDetail>(detail_bytes).map_err(|_| DecodeError::InvalidValue {
                tag: "detail",
                reason: "failed to decode ErrorDetail".into(),
            })?;

        Ok(Self { code, detail })
    }
}

impl From<io::Error> for WireError {
    fn from(e: io::Error) -> Self {
        use io::ErrorKind::*;
        let code = match e.kind() {
            TimedOut => ErrorCode::READ_TIMEOUT,
            WouldBlock => ErrorCode::BACKPRESSURE,
            ConnectionReset | ConnectionAborted | BrokenPipe => ErrorCode::CONNECTION_CLOSED,
            UnexpectedEof => ErrorCode::PEER_EOF,
            NotFound | PermissionDenied | AlreadyExists => ErrorCode::BAD_CONFIG,
            _ => ErrorCode::TRUNCATED,
        };
        Self::msg(code, e.to_string())
    }
}

impl From<DecodeError> for WireError {
    fn from(e: DecodeError) -> Self {
        let code = match &e {
            DecodeError::Truncated { .. } => ErrorCode::TRUNCATED,
            DecodeError::BadTag { .. }
            | DecodeError::DomainMismatch { .. }
            | DecodeError::TrailingBytes { .. } => ErrorCode::PAYLOAD_INVALID,
            DecodeError::FieldTooLarge { .. } => ErrorCode::BAD_FRAME_LENGTH,
            DecodeError::InvalidUtf8 { .. } | DecodeError::InvalidValue { .. } => {
                ErrorCode::INVALID
            }
        };
        Self::msg(code, e.to_string())
    }
}

/// Convenience constructor for a `WireError` with a message.
pub fn error(code: ErrorCode, detail: impl Into<String>) -> WireError {
    WireError::msg(code, detail)
}

/// Standard workspace result alias using `WireError`.
pub type Result<T> = std::result::Result<T, WireError>;




// pub const MAX_REASON_BYTES: usize = 128;

// // ══════════════════════════════════════════════════════════════════════════
// // Edge helpers: gRPC status, safe text, close reason
// // ══════════════════════════════════════════════════════════════════════════

// /// gRPC-style status. Used by callers to decide retry, surface to end users,
// /// and map to HTTP/gRPC status at the FFI boundary.
// ///
// /// **Derived from `WireError::severity()`** — never stored on the error.
// /// This is why it cannot drift from the frozen code table.
// #[derive(Debug, Clone, Copy, PartialEq, Eq)]
// pub enum Status {
//     Ok,
//     Cancelled,
//     InvalidArgument,
//     DeadlineExceeded,
//     NotFound,
//     ResourceExhausted,
//     Aborted,
//     OutOfRange,
//     Unimplemented,
//     Internal,
//     Unavailable,
//     Unauthenticated,
//     FailedPrecondition,
// }

// impl Status {
//     /// Stable wire string (do not change without a version bump).
//     pub fn as_str(self) -> &'static str {
//         match self {
//             Self::Ok => "OK",
//             Self::Cancelled => "CANCELLED",
//             Self::InvalidArgument => "INVALID_ARGUMENT",
//             Self::DeadlineExceeded => "DEADLINE_EXCEEDED",
//             Self::NotFound => "NOT_FOUND",
//             Self::ResourceExhausted => "RESOURCE_EXHAUSTED",
//             Self::Aborted => "ABORTED",
//             Self::OutOfRange => "OUT_OF_RANGE",
//             Self::Unimplemented => "UNIMPLEMENTED",
//             Self::Internal => "INTERNAL",
//             Self::Unavailable => "UNAVAILABLE",
//             Self::Unauthenticated => "UNAUTHENTICATED",
//             Self::FailedPrecondition => "FAILED_PRECONDITION",
//         }
//     }
// }

// impl WireError {
//     /// gRPC-style status, derived from `ErrorCode::severity()`.
//     /// One source of truth: the frozen code table.
//     pub fn grpc_status(&self) -> Status {
//         match self.severity() {
//             Severity::Transient => Status::Unavailable,
//             Severity::Recoverable => Status::FailedPrecondition,
//             Severity::Terminal => Status::InvalidArgument,
//             Severity::Fatal => Status::Internal,
//         }
//     }

//     /// Wire-ready reason string for `CLOSE` / `CANCEL` frames.
//     pub fn close_reason(&self) -> String {
//         safe_text(&self.to_string(), MAX_REASON_BYTES)
//     }
// }


// // ══════════════════════════════════════════════════════════════════════════
// // Deprecated: AegisError shim (migration only)
// // ══════════════════════════════════════════════════════════════════════════

// /// Legacy error type. **Do not use in new code.** Kept only so existing
// /// callers can compile while migrating to [`WireError`].
// ///
// /// Migration map:
// /// - `AegisError::caller(c, d)` → `WireError::msg(ErrorCode::INVALID, d)`
// /// - `AegisError::stream(c, d, Status::Unavailable)` → `WireError::msg(ErrorCode::UNAVAILABLE, d)`
// /// - `AegisError::transport(..)` → `WireError::msg(ErrorCode::CONNECTION_CLOSED, d)`
// /// - `AegisError::protocol(..)` → `WireError::msg(ErrorCode::PAYLOAD_INVALID, d)`
// /// 
// /// 
// /// 
// /// 
// #[deprecated(note = "use WireError; see From<AegisError> for WireError")]
// #[derive(Debug, Clone)]
// pub struct AegisError {
//     pub code: String,
//     pub detail: String,
//     pub status: Status,
//     pub scope: Scope,
//     pub notify: bool,
//     pub retryable: bool,
// }

// #[deprecated(note = "use WireError")]
// #[derive(Debug, Clone, Copy, PartialEq, Eq)]
// pub enum Scope {
//     Caller,
//     Stream,
//     Transport,
// }

// impl From<AegisError> for WireError {
//     fn from(e: AegisError) -> Self {
//         // Best-effort mapping from gRPC status → frozen ErrorCode.
//         let code = match e.status {
//             Status::Cancelled | Status::InvalidArgument | Status::OutOfRange => {
//                 ErrorCode::INVALID
//             }
//             Status::DeadlineExceeded => ErrorCode::AEGIS_TIMEOUT,
//             Status::NotFound => ErrorCode::NO_TASK,
//             Status::ResourceExhausted => ErrorCode::RATE_LIMIT,
//             Status::Aborted => ErrorCode::RESET,
//             Status::Unimplemented => ErrorCode::UNKNOWN_OPERATION,
//             Status::Internal => ErrorCode::LOCAL_DISPATCH,
//             Status::Unavailable => ErrorCode::UNAVAILABLE,
//             Status::Unauthenticated => ErrorCode::OPERATOR_UNAUTHORIZED,
//             Status::FailedPrecondition => ErrorCode::NEEDS_APPROVAL,
//             Status::Ok => ErrorCode::INVALID,
//         };
//         // Preserve the original string code in the detail for debugging.
//         let detail = if e.detail.is_empty() {
//             e.code
//         } else {
//             format!("{}: {}", e.code, e.detail)
//         };
//         WireError::msg(code, detail)
//     }
// }
