use std::fmt;
use std::io;
/// Maximum bytes in a `CANCEL` / `CLOSE` / `ERROR` reason string.
pub const MAX_REASON_BYTES: usize = 128;

/// gRPC-style status code. Used by callers to decide retry, surface to end
/// users, and map to HTTP/gRPC status at the FFI boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Success. Only appears on local shutdown paths.
    Ok,
    /// Caller cancelled the operation.
    Cancelled,
    /// Caller passed an invalid argument.
    InvalidArgument,
    /// Operation deadline exceeded.
    DeadlineExceeded,
    /// Referenced entity not found.
    NotFound,
    /// Resource limits exceeded (flow control, queue, rate).
    ResourceExhausted,
    /// Operation aborted (e.g. post-commit write cancelled).
    Aborted,
    /// Value out of valid range.
    OutOfRange,
    /// Feature not implemented.
    Unimplemented,
    /// Internal invariant violated.
    Internal,
    /// Transport unavailable (peer closed, I/O error).
    Unavailable,
    /// Peer failed authentication.
    Unauthenticated,
    /// peer failed authentication 
    FailedPrecondition,
}

impl Status {
    /// Stable wire string (do not change without a version bump).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Cancelled => "CANCELLED",
            Self::InvalidArgument => "INVALID_ARGUMENT",
            Self::DeadlineExceeded => "DEADLINE_EXCEEDED",
            Self::NotFound => "NOT_FOUND",
            Self::ResourceExhausted => "RESOURCE_EXHAUSTED",
            Self::Aborted => "ABORTED",
            Self::OutOfRange => "OUT_OF_RANGE",
            Self::Unimplemented => "UNIMPLEMENTED",
            Self::Internal => "INTERNAL",
            Self::Unavailable => "UNAVAILABLE",
            Self::Unauthenticated => "UNAUTHENTICATED",
            Self::FailedPrecondition => "FailedPrecondition",
        }
    }
}

/// Which layer produced the error. Determines whether the caller may retry
/// the operation, the stream, or must tear down the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Caller misuse. Fix the call; do not retry.
    Caller,
    /// Stream-level failure. The connection survives; this stream is reset.
    Stream,
    /// Transport-level failure. The connection is dead.
    Transport,
}

/// Structured error. `code` is a stable machine-readable token; `detail` is
/// free-form and sanitized before it goes on the wire.
#[derive(Debug, Clone)]
pub struct AegisError {
    /// Stable machine-readable code (`BAD_STREAM_ID`, `PEER_CLOSE`, …).
    pub code: String,
    /// Human-readable detail. Sanitized via [`safe_text`] before wire use.
    pub detail: String,
    /// gRPC-style status.
    pub status: Status,
    /// Which layer produced the error.
    pub scope: Scope,
    /// Send a `CLOSE` frame to the peer before tearing down?
    pub notify: bool,
    /// May the caller retry?
    pub retryable: bool,
}

impl AegisError {
    /// Caller misuse. Never retryable, never notifies the peer.
    pub fn caller(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            detail: detail.into(),
            status: Status::InvalidArgument,
            scope: Scope::Caller,
            notify: false,
            retryable: false,
        }
    }

    /// Stream-level failure. Retryable iff the status says so.
    pub fn stream(code: impl Into<String>, detail: impl Into<String>, status: Status) -> Self {
        Self {
            code: code.into(),
            detail: detail.into(),
            status,
            scope: Scope::Stream,
            notify: false,
            retryable: matches!(status, Status::DeadlineExceeded | Status::Unavailable),
        }
    }

    /// Transport-level failure. `notify` controls whether the peer sees a
    /// `CLOSE` frame before the connection is torn down.
    pub fn transport(
        code: impl Into<String>,
        detail: impl Into<String>,
        status: Status,
        notify: bool,
    ) -> Self {
        Self {
            code: code.into(),
            detail: detail.into(),
            status,
            scope: Scope::Transport,
            notify,
            retryable: matches!(status, Status::Unavailable | Status::DeadlineExceeded),
        }
    }

    /// Protocol violation by the peer. Always notifies (peer sees `CLOSE`).
    pub fn protocol(code: impl Into<String>, detail: impl Into<String>, status: Status) -> Self {
        Self::transport(code, detail, status, true)
    }

    /// Wire-ready reason string for `CLOSE` / `CANCEL`.
    pub fn close_reason(&self) -> String {
        if self.detail.is_empty() {
            safe_text(&self.code, MAX_REASON_BYTES)
        } else {
            safe_text(&format!("{}:{}", self.code, self.detail), MAX_REASON_BYTES)
        }
    }
}

impl fmt::Display for AegisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.detail.is_empty() {
            write!(f, "{} ({})", self.code, self.status.as_str())
        } else {
            write!(
                f,
                "{}: {} ({})",
                self.code,
                self.detail,
                self.status.as_str()
            )
        }
    }
}

impl std::error::Error for AegisError {}

impl From<io::Error> for AegisError {
    fn from(e: io::Error) -> Self {
        Self::transport("IO", e.to_string(), Status::Unavailable, false)
    }
}

impl From<AegisError> for io::Error {
    fn from(e: AegisError) -> Self {
        let kind = match e.status {
            Status::DeadlineExceeded => io::ErrorKind::TimedOut,
            Status::Cancelled => io::ErrorKind::Interrupted,
            Status::ResourceExhausted => io::ErrorKind::WouldBlock,
            Status::Unauthenticated => io::ErrorKind::PermissionDenied,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, e)
    }
}

/// protocol error 
pub fn protocol_error(code: &str, detail: &str, status: Status) -> AegisError {
    AegisError::protocol(code, detail, status)
}
/// unauthenticated error 
pub fn unauth_error(code: &str, detail: &str) -> AegisError {
    AegisError::stream(code, detail, Status::Unauthenticated)
}

///  transport error 
pub fn transport_error(code: &str, detail: &str, status: Status, notify: bool) -> AegisError {
    AegisError::transport(code, detail, status, notify)
}

///  misuss error 
pub fn misuse_error(code: &str, detail: &str) -> AegisError {
    AegisError::caller(code, detail)
}
///  invalid error 
pub fn invalid_argument(code: &str, detail: &str) -> AegisError {
    protocol_error(code, detail, Status::InvalidArgument)
}
///  deadline error 
pub fn deadline_error(code: &str, detail: &str) -> AegisError {
    protocol_error(code, detail, Status::DeadlineExceeded)
}

/// Lossy-map to printable ASCII excluding `"` and `\\`, truncated to `limit`.
///
/// This is the single sanitizer for anything that goes onto the wire as
/// human-readable text. It is deliberately conservative: anything outside
/// `0x20..=0x7E`, or a quote or backslash, becomes `_`.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_text_strips_control_and_quotes() {
        assert_eq!(safe_text("ok", 8), "ok");
        assert_eq!(safe_text("a\"b\\c", 16), "a_b_c");
        assert_eq!(safe_text("a\nb", 8), "a_b");
        assert_eq!(safe_text("abcd", 2), "ab");
        assert_eq!(safe_text("\u{1F600}", 8), "_");
    }

    #[test]
    fn close_reason_truncates() {
        let e = AegisError::caller("X", "y".repeat(1000));
        assert!(e.close_reason().len() <= MAX_REASON_BYTES);
    }
}
