use std::time::{Duration, Instant};

use aegis_types::error::{AegisError, ErrorCode};

use crate::frame::{FIXED_OVERHEAD, HELLO_MAX_BODY, MAX_FRAME_BYTES};

/// HELLO body length (v4): u16 version + 4 × u32.
pub const HELLO_LEN: usize = 18;

/// Handshake maximum payload.
pub const HANDSHAKE_MAX_PAYLOAD: usize = FIXED_OVERHEAD + HELLO_MAX_BODY;

/// Maximum concurrent streams.
pub const MAX_STREAMS: u32 = 4096;
/// Minimum advertised `max_frame`.
pub const MIN_MAX_FRAME: usize = 4 * 1024;
/// Minimum advertised stream window.
pub const MIN_STREAM_WINDOW: u32 = 16 * 1024;
/// Maximum advertised stream window.
pub const MAX_STREAM_WINDOW: u32 = 16 * 1024 * 1024;
/// Maximum outstanding ping nonces before declaring timeout.
pub const MAX_OUTSTANDING_PINGS: usize = 3;
/// Maximum lifetime stale-frame bytes before `STALE_FLOOD`.
pub const MAX_STALE_BYTES: usize = 4 * 1024 * 1024;
/// Retired-SID ring size, as a multiple of `max_streams`.
pub const RETIRED_RING_FACTOR: usize = 8;

/// Bidirectional-open feature bit.
pub const FEATURE_BIDI: u32 = 1 << 0;

/// Default sustained frame rate (frames/sec).
pub const DEFAULT_FRAME_RATE: f64 = 10_000.0;
/// Default burst size (frames).
pub const DEFAULT_FRAME_BURST: f64 = 20_000.0;

/// Token-bucket limiter over *frames*. All inbound frames consume budget,
/// including stale/retired SIDs, so a peer cannot hide a flood behind
/// retirement.
pub struct RateLimiter {
    tokens: f64,
    last: Instant,
    rate: f64,
    burst: f64,
}

impl RateLimiter {
    /// Construct a limiter. `rate` and `burst` must be finite and positive.
    pub fn new(rate: f64, burst: f64) -> Result<Self, AegisError> {
        if !rate.is_finite() || rate <= 0.0 || !burst.is_finite() || burst < 1.0 {
            return Err(AegisError::msg(ErrorCode::BAD_CONFIG, "BAD_RATE"));
        }
        Ok(Self {
            tokens: burst,
            last: Instant::now(),
            rate,
            burst,
        })
    }
    /// Consume one token or fail with `RATE_LIMIT`.
    pub fn charge(&mut self) -> Result<(), AegisError> {
        let now = Instant::now();
        self.tokens =
            (self.tokens + now.duration_since(self.last).as_secs_f64() * self.rate).min(self.burst);
        self.last = now;
        if self.tokens < 1.0 {
            return Err(AegisError::bare(ErrorCode::RATE_LIMIT));
        }
        self.tokens -= 1.0;
        Ok(())
    }
}

/// Session configuration.
#[derive(Clone)]
pub struct TransportConfig {
    /// Features advertised in HELLO.
    pub features: u32,
    /// Features the peer must support.
    pub required_features: u32,
    /// If true, `negotiated == features` exactly.
    pub strict_features: bool,
    /// Maximum frame size.
    pub max_frame: usize,
    /// Advertised per-stream receive window.
    pub stream_window: u32,
    /// Maximum concurrent streams.
    pub max_streams: u32,
    /// Handshake timeout.
    pub handshake_timeout: Duration,
    /// Idle timeout (no frame for this long → close).
    pub idle_timeout: Duration,
    /// Per-frame timeout.
    pub frame_timeout: Duration,
    /// Per-write timeout.
    pub write_timeout: Duration,
    /// Graceful-shutdown timeout.
    pub close_write_timeout: Duration,
    /// Default operation timeout for `open_stream` / `accept`.
    pub op_timeout: Duration,
    /// Ping interval.
    pub ping_interval: Duration,
    /// Stream idle timeout.
    pub stream_idle_timeout: Duration,
    /// `StreamIo` write queue size.
    pub tunnel_write_queue: usize,
    /// Sustained inbound frame rate.
    pub frame_rate: f64,
    /// Inbound frame burst.
    pub frame_burst: f64,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            features: FEATURE_BIDI,
            required_features: 0,
            strict_features: false,
            max_frame: MAX_FRAME_BYTES,
            stream_window: 256 * 1024,
            max_streams: 128,
            handshake_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            frame_timeout: Duration::from_secs(15),
            write_timeout: Duration::from_secs(30),
            close_write_timeout: Duration::from_secs(2),
            op_timeout: Duration::from_secs(10),
            ping_interval: Duration::from_secs(15),
            stream_idle_timeout: Duration::from_secs(120),
            tunnel_write_queue: 16,
            frame_rate: DEFAULT_FRAME_RATE,
            frame_burst: DEFAULT_FRAME_BURST,
        }
    }
}

impl TransportConfig {
    /// Validate the configuration before use.
    pub fn validate(&self) -> Result<(), AegisError> {
        if !(MIN_MAX_FRAME..=MAX_FRAME_BYTES).contains(&self.max_frame) {
            return Err(AegisError::bare(ErrorCode::BAD_CONFIG));
        }
        if !(MIN_STREAM_WINDOW..=MAX_STREAM_WINDOW).contains(&self.stream_window) {
            return Err(AegisError::bare(ErrorCode::BAD_CONFIG));
        }
        if !(1..=MAX_STREAMS).contains(&self.max_streams) {
            return Err(AegisError::bare(ErrorCode::BAD_CONFIG));
        }
        if self.tunnel_write_queue == 0 || self.tunnel_write_queue > 1024 {
            return Err(AegisError::bare(ErrorCode::BAD_CONFIG));
        }
        for d in [
            self.handshake_timeout,
            self.idle_timeout,
            self.frame_timeout,
            self.write_timeout,
            self.close_write_timeout,
            self.op_timeout,
            self.ping_interval,
            self.stream_idle_timeout,
        ] {
            if d.is_zero() || d > Duration::from_secs(86_400) {
                return Err(AegisError::bare(ErrorCode::BAD_CONFIG));
            }
        }
        if self.idle_timeout < self.ping_interval * 2 || self.frame_timeout > self.idle_timeout {
            return Err(AegisError::bare(ErrorCode::BAD_CONFIG));
        }
        // Validate rate limiter params early.
        RateLimiter::new(self.frame_rate, self.frame_burst)?;
        Ok(())
    }
}
