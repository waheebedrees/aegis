use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use aegis_crypto::{Role, StreamSigner};
use aegis_types::error::{AegisError, ErrorCode, MAX_MESSAGE, safe_text};
use bytes::{BufMut, Bytes, BytesMut};

use crate::config::{
    HANDSHAKE_MAX_PAYLOAD, HELLO_LEN, MAX_OUTSTANDING_PINGS, MAX_STALE_BYTES, MAX_STREAM_WINDOW,
    MAX_STREAMS, MIN_MAX_FRAME, MIN_STREAM_WINDOW, RETIRED_RING_FACTOR, RateLimiter,
    TransportConfig,
};
use crate::frame::{
    FIXED_OVERHEAD, Frame, FrameRegistry, FrameType, MAX_CHUNK_BYTES, MAX_FRAME_BYTES, MAX_SEQ,
    MAX_STREAM_ID, MAX_WINDOW_CREDIT, PING_NONCE_BYTES, STREAM_MAC_BYTES, StreamChunk,
    WIRE_VERSION, make_cancel, make_close, make_open_stream, make_ping, make_pong,
    make_session_init, make_stream_data, make_window_update, parse_error_body,
    parse_open_stream_body, parse_reason, parse_stream_data, parse_window_update,
};

/// Source of ping nonces. Swap in a deterministic impl for unit tests.
pub trait NonceSource: Send {
    fn next_nonce(&mut self) -> Result<[u8; PING_NONCE_BYTES], AegisError>;
}

/// Default OS CSPRNG nonce source.
#[derive(Debug, Default)]
pub struct OsNonceSource;

impl NonceSource for OsNonceSource {
    fn next_nonce(&mut self) -> Result<[u8; PING_NONCE_BYTES], AegisError> {
        let mut nonce = [0u8; PING_NONCE_BYTES];
        getrandom::getrandom(&mut nonce).map_err(|_| AegisError::bare(ErrorCode::INTERNAL))?;
        Ok(nonce)
    }
}

#[derive(Debug, Clone)]
pub struct Hello {
    pub peer_max_streams: u32,
    pub peer_max_frame: usize,
    pub negotiated_features: u32,
    pub peer_window: u32,
}

#[derive(Debug, Clone)]
pub struct TlsContext {
    pub not_after: i64,
    pub clock_skew: Duration,
    pub role: Role,
}

impl TlsContext {
    pub fn is_client(&self) -> bool {
        self.role == Role::Client
    }
}

#[allow(unused)]
#[derive(Debug, Clone)]
pub struct POPContext {
    pub open_body: Bytes,
    pub open_payload: Bytes,
    pub open_token: Bytes,
    pub open_pop: Bytes,
}

/// Public stream state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamState {
    Open,
    HalfClosedLocal,
    HalfClosedRemote,
    Closed,
    Reset,
}

/// Connection lifecycle phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Handshaking,
    Active,
    Closing,
    Closed,
}

enum PhaseState {
    Handshaking { deadline: Instant },
    Active { hello: Hello, next_ping: Instant },
    Closing { error: AegisError },
    Closed { error: AegisError },
}

/// Frame reader limits for the current phase (tells the I/O driver what to pass to `FrameReader`).
#[derive(Debug, Clone, Copy)]
pub struct ReadLimits {
    pub header_timeout: Option<Duration>,
    pub frame_timeout: Option<Duration>,
    pub max_frame: usize,
}

/// Outcome of a non-blocking sans-I/O `send_stream` call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    /// Signed, committed (seq/sent/fin advanced), and queued for `poll_transmit()`.
    Queued,
    /// Flow-control window full. Retry after `SessionEvent::StreamWritable`.
    Blocked { available: u64 },
}

/// Outcome of a non-blocking sans-I/O `recv_stream` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamRecv {
    Data(Bytes),
    Eof,
    WouldBlock,
}

/// Events emitted by `SessionMachine` for the I/O driver / application.
#[derive(Debug, Clone)]
pub enum SessionEvent {
    Established(Hello),
    StreamOpened { stream_id: u32 },
    StreamReadable { stream_id: u32 },
    StreamWritable { stream_id: u32 },
    StreamReset { stream_id: u32, reason: String },
    StreamClosed { stream_id: u32 },
    Closing { error: AegisError },
}

#[derive(Debug, Clone)]
enum RetiredOutcome {
    Closed,
    Reset(String),
}

struct ControlQueues {
    pong: Option<[u8; PING_NONCE_BYTES]>,
    ping_outbox: VecDeque<Frame>,
    cancels: HashMap<u32, String>,
    cancel_order: VecDeque<u32>,
    credits: HashMap<u32, u32>,
    credit_order: VecDeque<u32>,
    outstanding_pings: VecDeque<[u8; PING_NONCE_BYTES]>,
}

impl ControlQueues {
    fn new() -> Self {
        Self {
            pong: None,
            ping_outbox: VecDeque::new(),
            cancels: HashMap::new(),
            cancel_order: VecDeque::new(),
            credits: HashMap::new(),
            credit_order: VecDeque::new(),
            outstanding_pings: VecDeque::new(),
        }
    }

    fn clear_outbound(&mut self) {
        self.pong = None;
        self.ping_outbox.clear();
        self.cancels.clear();
        self.cancel_order.clear();
        self.credits.clear();
        self.credit_order.clear();
    }

    fn has_outbound(&self) -> bool {
        self.pong.is_some()
            || !self.ping_outbox.is_empty()
            || !self.cancels.is_empty()
            || !self.credits.is_empty()
    }
}

/// Pure per-stream state owned by `SessionMachine`.
pub struct StreamMachine {
    stream_id: u32,
    kind: String,
    peer_window: u32,
    window: usize,
    pop_context: POPContext,

    send_seq: u64,
    send_sent: u64,
    send_granted: u64,
    recv_seq: u64,
    recv_buffered: usize,
    consumed: usize,
    send_fin: bool,
    remote_fin: bool,
    touched: Instant,
    buf: VecDeque<(Bytes, bool)>,
}

impl StreamMachine {
    fn new(
        stream_id: u32,
        kind: String,
        peer_window: u32,
        window: usize,
        pop_context: POPContext,
        now: Instant,
    ) -> Self {
        Self {
            stream_id,
            kind,
            peer_window,
            window,
            pop_context,
            send_seq: 0,
            send_sent: 0,
            send_granted: 0,
            recv_seq: 0,
            recv_buffered: 0,
            consumed: 0,
            send_fin: false,
            remote_fin: false,
            touched: now,
            buf: VecDeque::new(),
        }
    }

    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn pop_context(&self) -> &POPContext {
        &self.pop_context
    }

    pub fn consumed(&self) -> usize {
        self.consumed
    }

    pub fn send_closed(&self) -> bool {
        self.send_fin
    }

    pub fn available_send_window(&self) -> u64 {
        let in_flight = self.send_sent.saturating_sub(self.send_granted);
        (self.peer_window as u64).saturating_sub(in_flight)
    }

    pub fn state(&self) -> StreamState {
        let lc = self.send_fin;
        let rc = self.remote_fin && self.buf.is_empty();
        match (lc, rc) {
            (true, true) => StreamState::Closed,
            (true, false) => StreamState::HalfClosedLocal,
            (false, true) => StreamState::HalfClosedRemote,
            (false, false) => StreamState::Open,
        }
    }

    pub fn is_done(&self) -> bool {
        matches!(self.state(), StreamState::Closed)
    }

    pub fn max_chunk(&self, peer_max_frame: usize) -> usize {
        let overhead = FIXED_OVERHEAD + STREAM_MAC_BYTES + 8;
        let room = peer_max_frame.saturating_sub(overhead);
        MAX_CHUNK_BYTES.min(self.peer_window as usize).min(room)
    }
}

/// Pure Sans-I/O protocol state machine for one Aegis session.
pub struct SessionMachine<R: NonceSource = OsNonceSource> {
    config: TransportConfig,
    registry: FrameRegistry,
    tls_context: TlsContext,
    signer: std::sync::Arc<dyn StreamSigner>,
    rate: RateLimiter,
    nonces: R,

    phase: PhaseState,
    bidi: bool,
    next_sid: u32,
    last_peer_sid: u32,
    stale_bytes: usize,

    streams: HashMap<u32, StreamMachine>,
    pending_accept: VecDeque<u32>,
    retired_map: HashMap<u32, RetiredOutcome>,
    retired_order: VecDeque<u32>,

    handshake_outbox: VecDeque<Frame>,
    open_outbox: VecDeque<Frame>,
    ctl: ControlQueues,
    data_outbox: VecDeque<Frame>,
    close_frame: Option<Frame>,

    events: VecDeque<SessionEvent>,
}

impl SessionMachine<OsNonceSource> {
    pub fn new(
        config: TransportConfig,
        tls_context: TlsContext,
        signer: std::sync::Arc<dyn StreamSigner>,
        now: Instant,
    ) -> Result<Self, AegisError> {
        Self::with_nonces(config, tls_context, signer, OsNonceSource, now)
    }
}

impl<R: NonceSource> SessionMachine<R> {
    pub fn with_nonces(
        config: TransportConfig,
        tls_context: TlsContext,
        signer: std::sync::Arc<dyn StreamSigner>,
        nonces: R,
        now: Instant,
    ) -> Result<Self, AegisError> {
        config.validate()?;
        let rate = RateLimiter::new(config.frame_rate, config.frame_burst)?;
        let registry = FrameRegistry::default_v4();
        let next_sid = if tls_context.is_client() { 1 } else { 2 };

        // Queue our SessionInit immediately so the first `poll_transmit()` emits it.
        let mut mine = BytesMut::with_capacity(HELLO_LEN);
        mine.put_u16(WIRE_VERSION);
        mine.put_u32(config.features);
        mine.put_u32(config.max_frame as u32);
        mine.put_u32(config.stream_window);
        mine.put_u32(config.max_streams);
        let mut handshake_outbox = VecDeque::with_capacity(1);
        handshake_outbox.push_back(make_session_init(mine.freeze()));

        let deadline = now + config.handshake_timeout;
        Ok(Self {
            config,
            registry,
            tls_context,
            signer,
            rate,
            nonces,
            phase: PhaseState::Handshaking { deadline },
            bidi: false,
            next_sid,
            last_peer_sid: 0,
            stale_bytes: 0,
            streams: HashMap::new(),
            pending_accept: VecDeque::new(),
            retired_map: HashMap::new(),
            retired_order: VecDeque::new(),
            handshake_outbox,
            open_outbox: VecDeque::new(),
            ctl: ControlQueues::new(),
            data_outbox: VecDeque::new(),
            close_frame: None,
            events: VecDeque::new(),
        })
    }

    // ---- Inspection / Metadata ----

    pub fn config(&self) -> &TransportConfig {
        &self.config
    }

    pub fn registry(&self) -> &FrameRegistry {
        &self.registry
    }

    pub fn is_client(&self) -> bool {
        self.tls_context.is_client()
    }

    pub fn set_bidi(&mut self, bidi: bool) {
        self.bidi = bidi;
    }

    pub fn phase(&self) -> Phase {
        match self.phase {
            PhaseState::Handshaking { .. } => Phase::Handshaking,
            PhaseState::Active { .. } => Phase::Active,
            PhaseState::Closing { .. } => Phase::Closing,
            PhaseState::Closed { .. } => Phase::Closed,
        }
    }

    pub fn has_stopped(&self) -> bool {
        matches!(
            self.phase,
            PhaseState::Closing { .. } | PhaseState::Closed { .. }
        )
    }

    pub fn is_closed(&self) -> bool {
        matches!(self.phase, PhaseState::Closed { .. })
    }

    pub fn hello(&self) -> Option<&Hello> {
        match &self.phase {
            PhaseState::Active { hello, .. } => Some(hello),
            _ => None,
        }
    }

    pub fn features(&self) -> u32 {
        self.hello().map_or(0, |h| h.negotiated_features)
    }

    pub fn active_streams(&self) -> usize {
        self.streams.len()
    }

    pub fn stream(&self, stream_id: u32) -> Option<&StreamMachine> {
        self.streams.get(&stream_id)
    }

    pub fn stream_state(&self, stream_id: u32) -> Option<StreamState> {
        if let Some(st) = self.streams.get(&stream_id) {
            return Some(st.state());
        }
        match self.retired_map.get(&stream_id) {
            Some(RetiredOutcome::Closed) => Some(StreamState::Closed),
            Some(RetiredOutcome::Reset(_)) => Some(StreamState::Reset),
            None => None,
        }
    }

    pub fn stream_max_chunk(&self, stream_id: u32) -> Option<usize> {
        let hello = self.hello()?;
        let st = self.streams.get(&stream_id)?;
        Some(st.max_chunk(hello.peer_max_frame))
    }

    pub fn read_limits(&self) -> ReadLimits {
        match self.phase {
            PhaseState::Handshaking { .. } => ReadLimits {
                header_timeout: Some(self.config.handshake_timeout),
                frame_timeout: Some(self.config.handshake_timeout),
                max_frame: HANDSHAKE_MAX_PAYLOAD,
            },
            _ => ReadLimits {
                header_timeout: Some(self.config.handshake_timeout),
                frame_timeout: Some(self.config.frame_timeout),
                max_frame: self.config.max_frame,
            },
        }
    }

    pub fn conn_closed_error(&self) -> AegisError {
        match &self.phase {
            PhaseState::Closing { error } | PhaseState::Closed { error } => {
                AegisError::msg(ErrorCode::CONNECTION_CLOSED, error.to_string())
            }
            _ => AegisError::bare(ErrorCode::CONNECTION_CLOSED),
        }
    }

    // ---- Sans-I/O Outputs: Events, Transmit, Timers ----

    pub fn poll_event(&mut self) -> Option<SessionEvent> {
        self.events.pop_front()
    }

    pub fn drain_events(&mut self) -> VecDeque<SessionEvent> {
        std::mem::take(&mut self.events)
    }

    pub fn has_pending_transmit(&self) -> bool {
        if self.close_frame.is_some() {
            return true;
        }
        if self.has_stopped() {
            return false;
        }
        !self.handshake_outbox.is_empty()
            || self.ctl.has_outbound()
            || !self.open_outbox.is_empty()
            || !self.data_outbox.is_empty()
    }

    /// Pop the next frame to write to the transport, in strict priority order:
    /// Close > SessionInit > Pong > Ping > OpenStream > Cancel > WindowUpdate > StreamData.
    pub fn poll_transmit(&mut self) -> Option<Frame> {
        if let Some(f) = self.close_frame.take() {
            return Some(f);
        }
        if self.has_stopped() {
            return None;
        }
        if let Some(f) = self.handshake_outbox.pop_front() {
            return Some(f);
        }
        if let Some(nonce) = self.ctl.pong.take() {
            return Some(make_pong(nonce));
        }
        if let Some(f) = self.ctl.ping_outbox.pop_front() {
            return Some(f);
        }
        if let Some(f) = self.open_outbox.pop_front() {
            return Some(f);
        }
        while let Some(sid) = self.ctl.cancel_order.pop_front() {
            if let Some(reason) = self.ctl.cancels.remove(&sid) {
                return Some(make_cancel(sid, &reason));
            }
        }
        while let Some(sid) = self.ctl.credit_order.pop_front() {
            if let Some(amount) = self.ctl.credits.remove(&sid) {
                match make_window_update(sid, amount) {
                    Ok(frame) => return Some(frame),
                    Err(err) => {
                        self.fail(err, true);
                        return self.close_frame.take();
                    }
                }
            }
        }
        self.data_outbox.pop_front()
    }

    fn cert_deadline_unix(&self) -> Option<i64> {
        if self.tls_context.not_after <= 0 {
            None
        } else {
            Some(
                self.tls_context
                    .not_after
                    .saturating_sub(self.tls_context.clock_skew.as_secs() as i64),
            )
        }
    }

    /// Earliest instant at which the driver must call `handle_timeout()`.
    pub fn poll_timeout(&self, now: Instant, now_unix_secs: i64) -> Option<Instant> {
        if self.has_stopped() {
            return None;
        }

        let mut earliest: Option<Instant> = None;
        let mut consider = |t: Instant| {
            earliest = Some(match earliest {
                Some(cur) => cur.min(t),
                None => t,
            });
        };

        if let Some(deadline_s) = self.cert_deadline_unix() {
            if now_unix_secs >= deadline_s {
                consider(now);
            } else {
                let sleep_s = ((deadline_s - now_unix_secs) as u64).min(30);
                consider(now + Duration::from_secs(sleep_s));
            }
        }

        match &self.phase {
            PhaseState::Handshaking { deadline } => consider(*deadline),
            PhaseState::Active { next_ping, .. } => {
                consider(*next_ping);
                for st in self.streams.values() {
                    consider(st.touched + self.config.stream_idle_timeout);
                }
            }
            PhaseState::Closing { .. } | PhaseState::Closed { .. } => return None,
        }

        earliest
    }

    // ---- Sans-I/O Inputs: Network, Timers, I/O Errors ----

    /// Advance all due timers (cert expiry, handshake timeout, idle streams, keepalive pings).
    pub fn handle_timeout(&mut self, now: Instant, now_unix_secs: i64) {
        if self.has_stopped() {
            return;
        }

        if let Some(deadline_s) = self.cert_deadline_unix() {
            if now_unix_secs >= deadline_s {
                self.fail(AegisError::bare(ErrorCode::CERT_EXPIRED), true);
                return;
            }
        }

        match self.phase {
            PhaseState::Handshaking { deadline } => {
                if now >= deadline {
                    self.fail(AegisError::bare(ErrorCode::HANDSHAKE_TIMEOUT), false);
                }
            }
            PhaseState::Active { next_ping, .. } => {
                // Sweep idle streams (>= matches poll_timeout to avoid spin).
                let limit = self.config.stream_idle_timeout;
                let idle_sids: Vec<u32> = self
                    .streams
                    .iter()
                    .filter(|(_, st)| now.saturating_duration_since(st.touched) >= limit)
                    .map(|(&sid, _)| sid)
                    .collect();
                for sid in idle_sids {
                    self.reset_stream(sid, "idle_timeout", true);
                    if self.has_stopped() {
                        return;
                    }
                }

                // Send keepalive ping if due.
                if now >= next_ping {
                    if self.ctl.outstanding_pings.len() >= MAX_OUTSTANDING_PINGS {
                        self.fail(AegisError::bare(ErrorCode::PING_TIMEOUT), true);
                        return;
                    }
                    match self.nonces.next_nonce() {
                        Ok(nonce) => {
                            self.ctl.outstanding_pings.push_back(nonce);
                            self.ctl.ping_outbox.push_back(make_ping(nonce));
                            if let PhaseState::Active { next_ping, .. } = &mut self.phase {
                                *next_ping = now + self.config.ping_interval;
                            }
                        }
                        Err(e) => self.fail(e, true),
                    }
                }
            }
            PhaseState::Closing { .. } | PhaseState::Closed { .. } => {}
        }
    }

    /// Feed a decoded frame from the transport.
    pub fn handle_frame(&mut self, frame: Frame, now: Instant) -> Result<(), AegisError> {
        match self.phase {
            PhaseState::Handshaking { .. } => match self.handle_hello(frame, now) {
                Ok(()) => Ok(()),
                Err(e) => {
                    self.fail(e.clone(), false);
                    Err(e)
                }
            },
            PhaseState::Active { .. } => match self.dispatch_active(frame, now) {
                Ok(()) => Ok(()),
                Err(e) => {
                    self.fail(e.clone(), true);
                    Err(e)
                }
            },
            PhaseState::Closing { .. } | PhaseState::Closed { .. } => Ok(()),
        }
    }

    /// Notify the state machine that the transport reader saw clean EOF.
    pub fn handle_eof(&mut self, reason: String) {
        match self.phase {
            PhaseState::Handshaking { .. } => {
                self.fail(AegisError::msg(ErrorCode::HANDSHAKE_EOF, reason), false);
            }
            PhaseState::Active { .. } => {
                self.fail(AegisError::msg(ErrorCode::READ_CLOSED, reason), true);
            }
            PhaseState::Closing { .. } | PhaseState::Closed { .. } => {}
        }
    }

    /// Notify the state machine that reading from the transport failed.
    pub fn handle_read_error(&mut self, err: AegisError) {
        let send_close = matches!(self.phase, PhaseState::Active { .. });
        self.fail(err, send_close);
    }

    /// Notify the state machine that writing to the transport failed.
    pub fn handle_write_error(&mut self, err: AegisError) {
        self.fail(err, false);
    }

    /// Called by the driver once `poll_transmit()` is drained and the writer is shut down.
    pub fn mark_closed(&mut self) {
        let err = match &self.phase {
            PhaseState::Closing { error } | PhaseState::Closed { error } => error.clone(),
            _ => AegisError::bare(ErrorCode::CLOSED),
        };
        self.phase = PhaseState::Closed { error: err };
    }

    // ---- Sans-I/O Application Commands ----

    /// Open a new locally-initiated stream. Returns its `stream_id`.
    pub fn open_stream(
        &mut self,
        kind: &str,
        payload: Bytes,
        token: Bytes,
        pop: Bytes,
        now: Instant,
    ) -> Result<u32, AegisError> {
        let (peer_max_streams, peer_window, peer_max_frame) = match &self.phase {
            PhaseState::Active { hello, .. } => (
                hello.peer_max_streams,
                hello.peer_window,
                hello.peer_max_frame,
            ),
            PhaseState::Handshaking { .. } => {
                return Err(AegisError::caller("SESSION_NOT_ESTABLISHED"));
            }
            PhaseState::Closing { .. } | PhaseState::Closed { .. } => {
                return Err(self.conn_closed_error());
            }
        };

        let can_init = self.tls_context.is_client() || self.bidi;
        if !can_init {
            return Err(AegisError::caller("cannot initiate streams"));
        }

        let cap = peer_max_streams.min(self.config.max_streams) as usize;
        if self.streams.len() >= cap {
            return Err(AegisError::caller("STREAM_LIMIT"));
        }

        let sid = self.next_sid;
        if sid > MAX_STREAM_ID {
            return Err(AegisError::caller("STREAM_ID_EXHAUSTED"));
        }

        let frame = make_open_stream(sid, kind, payload.clone(), token.clone(), pop.clone())?;
        if frame.payload_len() > peer_max_frame {
            return Err(AegisError::caller("FRAME_TOO_LARGE_FOR_PEER"));
        }
        self.registry.require(frame.ty)?.validate(&frame)?;

        self.next_sid = sid + 2;
        let pop_ctx = POPContext {
            open_body: frame.body.clone(),
            open_payload: payload,
            open_token: token,
            open_pop: pop,
        };
        let st = StreamMachine::new(
            sid,
            kind.to_owned(),
            peer_window,
            self.config.stream_window as usize,
            pop_ctx,
            now,
        );
        self.streams.insert(sid, st);
        self.open_outbox.push_back(frame);
        Ok(sid)
    }

    /// Accept the next queued peer-initiated stream, if any.
    pub fn accept_stream(&mut self) -> Result<Option<u32>, AegisError> {
        let can_accept = (!self.tls_context.is_client()) || self.bidi;
        if !can_accept {
            return Err(AegisError::caller("ROLE:accept not negotiated"));
        }
        while let Some(sid) = self.pending_accept.pop_front() {
            if self.streams.contains_key(&sid) {
                return Ok(Some(sid));
            }
        }
        if self.has_stopped() {
            return Err(self.conn_closed_error());
        }
        Ok(None)
    }

    /// Attempt to send one authenticated chunk on `stream_id`.
    ///
    /// Returns `Ok(SendOutcome::Blocked { .. })` when flow-control credit is insufficient
    /// (nothing is mutated in that case).
    pub fn send_stream(
        &mut self,
        stream_id: u32,
        data: &Bytes,
        fin: bool,
        now: Instant,
    ) -> Result<SendOutcome, AegisError> {
        let n = data.len();
        if n > MAX_CHUNK_BYTES {
            return Err(AegisError::msg(ErrorCode::BAD_CHUNK, "CHUNK_TOO_LARGE"));
        }
        if n == 0 && !fin {
            return Err(AegisError::msg(ErrorCode::BAD_CHUNK, "EMPTY_CHUNK"));
        }

        let peer_max_frame = match &self.phase {
            PhaseState::Active { hello, .. } => hello.peer_max_frame,
            PhaseState::Handshaking { .. } => {
                return Err(AegisError::caller("SESSION_NOT_ESTABLISHED"));
            }
            PhaseState::Closing { .. } | PhaseState::Closed { .. } => {
                if let Some(RetiredOutcome::Reset(reason)) = self.retired_map.get(&stream_id) {
                    return Err(AegisError::msg(ErrorCode::RESET, reason.clone()));
                }
                return Err(self.conn_closed_error());
            }
        };

        let st = match self.streams.get_mut(&stream_id) {
            Some(st) => st,
            None => return Err(self.missing_stream_send_error(stream_id)),
        };

        if st.send_fin {
            return Err(AegisError::msg(ErrorCode::RESET, "SEND_CLOSED"));
        }
        if n > st.peer_window as usize {
            return Err(AegisError::msg(ErrorCode::COUNTER_EXHAUSTED, ""));
        }
        if FIXED_OVERHEAD + STREAM_MAC_BYTES + 8 + n > peer_max_frame {
            return Err(AegisError::msg(
                ErrorCode::BAD_FRAME_LENGTH,
                "FRAME_TOO_LARGE_FOR_PEER",
            ));
        }

        let available = st.available_send_window();
        if (n as u64) > available {
            return Ok(SendOutcome::Blocked { available });
        }

        if st.send_seq > MAX_SEQ {
            return Err(AegisError::msg(
                ErrorCode::SEQ_EXHAUSTED,
                stream_id.to_string(),
            ));
        }

        let seq = st.send_seq;
        let mac = self.signer.sign(stream_id, seq, fin, data)?;
        let frame = make_stream_data(stream_id, seq, data, mac, fin)?;

        st.send_seq = seq + 1;
        st.send_sent += n as u64;
        if fin {
            st.send_fin = true;
        }
        st.touched = now;

        self.data_outbox.push_back(frame);
        self.on_stream_progress(stream_id);
        Ok(SendOutcome::Queued)
    }

    /// Pop the next received chunk from `stream_id`, granting flow-control credit back to peer.
    pub fn recv_stream(&mut self, stream_id: u32, now: Instant) -> Result<StreamRecv, AegisError> {
        let Some(st) = self.streams.get_mut(&stream_id) else {
            return match self.retired_map.get(&stream_id) {
                Some(RetiredOutcome::Reset(reason)) => {
                    Err(AegisError::msg(ErrorCode::RESET, reason.clone()))
                }
                Some(RetiredOutcome::Closed) => Ok(StreamRecv::Eof),
                None if self.has_stopped() => Err(self.conn_closed_error()),
                None => Err(AegisError::msg(
                    ErrorCode::UNKNOWN_STREAM,
                    stream_id.to_string(),
                )),
            };
        };

        if let Some((data, fin)) = st.buf.pop_front() {
            let len = data.len();
            st.recv_buffered = st.recv_buffered.saturating_sub(len);
            st.consumed = st.consumed.saturating_add(len);
            st.touched = now;

            if len > 0 {
                self.grant_window(stream_id, len as u32);
            }
            self.on_stream_progress(stream_id);

            if fin && len == 0 {
                return Ok(StreamRecv::Eof);
            }
            return Ok(StreamRecv::Data(data));
        }

        if st.remote_fin {
            self.on_stream_progress(stream_id);
            return Ok(StreamRecv::Eof);
        }

        if self.has_stopped() {
            return Err(self.conn_closed_error());
        }

        Ok(StreamRecv::WouldBlock)
    }

    /// Reset a stream locally and queue a `Cancel` frame for the peer.
    pub fn cancel_stream(&mut self, stream_id: u32, reason: &str) {
        let label = format!("local:{}", safe_text(reason, 64));
        self.reset_stream(stream_id, &label, true);
    }

    /// Initiate graceful session close (queues a `Close` frame).
    pub fn close(&mut self, reason: &str) {
        self.fail(AegisError::msg(ErrorCode::CLOSED, reason), true);
    }

    // ---- Internal Protocol Helpers ----

    fn missing_stream_send_error(&self, stream_id: u32) -> AegisError {
        match self.retired_map.get(&stream_id) {
            Some(RetiredOutcome::Reset(reason)) => {
                AegisError::msg(ErrorCode::RESET, reason.clone())
            }
            Some(RetiredOutcome::Closed) => AegisError::msg(ErrorCode::RESET, "SEND_CLOSED"),
            None if self.has_stopped() => self.conn_closed_error(),
            None => AegisError::msg(ErrorCode::UNKNOWN_STREAM, stream_id.to_string()),
        }
    }

    fn handle_hello(&mut self, f: Frame, now: Instant) -> Result<(), AegisError> {
        if f.ty != FrameType::SessionInit as u8 || f.body.len() != HELLO_LEN {
            return Err(AegisError::bare(ErrorCode::BAD_HELLO));
        }

        let version = u16::from_be_bytes([f.body[0], f.body[1]]);
        let peer_features = u32::from_be_bytes(f.body[2..6].try_into().unwrap());
        let max_frame = u32::from_be_bytes(f.body[6..10].try_into().unwrap()) as usize;
        let window = u32::from_be_bytes(f.body[10..14].try_into().unwrap());
        let max_streams = u32::from_be_bytes(f.body[14..18].try_into().unwrap());

        if version != WIRE_VERSION {
            return Err(AegisError::bare(ErrorCode::VERSION_MISMATCH));
        }
        if !(MIN_MAX_FRAME..=MAX_FRAME_BYTES).contains(&max_frame) {
            return Err(AegisError::msg(ErrorCode::BAD_HELLO, "MAX_FRAME"));
        }
        if !(MIN_STREAM_WINDOW..=MAX_STREAM_WINDOW).contains(&window) {
            return Err(AegisError::msg(ErrorCode::BAD_HELLO, "STREAM_WINDOW"));
        }
        if !(1..=MAX_STREAMS).contains(&max_streams) {
            return Err(AegisError::msg(ErrorCode::BAD_HELLO, "MAX_STREAMS"));
        }

        let negotiated = self.config.features & peer_features;
        if (negotiated & self.config.required_features) != self.config.required_features
            || (self.config.strict_features && negotiated != self.config.features)
        {
            return Err(AegisError::msg(ErrorCode::BAD_HELLO, "FEATURES"));
        }

        let hello = Hello {
            negotiated_features: negotiated,
            peer_max_frame: max_frame,
            peer_window: window,
            peer_max_streams: max_streams,
        };
        self.phase = PhaseState::Active {
            hello: hello.clone(),
            next_ping: now + self.config.ping_interval,
        };
        self.events.push_back(SessionEvent::Established(hello));
        Ok(())
    }

    fn dispatch_active(&mut self, frame: Frame, now: Instant) -> Result<(), AegisError> {
        self.rate.charge()?;

        match frame.ty {
            x if x == FrameType::StreamData as u8 => {
                if let Some(sid) = self.lookup_stream(&frame, "STREAM_DATA")? {
                    let chunk = parse_stream_data(&frame)?;
                    self.deliver_chunk(sid, chunk, now)?;
                }
            }
            x if x == FrameType::Data as u8 => {}
            x if x == FrameType::SessionInit as u8 => {
                return Err(AegisError::bare(ErrorCode::DUPLICATE_HELLO));
            }
            x if x == FrameType::WindowUpdate as u8 => {
                let (_, credits) = parse_window_update(&frame)?;
                if let Some(sid) = self.lookup_stream(&frame, "WINDOW_UPDATE")? {
                    self.apply_credit(sid, credits, now)?;
                }
            }
            x if x == FrameType::OpenStream as u8 => {
                self.handle_open_stream(frame, now)?;
            }
            x if x == FrameType::Ping as u8 => {
                let nonce: [u8; PING_NONCE_BYTES] = frame
                    .body
                    .get(..PING_NONCE_BYTES)
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(|| AegisError::bare(ErrorCode::BAD_FRAME_LENGTH))?;
                self.ctl.pong = Some(nonce);
            }
            x if x == FrameType::Pong as u8 => {
                let nonce: [u8; PING_NONCE_BYTES] = frame
                    .body
                    .get(..PING_NONCE_BYTES)
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(|| AegisError::bare(ErrorCode::BAD_FRAME_LENGTH))?;
                if !self.ctl.outstanding_pings.contains(&nonce) {
                    return Err(AegisError::bare(ErrorCode::UNSOLICITED_PONG));
                }
                while let Some(front) = self.ctl.outstanding_pings.pop_front() {
                    if front == nonce {
                        break;
                    }
                }
            }
            x if x == FrameType::Cancel as u8 => {
                let reason = parse_reason(&frame.body)?;
                if let Some(sid) = self.lookup_stream(&frame, "CANCEL")? {
                    self.reset_stream(sid, &format!("peer:{reason}"), false);
                }
            }
            x if x == FrameType::Close as u8 => {
                let _reason = parse_reason(&frame.body)?;
                return Err(AegisError::bare(ErrorCode::PEER_CLOSE));
            }
            x if x == FrameType::Error as u8 => {
                let err = parse_error_body(&frame.body)
                    .unwrap_or(AegisError::msg(ErrorCode::PEER_ERROR, "PEER_ERROR"));
                return Err(err);
            }
            _ => return Err(AegisError::bare(ErrorCode::BAD_FRAME_LENGTH)),
        }
        Ok(())
    }

    fn handle_open_stream(&mut self, f: Frame, now: Instant) -> Result<(), AegisError> {
        let is_client = self.tls_context.is_client();
        let stream_id = f.stream_id;
        let (kind, payload) = parse_open_stream_body(&f.body)?;
        let peer_window = self.hello().expect("active").peer_window;
        let expected_parity = if is_client { 0 } else { 1 };

        if !(!is_client || self.bidi) {
            return Err(AegisError::bare(ErrorCode::UNEXPECTED_OPEN));
        }
        if stream_id % 2 != expected_parity || stream_id <= self.last_peer_sid {
            return Err(AegisError::bare(ErrorCode::BAD_STREAM_ID));
        }
        self.last_peer_sid = stream_id;

        if self.streams.len() >= self.config.max_streams as usize {
            let reason = "RESOURCE_EXHAUSTED/stream_limit".to_owned();
            self.mark_retired(stream_id, RetiredOutcome::Reset(reason.clone()));
            self.enqueue_cancel_bounded(stream_id, reason)?;
            return Ok(());
        }
        if self.pending_accept.len() >= 2 * self.config.max_streams as usize {
            let reason = "RESOURCE_EXHAUSTED/pending_accept".to_owned();
            self.mark_retired(stream_id, RetiredOutcome::Reset(reason.clone()));
            self.enqueue_cancel_bounded(stream_id, reason)?;
            return Ok(());
        }

        let st = StreamMachine::new(
            stream_id,
            kind,
            peer_window,
            self.config.stream_window as usize,
            POPContext {
                open_body: f.body,
                open_payload: payload,
                open_token: f.token,
                open_pop: f.pop,
            },
            now,
        );
        self.streams.insert(stream_id, st);
        self.pending_accept.push_back(stream_id);
        self.events
            .push_back(SessionEvent::StreamOpened { stream_id });
        Ok(())
    }

    fn deliver_chunk(
        &mut self,
        stream_id: u32,
        chunk: StreamChunk,
        now: Instant,
    ) -> Result<(), AegisError> {
        {
            let Some(st) = self.streams.get(&stream_id) else {
                return Ok(());
            };
            if st.remote_fin {
                return Err(AegisError::msg(ErrorCode::STREAM_CLOSED, "DATA_AFTER_FIN"));
            }
            if chunk.seq != st.recv_seq {
                return Err(AegisError::msg(
                    ErrorCode::BAD_SEQUENCE,
                    format!("{} != {}", chunk.seq, st.recv_seq),
                ));
            }
            if st.recv_buffered.saturating_add(chunk.data.len()) > st.window {
                return Err(AegisError::msg(
                    ErrorCode::FLOW_CONTROL,
                    stream_id.to_string(),
                ));
            }
        }

        if let Err(err) =
            self.signer
                .verify(stream_id, chunk.seq, chunk.fin, &chunk.data, &chunk.mac)
        {
            self.reset_stream(stream_id, "verify_failed", true);
            return Err(AegisError::msg(
                ErrorCode::VERIFY_FAILED,
                err.code.0.to_string(),
            ));
        }

        if let Some(st) = self.streams.get_mut(&stream_id) {
            st.recv_seq += 1;
            st.recv_buffered += chunk.data.len();
            st.remote_fin = chunk.fin;
            st.buf.push_back((chunk.data, chunk.fin));
            st.touched = now;
            self.events
                .push_back(SessionEvent::StreamReadable { stream_id });
            self.on_stream_progress(stream_id);
        }
        Ok(())
    }

    fn apply_credit(
        &mut self,
        stream_id: u32,
        credits: u32,
        now: Instant,
    ) -> Result<(), AegisError> {
        let Some(st) = self.streams.get_mut(&stream_id) else {
            return Ok(());
        };
        if st.send_granted.saturating_add(credits as u64) > st.send_sent {
            return Err(AegisError::msg(
                ErrorCode::CREDIT_OVERRUN,
                stream_id.to_string(),
            ));
        }
        st.send_granted += credits as u64;
        st.touched = now;
        self.events
            .push_back(SessionEvent::StreamWritable { stream_id });
        Ok(())
    }

    fn lookup_stream(&mut self, frame: &Frame, what: &str) -> Result<Option<u32>, AegisError> {
        if self.streams.contains_key(&frame.stream_id) {
            return Ok(Some(frame.stream_id));
        }
        if self.retired_map.contains_key(&frame.stream_id) {
            self.stale_bytes = self.stale_bytes.saturating_add(frame.payload_len());
            if self.stale_bytes > MAX_STALE_BYTES {
                return Err(AegisError::msg(
                    ErrorCode::EPOCH_STALE,
                    format!("{what} sid={}", frame.stream_id),
                ));
            }
            return Ok(None);
        }
        Err(AegisError::msg(
            ErrorCode::UNKNOWN_STREAM,
            format!("{what} sid={}", frame.stream_id),
        ))
    }

    fn mark_retired(&mut self, sid: u32, outcome: RetiredOutcome) {
        let is_new = !self.retired_map.contains_key(&sid);
        self.retired_map.insert(sid, outcome);
        if is_new {
            self.retired_order.push_back(sid);
            let cap = RETIRED_RING_FACTOR * self.config.max_streams as usize;
            while self.retired_order.len() > cap {
                if let Some(old) = self.retired_order.pop_front() {
                    self.retired_map.remove(&old);
                }
            }
        }
    }

    fn grant_window(&mut self, stream_id: u32, amount: u32) {
        if amount == 0 || self.has_stopped() || self.ctl.cancels.contains_key(&stream_id) {
            return;
        }
        use std::collections::hash_map::Entry;
        match self.ctl.credits.entry(stream_id) {
            Entry::Occupied(mut e) => {
                let updated = e.get().saturating_add(amount).min(MAX_WINDOW_CREDIT);
                *e.get_mut() = updated;
            }
            Entry::Vacant(e) => {
                e.insert(amount.min(MAX_WINDOW_CREDIT));
                self.ctl.credit_order.push_back(stream_id);
            }
        }
    }

    fn on_stream_progress(&mut self, stream_id: u32) {
        let done = self
            .streams
            .get(&stream_id)
            .is_some_and(StreamMachine::is_done);
        if done {
            self.streams.remove(&stream_id);
            self.mark_retired(stream_id, RetiredOutcome::Closed);
            self.ctl.credits.remove(&stream_id);
            self.ctl.credit_order.retain(|&id| id != stream_id);
            self.events
                .push_back(SessionEvent::StreamClosed { stream_id });
        }
    }

    fn enqueue_cancel_bounded(&mut self, stream_id: u32, reason: String) -> Result<(), AegisError> {
        let cap = (RETIRED_RING_FACTOR * self.config.max_streams as usize).max(64);
        self.ctl.credits.remove(&stream_id);
        self.ctl.credit_order.retain(|&id| id != stream_id);

        if !self.ctl.cancels.contains_key(&stream_id) {
            if self.ctl.cancels.len() > cap {
                return Err(AegisError::msg(ErrorCode::RATE_LIMIT, "OPEN_FLOOD"));
            }
            self.ctl.cancel_order.push_back(stream_id);
        }
        self.ctl.cancels.insert(stream_id, reason);
        Ok(())
    }

    fn reset_stream(&mut self, stream_id: u32, reason: &str, notify: bool) {
        if self.streams.remove(&stream_id).is_none() {
            return;
        }
        let safe = safe_text(reason, MAX_MESSAGE);

        // Drop unsent data frames for this reset stream.
        self.data_outbox.retain(|f| f.stream_id != stream_id);

        // If our OpenStream frame hasn't been transmitted yet, drop it and skip Cancel.
        let prev_opens = self.open_outbox.len();
        self.open_outbox.retain(|f| f.stream_id != stream_id);
        let unsent_local_open = self.open_outbox.len() < prev_opens;

        self.mark_retired(stream_id, RetiredOutcome::Reset(safe.clone()));

        self.ctl.cancels.remove(&stream_id);
        self.ctl.cancel_order.retain(|&id| id != stream_id);
        self.ctl.credits.remove(&stream_id);
        self.ctl.credit_order.retain(|&id| id != stream_id);

        self.events.push_back(SessionEvent::StreamReset {
            stream_id,
            reason: safe.clone(),
        });

        if notify && !unsent_local_open && !self.has_stopped() {
            if let Err(flood_err) = self.enqueue_cancel_bounded(stream_id, safe) {
                self.fail(flood_err, true);
            }
        }
    }

    fn fail(&mut self, err: AegisError, send_close: bool) {
        if self.has_stopped() {
            return;
        }

        self.handshake_outbox.clear();
        self.open_outbox.clear();
        self.ctl.clear_outbound();
        self.data_outbox.clear();
        self.pending_accept.clear();

        if send_close {
            self.close_frame = Some(make_close(&err.to_string()));
        }

        let reset_reason = safe_text(&format!("closed:{err}"), MAX_MESSAGE);
        let live_ids: Vec<u32> = self.streams.drain().map(|(sid, _)| sid).collect();
        for sid in live_ids {
            self.mark_retired(sid, RetiredOutcome::Reset(reset_reason.clone()));
            self.events.push_back(SessionEvent::StreamReset {
                stream_id: sid,
                reason: reset_reason.clone(),
            });
        }

        self.phase = PhaseState::Closing { error: err.clone() };
        self.events.push_back(SessionEvent::Closing { error: err });
    }
}

pub fn parse_hello(cfg: &TransportConfig, f: &Frame) -> Result<Hello, AegisError> {
    if f.ty != FrameType::SessionInit as u8 || f.body.len() != HELLO_LEN {
        return Err(AegisError::bare(ErrorCode::BAD_HELLO));
    }
    let version = u16::from_be_bytes([f.body[0], f.body[1]]);
    let peer_features = u32::from_be_bytes(f.body[2..6].try_into().unwrap());
    let max_frame = u32::from_be_bytes(f.body[6..10].try_into().unwrap()) as usize;
    let window = u32::from_be_bytes(f.body[10..14].try_into().unwrap());
    let max_streams = u32::from_be_bytes(f.body[14..18].try_into().unwrap());

    if version != WIRE_VERSION {
        return Err(AegisError::bare(ErrorCode::VERSION_MISMATCH));
    }
    if !(MIN_MAX_FRAME..=MAX_FRAME_BYTES).contains(&max_frame) {
        return Err(AegisError::msg(ErrorCode::BAD_HELLO, "MAX_FRAME"));
    }
    if !(MIN_STREAM_WINDOW..=MAX_STREAM_WINDOW).contains(&window) {
        return Err(AegisError::msg(ErrorCode::BAD_HELLO, "STREAM_WINDOW"));
    }
    if !(1..=MAX_STREAMS).contains(&max_streams) {
        return Err(AegisError::msg(ErrorCode::BAD_HELLO, "MAX_STREAMS"));
    }
    let negotiated = cfg.features & peer_features;
    if (negotiated & cfg.required_features) != cfg.required_features
        || (cfg.strict_features && negotiated != cfg.features)
    {
        return Err(AegisError::msg(ErrorCode::BAD_HELLO, "FEATURES"));
    }
    Ok(Hello {
        negotiated_features: negotiated,
        peer_max_frame: max_frame,
        peer_window: window,
        peer_max_streams: max_streams,
    })
}

pub fn encode_hello(cfg: &TransportConfig) -> Bytes {
    let mut b = BytesMut::with_capacity(HELLO_LEN);
    b.put_u16(WIRE_VERSION);
    b.put_u32(cfg.features);
    b.put_u32(cfg.max_frame as u32);
    b.put_u32(cfg.stream_window);
    b.put_u32(cfg.max_streams);
    b.freeze()
}
