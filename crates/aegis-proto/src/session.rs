#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
    )
)]

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aegis_crypto::{Role, StreamSigner};
use aegis_types::error::{AegisError, ErrorCode, MAX_MESSAGE, safe_text};
use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::codec::{DynFrameWriter, FrameReader, FrameWriter, RecvOutcome};
use crate::config::{
    FEATURE_BIDI, HANDSHAKE_MAX_PAYLOAD, HELLO_LEN, MAX_OUTSTANDING_PINGS, MAX_STALE_BYTES,
    MAX_STREAM_WINDOW, MAX_STREAMS, MIN_MAX_FRAME, MIN_STREAM_WINDOW, RETIRED_RING_FACTOR,
    RateLimiter, TransportConfig,
};
use crate::frame::{
    FIXED_OVERHEAD, Frame, FrameRegistry, FrameType, MAX_CHUNK_BYTES, MAX_FRAME_BYTES, MAX_SEQ,
    MAX_STREAM_ID, MAX_WINDOW_CREDIT, PING_NONCE_BYTES, STREAM_MAC_BYTES, StreamChunk,
    WIRE_VERSION, make_cancel, make_close, make_open_stream, make_ping, make_pong,
    make_session_init, make_stream_data, make_window_update, parse_error_body,
    parse_open_stream_body, parse_reason, parse_stream_data, parse_window_update,
};
async fn session_hello<IO>(
    config: &TransportConfig,
    reader: &mut FrameReader<tokio::io::ReadHalf<IO>>,
    writer: &FrameWriter,
) -> Result<PeerLimit, AegisError>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut mine = BytesMut::with_capacity(HELLO_LEN);
    mine.put_u16(WIRE_VERSION);
    mine.put_u32(config.features);
    mine.put_u32(config.max_frame as u32);
    mine.put_u32(config.stream_window);
    mine.put_u32(config.max_streams);

    let hello = make_session_init(mine.freeze());
    writer.write_frame(&hello, None).await?;

    let f = match reader
        .read_frame(
            Some(config.handshake_timeout),
            Some(config.handshake_timeout),
            HANDSHAKE_MAX_PAYLOAD,
        )
        .await?
    {
        RecvOutcome::Frame(f) => f,
        RecvOutcome::Closed(r) => {
            return Err(AegisError::msg(ErrorCode::HANDSHAKE_EOF, r.to_string()));
        }
    };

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
    let negotiated = config.features & peer_features;
    if (negotiated & config.required_features) != config.required_features
        || (config.strict_features && negotiated != config.features)
    {
        return Err(AegisError::msg(ErrorCode::BAD_HELLO, "FEATURES"));
    }
    let bidi = (negotiated & FEATURE_BIDI) != 0;
    Ok(PeerLimit {
        bidi,
        negotiated_features: negotiated,
        peer_max_frame: max_frame,
        peer_window: window,
        peer_max_streams: max_streams,
    })
}

pub trait NonceSource: Send {
    fn next_nonce(&mut self) -> Result<[u8; PING_NONCE_BYTES], AegisError>;
}

#[derive(Debug, Default)]
pub struct OsNonceSource;

impl NonceSource for OsNonceSource {
    fn next_nonce(&mut self) -> Result<[u8; PING_NONCE_BYTES], AegisError> {
        let mut n = [0u8; PING_NONCE_BYTES];
        getrandom::getrandom(&mut n)
            .map_err(|e| AegisError::msg(ErrorCode::INTERNAL, format!("rng: {e}")))?;
        Ok(n)
    }
}

#[derive(Debug, Clone)]
pub enum RetiredOutcome {
    Closed,
    Reset(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Handshaking,
    Active,
    Closing,
    Closed,
}

enum PhaseState {
    Active { next_ping: Instant },
    Closing { error: AegisError },
    Closed { error: AegisError },
}

#[derive(Debug, Clone)]
pub struct PeerLimit {
    pub peer_max_streams: u32,
    pub peer_max_frame: usize,
    pub negotiated_features: u32,
    pub peer_window: u32,
    pub bidi: bool,
}

pub struct ChannelContext {
    pub open_body: Bytes,
    pub open_payload: Bytes,
    pub open_token: Bytes,
    pub open_pop: Bytes,
}

/// Driver-facing instruction produced by `SessionControl::handle_frame` /
/// `handle_timeout`. The driver performs the actual per-stream mutation.
pub enum InboundAction {
    /// Deliver `chunk` to `sid`. Driver looks up `Stream` and calls `deliver`.
    StreamData { stream_id: u32, chunk: StreamChunk },
    /// Apply `credits` to `sid`. Driver looks up `Stream` and calls `apply_credit`.
    StreamCredit { stream_id: u32, credits: u32 },
    /// Peer requested reset for `sid`.
    ResetStream { stream_id: u32, reason: String },

    /// Session has fully stopped. Driver should fail every stream.
    SessionFailed { error: AegisError },

    // / Peer opened `sid`. Driver creates a `Stream` from these fields.
    NewPeerStream {
        stream_id: u32,
        kind: String,
        channel_context: ChannelContext,
    },
}

/// Result of `SessionControl::open_stream`. Driver creates `Stream` from this.
pub struct OpenResult {
    pub stream_id: u32,
    pub kind: String,
    pub peer_window: u32,
    pub channel_context: ChannelContext,
    pub frame: Frame,
}

pub struct SessionControl {
    config: TransportConfig,
    registry: FrameRegistry,
    tls_context: TlsContext,
    rate: RateLimiter,
    phase: PhaseState,

    next_sid: u32,
    last_peer_sid: u32,
    stale_bytes: usize,

    retired_map: HashMap<u32, RetiredOutcome>,
    retired_order: VecDeque<u32>,
    pending_accept: VecDeque<u32>,

    pong: Option<[u8; PING_NONCE_BYTES]>,
    cancels: HashMap<u32, String>,
    cancel_order: VecDeque<u32>,
    credits: HashMap<u32, u32>,
    credit_order: VecDeque<u32>,
    outstanding_pings: VecDeque<[u8; PING_NONCE_BYTES]>,
    ping_outbox: VecDeque<Frame>,

    nonces: Box<dyn NonceSource>,
    cert_expiry: Option<i64>,
    peer_limit: PeerLimit,
    close_frame: Option<Frame>,
}

impl SessionControl {
    pub fn phase(&self) -> Phase {
        match self.phase {
            PhaseState::Active { .. } => Phase::Active,
            PhaseState::Closing { .. } => Phase::Closing,
            PhaseState::Closed { .. } => Phase::Closed,
        }
    }
    pub fn closed(&self) -> bool {
        matches!(self.phase, PhaseState::Closed { .. })
    }
    pub fn stopped(&self) -> bool {
        matches!(
            self.phase,
            PhaseState::Closing { .. } | PhaseState::Closed { .. }
        )
    }
    pub fn close_error(&self) -> AegisError {
        match &self.phase {
            PhaseState::Closing { error } | PhaseState::Closed { error } => {
                AegisError::msg(ErrorCode::CONNECTION_CLOSED, error.to_string())
            }
            _ => AegisError::bare(ErrorCode::CONNECTION_CLOSED),
        }
    }
    pub fn config(&self) -> &TransportConfig {
        &self.config
    }
    pub fn is_client(&self) -> bool {
        self.tls_context.is_client()
    }
    pub fn peer_window(&self) -> u32 {
        self.peer_limit.peer_window
    }
    pub fn bidi(&self) -> bool {
        self.peer_limit.bidi
    }
    pub fn peer_max_frame(&self) -> usize {
        self.peer_limit.peer_max_frame
    }
    pub fn peer_max_streams(&self) -> u32 {
        self.peer_limit.peer_max_streams
    }
    pub fn peer_max_streams_cap(&self) -> usize {
        self.peer_limit
            .peer_max_streams
            .min(self.config.max_streams) as usize
    }

    pub fn negotiated_features(&self) -> u32 {
        self.peer_limit.negotiated_features
    }

    pub fn peer_limit(&self) -> &PeerLimit {
        &self.peer_limit
    }

    pub fn is_retired(&self, sid: u32) -> bool {
        self.retired_map.contains_key(&sid)
    }

    pub fn has_pending_transmit(&self) -> bool {
        self.close_frame.is_some()
            || self.pong.is_some()
            || !self.ping_outbox.is_empty()
            || !self.cancels.is_empty()
            || !self.credits.is_empty()
    }

    fn note_stale(&mut self, len: usize, what: &str) -> Result<(), AegisError> {
        self.stale_bytes = self.stale_bytes.saturating_add(len);
        if self.stale_bytes > MAX_STALE_BYTES {
            return Err(AegisError::msg(ErrorCode::EPOCH_STALE, what));
        }
        Ok(())
    }
    pub fn on_read_error(&mut self, err: AegisError) {
        self.fail(err);
    }
    pub fn on_write_error(&mut self, err: AegisError) {
        self.fail(err);
    }

    fn dispatch_active(
        &mut self,
        frame: Frame,
        now: Instant,
    ) -> Result<Vec<InboundAction>, AegisError> {
        self.rate.charge()?;
        let mut actions = Vec::new();
        match frame.ty {
            x if x == FrameType::SessionInit as u8 => {
                return Err(AegisError::bare(ErrorCode::DUPLICATE_HELLO));
            }
            x if x == FrameType::Data as u8 => {
                return Err(AegisError::bare(ErrorCode::BAD_FRAME_LENGTH));
            }
            x if x == FrameType::StreamData as u8 => {
                if self.retired_map.contains_key(&frame.stream_id) {
                    self.note_stale(frame.payload_len(), "STREAM_DATA")?;
                    return Ok(actions);
                }
                let stream_id = frame.stream_id;
                let chunk = parse_stream_data(&frame)?;
                actions.push(InboundAction::StreamData { stream_id, chunk });
            }
            x if x == FrameType::WindowUpdate as u8 => {
                if self.retired_map.contains_key(&frame.stream_id) {
                    self.note_stale(frame.payload_len(), "WINDOW_UPDATE")?;
                    return Ok(actions);
                }
                let (_, credits) = parse_window_update(&frame)?;
                actions.push(InboundAction::StreamCredit {
                    stream_id: frame.stream_id,
                    credits,
                });
            }
            x if x == FrameType::OpenStream as u8 => {
                if let Some(action) = self.on_open_stream(frame, now)? {
                    actions.push(action);
                }
            }
            x if x == FrameType::Ping as u8 => {
                let nonce: [u8; PING_NONCE_BYTES] = frame
                    .body
                    .get(..PING_NONCE_BYTES)
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(|| AegisError::bare(ErrorCode::BAD_FRAME_LENGTH))?;
                self.pong = Some(nonce)
            }
            x if x == FrameType::Pong as u8 => {
                if frame.body.len() != PING_NONCE_BYTES {
                    return Err(AegisError::bare(ErrorCode::BAD_FRAME_LENGTH));
                }
                let nonce: [u8; PING_NONCE_BYTES] = frame.body[..]
                    .try_into()
                    .map_err(|_| AegisError::bare(ErrorCode::BAD_FRAME_LENGTH))?;
                match self.outstanding_pings.iter().position(|n| *n == nonce) {
                    Some(i) => {
                        self.outstanding_pings.remove(i);
                    }
                    None => return Err(AegisError::bare(ErrorCode::UNSOLICITED_PONG)),
                }
            }
            x if x == FrameType::Cancel as u8 => {
                let reason = parse_reason(&frame.body)?;
                if self.retired_map.contains_key(&frame.stream_id) {
                    self.note_stale(frame.payload_len(), "CANCEL")?;
                    return Ok(actions);
                }

                actions.push(InboundAction::ResetStream {
                    stream_id: frame.stream_id,
                    reason: format!("peer:{reason}"),
                });
            }
            x if x == FrameType::Close as u8 => {
                let _ = parse_reason(&frame.body);
                return Err(AegisError::bare(ErrorCode::PEER_CLOSE));
            }
            x if x == FrameType::Error as u8 => {
                let error = parse_error_body(&frame.body)
                    .unwrap_or(AegisError::msg(ErrorCode::PEER_ERROR, "PEER_ERROR"));
                return Err(error);
            }
            _ => return Err(AegisError::bare(ErrorCode::UNKNOWN_FRAME_TYPE)),
        }
        Ok(actions)
    }

    fn on_open_stream(
        &mut self,
        frame: Frame,
        _now: Instant,
    ) -> Result<Option<InboundAction>, AegisError> {
        eprintln!(
            "on_open_stream: sid={} last_peer_sid={} retired={} is_client={}",
            frame.stream_id,
            self.last_peer_sid,
            self.retired_map.contains_key(&frame.stream_id),
            self.tls_context.is_client()
        );
        let is_client = self.tls_context.is_client();
        let stream_id: u32 = frame.stream_id;
        let (kind, payload) = parse_open_stream_body(&frame.body)?;
        let expected_parity = if is_client { 0 } else { 1 };

        if is_client && !self.bidi() {
            return Err(AegisError::bare(ErrorCode::UNEXPECTED_OPEN));
        }
        if stream_id % 2 != expected_parity || stream_id <= self.last_peer_sid {
            return Err(AegisError::bare(ErrorCode::BAD_STREAM_ID));
        }
        if self.retired_map.contains_key(&stream_id) {
            return Err(AegisError::bare(ErrorCode::BAD_STREAM_ID));
        }
        self.last_peer_sid = stream_id;

        Ok(Some({
            InboundAction::NewPeerStream {
                stream_id,
                kind,
                channel_context: ChannelContext {
                    open_payload: payload,
                    open_body: frame.body,
                    open_pop: frame.pop,
                    open_token: frame.token,
                },
            }
        }))
    }

    /// Priority: Close > SessionInit > Pong > Ping > Cancel > WindowUpdate.
    pub fn poll_transmit(&mut self) -> Option<Frame> {
        if let Some(f) = self.close_frame.take() {
            return Some(f);
        }
        if self.stopped() {
            return None;
        }
        if let Some(nonce) = self.pong.take() {
            return Some(make_pong(nonce));
        }
        if let Some(f) = self.ping_outbox.pop_front() {
            return Some(f);
        }

        while let Some(stream_id) = self.cancel_order.pop_front() {
            if let Some(reason) = self.cancels.remove(&stream_id) {
                return Some(make_cancel(stream_id, &reason));
            }
        }

        while let Some(stream_id) = self.credit_order.pop_front() {
            if let Some(amount) = self.credits.remove(&stream_id) {
                if let Ok(frame) = make_window_update(stream_id, amount) {
                    return Some(frame);
                }
            }
        }

        None
    }

    pub fn mark_retired(&mut self, sid: u32, outcome: RetiredOutcome) {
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
    pub fn poll_timeout(&self, now: Instant, unix: i64) -> Option<Instant> {
        if self.stopped() {
            return None;
        }
        let mut earliest: Option<Instant> = None;
        let mut consider = |t: Instant| {
            earliest = Some(match earliest {
                Some(c) => c.min(t),
                None => t,
            });
        };

        if let Some(deadline) = self.cert_expiry {
            if unix >= deadline {
                consider(now);
            } else {
                let sleep_s = ((deadline - unix) as u64).min(30);
                consider(now + Duration::from_secs(sleep_s));
            }
        }
        match &self.phase {
            PhaseState::Active { next_ping, .. } => consider(*next_ping),
            _ => return None,
        }
        earliest
    }

    pub fn on_eof(&mut self, reason: String) {
        match self.phase {
            PhaseState::Active { .. } => {
                self.fail(AegisError::msg(ErrorCode::READ_CLOSED, reason));
            }
            _ => {}
        }
    }

    pub fn on_timeout(&mut self, now: Instant, unix: i64) {
        if self.stopped() {
            return;
        }
        if let Some(deadline) = self.cert_expiry {
            if unix >= deadline {
                return self.fail(AegisError::bare(ErrorCode::CERT_EXPIRED));
            }
        }
        let next_ping = match &self.phase {
            PhaseState::Active { next_ping, .. } => *next_ping,
            _ => return,
        };

        if now < next_ping {
            return;
        }
        if self.outstanding_pings.len() > MAX_OUTSTANDING_PINGS {
            self.fail(AegisError::bare(ErrorCode::PING_TIMEOUT));
            return;
        }

        match self.nonces.next_nonce() {
            Ok(nonce) => {
                self.outstanding_pings.push_back(nonce);
                self.ping_outbox.push_back(make_ping(nonce));
                if let PhaseState::Active { next_ping, .. } = &mut self.phase {
                    *next_ping = now + self.config.ping_interval;
                }
            }
            Err(e) => self.fail(e),
        }
    }

    pub fn on_frame(
        &mut self,
        frame: Frame,
        now: Instant,
    ) -> Result<Vec<InboundAction>, AegisError> {
        match self.phase {
            PhaseState::Active { .. } => match self.dispatch_active(frame, now) {
                Ok(a) => Ok(a),
                Err(e) => {
                    self.fail(e.clone());
                    Err(e)
                }
            },
            PhaseState::Closing { .. } | PhaseState::Closed { .. } => Ok(vec![]),
        }
    }

    // ─── Outbound ───
    pub fn open_stream(
        &mut self,
        kind: &str,
        payload: Bytes,
        token: Bytes,
        pop: Bytes,
    ) -> Result<OpenResult, AegisError> {
        let can_init = self.tls_context.is_client() || self.bidi();
        if !can_init {
            return Err(AegisError::caller("cannot initiate streams"));
        }

        let stream_id = self.next_sid;
        if stream_id > MAX_STREAM_ID {
            return Err(AegisError::caller("STREAM_ID_EXHAUSTED"));
        }
        let next_sid = stream_id
            .checked_add(2)
            .ok_or_else(|| AegisError::caller("STREAM_ID_EXHAUSTED"))?;
        let frame = make_open_stream(stream_id, kind, payload.clone(), token.clone(), pop.clone())?;
        if frame.payload_len() > self.peer_max_frame() {
            return Err(AegisError::caller("FRAME_TOO_LARGE_FOR_PEER"));
        }
        self.registry.require(frame.ty)?.validate(&frame)?;
        self.next_sid = next_sid;

        let channel_context = ChannelContext {
            open_body: frame.body.clone(),
            open_payload: payload,
            open_token: token,
            open_pop: pop,
        };

        Ok(OpenResult {
            stream_id,
            kind: kind.to_owned(),
            peer_window: self.peer_window(),
            channel_context,
            frame,
        })
    }

    pub fn grant_window(&mut self, sid: u32, amount: u32) {
        if amount == 0 || self.stopped() || self.cancels.contains_key(&sid) {
            return;
        }
        use std::collections::hash_map::Entry;
        match self.credits.entry(sid) {
            Entry::Occupied(mut e) => {
                let upd = e.get().saturating_add(amount).min(MAX_WINDOW_CREDIT);
                *e.get_mut() = upd;
            }
            Entry::Vacant(e) => {
                e.insert(amount.min(MAX_WINDOW_CREDIT));
                self.credit_order.push_back(sid);
            }
        }
    }

    pub fn enqueue_cancel_bounded(&mut self, sid: u32, reason: String) -> Result<(), AegisError> {
        let cap = (RETIRED_RING_FACTOR * self.config.max_streams as usize).max(64);
        self.credits.remove(&sid);
        self.credit_order.retain(|&id| id != sid);

        if !self.cancels.contains_key(&sid) {
            if self.cancels.len() > cap {
                return Err(AegisError::msg(ErrorCode::RATE_LIMIT, "OPEN_FLOOD"));
            }
            self.cancel_order.push_back(sid);
        }
        self.cancels.insert(sid, reason);
        Ok(())
    }

    pub fn take_pending_accept(&mut self) -> Option<u32> {
        self.pending_accept.pop_front()
    }
    /// Control-side reset bookkeeping. Driver resets the `Stream` separately.
    pub fn reset_stream(&mut self, sid: u32, reason: &str, notify: bool) {
        let safe = safe_text(reason, MAX_MESSAGE);
        self.mark_retired(sid, RetiredOutcome::Reset(safe.clone()));
        self.cancels.remove(&sid);
        self.cancel_order.retain(|&id| id != sid);
        self.credits.remove(&sid);
        self.credit_order.retain(|&id| id != sid);

        if notify && !self.stopped() {
            if let Err(e) = self.enqueue_cancel_bounded(sid, safe) {
                self.fail(e);
            }
        }
    }

    pub fn close(&mut self, reason: &str) {
        self.fail(AegisError::msg(ErrorCode::CLOSED, reason));
    }

    pub fn fail(&mut self, error: AegisError) {
        if self.stopped() {
            return;
        }
        self.ping_outbox.clear();
        self.pong = None;
        self.cancels.clear();
        self.cancel_order.clear();
        self.credits.clear();
        self.credit_order.clear();
        self.pending_accept.clear();

        self.close_frame = Some(make_close(&error.to_string()));

        let reset_reason = safe_text(&format!("closed:{error}"), MAX_MESSAGE);
        let sids: Vec<u32> = self.retired_map.keys().copied().collect();
        let _ = sids;
        for sid in std::mem::take(&mut self.retired_map).into_keys() {
            self.mark_retired(sid, RetiredOutcome::Reset(reset_reason.clone()));
        }
        self.phase = PhaseState::Closing { error: error };
    }

    pub fn mark_closed(&mut self) {
        let err = match &self.phase {
            PhaseState::Closing { error } | PhaseState::Closed { error } => error.clone(),
            _ => AegisError::bare(ErrorCode::CLOSED),
        };
        self.phase = PhaseState::Closed { error: err };
    }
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

pub enum WriteCmd {
    Frame {
        frame: Frame,
        ack: Option<oneshot::Sender<Result<(), AegisError>>>,
    },
    Close {
        frame: Frame,
    },
    Shutdown,
}

struct SessionShared {
    control: Mutex<SessionControl>,
    streams: Mutex<HashMap<u32, Arc<Stream>>>,
    pending_accept: Mutex<VecDeque<u32>>,
    write_tx: mpsc::Sender<WriteCmd>,
    closed_tx: watch::Sender<Option<AegisError>>,
    accept_notify: Notify,
    timer_kick: Notify,
    tx_kick: Notify,
    signer: Arc<dyn StreamSigner>,
    now_fn: Box<dyn Fn() -> Instant + Send + Sync>,
    unix_fn: Box<dyn Fn() -> i64 + Send + Sync>,
    failed_once: AtomicBool,
    op_timeout: Duration,
    stream_window: usize,
    stream_idle_timeout: Duration,
}

impl SessionShared {
    fn now(&self) -> Instant {
        (self.now_fn)()
    }
    fn unix(&self) -> i64 {
        (self.unix_fn)()
    }

    fn conn_closed_error(&self) -> AegisError {
        self.control.lock().unwrap().close_error()
    }

    fn note_tx_kick(&self) {
        self.tx_kick.notify_one();
    }
    fn note_timer_kick(&self) {
        self.timer_kick.notify_one();
    }
    pub(crate) fn maybe_retire_stream(&self, sid: u32) {
        let is_done = {
            let streams = self.streams.lock().unwrap();
            streams
                .get(&sid)
                .map_or(false, |s| s.inner.lock().unwrap().is_done())
        };

        if is_done {
            let mut streams = self.streams.lock().unwrap();
            if streams
                .get(&sid)
                .map_or(false, |s| s.inner.lock().unwrap().is_done())
            {
                streams.remove(&sid);
                let mut ctl = self.control.lock().unwrap();
                ctl.mark_retired(sid, RetiredOutcome::Closed);
                ctl.credits.remove(&sid);
                ctl.credit_order.retain(|&id| id != sid);
            }
        }
    }
    /// Called after every control mutation. Propagates stop to all streams.
    fn maybe_handle_stop(&self) {
        let err = {
            let ctl = self.control.lock().unwrap();
            if !ctl.stopped() {
                return;
            }
            ctl.close_error()
        };
        if self
            .failed_once
            .swap(true, std::sync::atomic::Ordering::Acquire)
        {
            return;
        }

        let drained: Vec<(u32, Arc<Stream>)> = self.streams.lock().unwrap().drain().collect();
        for (_sid, stream) in drained {
            stream.inner.lock().unwrap().reset(&err.to_string());
            stream.send_notify.notify_waiters();
            stream.recv_notify.notify_waiters();
        }
        self.accept_notify.notify_waiters();
    }

    fn sweep_idle_streams(&self, now: Instant) {
        let live: Vec<(u32, Arc<Stream>)> = self
            .streams
            .lock()
            .unwrap()
            .iter()
            .map(|(sid, s)| (*sid, s.clone()))
            .collect();
        let mut idle = Vec::new();
        for (sid, stream) in live {
            let idle_now = stream
                .inner
                .lock()
                .unwrap()
                .is_idle(now, self.stream_idle_timeout);
            if idle_now {
                idle.push(sid);
            }
        }
        for sid in idle {
            self.reset_stream(sid, "idle_timeout", true);
        }
    }

    /// Reset a stream: mutate the machine, then control-side bookkeeping.
    fn reset_stream(&self, sid: u32, reason: &str, notify: bool) {
        let handle = self.streams.lock().unwrap().remove(&sid);
        if let Some(h) = handle {
            h.inner.lock().unwrap().reset(reason);
            h.send_notify.notify_waiters();
            h.recv_notify.notify_waiters();
        }
        let mut ctl = self.control.lock().unwrap();
        ctl.reset_stream(sid, reason, notify);
        drop(ctl);
        self.note_tx_kick();
        self.maybe_handle_stop();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamState {
    Open,
    HalfClosedLocal,
    HalfClosedRemote,
    Closed,
    Reset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendCheck {
    /// Seq is reserved; caller must commit before releasing `send_lock`.
    Ready { seq: u64 },
    /// Flow-control window full; caller should wait for a credit event.
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamRecv {
    Data(Bytes),
    Eof,
    WouldBlock,
}

pub struct StreamInner {
    stream_id: u32,
    kind: String,
    peer_window: u32,
    recv_window: usize,
    channel_context: ChannelContext,

    send_seq: u64,
    send_sent: u64,
    send_granted: u64,
    recv_seq: u64,
    recv_buffered: usize,
    send_fin: bool,
    remote_fin: bool,
    reset: Option<String>,
    last_active: Instant,
    buf: VecDeque<(Bytes, bool)>,
}

impl StreamInner {
    pub fn new(
        stream_id: u32,
        kind: String,
        peer_window: u32,
        recv_window: usize,
        channel_context: ChannelContext,
        now: Instant,
    ) -> Self {
        Self {
            stream_id,
            kind,
            peer_window,
            recv_window,
            channel_context,
            send_seq: 0,
            send_sent: 0,
            send_granted: 0,
            recv_seq: 0,
            recv_buffered: 0,
            send_fin: false,
            remote_fin: false,
            reset: None,
            last_active: now,
            buf: VecDeque::new(),
        }
    }
    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }
    pub fn kind(&self) -> &str {
        &self.kind
    }
    pub fn channel_context(&self) -> &ChannelContext {
        &self.channel_context
    }
    pub fn last_active(&self) -> Instant {
        self.last_active
    }
    pub fn peer_window(&self) -> u32 {
        self.peer_window
    }

    pub fn send_closed(&self) -> bool {
        self.send_fin || self.reset.is_some()
    }
    pub fn is_reset(&self) -> bool {
        self.reset.is_some()
    }

    pub fn state(&self) -> StreamState {
        if self.reset.is_some() {
            return StreamState::Reset;
        }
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
        matches!(self.state(), StreamState::Closed | StreamState::Reset)
    }

    pub fn is_idle(&self, now: Instant, limit: Duration) -> bool {
        now.saturating_duration_since(self.last_active) > limit
    }

    pub fn has_buffered_or_eof(&self) -> bool {
        !self.buf.is_empty() || self.remote_fin || self.reset.is_some()
    }

    pub fn available_send_window(&self) -> u64 {
        let in_flight = self.send_sent.saturating_sub(self.send_granted);
        (self.peer_window as u64).saturating_sub(in_flight)
    }

    /// Phase 1 of `send`. Pure check; caller holds `send_lock` so `send_seq`
    /// cannot advance between this and `commit_send`.
    pub fn check_send(
        &self,
        n: usize,
        fin: bool,
        peer_max_frame: usize,
    ) -> Result<SendCheck, AegisError> {
        if n > MAX_CHUNK_BYTES {
            return Err(AegisError::msg(ErrorCode::BAD_CHUNK, "CHUNK_TOO_LARGE"));
        }
        if n == 0 && !fin {
            return Err(AegisError::msg(ErrorCode::BAD_CHUNK, "EMPTY_CHUNK"));
        }
        if let Some(r) = &self.reset {
            return Err(AegisError::msg(ErrorCode::RESET, r.clone()));
        }
        if self.send_fin {
            return Err(AegisError::msg(ErrorCode::RESET, "SEND_CLOSED"));
        }
        if n > self.peer_window as usize {
            return Err(AegisError::msg(ErrorCode::COUNTER_EXHAUSTED, ""));
        }
        if FIXED_OVERHEAD + STREAM_MAC_BYTES + 8 + n > peer_max_frame {
            return Err(AegisError::msg(
                ErrorCode::BAD_FRAME_LENGTH,
                "FRAME_TOO_LARGE_FOR_PEER",
            ));
        }
        if self.send_seq > MAX_SEQ {
            return Err(AegisError::msg(
                ErrorCode::SEQ_EXHAUSTED,
                self.stream_id.to_string(),
            ));
        }
        let in_flight = self.send_sent.saturating_sub(self.send_granted);
        if in_flight + (n as u64) > self.peer_window as u64 {
            return Ok(SendCheck::Blocked);
        }
        Ok(SendCheck::Ready { seq: self.send_seq })
    }

    /// Phase 3 of `send`. Fails if a reset landed between `check_send` and here.
    pub fn commit_send(
        &mut self,
        seq: u64,
        n: u64,
        fin: bool,
        now: Instant,
    ) -> Result<(), AegisError> {
        if let Some(r) = &self.reset {
            return Err(AegisError::msg(ErrorCode::RESET, r.clone()));
        }
        if self.send_seq != seq {
            return Err(AegisError::msg(ErrorCode::BAD_SEQUENCE, "SEQ_STOLEN"));
        }
        self.send_seq = seq + 1;
        self.send_sent += n;
        if fin {
            self.send_fin = true;
        }
        self.last_active = now;
        Ok(())
    }

    /// Inbound chunk — verify before mutate.
    pub fn deliver(
        &mut self,
        signer: &dyn StreamSigner,
        chunk: StreamChunk,
        now: Instant,
    ) -> Result<(), AegisError> {
        if self.reset.is_some() {
            return Ok(());
        }
        if self.remote_fin {
            return Err(AegisError::msg(ErrorCode::STREAM_CLOSED, "DATA_AFTER_FIN"));
        }
        if chunk.seq != self.recv_seq {
            return Err(AegisError::msg(
                ErrorCode::BAD_SEQUENCE,
                format!("{} != {}", chunk.seq, self.recv_seq),
            ));
        }
        if self.recv_buffered.saturating_add(chunk.data.len()) > self.recv_window {
            return Err(AegisError::msg(
                ErrorCode::FLOW_CONTROL,
                self.stream_id.to_string(),
            ));
        }
        signer
            .verify(
                self.stream_id,
                chunk.seq,
                chunk.fin,
                &chunk.data,
                &chunk.mac,
            )
            .map_err(|e| AegisError::msg(ErrorCode::VERIFY_FAILED, e.code.0.to_string()))?;
        self.recv_seq += 1;
        self.recv_buffered += chunk.data.len();
        self.remote_fin = chunk.fin;
        if !chunk.data.is_empty() {
            self.buf.push_back((chunk.data, chunk.fin));
        }
        self.last_active = now;
        Ok(())
    }

    pub fn apply_credit(&mut self, credits: u32, now: Instant) -> Result<(), AegisError> {
        if self.reset.is_some() {
            return Ok(());
        }
        if self.send_granted.saturating_add(credits as u64) > self.send_sent {
            return Err(AegisError::msg(
                ErrorCode::CREDIT_OVERRUN,
                self.stream_id.to_string(),
            ));
        }
        self.send_granted += credits as u64;
        self.last_active = now;
        Ok(())
    }

    pub fn pop_recv(&mut self, now: Instant) -> Result<StreamRecv, AegisError> {
        if let Some(r) = &self.reset {
            return Err(AegisError::msg(ErrorCode::RESET, r.clone()));
        }
        if let Some((data, fin)) = self.buf.pop_front() {
            let len = data.len();
            self.recv_buffered = self.recv_buffered.saturating_sub(len);
            self.last_active = now;
            if fin && len == 0 {
                return Ok(StreamRecv::Eof);
            }
            return Ok(StreamRecv::Data(data));
        }
        if self.remote_fin {
            return Ok(StreamRecv::Eof);
        }
        Ok(StreamRecv::WouldBlock)
    }

    pub fn reset(&mut self, reason: &str) -> String {
        let safe = safe_text(reason, MAX_MESSAGE);
        self.reset = Some(safe.clone());
        self.buf.clear();
        self.recv_buffered = 0;
        safe
    }
}

pub struct Stream {
    stream_id: u32,
    max_chunk: usize,
    kind: String,
    inner: Mutex<StreamInner>,
    send_lock: AsyncMutex<()>,
    recv_lock: AsyncMutex<()>,
    send_notify: Notify,
    recv_notify: Notify,
    peer_max_frame: usize,
    shared: Arc<SessionShared>,
}

impl Stream {
    fn new(inner: StreamInner, shared: Arc<SessionShared>, peer_max_frame: usize) -> Arc<Self> {
        let stream_id = inner.stream_id;
        let kind = inner.kind.clone();
        let overhead = FIXED_OVERHEAD + STREAM_MAC_BYTES + 8;
        let room = peer_max_frame.saturating_sub(overhead);
        let max_chunk = MAX_CHUNK_BYTES.min(inner.peer_window as usize).min(room);

        Arc::new(Self {
            stream_id,
            kind,
            max_chunk,
            inner: Mutex::new(inner),
            send_lock: AsyncMutex::new(()),
            recv_lock: AsyncMutex::new(()),
            send_notify: Notify::new(),
            recv_notify: Notify::new(),
            peer_max_frame,
            shared,
        })
    }
    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }
    pub fn kind(&self) -> &str {
        &self.kind
    }
    pub fn max_chunk(&self) -> usize {
        self.max_chunk
    }

    pub fn state(&self) -> StreamState {
        self.inner.lock().unwrap().state()
    }

    pub fn is_reset(&self) -> bool {
        self.inner.lock().unwrap().is_reset()
    }

    pub fn send_closed(&self) -> bool {
        self.inner.lock().unwrap().send_closed()
    }

    pub fn is_done(&self) -> bool {
        self.inner.lock().unwrap().is_done()
    }

    /// Send one authenticated chunk. Returns after the frame is on the wire
    /// (write-ack semantics, matching the pre-refactor behavior).
    pub async fn send(
        self: &Arc<Self>,
        data: Bytes,
        fin: bool,
        timeout: Option<Duration>,
    ) -> Result<(), AegisError> {
        let do_send = async {
            let _send_guard = self.send_lock.lock().await;

            // Pre-commit: wait for flow-control credit.
            let seq = {
                let n = self.send_notify.notified();
                tokio::pin!(n);
                n.as_mut().enable();

                let mut seq_opt = None;
                loop {
                    let check = self.inner.lock().unwrap().check_send(
                        data.len(),
                        fin,
                        self.peer_max_frame,
                    )?;
                    match check {
                        SendCheck::Ready { seq } => {
                            seq_opt = Some(seq);
                            break;
                        }
                        SendCheck::Blocked => {
                            if self.shared.control.lock().unwrap().stopped() {
                                return Err(self.shared.conn_closed_error());
                            }
                            n.as_mut().await;
                            // re-arm the notified future before looping
                            // (a new Notified is created below)
                            break;
                        }
                    }
                }
                // If we hit Blocked above, loop again with a fresh Notified.
                match seq_opt {
                    Some(seq) => seq,
                    None => loop {
                        let n = self.send_notify.notified();
                        tokio::pin!(n);
                        n.as_mut().enable();
                        let check = self.inner.lock().unwrap().check_send(
                            data.len(),
                            fin,
                            self.peer_max_frame,
                        )?;
                        match check {
                            SendCheck::Ready { seq } => break seq,
                            SendCheck::Blocked => n.as_mut().await,
                        }
                    },
                }
            };

            // Reserve write capacity BEFORE signing. Cancellation during
            // `reserve().await` leaves no state changed.
            let permit = self
                .shared
                .write_tx
                .reserve()
                .await
                .map_err(|_| self.shared.conn_closed_error())?;

            // Sign — OUTSIDE every mutex. Multiple streams sign in parallel.
            let mac = self.shared.signer.sign(self.stream_id, seq, fin, &data)?;

            // Commit — synchronous, atomic under machine lock.
            let frame = {
                let mut m = self.inner.lock().unwrap();
                m.commit_send(seq, data.len() as u64, fin, self.shared.now())?;
                make_stream_data(self.stream_id, seq, &data, mac, fin)?
            };

            // Queue (permit already acquired → sync enqueue, no cancellation window).
            let (ack_tx, ack_rx) = oneshot::channel();
            permit.send(WriteCmd::Frame {
                frame,
                ack: Some(ack_tx),
            });
            self.shared.note_tx_kick();
            // Await write-complete ack.
            ack_rx
                .await
                .map_err(|_| self.shared.conn_closed_error())??;

            // Retires stream if remote EOF was already consumed.
            self.shared.maybe_retire_stream(self.stream_id);
            Ok(())
        };

        match timeout {
            None => do_send.await,
            Some(d) => tokio::time::timeout(d, do_send)
                .await
                .map_err(|_| AegisError::bare(ErrorCode::WRITE_TIMEOUT))?,
        }
    }

    pub async fn send_final(
        self: &Arc<Self>,
        data: Bytes,
        timeout: Option<Duration>,
    ) -> Result<(), AegisError> {
        self.send(data, true, timeout).await
    }

    pub async fn recv(
        self: &Arc<Self>,
        timeout: Option<Duration>,
    ) -> Result<Option<Bytes>, AegisError> {
        let do_recv = async {
            let _recv_guard = self.recv_lock.lock().await;
            loop {
                let n = self.recv_notify.notified();
                tokio::pin!(n);
                n.as_mut().enable();

                let res = self.inner.lock().unwrap().pop_recv(self.shared.now());
                match res {
                    Ok(StreamRecv::Data(b)) => {
                        if !b.is_empty() {
                            self.shared
                                .control
                                .lock()
                                .unwrap()
                                .grant_window(self.stream_id, b.len() as u32);
                            self.shared.note_tx_kick();
                        }
                        self.shared.maybe_retire_stream(self.stream_id);
                        return Ok(Some(b));
                    }
                    Ok(StreamRecv::Eof) => {
                        self.shared.maybe_retire_stream(self.stream_id);
                        return Ok(None);
                    }
                    Ok(StreamRecv::WouldBlock) => {
                        if self.shared.control.lock().unwrap().stopped() {
                            return Err(self.shared.conn_closed_error());
                        }
                        n.as_mut().await;
                    }
                    Err(e) => return Err(e),
                }
            }
        };

        match timeout {
            None => do_recv.await,
            Some(d) => tokio::time::timeout(d, do_recv).await.map_err(|_| {
                AegisError::msg(ErrorCode::READ_TIMEOUT, self.stream_id.to_string())
            })?,
        }
    }

    pub async fn recv_all(
        self: &Arc<Self>,
        max_bytes: usize,
        chunk_timeout: Option<Duration>,
    ) -> Result<Bytes, AegisError> {
        let mut out = BytesMut::new();
        while let Some(chunk) = self.recv(chunk_timeout).await? {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                self.cancel("recv_all_limit");
                return Err(AegisError::msg(ErrorCode::RATE_LIMIT, "RECV_LIMIT"));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out.freeze())
    }

    pub async fn aclose(self: &Arc<Self>, timeout: Option<Duration>) -> Result<(), AegisError> {
        if self.send_closed() || self.shared.control.lock().unwrap().stopped() {
            return Ok(());
        }
        if self.send(Bytes::new(), true, timeout).await.is_err() && !self.is_reset() {
            self.cancel("closed");
        }
        Ok(())
    }

    pub fn cancel(self: &Arc<Self>, reason: &str) {
        self.shared.reset_stream(
            self.stream_id,
            &format!("local:{}", safe_text(reason, MAX_MESSAGE)),
            true,
        );
    }
}

pub struct Session {
    shared: Arc<SessionShared>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    closed_rx: watch::Receiver<Option<AegisError>>,
}

impl Session {
    /// Clone of the internal `closed` watch receiver. Fires `true` exactly once
    /// when the session finishes shutting down (supervisor completion or `Drop`).
    pub fn closed_rx(&self) -> tokio::sync::watch::Receiver<Option<AegisError>> {
        self.closed_rx.clone()
    }

    pub fn is_closed(&self) -> bool {
        self.closed_rx.borrow().is_some()
    }
    pub fn is_client(&self) -> bool {
        self.shared.control.lock().unwrap().is_client()
    }
    pub fn features(&self) -> u32 {
        self.shared.control.lock().unwrap().negotiated_features()
    }

    pub fn active_streams(&self) -> usize {
        self.shared.streams.lock().unwrap().len()
    }

    pub async fn establish<IO>(
        tls_stream: IO,
        tls_context: TlsContext,
        signer: Arc<dyn StreamSigner>,
    ) -> Result<Self, AegisError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let cert_expiry = (tls_context.not_after > 0).then(|| {
            tls_context
                .not_after
                .saturating_sub(tls_context.clock_skew.as_secs() as i64)
        });
        let config = TransportConfig::default();
        let op_timeout = config.op_timeout;
        let close_timeout = config.close_write_timeout;
        let write_timeout = config.write_timeout;
        let idle_timeout = config.idle_timeout;
        let frame_timeout = config.frame_timeout;

        let max_frame = config.max_frame;
        let stream_window = config.stream_window as usize;
        let stream_idle_timeout = config.stream_idle_timeout;
        let write_queue = config.tunnel_write_queue.max(19);

        let registry = FrameRegistry::default_v4();
        let (rd, wr) = tokio::io::split(tls_stream);
        let mut reader = FrameReader::new(rd, registry.clone());

        let (writer, _writer_task) = FrameWriter::new(wr, registry, write_queue, write_timeout);

        let hs = tokio::time::timeout(
            config.handshake_timeout,
            session_hello(&config, &mut reader, &writer),
        )
        .await;

        let peer_limit = match hs {
            Ok(Ok(hello)) => hello,
            Ok(Err(e)) => {
                writer.shutdown(config.close_write_timeout).await;
                return Err(e);
            }
            Err(_) => {
                writer.shutdown(config.close_write_timeout).await;
                return Err(AegisError::bare(ErrorCode::HANDSHAKE_TIMEOUT));
            }
        };

        let (write_tx, write_rx) = mpsc::channel::<WriteCmd>(write_queue);
        let (closed_tx, closed_rx) = watch::channel::<Option<AegisError>>(None);

        let rate = RateLimiter::new(config.frame_rate, config.frame_burst)?;
        let registry = FrameRegistry::default_v4();
        let nonces = Box::new(OsNonceSource);

        let next_ping = Instant::now() + config.ping_interval;
        let next_sid = if tls_context.is_client() { 1 } else { 2 };

        let core = Mutex::new(SessionControl {
            config,
            registry,
            cert_expiry,
            tls_context,
            phase: PhaseState::Active {
                next_ping: next_ping,
            },
            rate,
            peer_limit,
            nonces,
            next_sid,
            last_peer_sid: 0,
            stale_bytes: 0,
            retired_map: HashMap::new(),
            retired_order: VecDeque::new(),
            pending_accept: VecDeque::new(),
            pong: None,
            cancels: HashMap::new(),
            cancel_order: VecDeque::new(),
            credits: HashMap::new(),
            credit_order: VecDeque::new(),
            outstanding_pings: VecDeque::new(),
            ping_outbox: VecDeque::new(),
            close_frame: None,
        });

        let shared = Arc::new(SessionShared {
            control: core,
            streams: Mutex::new(HashMap::new()),
            pending_accept: Mutex::new(VecDeque::new()),
            write_tx,
            closed_tx,
            accept_notify: Notify::new(),
            timer_kick: Notify::new(),
            tx_kick: Notify::new(),
            signer,
            now_fn: Box::new(Instant::now),
            unix_fn: Box::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0)
            }),
            failed_once: AtomicBool::new(false),
            op_timeout,
            stream_window,
            stream_idle_timeout,
        });

        let reader_handle = tokio::spawn(reader_task(
            shared.clone(),
            reader,
            idle_timeout,
            frame_timeout,
            max_frame,
        ));
        let writer_handle =
            tokio::spawn(writer_task(shared.clone(), writer, write_rx, close_timeout));
        let timer_handle = tokio::spawn(timer_task(shared.clone()));
        // let reader_abort = reader_handle.abort_handle();
        // let writer_abort = writer_handle.abort_handle();

        let session = Session {
            shared,
            tasks: Mutex::new(vec![reader_handle, writer_handle, timer_handle]),
            closed_rx,
        };

        Ok(session)
    }

    pub async fn open_stream(
        &self,
        kind: &str,
        payload: Bytes,
        token: Bytes,
        pop: Bytes,
        timeout: Option<Duration>,
    ) -> Result<Arc<Stream>, AegisError> {
        let eff_timeout = timeout.unwrap_or(self.shared.op_timeout);
        let do_open = async {
            // Reserve write capacity FIRST — cancellation here touches no state.
            let permit = self
                .shared
                .write_tx
                .reserve()
                .await
                .map_err(|_| self.shared.conn_closed_error())?;

            let now = self.shared.now();
            let (stream, ack_rx) = {
                let mut streams = self.shared.streams.lock().unwrap();
                let mut ctl = self.shared.control.lock().unwrap();
                if ctl.stopped() {
                    return Err(ctl.close_error());
                }
                let cap = ctl.peer_max_streams_cap();
                if streams.len() >= cap {
                    return Err(AegisError::caller("STREAM_LIMIT"));
                }
                let open = ctl.open_stream(kind, payload, token, pop)?;
                let peer_max_frame = ctl.peer_max_frame();
                let inner = StreamInner::new(
                    open.stream_id,
                    open.kind,
                    open.peer_window,
                    self.shared.stream_window,
                    open.channel_context,
                    now,
                );
                let stream = Stream::new(inner, self.shared.clone(), peer_max_frame);
                streams.insert(open.stream_id, stream.clone());
                let (act_tx, act_rx) = oneshot::channel();
                permit.send(WriteCmd::Frame {
                    frame: open.frame,
                    ack: Some(act_tx),
                });

                (stream, act_rx)
            };
            self.shared.note_tx_kick();
            // Return only once the OPEN frame is actually on the wire.
            // This guarantees any subsequent CANCEL / DATA for this sid is
            // ordered *after* the OPEN in the writer task's view too.
            ack_rx
                .await
                .map_err(|_| self.shared.conn_closed_error())??;
            Ok::<_, AegisError>(stream)
        };
        tokio::time::timeout(eff_timeout, do_open)
            .await
            .map_err(|_| AegisError::bare(ErrorCode::OPEN_TIMEOUT))?
    }

    pub async fn accept(&self, timeout: Option<Duration>) -> Result<Arc<Stream>, AegisError> {
        let fut = async {
            loop {
                let notified = self.shared.accept_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                // Check role.
                {
                    let ctl = self.shared.control.lock().unwrap();
                    let can_accept = !ctl.is_client() || ctl.bidi();
                    if !can_accept {
                        return Err(AegisError::caller("ROLE:accept not negotiated"));
                    }
                    if ctl.stopped() {
                        return Err(ctl.close_error());
                    }
                }

                // Try to take a pending accept.
                while let Some(sid) = self.shared.pending_accept.lock().unwrap().pop_front() {
                    if let Some(stream) = self.shared.streams.lock().unwrap().get(&sid).cloned() {
                        return Ok(stream);
                    }
                }

                notified.await;
            }
        };

        match timeout {
            None => fut.await,
            Some(d) => tokio::time::timeout(d, fut)
                .await
                .map_err(|_| AegisError::bare(ErrorCode::ACCEPT_TIMEOUT))?,
        }
    }

    pub async fn close(&self, reason: &str) {
        self.shared.control.lock().unwrap().close(reason);
        self.shared.note_tx_kick();
        self.shared.maybe_handle_stop();
        self.wait_closed().await;
    }

    pub async fn wait_closed(&self) {
        let mut rx = self.closed_rx.clone();
        if rx.borrow().is_some() {
            return;
        }
        let _ = rx.wait_for(|v| v.is_some()).await;
    }
}

async fn reader_task<IO>(
    shared: Arc<SessionShared>,
    mut reader: FrameReader<IO>,
    idle_timeout: Duration,
    frame_timeout: Duration,
    max_frame: usize,
) where
    IO: AsyncRead + Unpin + Send + 'static,
{
    loop {
        let frame = match reader
            .read_frame(Some(idle_timeout), Some(frame_timeout), max_frame)
            .await
        {
            Ok(RecvOutcome::Frame(f)) => f,
            Ok(RecvOutcome::Closed(r)) => {
                shared.control.lock().unwrap().on_eof(r.to_string());
                shared.note_tx_kick();
                shared.maybe_handle_stop();
                return;
            }
            Err(e) => {
                shared.control.lock().unwrap().on_read_error(e);
                shared.note_tx_kick();
                shared.maybe_handle_stop();
                return;
            }
        };

        // The guard is dropped at the end of this statement.
        let result = shared.control.lock().unwrap().on_frame(frame, shared.now());

        let actions = match result {
            Ok(a) => a,
            Err(e) => {
                eprintln!("reader: on_frame failed: {e}"); // temporary
                shared.note_tx_kick();
                shared.maybe_handle_stop();
                return; // session is closing, so stop reading
            }
        };

        route_actions(&shared, actions);
        shared.note_tx_kick();
        shared.note_timer_kick();
        shared.maybe_handle_stop();
    }
}

fn route_actions(shared: &Arc<SessionShared>, actions: Vec<InboundAction>) {
    for a in actions {
        match a {
            InboundAction::StreamData { stream_id, chunk } => {
                let handle = shared.streams.lock().unwrap().get(&stream_id).cloned();
                if let Some(h) = handle {
                    let signer = shared.signer.clone();
                    let res = h
                        .inner
                        .lock()
                        .unwrap()
                        .deliver(&*signer, chunk, shared.now());
                    match res {
                        Ok(()) => {
                            h.recv_notify.notify_waiters();
                            shared.maybe_retire_stream(stream_id);
                        }
                        Err(_) => {
                            shared.reset_stream(stream_id, "verify_or_seq", true);
                        }
                    }
                } else {
                    shared
                        .control
                        .lock()
                        .unwrap()
                        .mark_retired(stream_id, RetiredOutcome::Reset("unknown".into()));
                }
            }

            InboundAction::StreamCredit { stream_id, credits } => {
                let handle = shared.streams.lock().unwrap().get(&stream_id).cloned();
                if let Some(h) = handle {
                    if h.inner
                        .lock()
                        .unwrap()
                        .apply_credit(credits, shared.now())
                        .is_ok()
                    {
                        h.send_notify.notify_waiters();
                    }
                }
            }
            InboundAction::ResetStream { stream_id, reason } => {
                shared.reset_stream(stream_id, &reason, false);
            }
            InboundAction::NewPeerStream {
                stream_id,
                kind,
                channel_context,
            } => {
                let peer_max_frame = shared.control.lock().unwrap().peer_max_frame();
                let peer_window = shared.control.lock().unwrap().peer_window();
                let inner = StreamInner::new(
                    stream_id,
                    kind.clone(),
                    peer_window,
                    shared.stream_window,
                    channel_context,
                    shared.now(),
                );
                let stream = Stream::new( inner, shared.clone(), peer_max_frame);
                shared.streams.lock().unwrap().insert(stream_id, stream);
                shared.pending_accept.lock().unwrap().push_back(stream_id);
                shared.accept_notify.notify_waiters();
            }
            InboundAction::SessionFailed { .. } => {
                shared.maybe_handle_stop();
            }
        }
    }
}

async fn writer_task(
    shared: Arc<SessionShared>,
    writer: Arc<dyn DynFrameWriter>,
    mut write_rx: mpsc::Receiver<WriteCmd>,
    close_timeout: Duration,
) {
    loop {
        // Priority 1: control frames.
        let ctl_frame = shared.control.lock().unwrap().poll_transmit();
        if let Some(frame) = ctl_frame {
            if frame.ty == FrameType::Close as u8 {
                let _ = writer.write_boxed(&frame, Some(close_timeout)).await;
                break;
            }
            match writer.write_boxed(&frame, None).await {
                Ok(()) => continue,
                Err(e) => {
                    shared.control.lock().unwrap().on_write_error(e);
                    shared.maybe_handle_stop();
                    break;
                }
            }
        }
        let kick = shared.tx_kick.notified();
        tokio::pin!(kick);
        kick.as_mut().enable();
        if shared.control.lock().unwrap().has_pending_transmit() {
            continue;
        }
        tokio::select! {
            _ = kick => { /* loop back to priority 1 */ }
            cmd = write_rx.recv() => {
                match cmd {
                    Some(WriteCmd::Frame { frame, ack }) => {
                        let res = writer.write_boxed(&frame, None).await;
                        match &res {
                            Ok(()) => {
                                if let Some(tx) = ack { let _ = tx.send(Ok(())); }
                            }
                            Err(e) => {
                                if let Some(tx) = ack { let _ = tx.send(Err(e.clone())); }
                                shared.control.lock().unwrap().on_write_error(e.clone());
                                shared.maybe_handle_stop();
                                break;
                            }
                        }
                    }
                    Some(WriteCmd::Close { frame }) => {
                        let _ = writer.write_boxed(&frame, Some(close_timeout)).await;
                        break;
                    }
                    Some(WriteCmd::Shutdown) => break,
                    None => break, // all senders dropped
                }
            }
        }
    }

    let _ = writer.shutdown_boxed(close_timeout).await;

    let err = {
        let mut ctl = shared.control.lock().unwrap();
        ctl.mark_closed();
        ctl.close_error()
    };

    shared.closed_tx.send_replace(Some(err));
}

async fn timer_task(shared: Arc<SessionShared>) {
    loop {
        let now = shared.now();
        let unix = shared.unix();

        // Fire control timers and compute the next control deadline.
        let next_control = {
            let mut ctl = shared.control.lock().unwrap();
            ctl.on_timeout(now, unix);
            ctl.poll_timeout(now, unix)
        };
        shared.maybe_handle_stop();

        // Idle sweep. O(streams) but only runs on timer wakeups, not per frame.
        shared.sweep_idle_streams(now);

        // Wake writer if any control frame is pending (e.g. ping just generated).
        if shared.control.lock().unwrap().has_pending_transmit() {
            shared.note_tx_kick();
        }

        // Wait for wakeup.
        let kick = shared.timer_kick.notified();
        tokio::pin!(kick);
        kick.as_mut().enable();

        match next_control {
            Some(d) => {
                tokio::select! {
                    _ = kick => {}
                    _ = tokio::time::sleep_until(tokio::time::Instant::from_std(d)) => {}
                }
            }
            None => kick.await,
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        {
            let mut ctl = self.shared.control.lock().unwrap();
            if !ctl.stopped() {
                ctl.close("session dropped");
            }
        }
        self.shared.note_tx_kick();
        for t in self.tasks.lock().unwrap().drain(..) {
            t.abort();
        }
        self.shared
            .closed_tx
            .send_replace(Some(AegisError::msg(ErrorCode::CLOSED, "session dropped")));
    }
}

#[allow(dead_code)]
enum IoWriteCmd {
    Data(Bytes),
    Flush(oneshot::Sender<Result<(), AegisError>>),
    Shutdown(oneshot::Sender<Result<(), AegisError>>),
}

type RecvBoxFut = Pin<Box<dyn Future<Output = Result<Option<Bytes>, AegisError>> + Send>>;

pub struct StreamIo {
    stream: Arc<Stream>,
    max_chunk: usize,
    read_buf: Bytes,
    read_eof: bool,
    read_fut: Option<RecvBoxFut>,
    write_tx: mpsc::Sender<IoWriteCmd>,
    flush_rx: Option<oneshot::Receiver<Result<(), AegisError>>>,
    shutdown_rx: Option<oneshot::Receiver<Result<(), AegisError>>>,
    writer_task: JoinHandle<()>,
}

impl StreamIo {
    pub fn new(stream: Arc<Stream>, queue: usize) -> Result<Self, AegisError> {
        let max_chunk = stream.max_chunk();
        if max_chunk == 0 {
            return Err(AegisError::msg(
                ErrorCode::UNAUTHENTICATED,
                "TUNNEL_NO_ROOM:tunnel stream max_chunk is 0",
            ));
        }
        let (tx, mut rx) = mpsc::channel::<IoWriteCmd>(queue.max(1));
        let st = stream.clone();
        let writer_task = tokio::spawn(async move {
            let mut failed: Option<AegisError> = None;
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    IoWriteCmd::Data(b) => {
                        if failed.is_none() {
                            if let Err(e) = st.send(b, false, None).await {
                                failed = Some(e);
                            }
                        }
                    }
                    IoWriteCmd::Flush(ack) => {
                        let _ = ack.send(failed.clone().map_or(Ok(()), Err));
                    }
                    IoWriteCmd::Shutdown(ack) => {
                        let res = if let Some(ref e) = failed {
                            Err(e.clone())
                        } else if st.send_closed() {
                            Ok(())
                        } else {
                            st.send(Bytes::new(), true, None).await
                        };
                        let _ = ack.send(res);
                        break;
                    }
                }
            }
        });

        Ok(Self {
            stream,
            max_chunk,
            read_buf: Bytes::new(),
            read_eof: false,
            read_fut: None,
            write_tx: tx,
            flush_rx: None,
            shutdown_rx: None,
            writer_task,
        })
    }
}

impl Drop for StreamIo {
    fn drop(&mut self) {
        self.writer_task.abort();
    }
}

fn aegis_to_io(e: AegisError) -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, e.to_string())
}

impl AsyncRead for StreamIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.read_buf.is_empty() {
                let n = self.read_buf.len().min(buf.remaining());
                buf.put_slice(&self.read_buf.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if self.read_eof {
                return Poll::Ready(Ok(()));
            }
            if self.read_fut.is_none() {
                let st = self.stream.clone();
                self.read_fut = Some(Box::pin(async move { st.recv(None).await }));
            }
            match self.read_fut.as_mut().unwrap().as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(res) => {
                    self.read_fut = None;
                    match res {
                        Ok(Some(chunk)) => self.read_buf = chunk,
                        Ok(None) => {
                            self.read_eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        Err(e) => return Poll::Ready(Err(aegis_to_io(e))),
                    }
                }
            }
        }
    }
}

impl AsyncWrite for StreamIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.flush_rx = None;

        // Direct write via the shared stream
        let st = self.stream.clone();
        let max_chunk = self.max_chunk;
        let chunk = Bytes::copy_from_slice(&buf[..buf.len().min(max_chunk)]);

        let fut = Box::pin(async move { st.send(chunk, false, None).await });
        let mut fut = fut;
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.len().min(max_chunk))),
            Poll::Ready(Err(e)) => Poll::Ready(Err(aegis_to_io(e))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.flush_rx.is_none() {
            let (ack_tx, ack_rx) = oneshot::channel();
            if self.write_tx.try_send(IoWriteCmd::Flush(ack_tx)).is_err() {
                // Channel full or closed — no-op flush, next write will surface errors
                return Poll::Ready(Ok(()));
            }
            self.flush_rx = Some(ack_rx);
        }
        match Pin::new(self.flush_rx.as_mut().unwrap()).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Ok(()))) => {
                self.flush_rx = None;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(Err(e))) => {
                self.flush_rx = None;
                Poll::Ready(Err(aegis_to_io(e)))
            }
            Poll::Ready(Err(_)) => {
                self.flush_rx = None;
                Poll::Ready(Ok(()))
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shutdown_rx.is_none() {
            let (ack_tx, ack_rx) = oneshot::channel();
            let _ = self.write_tx.try_send(IoWriteCmd::Shutdown(ack_tx));
            self.shutdown_rx = Some(ack_rx);
        }
        match Pin::new(self.shutdown_rx.as_mut().unwrap()).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Ok(()))) => {
                self.shutdown_rx = None;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(Err(e))) => {
                self.shutdown_rx = None;
                Poll::Ready(Err(aegis_to_io(e)))
            }
            Poll::Ready(Err(_)) => {
                self.shutdown_rx = None;
                Poll::Ready(Ok(()))
            }
        }
    }
}

/// Tunnel stream kind.
pub const TUNNEL_KIND: &str = "aegis.tunnel.v1";

/// Forward one direction of a tunnel stream, preserving order and FIN.
pub async fn pump_stream(src: Arc<Stream>, dst: Arc<Stream>) -> Result<(), AegisError> {
    let limit = dst.max_chunk();
    if limit == 0 {
        return Err(AegisError::msg(
            ErrorCode::TUNNEL_NO_ROOM,
            "next hop max_chunk is 0",
        ));
    }
    while let Some(data) = src.recv(None).await? {
        let mut off = 0;
        while off < data.len() {
            let end = (off + limit).min(data.len());
            dst.send(data.slice(off..end), false, None).await?;
            off = end;
        }
    }
    if !dst.send_closed() {
        dst.send(Bytes::new(), true, None).await?;
    }
    Ok(())
}

/// Bidirectional, half-close-correct tunnel forwarding.
pub async fn forward_tunnel(a: Arc<Stream>, b: Arc<Stream>) -> Result<(), AegisError> {
    let mut ab = tokio::spawn(pump_stream(a.clone(), b.clone()));
    let mut ba = tokio::spawn(pump_stream(b.clone(), a.clone()));

    let res = tokio::select! {
        r1 = &mut ab => {
            match r1 {
                Ok(Ok(())) => match ba.await {
                    Ok(r2) => r2,
                    Err(e) => Err(AegisError::msg(ErrorCode::RELAY_JOIN, e.to_string())),
                },
                Ok(Err(e)) => { ba.abort(); Err(e) }
                Err(e) => { ba.abort(); Err(AegisError::msg(ErrorCode::RELAY_JOIN, e.to_string())) }
            }
        }
        r2 = &mut ba => {
            match r2 {
                Ok(Ok(())) => match ab.await {
                    Ok(r1) => r1,
                    Err(e) => Err(AegisError::msg(ErrorCode::RELAY_JOIN, e.to_string())),
                },
                Ok(Err(e)) => { ab.abort(); Err(e) }
                Err(e) => { ab.abort(); Err(AegisError::msg(ErrorCode::RELAY_JOIN, e.to_string())) }
            }
        }
    };

    if res.is_err() {
        a.cancel("relay_forward_failed");
        b.cancel("relay_forward_failed");
    }
    res
}


