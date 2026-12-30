use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aegis_crypto::{Role, StreamSigner};
use aegis_types::error::{AegisError, ErrorCode, MAX_MESSAGE, Severity, safe_text};
use bytes::{BufMut, Bytes, BytesMut};
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};
use tokio::task::JoinHandle;

use crate::codec::{DynFrameWriter, FrameReader, FrameWriter, RecvOutcome};
use crate::config::{
    HANDSHAKE_MAX_PAYLOAD, HELLO_LEN, MAX_OUTSTANDING_PINGS, MAX_STALE_BYTES, MAX_STREAM_WINDOW,
    MIN_MAX_FRAME, MIN_STREAM_WINDOW, RETIRED_RING_FACTOR, RateLimiter,
};
use crate::config::{MAX_STREAMS, TransportConfig};
use crate::frame::{
    FIXED_OVERHEAD, Frame, FrameRegistry, FrameType, HEADER_LEN, MAX_CHUNK_BYTES, MAX_FRAME_BYTES,
    MAX_SEQ, MAX_STREAM_ID, MAX_WINDOW_CREDIT, PING_NONCE_BYTES, STREAM_MAC_BYTES, StreamChunk,
    WIRE_VERSION, make_cancel, make_close, make_open_stream, make_ping, make_pong,
    make_session_init, make_stream_data, make_window_update, parse_error_body,
    parse_open_stream_body, parse_reason, parse_stream_data, parse_window_update,
};

pub(crate) fn random_nonce() -> Result<[u8; PING_NONCE_BYTES], AegisError> {
    let mut nonce = [0u8; PING_NONCE_BYTES];
    getrandom::getrandom(&mut nonce).map_err(|e| AegisError::bare(ErrorCode::INTERNAL))?;
    Ok(nonce)
}

pub struct Hello {
    pub(crate) peer_max_streams: u32,
    pub(crate) peer_max_frame: usize,
    pub(crate) negotiated_features: u32,
    pub(crate) peer_window: u32,
}

pub(crate) struct ControlState {
    pub(crate) pong: Option<[u8; PING_NONCE_BYTES]>,
    pub(crate) cancels: HashMap<u32, String>,
    pub(crate) credits: HashMap<u32, u32>,
    pub(crate) outstanding_pings: VecDeque<[u8; PING_NONCE_BYTES]>,
}

pub struct TlsContext {
    pub(crate) not_after: i64,
    pub(crate) clock_skew: std::time::Duration,
    pub(crate) role: Role,
}

#[allow(unused)]
pub struct POPContext {
    open_body: Bytes,
    open_payload: Bytes,
    open_token: Bytes,
    open_pop: Bytes,
}
impl TlsContext {
    fn is_client(&self) -> bool {
        self.role == Role::Client
    }
}

pub struct StreamInner {
    send_seq: u64,
    send_sent: u64,
    send_granted: u64,
    recv_seq: u64,
    recv_buffered: usize,
    send_fin: bool,
    remote_fin: bool,
    reset: Option<String>,
    touched: Instant,
    buf: VecDeque<(Bytes, bool)>,
}
pub struct Stream {
    host: Arc<SessionCore>,
    stream_id: u32,
    kind: String,
    peer_window: u32,
    window: usize,
    pop_context: POPContext,
    signer: Arc<dyn StreamSigner>,

    send_lock: AsyncMutex<()>,
    recv_lock: AsyncMutex<()>,
    send_notify: Notify,
    recv_notify: Notify,
    consumed: AtomicUsize,

    inner: Mutex<StreamInner>,
}

/// Public stream state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamState {
    /// Both directions open.
    Open,
    /// Local FIN sent, remote side still open.
    HalfClosedLocal,
    /// Remote FIN received, local side still open.
    HalfClosedRemote,
    /// Both directions closed.
    Closed,
    /// Stream reset by either side.
    Reset,
}

/// Guards the post-commit write window. If the caller drops the `send` future
/// after the commit has happened (seq/sent/FIN mutated), the guard fires
/// `request_stop`: the session is in an unknown state (frame possibly on the
/// wire, reply never received), so aborting is the only safe choice.
pub struct PostCommitGuard<'a> {
    core: &'a Arc<SessionCore>,
    completed: bool,
}

impl<'a> PostCommitGuard<'a> {
    /// Construct a guard for `core`.
    pub fn new(core: &'a Arc<SessionCore>) -> Self {
        Self {
            core,
            completed: false,
        }
    }

    /// Disarm the guard (the write completed or the caller handled the error).
    pub fn disarm(&mut self) {
        self.completed = true;
    }
}

impl Drop for PostCommitGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.core.request_stop(AegisError::msg(
                ErrorCode::BUSY,
                "committed frame write was cancelled",
            ));
        }
    }
}

impl Stream {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        host: Arc<SessionCore>,
        stream_id: u32,
        kind: String,
        peer_window: u32,
        window: usize,
        pop_context: POPContext,
        signer: Arc<dyn StreamSigner>,
    ) -> Arc<Self> {
        Arc::new(Self {
            host,
            stream_id,
            kind,
            peer_window,
            window,
            pop_context: pop_context,
            signer,
            send_lock: AsyncMutex::new(()),
            recv_lock: AsyncMutex::new(()),
            send_notify: Notify::new(),
            recv_notify: Notify::new(),
            inner: Mutex::new(StreamInner {
                send_seq: 0,
                send_sent: 0,
                send_granted: 0,
                recv_seq: 0,
                recv_buffered: 0,
                send_fin: false,
                remote_fin: false,
                reset: None,
                touched: Instant::now(),
                buf: VecDeque::new(),
            }),
            consumed: AtomicUsize::new(0),
        })
    }

    fn inner_locked(&self) -> std::sync::MutexGuard<'_, StreamInner> {
        self.inner.lock().unwrap()
    }
    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// True if the stream has been reset.
    pub fn is_reset(&self) -> bool {
        self.inner_locked().reset.is_some()
    }
    pub fn is_idle(&self, now: Instant, limit: Duration) -> bool {
        now.saturating_duration_since(self.inner_locked().touched) > limit
    }
    /// True if the local side has sent FIN or been reset.
    pub fn send_closed(&self) -> bool {
        let g = self.inner_locked();
        g.send_fin || g.reset.is_some()
    }
    /// True once the stream is closed or reset.
    pub fn is_done(&self) -> bool {
        matches!(self.state(), StreamState::Closed | StreamState::Reset)
    }

    fn check_sendable_locked(&self, g: &StreamInner) -> Result<(), AegisError> {
        if let Some(ref reason) = g.reset {
            return Err(AegisError::msg(ErrorCode::RESET, reason.clone()));
        };

        if g.send_fin {
            return Err(AegisError::msg(ErrorCode::RESET, "SEND_CLOSED"));
        }
        if self.host.has_stopped() {
            return Err(self.host.conn_closed_error());
        }
        Ok(())
    }

    pub fn state(&self) -> StreamState {
        let g = self.inner_locked();
        if g.reset.is_some() {
            return StreamState::Reset;
        }
        let lc = g.send_fin;
        let rc = g.remote_fin && g.buf.is_empty();
        match (lc, rc) {
            (true, true) => StreamState::Closed,
            (true, false) => StreamState::HalfClosedLocal,
            (false, true) => StreamState::HalfClosedRemote,
            (false, false) => StreamState::Open,
        }
    }

    pub fn max_chunck(&self) -> usize {
        let peer_max_frame = self.host.peer_max_frame();
        let overhead = FIXED_OVERHEAD + STREAM_MAC_BYTES + 8;
        let room = peer_max_frame.saturating_sub(overhead);
        MAX_CHUNK_BYTES.min(self.peer_window as usize).min(room)
    }

    pub(crate) fn wake(&self) {
        self.send_notify.notify_waiters();
        self.recv_notify.notify_waiters();
    }

    pub(crate) fn apply_credit(&self, credits: u32) -> Result<(), AegisError> {
        {
            let mut g = self.inner.lock().unwrap();
            if g.reset.is_some() {
                return Ok(());
            }
            if g.send_granted.saturating_add(credits as u64) > g.send_sent {
                return Err(AegisError::msg(
                    ErrorCode::CREDIT_OVERRUN,
                    self.stream_id().to_string(),
                ));
            }
            g.send_granted += credits as u64;
            g.touched = Instant::now();
        }

        self.send_notify.notify_waiters();
        Ok(())
    }
    pub(crate) fn mark_reset(&self, reason: &str) -> Option<String> {
        let safe: String = safe_text(reason, MAX_MESSAGE);
        {
            let mut g = self.inner.lock().unwrap();
            if g.reset.is_some() {
                return None;
            }
            g.reset = Some(safe.clone());
            g.buf.clear();
            g.recv_buffered = 0;
        }
        self.wake();
        Some(safe)
    }

    /// Send one authenticated chunk.
    ///
    /// `timeout` bounds only the pre-commit phase (acquiring `send_lock` +
    /// waiting for flow-control credit). The post-commit write is bounded by
    /// the session's `write_timeout`; dropping this future after commit
    /// aborts the session (via `PostCommitGuard`).
    pub async fn send(
        self: &Arc<Self>,
        data: Bytes,
        fin: bool,
        timeout: Option<Duration>,
    ) -> Result<(), AegisError> {
        let n = data.len();
        if n > MAX_CHUNK_BYTES {
            return Err(AegisError::msg(ErrorCode::BAD_CHUNK, "CHUNK_TOO_LARGE"));
        }
        if n == 0 && !fin {
            return Err(AegisError::msg(ErrorCode::BAD_CHUNK, "EMPTY_CHUNK"));
        }
        if n > self.peer_window as usize {
            return Err(AegisError::msg(ErrorCode::COUNTER_EXHAUSTED, ""));
        }
        if FIXED_OVERHEAD + STREAM_MAC_BYTES + 8 + n > self.host.peer_max_frame() {
            return Err(AegisError::msg(
                ErrorCode::BAD_FRAME_LENGTH,
                "FRAME_TOO_LARGE_FOR_PEER",
            ));
        }
        let pre_commit = async {
            let guard = self.send_lock.lock().await;
            loop {
                let notified = self.send_notify.notified();
                tokio::pin!(notified);
                {
                    let g = self.inner_locked();
                    self.check_sendable_locked(&g)?;
                    let in_flight = g.send_sent.saturating_sub(g.send_granted);
                    if in_flight + (n as u64) <= self.peer_window as u64 {
                        break;
                    }
                    notified.as_mut().enable();
                }
                notified.await
            }
            Ok::<_, AegisError>(guard)
        };

        let _send_guard = match timeout {
            None => pre_commit.await?,
            Some(d) => tokio::time::timeout(d, pre_commit)
                .await
                .map_err(|_| AegisError::bare(ErrorCode::CREDIT_TIMEOUT))??,
        };
        // Sign + commit under a single lock hold. This closes the
        // check-then-act race with `mark_reset` (peer CANCEL): if a reset
        // lands between sign and commit, the commit block sees it and
        // refuses.
        let frame = {
            let mut g = self.inner.lock().unwrap();
            self.check_sendable_locked(&g)?;
            if g.send_seq > MAX_SEQ {
                return Err(AegisError::msg(
                    ErrorCode::SEQ_EXHAUSTED,
                    self.stream_id.to_string(),
                ));
            }
            let seq = g.send_seq;
            let mac = self.signer.sign(self.stream_id, seq, fin, &data)?;
            let frame = make_stream_data(self.stream_id, seq, &data, mac, fin)?;
            g.send_seq = seq + 1;
            g.send_sent += n as u64;
            if fin {
                g.send_fin = true;
            }
            g.touched = Instant::now();
            frame
        };
        // Post-commit write. On cancellation, `guard` fires request_stop.
        let mut guard = PostCommitGuard::new(&self.host);
        if let Err(err) = self.host.write_frame(&frame).await {
            guard.disarm();
            self.host.request_stop(err);
            return Err(self.host.conn_closed_error());
        }
        guard.disarm();

        self.host.on_stream_progress(self);

        Ok(())
    }

    pub async fn recv(
        self: &Arc<Self>,
        timeout: Option<Duration>,
    ) -> Result<Option<Bytes>, AegisError> {
        let wait_chunk = async {
            let _gurade = self.recv_lock.lock().await;
            loop {
                let notified = self.recv_notify.notified();
                tokio::pin!(notified);
                {
                    let mut g = self.inner_locked();
                    if let Some(ref reason) = g.reset {
                        return Err(AegisError::msg(ErrorCode::RESET, reason.clone()));
                    }

                    if let Some((data, fin)) = g.buf.pop_front() {
                        let len = data.len();
                        g.recv_buffered = g.recv_buffered.saturating_sub(len);
                        g.touched = Instant::now();

                        if len > 0 {
                            self.host.grant_window(self.stream_id, len as u32);
                        }
                        self.consumed.fetch_add(len, Ordering::AcqRel);
                        self.host.on_stream_progress(self);

                        if fin && len == 0 {
                            return Ok(None);
                        }
                        return Ok(Some(data));
                    }
                    if g.remote_fin {
                        return Ok(None);
                    }

                    if self.host.has_stopped() {
                        return Err(self.host.conn_closed_error());
                    }
                    notified.as_mut().enable();
                }
                notified.await;
            }
        };

        match timeout {
            None => wait_chunk.await,
            Some(d) => tokio::time::timeout(d, wait_chunk).await.map_err(|_| {
                AegisError::msg(ErrorCode::READ_TIMEOUT, self.stream_id.to_string())
            })?,
        }
    }

    /// Convenience: send with FIN.
    pub async fn send_final(
        self: &Arc<Self>,
        data: Bytes,
        timeout: Option<Duration>,
    ) -> Result<(), AegisError> {
        self.send(data, true, timeout).await
    }

    /// Bounded read-to-EOF helper.
    pub async fn recv_all(
        self: &Arc<Self>,
        max_bytes: usize,
        chunk_timeout: Option<Duration>,
    ) -> Result<Bytes, AegisError> {
        let mut out = bytes::BytesMut::new();
        while let Some(chunk) = self.recv(chunk_timeout).await? {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                self.cancel("recv_all_limit");
                return Err(AegisError::msg(ErrorCode::RATE_LIMIT, "RECV_LIMIT"));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out.freeze())
    }
    /// Called by the session reader task.
    ///
    /// Verifies the HMAC **before** mutating seq/buffer/FIN.
    pub(crate) fn deliver(self: &Arc<Self>, chunk: StreamChunk) -> Result<(), AegisError> {
        {
            let g = self.inner_locked();
            if g.reset.is_some() {
                return Ok(());
            }

            if g.remote_fin {
                return Err(AegisError::msg(ErrorCode::STREAM_CLOSED, "DATA_AFTER_FIN"));
            }

            if chunk.seq != g.recv_seq {
                return Err(AegisError::msg(
                    ErrorCode::BAD_SEQUENCE,
                    format!("{} != {}", chunk.seq, g.recv_seq),
                ));
            }

            if g.recv_buffered.saturating_add(chunk.data.len()) > self.window {
                return Err(AegisError::msg(
                    ErrorCode::FLOW_CONTROL,
                    self.stream_id.to_string(),
                ));
            }
        }

        if let Err(err) = self.signer.verify(
            self.stream_id,
            chunk.seq,
            chunk.fin,
            &chunk.data,
            &chunk.mac,
        ) {
            self.host.reset_stream(self, "verify_failed", true);
            return Err(AegisError::msg(
                ErrorCode::VERIFY_FAILED,
                err.code.0.to_string(),
            ));
        }
        {
            let mut g = self.inner_locked();
            if g.reset.is_some() {
                return Ok(());
            }
            g.recv_seq += 1;
            g.recv_buffered += chunk.data.len();
            g.remote_fin = chunk.fin;
            g.buf.push_back((chunk.data, chunk.fin));
            g.touched = Instant::now();
        }
        self.recv_notify.notify_waiters();
        self.host.on_stream_progress(self);
        Ok(())
    }

    pub async fn aclose(self: &Arc<Self>, timeout: Option<Duration>) -> Result<(), AegisError> {
        if self.is_reset() || self.host.has_stopped() {
            return Ok(());
        }
        if self.inner_locked().send_fin {
            return Ok(());
        }
        if self.send(Bytes::new(), true, timeout).await.is_err() && !self.is_reset() {
            self.cancel("closed");
        }
        Ok(())
    }
    /// Reset the stream locally and notify the peer.
    pub fn cancel(self: &Arc<Self>, reason: &str) {
        self.host
            .reset_stream(self, &format!("local:{}", safe_text(reason, 64)), true);
    }
}
pub struct MuxState {
    pub(crate) bidi: bool,
    pub(crate) next_sid: u32,
    pub(crate) last_peer_sid: u32,
    pub(crate) retired_set: HashSet<u32>,
    pub(crate) retired_order: VecDeque<u32>,
    pub(crate) pending_accept: VecDeque<u32>,
    pub(crate) streams: HashMap<u32, Arc<Stream>>,
    pub(crate) stale_bytes: usize,
}
pub struct SessionCore {
    pub(crate) registry: FrameRegistry,
    pub(crate) hello: Hello,
    pub(crate) tls_context: TlsContext,
    pub(crate) rate: Mutex<RateLimiter>,
    pub(crate) config: TransportConfig,
    pub(crate) signer: Arc<dyn StreamSigner>,

    pub(crate) writer: Arc<dyn DynFrameWriter>,
    pub(crate) ctl: Mutex<ControlState>,
    pub(crate) mux: Mutex<MuxState>,

    pub(crate) ctl_notify: Notify,
    pub(crate) accept_notify: Notify,

    pub(crate) stopping: AtomicBool,
    pub(crate) close_error: Mutex<Option<AegisError>>,
    pub(crate) stop_tx: watch::Sender<Option<AegisError>>,
    pub(crate) stop_rx: watch::Receiver<Option<AegisError>>,
    pub(crate) closed_tx: watch::Sender<bool>,
    pub(crate) closed_rx: watch::Receiver<bool>,

    pub(crate) open_lock: AsyncMutex<()>,
}

impl SessionCore {
    fn mark_retired_locked(&self, m: &mut MuxState, sid: u32) {
        if m.retired_set.insert(sid) {
            m.retired_order.push_back(sid);
            let cap = RETIRED_RING_FACTOR * self.config.max_streams as usize;
            while m.retired_order.len() > cap {
                if let Some(old) = m.retired_order.pop_front() {
                    m.retired_set.remove(&old);
                }
            }
        }
    }

    /// Whether the session is closed.
    pub fn is_closed(&self) -> bool {
        self.closed_tx.borrow().to_owned()
    }

    pub fn has_stopped(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }
    /// Number of live streams.
    pub fn active_streams(&self) -> usize {
        self.mux.lock().unwrap().streams.len()
    }
    /// Negotiated feature bits.
    pub fn features(&self) -> u32 {
        self.hello.negotiated_features
    }
    pub(crate) fn peer_max_frame(&self) -> usize {
        self.hello.peer_max_frame
    }

    pub(crate) fn conn_closed_error(&self) -> AegisError {
        if let Some(ref e) = *self.close_error.lock().unwrap() {
            return AegisError::msg(ErrorCode::CONNECTION_CLOSED, e.to_string());
        }
        AegisError::bare(ErrorCode::CONNECTION_CLOSED)
    }

    pub(crate) fn forget_stream(&self, stream: &Arc<Stream>) -> bool {
        let stream_id = stream.stream_id();

        let mut mux = self.mux.lock().unwrap();
        let was_live = match mux.streams.get(&stream_id) {
            Some(cur) if Arc::ptr_eq(cur, stream) => {
                mux.streams.remove(&stream_id);
                true
            }
            _ => false,
        };

        self.mark_retired_locked(&mut mux, stream_id);
        drop(mux);
        self.accept_notify.notify_waiters();
        was_live
    }
    pub(crate) fn grant_window(&self, stream_id: u32, amount: u32) {
        if amount == 0 || self.has_stopped() {
            return;
        }

        let mut ctl = self.ctl.lock().unwrap();

        if ctl.cancels.contains_key(&stream_id) {
            return;
        }
        let entry = ctl.credits.entry(stream_id).or_insert(0);
        *entry = entry.saturating_add(amount).min(MAX_WINDOW_CREDIT);
        drop(ctl);
        self.ctl_notify.notify_waiters();
    }

    pub(crate) fn on_stream_progress(&self, stream: &Arc<Stream>) {
        if stream.is_done() {
            self.forget_stream(stream);
            self.ctl.lock().unwrap().credits.remove(&stream.stream_id());
        }
    }

    pub(crate) fn enqueue_cancel_bounded(
        &self,
        stream_id: u32,
        reason: String,
    ) -> Result<(), AegisError> {
        let cap = (RETIRED_RING_FACTOR * self.config.max_streams as usize).max(64);

        let mut ctl = self.ctl.lock().unwrap();
        ctl.credits.remove(&stream_id);
        if !ctl.cancels.contains_key(&stream_id) && ctl.cancels.len() > cap {
            return Err(AegisError::msg(ErrorCode::RATE_LIMIT, "OPEN_FLOOD"));
        }
        ctl.cancels.insert(stream_id, reason);
        drop(ctl);
        self.ctl_notify.notify_waiters();
        Ok(())
    }
    pub(crate) fn reset_stream(&self, stream: &Arc<Stream>, reason: &str, notify: bool) {
        let Some(safe) = stream.mark_reset(reason) else {
            return;
        };

        let was_live = self.forget_stream(stream);

        {
            let mut ctl = self.ctl.lock().unwrap();
            ctl.cancels.remove(&stream.stream_id());
            ctl.credits.remove(&stream.stream_id());
        }
        if notify && was_live && !self.has_stopped() {
            if let Err(flood_err) = self.enqueue_cancel_bounded(stream.stream_id(), safe) {
                self.request_stop(flood_err);
            }
        }
    }
    pub(crate) fn request_stop(&self, err: AegisError) {
        let _ = self.stop_tx.send_if_modified(|v| {
            if v.is_none() {
                *v = Some(err.clone());
                true
            } else {
                false
            }
        });
        {
            let mut g = self.close_error.lock().unwrap();
            if g.is_none() {
                *g = Some(err)
            }
        }
        self.stopping.store(true, Ordering::Release);
        let streams: Vec<Arc<Stream>> =
            self.mux.lock().unwrap().streams.values().cloned().collect();
        for st in streams {
            st.wake();
        }
        self.ctl_notify.notify_waiters();
        self.accept_notify.notify_waiters();
    }

    fn lookup_stream(&self, frame: &Frame, what: &str) -> Result<Option<Arc<Stream>>, AegisError> {
        let mut m = self.mux.lock().unwrap();
        if let Some(st) = m.streams.get(&frame.stream_id) {
            return Ok(Some(st.clone()));
        }
        if m.retired_set.contains(&frame.stream_id) {
            m.stale_bytes = m.stale_bytes.saturating_add(frame.payload_len());
            if m.stale_bytes > MAX_STALE_BYTES {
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

    pub(crate) fn sweep_idle(&self) {
        if self.has_stopped() {
            return;
        }

        let now = Instant::now();
        let idle: Vec<Arc<Stream>> = self
            .mux
            .lock()
            .unwrap()
            .streams
            .values()
            .filter(|st| st.is_idle(now, self.config.stream_idle_timeout))
            .cloned()
            .collect();
        for st in idle {
            self.reset_stream(&st, "idle_timeout", true);
        }
    }
    pub(crate) fn dispatch(self: &Arc<Self>, frame: Frame) -> Result<(), AegisError> {
        self.rate.lock().unwrap().charge()?;

        match frame.ty {
            x if x == FrameType::StreamData as u8 => {
                if let Some(st) = self.lookup_stream(&frame, "STREAM_DATA")? {
                    let chunk = parse_stream_data(&frame)?;
                    st.deliver(chunk)?;
                }
            }

            x if x == FrameType::Data as u8 => {}
            x if x == FrameType::SessionInit as u8 => {
                return Err(AegisError::bare(ErrorCode::DUPLICATE_HELLO));
            }
            x if x == FrameType::WindowUpdate as u8 => {
                let (_, credits) = parse_window_update(&frame)?;
                if let Some(st) = self.lookup_stream(&frame, "WINDOW_UPDATE")? {
                    st.apply_credit(credits)?;
                }
            }
            x if x == FrameType::OpenStream as u8 => self.open_stream(frame)?,

            x if x == FrameType::Ping as u8 => {
                let nonce: [u8; PING_NONCE_BYTES] =
                    frame.body[..PING_NONCE_BYTES].try_into().unwrap();
                self.ctl.lock().unwrap().pong = Some(nonce);
                self.ctl_notify.notify_waiters();
            }
            x if x == FrameType::Pong as u8 => {
                let nonce: [u8; PING_NONCE_BYTES] =
                    frame.body[..PING_NONCE_BYTES].try_into().unwrap();
                let mut ctl = self.ctl.lock().unwrap();
                if !ctl.outstanding_pings.contains(&nonce) {
                    return Err(AegisError::bare(ErrorCode::UNSOLICITED_PONG));
                }
                while let Some(front) = ctl.outstanding_pings.pop_front() {
                    if front == nonce {
                        break;
                    }
                }
            }
            x if x == FrameType::Cancel as u8 => {
                let reason = parse_reason(&frame.body)?;
                if let Some(st) = self.lookup_stream(&frame, "CANCEL")? {
                    self.reset_stream(&st, &format!("peer:{reason}"), false);
                }
            }
            x if x == FrameType::Close as u8 => {
                let reason = parse_reason(&frame.body)?;
                return Err(AegisError::bare(ErrorCode::PEER_CLOSE));
            }
            x if x == FrameType::Error as u8 => {
                let err = parse_error_body(&frame.body)
                    .unwrap_or(AegisError::msg(ErrorCode::PEER_ERROR, "PEER_ERROR"));
                return Err(err);
            }

            _ => unreachable!(),
        }
        Ok(())
    }

    pub(crate) async fn write_frame(&self, frame: &Frame) -> Result<(), AegisError> {
        self.writer.write_boxed(frame, None).await
    }

    fn open_stream(self: &Arc<Self>, f: Frame) -> Result<(), AegisError> {
        let is_client = self.tls_context.is_client();
        let stream_id = f.stream_id;

        let (kind, payload) = parse_open_stream_body(&f.body)?;
        let peer_window = self.hello.peer_window;
        let expected_parity = if is_client { 0 } else { 1 };

        let mut m = self.mux.lock().unwrap();

        if !(!is_client || m.bidi) {
            return Err(AegisError::bare(ErrorCode::UNEXPECTED_OPEN));
        }

        if stream_id % 2 != expected_parity || stream_id <= m.last_peer_sid {
            return Err(AegisError::bare(ErrorCode::BAD_STREAM_ID));
        }
        m.last_peer_sid = stream_id;
        // Live-stream cap.
        if m.streams.len() >= self.config.max_streams as usize {
            self.mark_retired_locked(&mut m, stream_id);
            drop(m);
            self.enqueue_cancel_bounded(stream_id, "RESOURCE_EXHAUSTED/stream_limit".to_owned())?;
            return Ok(());
        }

        // Pending-accept cap: bound memory if the app opens but never accepts.
        if m.pending_accept.len() >= 2 * self.config.max_streams as usize {
            self.mark_retired_locked(&mut m, stream_id);
            drop(m);
            self.enqueue_cancel_bounded(stream_id, "RESOURCE_EXHAUSTED/pending_accept".to_owned())?;
            return Ok(());
        }
        let st = Stream::new(
            self.clone(),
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
            self.signer.clone(),
        );
        m.streams.insert(stream_id, st);
        m.pending_accept.push_back(stream_id);
        drop(m);
        self.accept_notify.notify_waiters();
        Ok(())
    }
}

pub struct Session {
    proto: Arc<SessionCore>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

async fn session_hello<IO>(
    config: &TransportConfig,
    reader: &mut FrameReader<tokio::io::ReadHalf<IO>>,
    writer: &FrameWriter,
) -> Result<Hello, AegisError>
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

    if f.ty != FrameType::SessionInit as u8 || f.body.len() != HEADER_LEN {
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
    Ok(Hello {
        negotiated_features: negotiated,
        peer_max_frame: max_frame,
        peer_window: window,
        peer_max_streams: max_streams,
    })
}

async fn reader_task<IO>(core: Arc<SessionCore>, mut reader: FrameReader<IO>)
where
    IO: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    while !core.has_stopped() {
        match reader
            .read_frame(
                Some(core.config.handshake_timeout),
                Some(core.config.frame_timeout),
                core.config.max_frame,
            )
            .await
        {
            Ok(RecvOutcome::Frame(f)) => {
                if let Err(e) = core.dispatch(f) {
                    core.request_stop(e);
                    return;
                }
            }
            Ok(RecvOutcome::Closed(reason)) => {
                core.request_stop(AegisError::msg(ErrorCode::READ_CLOSED, reason))
            }
            Err(e) => {
                core.request_stop(e);
                return;
            }
        }
    }
}

async fn ctl_task(core: Arc<SessionCore>) {
    loop {
        let notified = core.ctl_notify.notified();
        tokio::pin!(notified);
        let work = {
            if core.has_stopped() {
                return;
            }
            let mut ctl = core.ctl.lock().unwrap();
            if let Some(nonce) = ctl.pong.take() {
                Some(Ok(make_pong(nonce)))
            } else if let Some(&sid) = ctl.cancels.keys().next() {
                let reason = ctl.cancels.remove(&sid).unwrap();
                Some(Ok(make_cancel(sid, &reason)))
            } else if let Some(&sid) = ctl.credits.keys().next() {
                let amount = ctl.credits.remove(&sid).unwrap();
                Some(make_window_update(sid, amount))
            } else {
                notified.as_mut().enable();
                None
            }
        };
        match work {
            Some(Ok(frame)) => {
                if let Err(e) = core.writer.write_boxed(&frame, None).await {
                    core.request_stop(e);
                    return;
                }
            }
            Some(Err(err)) => {
                core.request_stop(err);
                return;
            }
            None => notified.await,
        }
    }
}

async fn ping_task(core: Arc<SessionCore>) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut next_ping = Instant::now() + core.config.ping_interval;
    let mut stop_rx = core.stop_rx.clone();

    loop {
        tokio::select! {
         _ = stop_rx.changed() => return,
         _ = tick.tick() => {
            core.sweep_idle();
            if Instant::now() > next_ping {
                match random_nonce() {
                    Ok(nonce) => {
                        {
                            let mut ctl = core.ctl.lock().unwrap();
                            if ctl.outstanding_pings.len() >= MAX_OUTSTANDING_PINGS {
                                drop(ctl);
                                core.request_stop(AegisError::bare(ErrorCode::PING_TIMEOUT));
                                return;
                            }
                            ctl.outstanding_pings.push_back(nonce);
                        }

                        if let Err(e) = core.writer.write_boxed(&make_ping(nonce), None).await {
                            core.request_stop(e);
                            return;
                        }
                        next_ping = Instant::now() + core.config.ping_interval;
                    }
                    Err(e) => {
                        core.request_stop(e);
                        return;
                    }
                }
            }
         }

        }
    }
}

async fn expiry_task(core: Arc<SessionCore>) {
    if core.tls_context.not_after <= 0 {
        return;
    }
    let deadline_s = core
        .tls_context
        .not_after
        .saturating_sub(core.tls_context.clock_skew.as_secs() as i64);
    let mut stop_rx = core.stop_rx.clone();

    loop {
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if now_s >= deadline_s {
            core.request_stop(AegisError::bare(ErrorCode::CERT_EXPIRED));
            return;
        }
        let sleep_s = ((deadline_s - now_s) as u64).min(30);
        tokio::select! {
            _ = stop_rx.changed() => return ,
            _ = tokio::time::sleep(Duration::from_secs(sleep_s)) => {}
        }
    }
}

impl Session {
    /// Whether the session is closed.
    pub fn is_closed(&self) -> bool {
        self.proto.closed_tx.borrow().to_owned()
    }

    /// Peer SPIFFE ID is not stored here; the TLS layer owns it. Use
    /// `aegis-tls::TlsConnection::peer_id` before calling `establish`.
    pub fn is_client(&self) -> bool {
        self.proto.tls_context.is_client()
    }

    /// Negotiated feature bits.
    pub fn features(&self) -> u32 {
        self.proto.hello.negotiated_features
    }

    pub async fn establish<IO>(
        tls_stream: IO,
        config: TransportConfig,
        tls: TlsContext,
        secrets: aegis_crypto::SessionSecrets,
    ) -> Result<Self, AegisError>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (rd, wr) = tokio::io::split(tls_stream);
        // config
        config.validate()?;
        let registry = FrameRegistry::default_v4();

        let rate = Mutex::new(RateLimiter::new(config.frame_rate, config.frame_burst)?);
        // reader & writer
        let mut reader: FrameReader<tokio::io::ReadHalf<IO>> =
            FrameReader::new(rd, registry.clone());
        let (writer, writer_task) = FrameWriter::new(
            wr,
            registry.clone(),
            config.tunnel_write_queue.max(19),
            config.write_timeout,
        );

        // stop events
        let (stop_tx, stop_rx) = watch::channel(None::<AegisError>);
        let (close_tx, close_rx) = watch::channel(false);

        let role = if tls.is_client() {
            Role::Client
        } else {
            Role::Server
        };
        let (_channel_binding, signer_inner) = secrets.into_parts(role);
        let signer: Arc<dyn aegis_crypto::StreamSigner> = Arc::new(signer_inner);

        let hs = tokio::time::timeout(
            config.handshake_timeout,
            session_hello(&config, &mut reader, &writer),
        )
        .await;

        let hello = match hs {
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

        let next_sid = if tls.is_client() { 1 } else { 2 };
        let core = Arc::new(SessionCore {
            config: config,
            registry: registry,
            rate: rate,
            hello: hello,
            writer: writer,
            stopping: AtomicBool::new(false),
            ctl: Mutex::new(ControlState {
                pong: None,
                cancels: HashMap::new(),
                credits: HashMap::new(),
                outstanding_pings: VecDeque::new(),
            }),
            close_error: Mutex::new(None),
            stop_rx: stop_rx,
            stop_tx: stop_tx,
            closed_rx: close_rx,

            closed_tx: close_tx,
            ctl_notify: Notify::new(),
            accept_notify: Notify::new(),
            tls_context: tls,
            open_lock: AsyncMutex::new(()),

            signer: signer,
            mux: Mutex::new(MuxState {
                bidi: false,
                next_sid: next_sid,
                last_peer_sid: 0,
                streams: HashMap::new(),
                pending_accept: VecDeque::new(),
                retired_order: VecDeque::new(),
                retired_set: HashSet::new(),
                stale_bytes: 0,
            }),
        });

        let reader_task = tokio::spawn(reader_task(core.clone(), reader));
        let ctl_task = tokio::spawn(ctl_task(core.clone()));
        let ping_task = tokio::spawn(ping_task(core.clone()));
        let expiry_task = tokio::spawn(expiry_task(core.clone()));

        let ctl_abort = ctl_task.abort_handle();
        let ping_abort = ping_task.abort_handle();
        let expiry_abort = expiry_task.abort_handle();
        let reader_abort = reader_task.abort_handle();

        let s_core = core.clone();
        let supervisor_task = tokio::spawn(async move {
            let mut stop_rx = s_core.stop_rx.clone();
            if stop_rx.borrow().is_none() {
                if stop_rx.changed().await.is_err() {
                    return;
                }
            }
            ctl_abort.abort();
            ping_abort.abort();
            expiry_abort.abort();

            let err = stop_rx
                .borrow()
                .clone()
                .unwrap_or_else(|| AegisError::msg(ErrorCode::CLOSED, "STOPPED"));
            if !s_core.writer.is_closed() {
                let _ = s_core
                    .writer
                    .write_boxed(
                        &make_close(&err.to_string()),
                        Some(s_core.config.close_write_timeout),
                    )
                    .await;

                match err.severity() {
                    Severity::Fatal => {}
                    Severity::Recoverable => {}
                    Severity::Terminal => {}
                    Severity::Transient => {}
                }
            }
            s_core
                .writer
                .shutdown_boxed(s_core.config.close_write_timeout)
                .await;
            reader_abort.abort();
            let streams: Vec<Arc<Stream>> = {
                let mut m = s_core.mux.lock().unwrap();
                m.pending_accept.clear();
                m.streams.drain().map(|(_, v)| v).collect()
            };
            for st in streams {
                st.mark_reset(&format!("closed:{}", err.to_string()));
            }
            s_core.accept_notify.notify_waiters();
            s_core.closed_tx.send_replace(true);
        });
        Ok(Self {
            proto: core,
            tasks: Mutex::new(vec![
                reader_task,
                ctl_task,
                ping_task,
                expiry_task,
                supervisor_task,
            ]),
        })
    }

    /// Open a new stream.
    pub async fn open_stream(
        &self,
        kind: &str,
        payload: Bytes,
        token: Bytes,
        pop: Bytes,
        timeout: Option<Duration>,
    ) -> Result<Arc<Stream>, AegisError> {
        let op_timeout: Duration = timeout.unwrap_or(self.proto.config.op_timeout);

        let _open_guard = tokio::time::timeout(op_timeout, self.proto.open_lock.lock())
            .await
            .map_err(|_| AegisError::bare(ErrorCode::OPEN_TIMEOUT))?;

        if self.proto.has_stopped() {
            return Err(self.proto.conn_closed_error());
        }
        let peer_max_streams = self.proto.hello.peer_max_streams;
        let peer_window = self.proto.hello.peer_window;
        let (st, frame) = {
            let mut m = self.proto.mux.lock().unwrap();
            let can_init = self.proto.tls_context.is_client() || m.bidi;
            if !can_init {
                return Err(AegisError::caller("cannot initiate streams"));
            }
            let cap = peer_max_streams.min(self.proto.config.max_streams) as usize;
            if m.streams.len() >= cap {
                return Err(AegisError::caller("STREAM_LIMIT"));
            }

            let sid = m.next_sid;
            if sid > MAX_STREAM_ID {
                return Err(AegisError::caller("STREAM_ID_EXHAUSTED"));
            }
            let frame = make_open_stream(sid, kind, payload.clone(), token.clone(), pop.clone())?;

            if frame.payload_len() > self.proto.peer_max_frame() {
                return Err(AegisError::caller("FRAME_TOO_LARGE_FOR_PEER"));
            }

            self.proto
                .registry
                .clone()
                .require(frame.ty)?
                .validate(&frame)?;

            m.next_sid = sid + 2;
            let context = POPContext {
                open_payload: payload,
                open_token: token,
                open_pop: pop.clone(),
                open_body: frame.body.clone(),
            };
            let st = Stream::new(
                self.proto.clone(),
                sid,
                kind.to_owned(),
                peer_window,
                self.proto.config.stream_window as usize,
                context,
                self.proto.signer.clone(),
            );
            m.streams.insert(sid, st.clone());
            (st, frame)
        };

        // Post-commit write governed by connection write_timeout.
        if let Err(err) = self.proto.write_frame(&frame).await {
            self.proto.reset_stream(&st, "open_write_failed", false);
            self.proto.request_stop(err);
            return Err(self.proto.conn_closed_error());
        }
        Ok(st)
    }

    /// Accept the next peer-initiated stream.
    pub async fn accept(&self, timeout: Option<Duration>) -> Result<Arc<Stream>, AegisError> {
        let fut = async {
            loop {
                let notified = self.proto.accept_notify.notified();
                tokio::pin!(notified);
                {
                    let mut m = self.proto.mux.lock().unwrap();
                    let can_accept = (!self.proto.tls_context.is_client()) || m.bidi;
                    if !can_accept {
                        return Err(AegisError::caller("ROLE:accept not negotiated"));
                    }
                    while let Some(sid) = m.pending_accept.pop_front() {
                        if let Some(st) = m.streams.get(&sid) {
                            if !st.is_reset() {
                                return Ok(st.clone());
                            }
                        }
                    }
                    if self.proto.has_stopped() {
                        return Err(self.proto.conn_closed_error());
                    }
                    notified.as_mut().enable();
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
        self.proto
            .request_stop(AegisError::msg(ErrorCode::CLOSED, reason));
        self.wait_closed().await;
    }

    pub async fn wait_closed(&self) {
        let mut rx = self.proto.closed_rx.clone();
        if *rx.borrow() {
            return;
        }
        let _ = rx.wait_for(|v| *v).await;
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.proto.stop_tx.send_if_modified(|v| {
            if v.is_none() {
                *v = Some(AegisError::bare(ErrorCode::CLOSED));
                true
            } else {
                false
            }
        });
        for t in self.tasks.lock().unwrap().drain(..) {
            t.abort();
        }
        self.proto.closed_tx.send_replace(true);
    }
}
