use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aegis_types::error::{ErrorCode, Severity, WireError};
use bytes::{BufMut, BytesMut};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

use crate::codec::{DynFrameWriter, FrameReader, FrameWriter, RecvOutcome};
use crate::config::{
    HANDSHAKE_MAX_PAYLOAD, MAX_OUTSTANDING_PINGS, MAX_STREAM_WINDOW, MIN_MAX_FRAME,
    MIN_STREAM_WINDOW, RateLimiter,
};
use crate::config::{MAX_STREAMS, TransportConfig};
use crate::frame::{
    Frame, FrameRegistry, FrameType, HEADER_LEN, MAX_FRAME_BYTES, PING_NONCE_BYTES, WIRE_VERSION,
    make_cancel, make_close, make_ping, make_pong, make_session_init, make_window_update,
};

pub(crate) fn random_nonce() -> Result<[u8; PING_NONCE_BYTES], WireError> {
    let mut nonce = [0u8; PING_NONCE_BYTES];
    getrandom::getrandom(&mut nonce).map_err(|e| WireError::bare(ErrorCode::INTERNAL))?;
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
    pub(crate) is_client: bool,
}

pub struct SessionCore {
    pub(crate) hello: Hello,
    pub(crate) tls_context: TlsContext,
    pub(crate) rate: Mutex<RateLimiter>,
    pub(crate) config: TransportConfig,
    pub(crate) writer: Arc<dyn DynFrameWriter>,
    pub(crate) ctl: Mutex<ControlState>,
    pub(crate) ctl_notify: Notify,

    pub(crate) stopping: AtomicBool,
    pub(crate) close_error: Mutex<Option<WireError>>,
    pub(crate) stop_tx: watch::Sender<Option<WireError>>,
    pub(crate) stop_rx: watch::Receiver<Option<WireError>>,
    pub(crate) closed_tx: watch::Sender<bool>,
    pub(crate) closed_rx: watch::Receiver<bool>,
}

impl SessionCore {
    pub fn has_stopped(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    pub(crate) fn request_stop(&self, err: WireError) {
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
    }

    pub(crate) fn sweep_idle(&self) {
        if self.has_stopped() {
            return;
        }
    }
    pub(crate) fn dispatch(&self, frame: Frame) -> Result<(), WireError> {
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
) -> Result<Hello, WireError>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut mine = BytesMut::with_capacity(HEADER_LEN);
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
            return Err(WireError::msg(ErrorCode::HANDSHAKE_EOF, r.to_string()));
        }
    };

    if f.ty != FrameType::SessionInit as u8 || f.body.len() != HEADER_LEN {
        return Err(WireError::bare(ErrorCode::BAD_HELLO));
    }

    let version = u16::from_be_bytes([f.body[0], f.body[1]]);
    let peer_features = u32::from_be_bytes(f.body[2..6].try_into().unwrap());
    let max_frame = u32::from_be_bytes(f.body[6..10].try_into().unwrap()) as usize;
    let window = u32::from_be_bytes(f.body[10..14].try_into().unwrap());
    let max_streams = u32::from_be_bytes(f.body[14..18].try_into().unwrap());

    if version != WIRE_VERSION {
        return Err(WireError::bare(ErrorCode::VERSION_MISMATCH));
    }
    if !(MIN_MAX_FRAME..=MAX_FRAME_BYTES).contains(&max_frame) {
        return Err(WireError::msg(ErrorCode::BAD_HELLO, "MAX_FRAME"));
    }
    if !(MIN_STREAM_WINDOW..=MAX_STREAM_WINDOW).contains(&window) {
        return Err(WireError::msg(ErrorCode::BAD_HELLO, "STREAM_WINDOW"));
    }

    if !(1..=MAX_STREAMS).contains(&max_streams) {
        return Err(WireError::msg(ErrorCode::BAD_HELLO, "MAX_STREAMS"));
    }
    let negotiated = config.features & peer_features;
    if (negotiated & config.required_features) != config.required_features
        || (config.strict_features && negotiated != config.features)
    {
        return Err(WireError::msg(ErrorCode::BAD_HELLO, "FEATURES"));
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
                Some(core.config.handshake_timeout),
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
                core.request_stop(WireError::msg(ErrorCode::READ_CLOSED, reason))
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
                                core.request_stop(WireError::bare(ErrorCode::PING_TIMEOUT));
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
            core.request_stop(WireError::bare(ErrorCode::CERT_EXPIRED));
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
        self.proto.tls_context.is_client
    }

    /// Negotiated feature bits.
    pub fn features(&self) -> u32 {
        self.proto.hello.negotiated_features
    }

    pub async fn establish<IO>(
        tls_stream: IO,
        config: TransportConfig,
        tls: TlsContext,
    ) -> Result<Self, WireError>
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
            registry,
            config.tunnel_write_queue.max(19),
            config.write_timeout,
        );

        // stop events
        let (stop_tx, stop_rx) = watch::channel(None::<WireError>);
        let (close_tx, close_rx) = watch::channel(false);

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
                return Err(WireError::bare(ErrorCode::HANDSHAKE_TIMEOUT));
            }
        };

        let core = Arc::new(SessionCore {
            config: config,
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
            tls_context: tls,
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
                .unwrap_or_else(|| WireError::msg(ErrorCode::CLOSED, "STOPPED"));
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

    pub async fn close(&self, reason: &str) {
        self.proto
            .request_stop(WireError::msg(ErrorCode::CLOSED, reason));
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
                *v = Some(WireError::bare(ErrorCode::CLOSED));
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
