use bytes::Bytes;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::frame::{
    FIXED_OVERHEAD, Frame, FrameRegistry, FrameSpec, HEADER_LEN, MAX_FRAME_BYTES, PROLOGUE_LEN,
    decode_tail, encode_frame,
};
use aegis_types::error::{AegisError, ErrorCode};

/// Outcome of a single `read_frame` call.
pub enum RecvOutcome {
    /// A complete frame.
    Frame(Frame),
    /// The connection is closed. The string is a short reason token
    /// (`"eof"`, `"idle_timeout"`, `"connection"`).
    Closed(&'static str),
}

pub struct FrameReader<R> {
    reader: R,
    registry: FrameRegistry,
    closed: Option<&'static str>,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn new(reader: R, registry: FrameRegistry) -> Self {
        Self {
            reader,
            registry,
            closed: None,
        }
    }
    async fn read_exact_bounded(
        &mut self,
        buf: &mut [u8],
        deadline: Option<Instant>,
        at_frame_boundary: bool,
    ) -> Result<Option<&'static str>, AegisError> {
        let mut read = 0usize;
        while read < buf.len() {
            let fut = self.reader.read(&mut buf[read..]);
            let res = match deadline {
                None => fut.await,
                Some(dl) => {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        if at_frame_boundary && read == 0 {
                            self.closed = Some("idle_timeout");
                            return Ok(self.closed);
                        }
                        self.closed = Some("frame_timeout");
                        return Err(AegisError::msg(
                            ErrorCode::FRAME_TIMEOUT,
                            format!("{read}/ {}", buf.len()),
                        ));
                    }
                    match tokio::time::timeout(rem, fut).await {
                        Ok(r) => r,
                        Err(_) => {
                            if at_frame_boundary && read == 0 {
                                self.closed = Some("idle_timeout");
                                return Ok(self.closed);
                            }
                            self.closed = Some("frame_timeout");
                            return Err(AegisError::msg(
                                ErrorCode::FRAME_TIMEOUT,
                                format!("{read}/ {}", buf.len()),
                            ));
                        }
                    }
                }
            };

            match res {
                Ok(0) => {
                    if at_frame_boundary && read == 0 {
                        self.closed = Some("eof");
                        return Ok(self.closed);
                    }
                    self.closed = Some("protocol");
                    return Err(AegisError::msg(
                        ErrorCode::TRUNCATED,
                        format!("{read}/ {}", buf.len()),
                    ));
                }
                Ok(n) => read += n,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    self.closed = Some("unexpected_eof");
                    return Err(AegisError::msg(
                        ErrorCode::PEER_EOF,
                        "peer closed without TLS close_notify",
                    ));
                }
                Err(_) => {
                    self.closed = Some("connection");
                    return Ok(self.closed);
                }
            }
        }
        Ok(None)
    }

    pub async fn read_frame(
        &mut self,
        idle_timeout: Option<Duration>,
        frame_timeout: Option<Duration>,
        max_payload: usize,
    ) -> Result<RecvOutcome, AegisError> {
        if let Some(reason) = self.closed {
            return Ok(RecvOutcome::Closed(reason));
        }

        let idle_dl = idle_timeout.map(|d| Instant::now() + d);
        let mut prefix = [0u8; HEADER_LEN];
        if let Some(reason) = self.read_exact_bounded(&mut prefix, idle_dl, true).await? {
            return Ok(RecvOutcome::Closed(reason));
        }

        let payload_len = u32::from_be_bytes(prefix) as usize;
        let limit = max_payload.min(MAX_FRAME_BYTES);
        if !(FIXED_OVERHEAD..=limit).contains(&payload_len) {
            self.closed = Some("protocol");
            return Err(AegisError::msg(
                ErrorCode::BAD_PAYLOAD_LENGTH,
                payload_len.to_string(),
            ));
        }

        let frame_dl = frame_timeout.map(|d| Instant::now() + d);
        let mut prologue = [0u8; PROLOGUE_LEN];
        if let Some(reason) = self
            .read_exact_bounded(&mut prologue, frame_dl, false)
            .await?
        {
            return Ok(RecvOutcome::Closed(reason));
        }

        let ty = prologue[0];
        let flags = u16::from_be_bytes([prologue[1], prologue[2]]);
        let stream_id = u32::from_be_bytes([prologue[3], prologue[4], prologue[5], prologue[6]]);
        let token_len =
            u32::from_be_bytes([prologue[7], prologue[8], prologue[9], prologue[10]]) as usize;

        let spec: FrameSpec = match self.registry.require(ty) {
            Ok(s) => s.clone(),
            Err(e) => {
                self.closed = Some("protocol");
                return Err(e);
            }
        };

        if let Err(e) = spec.validate_header(flags, stream_id, token_len, payload_len) {
            self.closed = Some("protocol");
            return Err(e);
        }

        let mut tail = vec![0u8; payload_len - PROLOGUE_LEN];
        if let Some(reason) = self.read_exact_bounded(&mut tail, frame_dl, false).await? {
            return Ok(RecvOutcome::Closed(reason));
        }

        match decode_tail(
            ty,
            flags,
            stream_id,
            token_len,
            payload_len,
            Bytes::from(tail),
            &spec,
        ) {
            Ok(r) => Ok(RecvOutcome::Frame(r)),
            Err(e) => {
                self.closed = Some("protocol");
                Err(e)
            }
        }
    }
}

pub struct WriteJob {
    pub frame: Frame,
    pub timeout: Option<Duration>,

    pub replay: oneshot::Sender<Result<(), AegisError>>,
}

pub struct FrameWriter {
    tx: mpsc::Sender<WriteJob>,
    registry: FrameRegistry,
    closed: AtomicBool,
}

async fn write_loop<W: AsyncWrite + Unpin>(
    mut io: W,
    mut rx: mpsc::Receiver<WriteJob>,
    writer: Arc<FrameWriter>,
    default_timeout: Duration,
) {
    while let Some(job) = rx.recv().await {
        let encoded = encode_frame(&job.frame, &writer.registry);

        let result = match encoded {
            Ok(bytes) => {
                let limit = job.timeout.unwrap_or(default_timeout);
                match tokio::time::timeout(limit, async {
                    io.write_all(&bytes).await?;
                    io.flush().await
                })
                .await
                {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(e)) => Err(AegisError::msg(ErrorCode::WRITER_EXITED, e.to_string())),
                    Err(_) => Err(AegisError::bare(ErrorCode::WRITE_TIMEOUT)),
                }
            }
            Err(e) => Err(e),
        };

        if result.is_err() {
            writer.closed.store(true, Ordering::Release);
        }

        let _ = job.replay.send(result.clone());
        if result.is_err() {
            return;
        }
    }

    let _ = io.shutdown().await;
}

impl FrameWriter {
    pub fn new<W>(
        io: W,
        registry: FrameRegistry,
        queue: usize,
        default_timeout: Duration,
    ) -> (Arc<Self>, JoinHandle<()>)
    where
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let (tx, rx) = mpsc::channel(queue);
        let writer = Arc::new(Self {
            tx,
            registry,
            closed: AtomicBool::new(false),
        });
        let task = tokio::spawn(write_loop(io, rx, writer.clone(), default_timeout));

        (writer, task)
    }
    pub async fn write_frame(
        &self,
        frame: &Frame,
        timeout: Option<Duration>,
    ) -> Result<(), AegisError> {
        if self.is_closed() {
            return Err(AegisError::bare(ErrorCode::WRITER_EXITED));
        }
        let (replay, rx) = oneshot::channel();

        self.tx
            .send(WriteJob {
                frame: frame.clone(),
                timeout,
                replay,
            })
            .await
            .map_err(|_| AegisError::bare(ErrorCode::WRITER_EXITED))?;
        rx.await
            .map_err(|_| AegisError::bare(ErrorCode::WRITER_EXITED))?
    }

    pub async fn shutdown(&self, timeout: Duration) {
        self.closed.store(true, Ordering::Release);
        let _ = tokio::time::timeout(timeout, async {}).await;
    }
    /// True once the writer has failed or been shut down.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

pub trait DynFrameWriter: Send + Sync {
    fn write_boxed<'a>(
        &'a self,
        frame: &'a Frame,
        timeout: Option<Duration>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AegisError>> + Send + 'a>>;

    fn shutdown_boxed<'a>(
        &'a self,
        timeout: Duration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>>;
    fn is_closed(&self) -> bool;
}

impl DynFrameWriter for FrameWriter {
    fn is_closed(&self) -> bool {
        self.is_closed()
    }

    fn shutdown_boxed<'a>(
        &'a self,
        timeout: Duration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(self.shutdown(timeout))
    }

    fn write_boxed<'a>(
        &'a self,
        frame: &'a Frame,
        timeout: Option<Duration>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AegisError>> + Send + 'a>>
    {
        Box::pin(self.write_frame(frame, timeout))
    }
}
