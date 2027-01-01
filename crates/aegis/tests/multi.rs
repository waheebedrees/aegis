#![allow(dead_code)]

use aegis::svid_gen::TestPki;
use aegis_types::ErrorCode;

use std::net::SocketAddr;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use aegis_crypto::Role;
use aegis_proto::session::{Session, Stream, TlsContext};
use aegis_tls::{
    Endpoint, KxPolicy, Materials, Mode as TlsMode, SpiffeAdapter, authorize_id,
    authorize_member_of,
};
use aegis_types::error::AegisError;
use bytes::{Bytes, BytesMut};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{sleep, timeout};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub const TRUST_DOMAIN: &str = "aegis.internal";
pub const SERVER_ID: &str = "spiffe://aegis.internal/ns/prod/sa/server";
pub const CLIENT_ID: &str = "spiffe://aegis.internal/ns/prod/sa/client";
pub const CONTEXT: &[u8] = b"aegis-prod-v1";

pub const IO_TIMEOUT: Duration = Duration::from_secs(30);
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
pub const ACCEPT_IDLE: Duration = Duration::from_secs(30);
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(20);

/// One CA per test server. Both endpoints MUST use the same `TestPkiMaterial`.
#[derive(Clone)]
pub struct TestPkiMaterial {
    ca: Vec<u8>,
    server_der: Vec<u8>,
    server_key: Vec<u8>,
    client_der: Vec<u8>,
    client_key: Vec<u8>,
}

impl TestPkiMaterial {
    pub fn new() -> Self {
        let pki = TestPki::new();
        let (server_der, server_key) = pki.issue(SERVER_ID, Role::Server);
        let (client_der, client_key) = pki.issue(CLIENT_ID, Role::Client);

        Self {
            ca: pki.ca_der().to_vec(),
            server_der: server_der.as_slice().to_vec(),
            server_key: server_key.as_slice().to_vec(),
            client_der: client_der.as_slice().to_vec(),
            client_key: client_key.as_slice().to_vec(),
        }
    }

    pub fn server_endpoint(&self) -> Result<Arc<Endpoint>> {
        let authorizer = authorize_member_of(&format!("spiffe://{TRUST_DOMAIN}"))?;
        let adapter = SpiffeAdapter::new(SERVER_ID, TRUST_DOMAIN, Some(CLIENT_ID), authorizer)?;

        let ep = Endpoint::from_der(
            Role::Server,
            TlsMode::E2e,
            KxPolicy::HybridFirst,
            adapter,
            Materials {
                roots_der: &[self.ca.as_slice()],
                chain_der: &[self.server_der.as_slice()],
                key_pkcs8_der: self.server_key.as_slice(),
            },
            CONTEXT,
        )?;
        Ok(Arc::new(ep))
    }

    pub fn client_endpoint(&self) -> Result<Arc<Endpoint>> {
        let adapter = SpiffeAdapter::new(
            CLIENT_ID,
            TRUST_DOMAIN,
            Some(SERVER_ID),
            authorize_id(SERVER_ID)?,
        )?;

        let ep = Endpoint::from_der(
            Role::Client,
            TlsMode::E2e,
            KxPolicy::HybridFirst,
            adapter,
            Materials {
                roots_der: &[self.ca.as_slice()],
                chain_der: &[self.client_der.as_slice()],
                key_pkcs8_der: self.client_key.as_slice(),
            },
            CONTEXT,
        )?;
        Ok(Arc::new(ep))
    }
}

pub async fn connect(pki: &TestPkiMaterial, addr: SocketAddr) -> Result<Session> {
    let ep = pki.client_endpoint()?;
    let socket = TcpStream::connect(addr).await?;
    socket.set_nodelay(true)?;

    let conn = timeout(HANDSHAKE_TIMEOUT, ep.handshake(socket)).await??;
    let signer = conn.signer();
    let role = conn.role();
    let not_after = conn.not_after();
    let stream = conn.stream; // move last

    let tls = TlsContext {
        not_after,
        clock_skew: Duration::from_secs(60),
        role,
    };

    Ok(timeout(HANDSHAKE_TIMEOUT, Session::establish(stream, tls, signer)).await??)
}

pub async fn send_all(
    stream: &Arc<Stream>,
    mut data: Bytes,
    fin: bool,
) -> std::result::Result<(), AegisError> {
    let max = stream.max_chunk();
    if max == 0 {
        return Err(AegisError::msg(ErrorCode::BAD_CHUNK, "max_chunk=0"));
    }

    while data.len() > max {
        stream
            .send(data.split_to(max), false, Some(IO_TIMEOUT))
            .await?;
    }
    if fin || !data.is_empty() {
        stream.send(data, fin, Some(IO_TIMEOUT)).await?;
    }
    Ok(())
}

pub struct CancelUnlessDone<'a>(pub &'a Arc<Stream>);

impl Drop for CancelUnlessDone<'_> {
    fn drop(&mut self) {
        if !self.0.is_done() {
            self.0.cancel("abandoned");
        }
    }
}

#[derive(Clone)]
pub enum ServerMode {
    Echo,
    /// Sleep, then drain the request without echoing it, then send final `ok`.
    DelayedSink {
        hold: Duration,
    },
    /// Signal `started`, wait for `release`, then echo. Used to test draining.
    GatedEcho {
        release: Arc<Notify>,
        started: Arc<AtomicBool>,
    },
}

#[derive(Clone)]
pub struct ServerHooks {
    pub drain_started: Arc<AtomicBool>,
    pub drain_done: Arc<AtomicBool>,
}

impl Default for ServerHooks {
    fn default() -> Self {
        Self {
            drain_started: Arc::new(AtomicBool::new(false)),
            drain_done: Arc::new(AtomicBool::new(false)),
        }
    }
}

pub struct TestServer {
    pub addr: SocketAddr,
    pub shutdown: watch::Sender<bool>,
    pub hooks: ServerHooks,
    pki: TestPkiMaterial,
    task: Option<JoinHandle<Result<()>>>,
}

impl TestServer {
    pub async fn connect(&self) -> Result<Session> {
        connect(&self.pki, self.addr).await
    }

    pub async fn shutdown(mut self) -> Result<()> {
        self.shutdown.send_replace(true);
        let task = self.task.take().expect("server task missing");
        let abort = task.abort_handle();

        match timeout(DRAIN_TIMEOUT + CLOSE_TIMEOUT, task).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(e))) => Err(format!("server failed: {e}").into()),
            Ok(Err(e)) => Err(e.into()),
            Err(_) => {
                abort.abort();
                Err("server shutdown timed out".into())
            }
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.send_replace(true);
        if let Some(t) = &self.task {
            t.abort();
        }
    }
}

pub async fn spawn_server(mode: ServerMode) -> Result<TestServer> {
    spawn_server_with_hooks(mode, ServerHooks::default()).await
}

pub async fn spawn_server_with_hooks(mode: ServerMode, hooks: ServerHooks) -> Result<TestServer> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let pki = TestPkiMaterial::new();
    let ep = pki.server_endpoint()?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task_mode = mode.clone();
    let task_hooks = hooks.clone();

    let task =
        tokio::spawn(
            async move { server_loop(listener, ep, shutdown_rx, task_mode, task_hooks).await },
        );

    Ok(TestServer {
        addr,
        shutdown: shutdown_tx,
        hooks,
        pki,
        task: Some(task),
    })
}

async fn server_loop(
    listener: TcpListener,
    ep: Arc<Endpoint>,
    mut stop: watch::Receiver<bool>,
    mode: ServerMode,
    hooks: ServerHooks,
) -> Result<()> {
    let mut conns: JoinSet<Result<()>> = JoinSet::new();

    loop {
        tokio::select! {
            changed = stop.changed() => {
                let _ = changed;
                if *stop.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (socket, _remote) = accepted?;
                let ep = ep.clone();
                let mode = mode.clone();
                let stop2 = stop.clone();
                conns.spawn(async move {
                    serve_connection(socket, ep, mode, stop2).await
                });
            }
        }

        while let Some(done) = conns.try_join_next() {
            if let Err(e) = done {
                eprintln!("connection task panicked: {e}");
            }
        }
    }

    hooks.drain_started.store(true, Ordering::SeqCst);
    // stop.send_replace(true);

    let drain = async {
        while let Some(done) = conns.join_next().await {
            match done {
                Ok(Ok(())) => {}
                Ok(Err(e)) => eprintln!("connection failed during drain: {e}"),
                Err(e) => eprintln!("connection task panicked during drain: {e}"),
            }
        }
    };

    let _ = timeout(DRAIN_TIMEOUT, drain).await;
    hooks.drain_done.store(true, Ordering::SeqCst);
    Ok(())
}

async fn serve_connection(
    socket: TcpStream,
    ep: Arc<Endpoint>,
    mode: ServerMode,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let conn = timeout(HANDSHAKE_TIMEOUT, ep.handshake(socket)).await??;
    let signer = conn.signer();
    let role = conn.role();
    let not_after = conn.not_after();
    let stream = conn.stream;

    let tls = TlsContext {
        not_after,
        clock_skew: Duration::from_secs(60),
        role,
    };
    let session = Session::establish(stream, tls, signer).await?;

    let mut streams = JoinSet::new();

    loop {
        tokio::select! {
            changed = stop.changed() => {
                let _ = changed;
                break;
            }
            accepted = session.accept(Some(ACCEPT_IDLE)) => {
                match accepted {
                    Ok(s) => {
                        let mode = mode.clone();
                        streams.spawn(async move {
                            handle_stream(s, mode).await;
                        });
                    }
                    Err(e) if e.code == ErrorCode::ACCEPT_TIMEOUT => {}
                    Err(e) => {
                        eprintln!("server accept ended: {e}");
                        break;
                    }
                }
            }
        }

        while let Some(done) = streams.try_join_next() {
            if let Err(e) = done {
                eprintln!("stream task panicked: {e}");
            }
        }
    }

    let drain = async { while streams.join_next().await.is_some() {} };
    let _ = timeout(DRAIN_TIMEOUT, drain).await;

    let _ = timeout(CLOSE_TIMEOUT, session.close("drain")).await;
    Ok(())
}

async fn handle_stream(stream: Arc<Stream>, mode: ServerMode) {
    let _guard = CancelUnlessDone(&stream);

    let res: std::result::Result<(), AegisError> = match mode {
        ServerMode::Echo => echo(&stream).await,
        ServerMode::DelayedSink { hold } => delayed_sink(&stream, hold).await,
        ServerMode::GatedEcho { release, started } => {
            started.store(true, Ordering::SeqCst);
            release.notified().await;
            echo(&stream).await
        }
    };

    if let Err(e) = res {
        eprintln!("server stream {} failed: {e}", stream.stream_id());
    }
}

async fn echo(stream: &Arc<Stream>) -> std::result::Result<(), AegisError> {
    while let Some(chunk) = stream.recv(Some(IO_TIMEOUT)).await? {
        send_all(stream, chunk, false).await?;
    }
    send_all(stream, Bytes::new(), true).await
}

async fn delayed_sink(stream: &Arc<Stream>, hold: Duration) -> std::result::Result<(), AegisError> {
    sleep(hold).await;

    // Drain without allocating a giant BytesMut. Each recv grants credit back.
    while stream.recv(Some(IO_TIMEOUT)).await?.is_some() {}

    send_all(stream, Bytes::from_static(b"ok"), true).await
}

pub async fn wait_active_streams(session: &Session, want: usize, limit: Duration) -> Result<()> {
    let start = Instant::now();
    while session.active_streams() != want {
        if start.elapsed() > limit {
            return Err(format!(
                "active_streams did not become {want}, still {}",
                session.active_streams()
            )
            .into());
        }
        sleep(Duration::from_millis(10)).await;
    }
    Ok(())
}

pub async fn wait_flag(flag: &AtomicBool, limit: Duration) -> Result<()> {
    let start = Instant::now();
    while !flag.load(Ordering::SeqCst) {
        if start.elapsed() > limit {
            return Err("flag was not set in time".into());
        }
        sleep(Duration::from_millis(10)).await;
    }
    Ok(())
}

pub fn percentile(sorted: &[Duration], p: f64) -> Duration {
    assert!(!sorted.is_empty());
    let idx = ((sorted.len() - 1) as f64 * p).ceil() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Build a deterministic body containing the stream id so cross-talk is detected.
pub fn tagged_body(sid: u32, len: usize) -> Bytes {
    let mut b = BytesMut::with_capacity(len);
    b.extend_from_slice(format!("sid={sid};").as_bytes());
    b.resize(len, 0xAB);
    b.freeze()
}

use std::error::Error;
use tokio::sync::Semaphore;

type BoxErr = Box<dyn Error + Send + Sync>;

const OPEN_PAYLOAD: &[u8] = b"hello";

fn mib_per_s(bytes: usize, elapsed: Duration) -> f64 {
    bytes as f64 / elapsed.as_secs_f64().max(0.000_001) / (1024.0 * 1024.0)
}

async fn open_echo(
    session: &Arc<aegis_proto::session::Session>,
) -> Result<Arc<aegis_proto::session::Stream>> {
    Ok(session
        .open_stream(
            "echo",
            Bytes::from_static(OPEN_PAYLOAD),
            Bytes::new(),
            Bytes::new(),
            Some(Duration::from_secs(10)),
        )
        .await?)
}

/// Stream multiplex processing + parallelism + aggregate throughput on ONE session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_multiplex_parallelism_and_throughput() -> Result<()> {
    let server = spawn_server(ServerMode::Echo).await?;
    let session = Arc::new(server.connect().await?);

    const STREAMS: usize = 12;
    const BODY: usize = 256 * 1024;
    const IN_FLIGHT: usize = 8;

    let sem = Arc::new(Semaphore::new(IN_FLIGHT));
    let mut tasks = JoinSet::new();
    let started = Instant::now();

    for _ in 0..STREAMS {
        let permit = sem.clone().acquire_owned().await?;
        let session = session.clone();

        tasks.spawn(async move {
            let _permit = permit;
            let s = open_echo(&session).await?;
            let body = tagged_body(s.stream_id(), BODY);

            let (_, response) = tokio::try_join!(
                send_all(&s, body.clone(), true),
                s.recv_all(BODY + 1024, Some(IO_TIMEOUT)),
            )?;

            assert_eq!(response, body, "stream {} got crossed data", s.stream_id());
            Ok::<_, BoxErr>(())
        });
    }

    let mut ok = 0usize;
    while let Some(done) = tasks.join_next().await {
        done??;
        ok += 1;
    }
    assert_eq!(ok, STREAMS);

    wait_active_streams(&session, 0, Duration::from_secs(5)).await?;

    let elapsed = started.elapsed();
    let wire_bytes = ok * BODY * 2; // request + response payload bytes
    eprintln!(
        "multiplex: streams={ok} in_flight={IN_FLIGHT} payload={} MiB elapsed={:?} throughput={:.1} MiB/s",
        wire_bytes / (1024 * 1024),
        elapsed,
        mib_per_s(wire_bytes, elapsed),
    );

    assert!(elapsed < Duration::from_secs(60));
    session.close("multiplex done").await;
    server.shutdown().await?;
    Ok(())
}

/// Concurrent independent sessions/clients.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_sessions_throughput() -> Result<()> {
    let server = spawn_server(ServerMode::Echo).await?;

    const CLIENTS: usize = 6;
    const PER_CLIENT: usize = 3;
    const BODY: usize = 64 * 1024;

    let mut clients = JoinSet::new();
    let started = Instant::now();

    for _ in 0..CLIENTS {
        let _addr = server.addr;
        let pki = {
            // Use TestServer::connect through a tiny wrapper task is awkward here,
            // so expose the same credentials via a fresh session by connecting to addr.
            // TestPkiMaterial is not public by design in this harness.
            // Instead call server.connect() from the parent and clone the session.
        };
        let _ = pki;
    }

    // Simpler: create all sessions in the parent, then run them concurrently.
    let mut sessions = Vec::with_capacity(CLIENTS);
    for _ in 0..CLIENTS {
        sessions.push(Arc::new(server.connect().await?));
    }

    for session in sessions.clone() {
        clients.spawn(async move {
            let mut inner = JoinSet::new();

            for _ in 0..PER_CLIENT {
                let session = session.clone();
                inner.spawn(async move {
                    let s = open_echo(&session).await?;
                    let body = tagged_body(s.stream_id(), BODY);

                    let (_, response) = tokio::try_join!(
                        send_all(&s, body.clone(), true),
                        s.recv_all(BODY + 1024, Some(IO_TIMEOUT)),
                    )?;
                    assert_eq!(response, body);
                    Ok::<_, BoxErr>(())
                });
            }

            while let Some(done) = inner.join_next().await {
                done??;
            }

            wait_active_streams(&session, 0, Duration::from_secs(5)).await?;
            Ok::<_, BoxErr>(())
        });
    }

    while let Some(done) = clients.join_next().await {
        done??;
    }

    let elapsed = started.elapsed();
    let wire_bytes = CLIENTS * PER_CLIENT * BODY * 2;
    eprintln!(
        "concurrent: clients={CLIENTS} streams/client={PER_CLIENT} elapsed={:?} throughput={:.1} MiB/s",
        elapsed,
        mib_per_s(wire_bytes, elapsed),
    );
    assert!(elapsed < Duration::from_secs(60));

    for s in sessions {
        s.close("concurrent done").await;
    }
    server.shutdown().await?;
    Ok(())
}

/// Latency percentiles for small request/response RPCs on one connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn latency_percentiles() -> Result<()> {
    let server = spawn_server(ServerMode::Echo).await?;
    let session = Arc::new(server.connect().await?);

    const N: usize = 100;
    let mut latencies = Vec::with_capacity(N);

    for i in 0..N {
        let s = open_echo(&session).await?;
        let body = Bytes::from(format!("ping-{i}"));
        let t = Instant::now();

        let (_, response) = tokio::try_join!(
            send_all(&s, body.clone(), true),
            s.recv_all(1024, Some(IO_TIMEOUT)),
        )?;
        assert_eq!(response, body);
        latencies.push(t.elapsed());
    }

    latencies.sort();
    let p50 = percentile(&latencies, 0.50);
    let p95 = percentile(&latencies, 0.95);
    let p99 = percentile(&latencies, 0.99);
    eprintln!("latency: n={N} p50={p50:?} p95={p95:?} p99={p99:?}");

    // Loose bound: catches stalls/spins without being CI-clock sensitive.
    assert!(p99 < Duration::from_secs(2), "p99 too high: {p99:?}");

    wait_active_streams(&session, 0, Duration::from_secs(5)).await?;
    session.close("latency done").await;
    server.shutdown().await?;
    Ok(())
}

/// Backpressure: sender must block until the peer starts consuming and returns credit.
///
/// If your MAX_STREAM_WINDOW is > 64 MiB, raise BACKPRESSURE_BYTES.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backpressure_blocks_sender_until_reader_consumes() -> Result<()> {
    const HOLD: Duration = Duration::from_millis(700);
    const BACKPRESSURE_BYTES: usize = 64 * 1024 * 1024;

    let server = spawn_server(ServerMode::DelayedSink { hold: HOLD }).await?;
    let session = Arc::new(server.connect().await?);
    let s = open_echo(&session).await?;

    let chunk = s.max_chunk().min(64 * 1024);
    assert!(chunk > 0, "max_chunk must be positive");

    let chunks = BACKPRESSURE_BYTES.div_ceil(chunk);
    let payload = Bytes::from(vec![0x5A; chunk]);

    let start = Instant::now();
    for _ in 0..chunks {
        s.send(payload.clone(), false, Some(IO_TIMEOUT)).await?;
    }
    s.send(Bytes::new(), true, Some(IO_TIMEOUT)).await?;
    let send_elapsed = start.elapsed();

    let ack = s.recv_all(16, Some(IO_TIMEOUT)).await?;
    assert_eq!(&ack[..], b"ok");

    eprintln!(
        "backpressure: sent={} MiB chunks={} chunk={} elapsed={:?} throughput={:.1} MiB/s",
        BACKPRESSURE_BYTES / (1024 * 1024),
        chunks,
        chunk,
        send_elapsed,
        mib_per_s(BACKPRESSURE_BYTES, send_elapsed),
    );

    assert!(
        send_elapsed >= HOLD.saturating_sub(Duration::from_millis(50)),
        "sender did not block for the delayed reader: {send_elapsed:?}"
    );

    session.close("backpressure done").await;
    server.shutdown().await?;
    Ok(())
}

/// Draining + graceful shutdown hooks + close propagation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn draining_and_graceful_shutdown_hooks() -> Result<()> {
    let release = Arc::new(Notify::new());
    let started = Arc::new(AtomicBool::new(false));
    let hooks = ServerHooks::default();

    let server = spawn_server_with_hooks(
        ServerMode::GatedEcho {
            release: release.clone(),
            started: started.clone(),
        },
        hooks.clone(),
    )
    .await?;

    let session = Arc::new(server.connect().await?);
    let s = open_echo(&session).await?;
    let body = Bytes::from_static(b"drain-me");

    let exchange = tokio::spawn({
        let s = s.clone();
        let body = body.clone();
        async move {
            let (_, response) = tokio::try_join!(
                send_all(&s, body.clone(), true),
                s.recv_all(1024, Some(IO_TIMEOUT)),
            )?;
            assert_eq!(response, body);
            Ok::<_, BoxErr>(())
        }
    });

    wait_flag(&started, Duration::from_secs(5)).await?;
    assert!(started.load(Ordering::SeqCst));

    // Trigger drain while the stream is in-flight.
    server.shutdown.send_replace(true);
    wait_flag(&hooks.drain_started, Duration::from_secs(5)).await?;

    assert!(
        !hooks.drain_done.load(Ordering::SeqCst),
        "drain finished while a stream was still gated"
    );
    sleep(Duration::from_millis(150)).await;
    assert!(
        !hooks.drain_done.load(Ordering::SeqCst),
        "drain did not wait for in-flight stream"
    );

    // Let the server finish the request, then drain should complete and send CLOSE.
    release.notify_one();
    timeout(Duration::from_secs(10), exchange).await???;

    wait_flag(&hooks.drain_done, Duration::from_secs(10)).await?;
    timeout(CLOSE_TIMEOUT, session.wait_closed()).await?;

    assert!(session.is_closed());

    server.shutdown().await?;
    Ok(())
}

/// Explicit stream-limit / cancellation semantics.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_is_bounded_and_does_not_kill_session() -> Result<()> {
    let server = spawn_server(ServerMode::Echo).await?;
    let session = Arc::new(server.connect().await?);

    let s = open_echo(&session).await?;
    s.cancel("test_cancel");

    // The session must stay usable after one stream cancel.
    let s2 = open_echo(&session).await?;
    let body = Bytes::from_static(b"after-cancel");
    let (_, response) = tokio::try_join!(
        send_all(&s2, body.clone(), true),
        s2.recv_all(1024, Some(IO_TIMEOUT)),
    )?;
    assert_eq!(response, body);

    let start = Instant::now();
    let result = session
        .open_stream(
            "echo",
            Bytes::new(),
            Bytes::new(),
            Bytes::new(),
            Some(Duration::from_millis(1)),
        )
        .await;
    let elapsed = start.elapsed();

    match result {
        Ok(stream) => {
            // Fast path: the queue had room, so timeout never fired.
            // That's correct behaviour — 1 ms is plenty for a synchronous op.
            assert!(
                elapsed < Duration::from_millis(50),
                "unexpectedly slow: {elapsed:?}"
            );
            stream.cancel("test cleanup");
        }
        Err(e) => {
            // Timeout path is allowed, but the code must be OPEN_TIMEOUT,
            // not a caller error that got rewritten into it.
            assert_eq!(
                e.code,
                ErrorCode::OPEN_TIMEOUT,
                "caller error was masked as something else: {e}"
            );
        }
    }
    Ok(())
}
