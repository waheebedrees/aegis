use std::sync::Arc;
use std::time::Duration;

use aegis_crypto::Role;
use aegis_tls::{
    Endpoint, KxPolicy, Materials, Mode, SpiffeAdapter, authorize_id, authorize_member_of,
};

use aegis_proto::session::{Session, Stream, TlsContext};
use bytes::Bytes;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

pub mod svid_gen;
use svid_gen::TestPki;

const SERVER_ID: &str = "spiffe://aegis.internal/ns/prod/sa/server";
const CLIENT_ID: &str = "spiffe://aegis.internal/ns/prod/sa/client";
const TRUST_DOMAIN: &str = "aegis.internal";
const MAX_CONCURRENT_HANDSHAKES: usize = 256;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[tokio::main]
async fn main() -> Result<()> {
    let pki = TestPki::new();
    let (client_der, client_key_der) = pki.issue(CLIENT_ID, Role::Client);
    let (server_der, server_key_der) = pki.issue(SERVER_ID, Role::Server);
    let client_adapter = SpiffeAdapter::new(
        CLIENT_ID,
        TRUST_DOMAIN,
        Some(SERVER_ID),
        authorize_id(SERVER_ID)?,
    )?;
    let authorizer = authorize_member_of(&format!("spiffe://{TRUST_DOMAIN}"))?;

    let server_adapter = SpiffeAdapter::new(SERVER_ID, TRUST_DOMAIN, Some(CLIENT_ID), authorizer)?;

    let client_ep = Endpoint::from_der(
        Role::Client,
        Mode::E2e,
        KxPolicy::HybridFirst,
        client_adapter,
        Materials {
            roots_der: &[pki.ca_der()],
            chain_der: &[client_der.as_slice()],
            key_pkcs8_der: client_key_der.as_slice(),
        },
        b"demo-context",
    )?;
    let server_ep = Endpoint::from_der(
        Role::Server,
        Mode::E2e,
        KxPolicy::HybridFirst,
        server_adapter,
        Materials {
            roots_der: &[pki.ca_der()],
            chain_der: &[server_der.as_slice()],
            key_pkcs8_der: server_key_der.as_slice(),
        },
        b"demo-context",
    )?;

    // ---- 8. Bind + accept loop ----
    let listener = TcpListener::bind("127.0.0.1:8443").await?;
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));
    eprintln!("aegis-server listening on 127.0.0.1:8443");
    let server_ep = Arc::new(server_ep);
    let client_ep = Arc::new(client_ep);

    // Spawn a test client against the live TCP listener
    let client_task = tokio::spawn(async move {
        let socket = TcpStream::connect("127.0.0.1:8443").await?;
        let conn = client_ep.handshake(socket).await?;
        println!(
            "[client] TCP handshake OK -> peer={}, alpn={}, kx={:?}",
            conn.peer_id(),
            conn.alpn(),
            conn.negotiated_kx_group()
        );

        let signer = conn.signer();
        let role = conn.role();
        let not_after = conn.not_after();
        let peer_id = conn.peer_id().to_owned();
        let binding = *conn.channel_binding(); // for higher-layer binding if needed
        let stream = conn.stream; // move last

        let tls_ctx = TlsContext {
            not_after,
            clock_skew: Duration::from_secs(60),
            role,
        };

        let session = Session::establish(stream, tls_ctx, signer).await?;

        println!("client role: {:?}", session.is_client());
        // ---- 9. Open a stream and exchange data ----
        let stream = session
            .open_stream(
                "echo",                       // kind
                Bytes::from_static(b"hello"), // initial payload (POP body)
                Bytes::new(),                 // token — depends on your auth scheme
                Bytes::new(),                 // pop
                Some(Duration::from_secs(10)),
            )
            .await?;
        eprintln!("client :stream {peer_id}: {}", stream.stream_id());
        eprintln!("client: sending");

        stream
            .send(
                Bytes::from_static(b"request-body"),
                true,
                Some(Duration::from_secs(10)),
            )
            .await?;
        eprintln!("client: sent, waiting for response");

        let response = stream
            .recv_all(1_048_576, Some(Duration::from_secs(30)))
            .await?;

        println!(
            "peer={peer_id} binding={:02x}{:02x}.. response={:?}",
            binding[0], binding[1], response
        );

        session.close("done").await;

        // Optional: keep alive briefly or drop cleanly
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    });

    // Accept the test client connection
    let permit = sem.clone().acquire_owned().await?;
    let (socket, peer) = listener.accept().await?;
    let ep = server_ep.clone();
    let server_task = tokio::spawn(async move {
        let _permit = permit;
        if let Err(e) = handle_connection(socket, ep).await {
            eprintln!("conn {peer}: {e}");
        }
    });

    client_task.await??;
    server_task.await?;
    Ok(())
}

async fn handle_connection(socket: TcpStream, endpoint: Arc<Endpoint>) -> Result<()> {
    let conn = endpoint.handshake(socket).await?;

    println!(
        "[server] TCP handshake OK <- peer={}, alpn={}, kx={:?}",
        conn.peer_id(),
        conn.alpn(),
        conn.negotiated_kx_group()
    );

    let signer = conn.signer();
    let role = conn.role();
    let not_after = conn.not_after();
    let peer_id = conn.peer_id().to_owned();
    let binding = *conn.channel_binding(); // for higher-layer binding if needed
    let stream = conn.stream; // move last

    let tls_ctx = TlsContext {
        not_after,
        clock_skew: Duration::from_secs(60),
        role,
    };

    let session = Session::establish(stream, tls_ctx, signer).await?;

    println!("server role: {:?}", session.is_client());

    // Accept streams.
    loop {
        let stream = match session.accept(Some(Duration::from_secs(30))).await {
            Ok(s) => s,
            Err(e) => {
                eprintln!("accept closed: {e}");
                break;
            }
        };
        eprintln!("stream {peer_id}: {}", stream.stream_id());

        let peer_id = peer_id.clone();
        let _ = binding; // use if the app needs channel binding
        tokio::spawn(async move {
            if let Err(e) = handle_stream(stream, &peer_id).await {
                eprintln!("stream {peer_id}: {e}");
            }
        });
    }
    Ok(())
}

async fn handle_stream(stream: Arc<Stream>, peer_id: &str) -> Result<()> {
    while let Some(chunk) = stream.recv(Some(Duration::from_secs(30))).await? {
        stream
            .send(chunk, false, Some(Duration::from_secs(10)))
            .await?;
    }

    // Signal EOF to the client so `recv_all` completes
    stream
        .send(Bytes::new(), true, Some(Duration::from_secs(10)))
        .await?;

    eprintln!("stream {peer_id}: {} done", stream.stream_id());
    stream.aclose(Some(Duration::from_secs(5))).await?;
    Ok(())
}
