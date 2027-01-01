//! Helpers only. Everything here exists so tests read like sentences.

use std::sync::Arc;
use std::time::Duration;

use aegis::svid_gen::TestPki;
use aegis_crypto::Role;
use aegis_proto::session::Session;
use aegis_tls::{
    Endpoint, KxPolicy, Materials, Mode as TlsMode, SpiffeAdapter, authorize_id,
    authorize_member_of,
};
use bytes::Bytes;

use tokio::time::timeout;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
pub const TRUST_DOMAIN: &str = "aegis.internal";
pub const SERVER_ID: &str = "spiffe://aegis.internal/ns/prod/sa/server";
pub const CLIENT_ID: &str = "spiffe://aegis.internal/ns/prod/sa/client";
pub const CONTEXT: &[u8] = b"aegis-prod-v1";
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default timeout for test I/O. Generous: flow-control is what we test, not speed.
pub const TIMEOUT: Option<Duration> = Some(Duration::from_secs(5));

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

// ---- session pair over an in-memory pipe: no TLS, no TCP, no ports ----

pub async fn session_pair(pki: &TestPkiMaterial) -> Result<(Arc<Session>, Arc<Session>)> {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);

    let client_ep = pki.client_endpoint()?;
    let server_ep = pki.server_endpoint()?;

    let (client_conn, server_conn) = tokio::try_join!(
        async {
            let conn = timeout(HANDSHAKE_TIMEOUT, client_ep.handshake(client_io)).await??;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(conn)
        },
        async {
            let conn = timeout(HANDSHAKE_TIMEOUT, server_ep.handshake(server_io)).await??;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(conn)
        }
    )?;

    let (client, server) = tokio::join!(
        Session::establish(client_conn),
        Session::establish(server_conn),
    );

    let client = client?;
    let server = server?;
    Ok((Arc::new(client), Arc::new(server)))
}

// ---- echo server: replies with what it gets, then sends EOF ----

pub async fn echo_server(session: Arc<Session>) {
    while let Ok(stream) = session.accept(TIMEOUT).await {
        tokio::spawn(async move {
            while let Ok(Some(chunk)) = stream.recv(TIMEOUT).await {
                let _ = stream.send(chunk, false, TIMEOUT).await;
            }
            let _ = stream.send_final(Bytes::new(), TIMEOUT).await;
        });
    }
}

pub fn payload(len: usize, fill: u8) -> Bytes {
    Bytes::from(vec![fill; len])
}
