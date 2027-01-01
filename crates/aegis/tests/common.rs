//! Helpers only. Everything here exists so tests read like sentences.

use std::sync::Arc;
use std::time::Duration;

use aegis_crypto::{Role, StreamSigner};
use aegis_proto::session::{Session, TlsContext};
use bytes::Bytes;

/// Default timeout for test I/O. Generous: flow-control is what we test, not speed.
pub const TIMEOUT: Option<Duration> = Some(Duration::from_secs(5));

// ---- deterministic signer: same input -> same MAC, no real crypto ----

fn fnv(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn mac_for(sid: u32, seq: u64, fin: bool, data: &[u8]) -> [u8; 32] {
    let mut mac = [0u8; 32];
    let seed = fnv(&sid.to_be_bytes()) ^ fnv(&seq.to_be_bytes()) ^ fnv(&[fin as u8]) ^ fnv(data);
    mac[..8].copy_from_slice(&seed.to_be_bytes());
    mac // NOT secure — fine for tests, catches corruption
}

pub struct TestSigner;

// Adjust the MAC type if your StreamSigner trait uses something other than [u8; 32].
impl StreamSigner for TestSigner {
    fn sign(
        &self,
        sid: u32,
        seq: u64,
        fin: bool,
        data: &[u8],
    ) -> Result<[u8; 32], aegis_types::error::AegisError> {
        Ok(mac_for(sid, seq, fin, data))
    }
    fn verify(
        &self,
        sid: u32,
        seq: u64,
        fin: bool,
        data: &[u8],
        mac: &[u8],
    ) -> Result<(), aegis_types::error::AegisError> {
        if mac == mac_for(sid, seq, fin, data) {
            Ok(())
        } else {
            Err(aegis_types::error::AegisError::bare(
                aegis_types::error::ErrorCode::VERIFY_FAILED,
            ))
        }
    }
}

// ---- session pair over an in-memory pipe: no TLS, no TCP, no ports ----

pub async fn session_pair() -> (Arc<Session>, Arc<Session>) {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);

    let mk_ctx = |role| TlsContext {
        not_after: 0,
        clock_skew: Duration::ZERO,
        role,
    };

    let client = tokio::spawn(Session::establish(
        client_io,
        mk_ctx(Role::Client),
        Arc::new(TestSigner),
    ));
    let server = tokio::spawn(Session::establish(
        server_io,
        mk_ctx(Role::Server),
        Arc::new(TestSigner),
    ));

    let client = client.await.unwrap().expect("client session");
    let server = server.await.unwrap().expect("server session");
    (Arc::new(client), Arc::new(server))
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
