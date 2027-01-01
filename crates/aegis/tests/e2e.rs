mod common;

use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;

use common::{TIMEOUT, echo_server, payload, session_pair};

use crate::common::TestPkiMaterial;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn echo_round_trip_over_single_stream() {
    let pki = TestPkiMaterial::new();

    let (client, server) = session_pair(&pki).await.unwrap();
    tokio::spawn(echo_server(server));

    let stream = client
        .open_stream("echo", Bytes::new(), Bytes::new(), Bytes::new(), TIMEOUT)
        .await
        .unwrap();

    stream
        .send(payload(4096, 0xAB), false, TIMEOUT)
        .await
        .unwrap();
    stream.send_final(Bytes::new(), TIMEOUT).await.unwrap();

    let got = stream.recv_all(1 << 20, TIMEOUT).await.unwrap();
    assert_eq!(got, payload(4096, 0xAB));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_streams_keep_payloads_isolated() {
    let pki = TestPkiMaterial::new();

    let (client, server) = session_pair(&pki).await.unwrap();
    tokio::spawn(echo_server(server));

    const N: usize = 16;
    let mut tasks = Vec::new();
    for i in 0..N {
        let client = client.clone();
        tasks.push(tokio::spawn(async move {
            let fill = 0x10 + i as u8;
            let stream = client
                .open_stream("echo", Bytes::new(), Bytes::new(), Bytes::new(), TIMEOUT)
                .await
                .unwrap();
            stream
                .send(payload(1024, fill), true, TIMEOUT)
                .await
                .unwrap();
            let got = stream.recv_all(1 << 20, TIMEOUT).await.unwrap();
            // Every stream must get back exactly its own bytes — no mixing.
            assert_eq!(got, payload(1024, fill), "stream {i} got wrong data");
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_finishes_within_deadline() {
    let pki = TestPkiMaterial::new();

    let (client, _server) = session_pair(&pki).await.unwrap();
    let started = Instant::now();
    client.close("test").await;
    let elapsed = started.elapsed();

    assert!(elapsed < Duration::from_secs(2), "close took {elapsed:?}");
    assert!(client.is_closed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recv_timeout_fires_when_peer_silent() {
    let pki = TestPkiMaterial::new();

    let (client, _server) = session_pair(&pki).await.unwrap();
    let stream = client
        .open_stream("silent", Bytes::new(), Bytes::new(), Bytes::new(), TIMEOUT)
        .await
        .unwrap();

    let res = stream.recv(Some(Duration::from_millis(100))).await;
    assert!(res.is_err(), "recv must time out on a silent peer");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_stream_reports_reset_on_recv() {
    let pki = TestPkiMaterial::new();

    let (client, _server) = session_pair(&pki).await.unwrap();
    let stream = client
        .open_stream("x", Bytes::new(), Bytes::new(), Bytes::new(), TIMEOUT)
        .await
        .unwrap();

    stream.cancel("test-cancel");
    let err = stream.recv(TIMEOUT).await.unwrap_err();
    assert_eq!(err.code, aegis_types::error::ErrorCode::RESET);
}
