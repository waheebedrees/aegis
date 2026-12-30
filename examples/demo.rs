//! End-to-end demo of `TlsConnection` over an in-memory duplex.
//!
//! Run with:
//!     cargo run --example tls_demo

use aegis_crypto::Role;
use aegis_crypto::{DerMaterials, Endpoint, KxPolicy, Mode, SpiffeAdapter, authorize_id};
use aegis_tls::{
    
}
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use std::error::Error;
use tokio::io::duplex;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

use time::{Duration, OffsetDateTime};

fn leaf_params(spiffe_uri: &str, is_client: bool) -> Result<CertificateParams> {
    let mut p = CertificateParams::new(vec![])?;

    p.distinguished_name.push(DnType::CommonName, "workload");

    // Required by the strict verifier: emit basicConstraints CA=FALSE.
    p.is_ca = IsCa::ExplicitNoCa;

    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];

    p.extended_key_usages = if is_client {
        vec![ExtendedKeyUsagePurpose::ClientAuth]
    } else {
        vec![ExtendedKeyUsagePurpose::ServerAuth]
    };

    p.subject_alt_names = vec![SanType::URI(spiffe_uri.try_into()?)];

    // The strict parser accepts only 1970..=2199 and requires the certificate
    // to be valid at Endpoint construction and handshake time.
    let now = OffsetDateTime::now_utc();
    p.not_before = now - Duration::minutes(5);
    p.not_after = now + Duration::days(30);

    Ok(p)
}

fn ca_params() -> Result<CertificateParams> {
    let mut p = CertificateParams::new(vec![])?;
    p.distinguished_name
        .push(DnType::CommonName, "Aegis Demo CA");
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    Ok(p)
}

#[tokio::main]
async fn main() -> Result<()> {
    // ---- 1. Issue certificates -----------------------------------------
    let ca_key = KeyPair::generate()?;
    let ca_params = ca_params()?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let ca_der = ca_cert.der().to_vec();

    // rcgen 0.14: bundle CA params + signing key into an Issuer handle.
    let ca_issuer = Issuer::from_params(&ca_params, ca_key);

    let client_key = KeyPair::generate()?;
    let client_cert =
        leaf_params("spiffe://example.org/client", true)?.signed_by(&client_key, &ca_issuer)?;
    let client_der = client_cert.der().to_vec();
    let client_key_der = client_key.serialize_der();

    let server_key = KeyPair::generate()?;
    let server_cert =
        leaf_params("spiffe://example.org/server", false)?.signed_by(&server_key, &ca_issuer)?;
    let server_der = server_cert.der().to_vec();
    let server_key_der = server_key.serialize_der();

    // ---- 2. Adapters ---------------------------------------------------
    let client_adapter = SpiffeAdapter::new(
        "spiffe://example.org/client",
        "example.org",
        Some("spiffe://example.org/server"),
        authorize_id("spiffe://example.org/server")?,
    )?;
    let server_adapter = SpiffeAdapter::new(
        "spiffe://example.org/server",
        "example.org",
        Some("spiffe://example.org/client"),
        authorize_id("spiffe://example.org/client")?,
    )?;

    // ---- 3. Endpoints --------------------------------------------------
    let client_ep = Endpoint::from_der(
        Role::Client,
        Mode::E2e,
        KxPolicy::HybridFirst,
        client_adapter,
        DerMaterials {
            roots_der: &[ca_der.as_slice()],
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
        DerMaterials {
            roots_der: &[ca_der.as_slice()],
            chain_der: &[server_der.as_slice()],
            key_pkcs8_der: server_key_der.as_slice(),
        },
        b"demo-context",
    )?;

    // ---- 4. Handshake over an in-memory duplex -------------------------
    let (client_io, server_io) = duplex(64 * 1024);
    let (client_res, server_res) = tokio::join!(
        client_ep.handshake(client_io),
        server_ep.handshake(server_io),
    );
    let mut client = client_res?;
    let mut server = server_res?;

    println!("handshake complete");
    println!("  client sees peer : {}", client.peer_id());
    println!("  server sees peer : {}", server.peer_id());
    println!("  ALPN             : {}", client.alpn());
    println!("  negotiated KX    : {:?}", client.negotiated_kx_group());
    println!(
        "  channel binding match: {}",
        client.verify_channel_binding(server.channel_binding())
    );

    // ---- 5. Ping-pong chunk --------------------------------------------
    let mut scratch = vec![0u8; 4096];
    let (seq_out, chunk_in) = tokio::try_join!(
        client.write_chunk(1, false, b"ping"),
        server.read_chunk(&mut scratch),
    )?;

    println!(
        "client->server: seq {} | got stream {} seq {} fin={} len={}: {:?}",
        seq_out,
        chunk_in.stream_id,
        chunk_in.seq,
        chunk_in.fin,
        chunk_in.len,
        String::from_utf8_lossy(&scratch[..chunk_in.len]),
    );

    let mut scratch2 = vec![0u8; 4096];
    let (seq_out2, chunk_in2) = tokio::try_join!(
        server.write_chunk(1, true, b"pong"),
        client.read_chunk(&mut scratch2),
    )?;
    println!(
        "server->client: seq {} | got stream {} seq {} fin={} len={}: {:?}",
        seq_out2,
        chunk_in2.stream_id,
        chunk_in2.seq,
        chunk_in2.fin,
        chunk_in2.len,
        String::from_utf8_lossy(&scratch2[..chunk_in2.len]),
    );

    println!("demo complete");
    Ok(())
}
