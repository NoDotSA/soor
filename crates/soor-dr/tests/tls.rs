//! TLS between DRs: identities are node keys, pinned by node ID.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::Arc;

use soor_core::NodeKey;
use soor_dr::tls;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn key(n: u8) -> NodeKey {
    NodeKey::from_seed(&[n; 32])
}

/// Runs one TLS exchange; returns the node IDs each side saw, or the
/// client's error.
async fn exchange(
    server: NodeKey,
    client: NodeKey,
    pin: [u8; 32],
) -> Result<([u8; 32], [u8; 32]), String> {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls::server_config(&server).unwrap()));
    let srv = tokio::spawn(async move {
        let (tcp, _) = l.accept().await.unwrap();
        let mut s = acceptor.accept(tcp).await.map_err(|e| e.to_string())?;
        let peer = s.get_ref().1.peer_certificates().unwrap()[0].clone();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).await.map_err(|e| e.to_string())?;
        s.write_all(b"pong").await.map_err(|e| e.to_string())?;
        Ok::<_, String>(tls::node_of(&peer).unwrap())
    });
    let connector = TlsConnector::from(Arc::new(tls::client_config(&client, pin).unwrap()));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("soor-dr").unwrap();
    let mut c = connector
        .connect(name, tcp)
        .await
        .map_err(|e| e.to_string())?;
    let seen_server = tls::node_of(&c.get_ref().1.peer_certificates().unwrap()[0]).unwrap();
    c.write_all(b"ping").await.unwrap();
    let mut b = [0u8; 4];
    c.read_exact(&mut b).await.map_err(|e| e.to_string())?;
    let seen_client = srv.await.unwrap()?;
    Ok((seen_server, seen_client))
}

#[tokio::test]
async fn both_sides_see_each_others_node_id() {
    let (a, b) = (key(1), key(2));
    let (ida, idb) = (a.node_id(), b.node_id());
    let (server, client) = exchange(a, b, ida).await.unwrap();
    assert_eq!((server, client), (ida, idb));
}

#[tokio::test]
async fn a_server_with_another_key_is_refused() {
    let (a, b) = (key(1), key(2));
    let wrong = key(3).node_id();
    assert!(exchange(a, b, wrong).await.is_err());
}

#[test]
fn the_certificate_carries_the_node_key() {
    let k = key(7);
    let (cert, _) = tls::identity(&k).unwrap();
    assert_eq!(tls::node_of(&cert), Some(k.node_id()));
    // Not a certificate at all.
    assert_eq!(
        tls::node_of(&rustls::pki_types::CertificateDer::from(vec![1, 2, 3])),
        None
    );
}

/// Trusts any server (the test only checks the server refuses us).
#[derive(Debug)]
struct TrustAll;

impl rustls::client::danger::ServerCertVerifier for TrustAll {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ED25519]
    }
}

#[tokio::test]
async fn a_client_without_a_certificate_is_refused() {
    let server = key(1);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls::server_config(&server).unwrap()));
    let srv = tokio::spawn(async move {
        let (tcp, _) = l.accept().await.unwrap();
        acceptor.accept(tcp).await.is_ok()
    });
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(TrustAll))
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("soor-dr").unwrap();
    if let Ok(mut c) = connector.connect(name, tcp).await {
        let _ = c.write_all(b"x").await;
        let mut b = [0u8; 1];
        let _ = c.read(&mut b).await;
    }
    assert!(!srv.await.unwrap(), "the server refused the handshake");
}

#[tokio::test]
async fn a_client_with_a_non_ed25519_key_is_refused() {
    let server = key(1);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls::server_config(&server).unwrap()));
    let srv = tokio::spawn(async move {
        let (tcp, _) = l.accept().await.unwrap();
        acceptor.accept(tcp).await.is_ok()
    });
    let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["x".into()])
        .unwrap()
        .self_signed(&pair)
        .unwrap();
    let private = rustls::pki_types::PrivateKeyDer::Pkcs8(pair.serialize_der().into());
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(TrustAll))
    .with_client_auth_cert(vec![cert.der().clone()], private)
    .unwrap();
    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("soor-dr").unwrap();
    if let Ok(mut c) = connector.connect(name, tcp).await {
        let _ = c.write_all(b"x").await;
        let mut b = [0u8; 1];
        let _ = c.read(&mut b).await;
    }
    assert!(!srv.await.unwrap());
}
