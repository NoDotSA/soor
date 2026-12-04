//! TLS 1.3 between SOOR nodes, on Ed25519 node keys.
//!
//! Two ways to trust the other side:
//!
//! - **Pinned to a node** (DR to DR): each side presents a certificate for
//!   its node key, self-signed or not. A peer is identified by the node ID
//!   of that key (BLAKE3 of the public key) and the handshake signature is
//!   checked against the same key; names, dates and issuers mean nothing.
//! - **Through the cluster root** (agent to DR): the DR presents its
//!   intermediate and the root; the agent accepts it when the root's
//!   BLAKE3 is the cluster fingerprint it was given and the intermediate is
//!   signed by that root and valid now.
//!
//! A server accepts any client holding an Ed25519 key; each call decides
//! what the caller may do (a member DR, an approved agent, anyone for a
//! join or enrollment request).

use std::sync::{Arc, RwLock};

use ed25519_dalek::SigningKey;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use zeroize::Zeroizing;

use crate::ca;

/// PKCS#8 v1 prefix of an Ed25519 private key (RFC 8410), before the seed.
const PKCS8_ED25519_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
/// Object identifier of Ed25519 (1.3.101.112).
const OID_ED25519: &str = "1.3.101.112";

/// Errors setting up TLS.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("certificate: {0}")]
    Cert(String),
    #[error("tls: {0}")]
    Rustls(#[from] rustls::Error),
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(ordered(
        rustls::crypto::ring::default_provider(),
        cpu_has_aes(),
    ))
}

/// Whether this CPU encrypts AES in hardware.
pub fn cpu_has_aes() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// Cipher suites in the order this machine runs them fastest: AES-GCM
/// where the CPU has AES instructions, ChaCha20-Poly1305 first where it
/// does not.
pub fn ordered(mut p: CryptoProvider, aes: bool) -> CryptoProvider {
    if !aes {
        p.cipher_suites
            .sort_by_key(|s| s.suite() != rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    }
    p
}

fn algorithms() -> WebPkiSupportedAlgorithms {
    rustls::crypto::ring::default_provider().signature_verification_algorithms
}

/// The node key as a PKCS#8 private key.
pub fn private_key(key: &SigningKey) -> PrivateKeyDer<'static> {
    let mut der = Zeroizing::new(Vec::with_capacity(48));
    der.extend_from_slice(&PKCS8_ED25519_PREFIX);
    der.extend_from_slice(&key.to_bytes());
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.to_vec()))
}

/// A self-signed certificate for the node key, and the key.
pub fn self_signed(
    key: &SigningKey,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), TlsError> {
    let private = private_key(key);
    let PrivateKeyDer::Pkcs8(pkcs8) = &private else {
        return Err(TlsError::Cert("not a PKCS#8 key".into()));
    };
    let pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(pkcs8, &rcgen::PKCS_ED25519)
        .map_err(|e| TlsError::Cert(e.to_string()))?;
    let name = hex(&blake3::hash(&key.verifying_key().to_bytes()).as_bytes()[..]);
    let cert = rcgen::CertificateParams::new(vec![name])
        .map_err(|e| TlsError::Cert(e.to_string()))?
        .self_signed(&pair)
        .map_err(|e| TlsError::Cert(e.to_string()))?;
    Ok((cert.der().clone(), private))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The Ed25519 public key in a certificate, as its DER subject public key
/// info and raw 32 bytes.
fn ed25519_key(cert: &CertificateDer<'_>) -> Option<(Vec<u8>, [u8; 32])> {
    let (rest, parsed) = x509_parser::parse_x509_certificate(cert.as_ref()).ok()?;
    if !rest.is_empty() {
        return None;
    }
    let spki = &parsed.tbs_certificate.subject_pki;
    if spki.algorithm.algorithm.to_id_string() != OID_ED25519 {
        return None;
    }
    let key: [u8; 32] = spki.subject_public_key.data.as_ref().try_into().ok()?;
    Some((spki.raw.to_vec(), key))
}

/// The Ed25519 public key a certificate carries.
pub fn public_key_of(cert: &CertificateDer<'_>) -> Option<[u8; 32]> {
    ed25519_key(cert).map(|(_, k)| k)
}

/// The node ID a certificate names: BLAKE3 of its Ed25519 public key.
pub fn node_of(cert: &CertificateDer<'_>) -> Option<[u8; 32]> {
    ed25519_key(cert).map(|(_, k)| *blake3::hash(&k).as_bytes())
}

fn verify_signature(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, rustls::Error> {
    let (spki, _) = ed25519_key(cert)
        .ok_or_else(|| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    rustls::crypto::verify_tls13_signature_with_raw_key(
        message,
        &SubjectPublicKeyInfoDer::from(spki.as_slice()),
        dss,
        &algorithms(),
    )
}

fn refused() -> rustls::Error {
    rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure)
}

fn no_tls12() -> Result<HandshakeSignatureValid, rustls::Error> {
    Err(rustls::Error::PeerIncompatible(
        rustls::PeerIncompatible::Tls12NotOffered,
    ))
}

/// Accepts a server whose key is the expected node's.
#[derive(Debug)]
struct PinnedServer {
    expected: [u8; 32],
}

impl ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if node_of(end_entity) == Some(self.expected) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(refused())
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        no_tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// Accepts a DR whose intermediate chains to the cluster root, unless it
/// is one the cluster removed.
#[derive(Debug)]
struct ClusterRoot {
    fingerprint: [u8; 32],
    expected: Option<[u8; 32]>,
    refused: Vec<[u8; 32]>,
}

impl ServerCertVerifier for ClusterRoot {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let root = intermediates
            .iter()
            .find(|c| ca::fingerprint(c.as_ref()) == self.fingerprint)
            .ok_or_else(refused)?;
        let now_ms = now.as_secs().saturating_mul(1000);
        let i = ca::check_intermediate(end_entity.as_ref(), root.as_ref(), now_ms)
            .map_err(|_| refused())?;
        let node = *blake3::hash(&i.public_key).as_bytes();
        if self.expected.is_some_and(|e| e != node) || self.refused.contains(&node) {
            return Err(refused());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        no_tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// Accepts any client holding an Ed25519 key; calls decide what it may do.
#[derive(Debug)]
struct AnyKeyClient;

impl ClientCertVerifier for AnyKeyClient {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if node_of(end_entity).is_some() {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        no_tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// The certificate chain a server presents, replaceable while it serves
/// (a DR's intermediate is issued or renewed while it runs).
#[derive(Debug)]
pub struct CertSlot(RwLock<Arc<CertifiedKey>>);

fn certified(
    key: &SigningKey,
    chain: Vec<CertificateDer<'static>>,
) -> Result<Arc<CertifiedKey>, TlsError> {
    let signer = provider().key_provider.load_private_key(private_key(key))?;
    Ok(Arc::new(CertifiedKey::new(chain, signer)))
}

impl CertSlot {
    /// A slot holding `chain` (or a self-signed certificate when empty).
    pub fn new(key: &SigningKey, chain: Vec<Vec<u8>>) -> Result<Self, TlsError> {
        Ok(Self(RwLock::new(Self::make(key, chain)?)))
    }

    fn make(key: &SigningKey, chain: Vec<Vec<u8>>) -> Result<Arc<CertifiedKey>, TlsError> {
        if chain.is_empty() {
            certified(key, vec![self_signed(key)?.0])
        } else {
            certified(key, chain.into_iter().map(CertificateDer::from).collect())
        }
    }

    /// Replaces the chain.
    pub fn set(&self, key: &SigningKey, chain: Vec<Vec<u8>>) -> Result<(), TlsError> {
        let new = Self::make(key, chain)?;
        if let Ok(mut g) = self.0.write() {
            *g = new;
        }
        Ok(())
    }

    /// The chain served now.
    pub fn chain(&self) -> Vec<Vec<u8>> {
        self.0
            .read()
            .map(|g| g.cert.iter().map(|c| c.as_ref().to_vec()).collect())
            .unwrap_or_default()
    }
}

impl ResolvesServerCert for CertSlot {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.read().ok().map(|g| Arc::clone(&g))
    }
}

fn server_builder()
-> Result<rustls::ConfigBuilder<rustls::ServerConfig, rustls::server::WantsServerCert>, TlsError> {
    Ok(rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(AnyKeyClient)))
}

/// Server side with a self-signed certificate: TLS 1.3 only, a client
/// certificate required.
pub fn server_config(key: &SigningKey) -> Result<rustls::ServerConfig, TlsError> {
    let (cert, private) = self_signed(key)?;
    let mut cfg = server_builder()?.with_single_cert(vec![cert], private)?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(cfg)
}

/// Server side presenting whatever `slot` holds at each handshake.
pub fn server_config_from(slot: Arc<CertSlot>) -> Result<rustls::ServerConfig, TlsError> {
    let mut cfg = server_builder()?.with_cert_resolver(slot);
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(cfg)
}

/// The data lane's server side: the same certificates, its own ALPN, no
/// session tickets (nothing may follow the handshake before the switch to
/// kernel TLS) and traffic keys that can be handed to the kernel.
pub fn lane_server_config(slot: Arc<CertSlot>) -> Result<rustls::ServerConfig, TlsError> {
    let mut cfg = server_builder()?.with_cert_resolver(slot);
    cfg.alpn_protocols = vec![LANE_ALPN.to_vec()];
    cfg.send_tls13_tickets = 0;
    cfg.enable_secret_extraction = true;
    // The DR's order: its CPU decrypts most of what the lane carries.
    cfg.ignore_client_order = true;
    Ok(cfg)
}

/// The data lane's client side, from a control-lane client configuration.
pub fn lane_client_config(mut cfg: rustls::ClientConfig) -> rustls::ClientConfig {
    cfg.alpn_protocols = vec![LANE_ALPN.to_vec()];
    cfg.enable_secret_extraction = true;
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg
}

/// ALPN of the data lane.
pub const LANE_ALPN: &[u8] = b"soor-data/1";

fn client_auth(
    key: &SigningKey,
    chain: Vec<Vec<u8>>,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TlsError> {
    if chain.is_empty() {
        let (c, k) = self_signed(key)?;
        Ok((vec![c], k))
    } else {
        Ok((
            chain.into_iter().map(CertificateDer::from).collect(),
            private_key(key),
        ))
    }
}

/// Client side pinned to the node `expected`, presenting a self-signed
/// certificate.
pub fn client_config(
    key: &SigningKey,
    expected: [u8; 32],
) -> Result<rustls::ClientConfig, TlsError> {
    let (chain, private) = client_auth(key, Vec::new())?;
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServer { expected }))
        .with_client_auth_cert(chain, private)?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(cfg)
}

/// Client side trusting DRs through the cluster root whose BLAKE3 is
/// `fingerprint` (and, when given, only the DR `expected`; never those in
/// `refused`, DRs the cluster removed), presenting `chain` (the node's
/// certificate and its intermediate) or a self-signed certificate before
/// it has one.
pub fn cluster_client_config(
    key: &SigningKey,
    chain: Vec<Vec<u8>>,
    fingerprint: [u8; 32],
    expected: Option<[u8; 32]>,
    refused: Vec<[u8; 32]>,
) -> Result<rustls::ClientConfig, TlsError> {
    let (chain, private) = client_auth(key, chain)?;
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ClusterRoot {
            fingerprint,
            expected,
            refused,
        }))
        .with_client_auth_cert(chain, private)?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(cfg)
}
