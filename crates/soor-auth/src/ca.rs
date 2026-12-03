//! The cluster certificate authority.
//!
//! - Root: a self-signed Ed25519 certificate valid 10 years; its key is
//!   kept offline in a root key file (never on a DR).
//! - One intermediate per DR, signed by the root, certifying the DR's node
//!   key (CA, path length 0), valid 2 years.
//! - Node certificates (agents), signed by a DR's intermediate key, valid
//!   1 year and never past their intermediate.
//!
//! Names and extensions are for tools; what SOOR checks is the chain of
//! signatures, validity and the keys certified. Whether a DR or an agent
//! may act is decided by the log (membership, approvals, revocations).

use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    SerialNumber,
};
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use x509_parser::prelude::FromDer;
use zeroize::Zeroizing;

use crate::Error;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
pub const ROOT_VALID_MS: u64 = 10 * 365 * DAY_MS;
pub const INTERMEDIATE_VALID_MS: u64 = 2 * 365 * DAY_MS;
pub const LEAF_VALID_MS: u64 = 365 * DAY_MS;
/// Renewal reminders: intermediates 60 days, leaves 30 days before expiry.
pub const INTERMEDIATE_RENEW_MS: u64 = 60 * DAY_MS;
pub const LEAF_RENEW_MS: u64 = 30 * DAY_MS;

const PKCS8_ED25519_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const SPKI_ED25519_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const OID_ED25519: &str = "1.3.101.112";

fn err(e: impl std::fmt::Display) -> Error {
    Error::Certificate(e.to_string())
}

fn key_pair(key: &SigningKey) -> Result<KeyPair, Error> {
    let mut der = Zeroizing::new(Vec::with_capacity(48));
    der.extend_from_slice(&PKCS8_ED25519_PREFIX);
    der.extend_from_slice(&key.to_bytes());
    let pkcs8 = PrivatePkcs8KeyDer::from(der.to_vec());
    KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, &rcgen::PKCS_ED25519).map_err(err)
}

fn spki(public_key: &[u8; 32]) -> Result<rcgen::SubjectPublicKeyInfo, Error> {
    let mut der = SPKI_ED25519_PREFIX.to_vec();
    der.extend_from_slice(public_key);
    rcgen::SubjectPublicKeyInfo::from_der(&der).map_err(err)
}

fn when(ms: u64) -> Result<time::OffsetDateTime, Error> {
    time::OffsetDateTime::from_unix_timestamp(i64::try_from(ms / 1000).map_err(err)?).map_err(err)
}

fn params(
    name: &str,
    serial: &[u8],
    from_ms: u64,
    until_ms: u64,
) -> Result<CertificateParams, Error> {
    let mut p = CertificateParams::new(Vec::<String>::new()).map_err(err)?;
    p.distinguished_name.push(DnType::CommonName, name);
    p.serial_number = Some(SerialNumber::from_slice(serial));
    p.not_before = when(from_ms)?;
    p.not_after = when(until_ms)?;
    Ok(p)
}

/// The cluster's root certificate.
pub fn root(root_key: &SigningKey, cluster_id: &[u8; 16], now_ms: u64) -> Result<Vec<u8>, Error> {
    let mut p = params(
        &format!("SOOR cluster root {}", hex16(cluster_id)),
        &[1],
        now_ms,
        now_ms + ROOT_VALID_MS,
    )?;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    Ok(p.self_signed(&key_pair(root_key)?)
        .map_err(err)?
        .der()
        .to_vec())
}

fn hex16(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// An intermediate for the DR whose node key is `dr_public_key`.
pub fn intermediate(
    root_key: &SigningKey,
    root_cert: &[u8],
    dr_public_key: &[u8; 32],
    serial: &[u8],
    now_ms: u64,
) -> Result<Vec<u8>, Error> {
    let root_until = info(root_cert)?.not_after_ms;
    let node: [u8; 32] = *blake3::hash(dr_public_key).as_bytes();
    let mut p = params(
        &format!("SOOR DR {}", hex16(&node)),
        serial,
        now_ms,
        (now_ms + INTERMEDIATE_VALID_MS).min(root_until),
    )?;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let kp = key_pair(root_key)?;
    let issuer =
        Issuer::from_ca_cert_der(&CertificateDer::from(root_cert.to_vec()), &kp).map_err(err)?;
    Ok(p.signed_by(&spki(dr_public_key)?, &issuer)
        .map_err(err)?
        .der()
        .to_vec())
}

/// A node certificate (an agent's) issued by a DR with its node key.
pub fn leaf(
    dr_key: &SigningKey,
    intermediate_cert: &[u8],
    node_public_key: &[u8; 32],
    serial: &[u8],
    now_ms: u64,
) -> Result<Vec<u8>, Error> {
    let until = info(intermediate_cert)?.not_after_ms;
    let node: [u8; 32] = *blake3::hash(node_public_key).as_bytes();
    let mut p = params(
        &format!("SOOR node {}", hex16(&node)),
        serial,
        now_ms,
        (now_ms + LEAF_VALID_MS).min(until),
    )?;
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let kp = key_pair(dr_key)?;
    let issuer = Issuer::from_ca_cert_der(&CertificateDer::from(intermediate_cert.to_vec()), &kp)
        .map_err(err)?;
    Ok(p.signed_by(&spki(node_public_key)?, &issuer)
        .map_err(err)?
        .der()
        .to_vec())
}

/// What a certificate says, as SOOR reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Info {
    /// The Ed25519 key certified.
    pub public_key: [u8; 32],
    pub serial: Vec<u8>,
    pub not_before_ms: u64,
    pub not_after_ms: u64,
    pub is_ca: bool,
}

fn parse(der: &[u8]) -> Result<x509_parser::certificate::X509Certificate<'_>, Error> {
    let (rest, c) = x509_parser::certificate::X509Certificate::from_der(der).map_err(err)?;
    if !rest.is_empty() {
        return Err(Error::Certificate(
            "trailing bytes after the certificate".into(),
        ));
    }
    Ok(c)
}

fn ms(t: &x509_parser::time::ASN1Time) -> u64 {
    u64::try_from(t.timestamp())
        .unwrap_or(0)
        .saturating_mul(1000)
}

/// Reads a certificate (an Ed25519 key only).
pub fn info(der: &[u8]) -> Result<Info, Error> {
    let c = parse(der)?;
    let spki = &c.tbs_certificate.subject_pki;
    if spki.algorithm.algorithm.to_id_string() != OID_ED25519 {
        return Err(Error::Certificate("not an Ed25519 key".into()));
    }
    let public_key: [u8; 32] = spki
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| Error::Certificate("bad Ed25519 key".into()))?;
    Ok(Info {
        public_key,
        serial: c.tbs_certificate.raw_serial().to_vec(),
        not_before_ms: ms(&c.validity().not_before),
        not_after_ms: ms(&c.validity().not_after),
        is_ca: c.is_ca(),
    })
}

/// Whether `der` is signed by the Ed25519 key `issuer`.
fn signed_by(der: &[u8], issuer: &[u8; 32]) -> Result<(), Error> {
    let c = parse(der)?;
    if c.signature_algorithm.algorithm.to_id_string() != OID_ED25519 {
        return Err(Error::Certificate("not signed with Ed25519".into()));
    }
    let sig: [u8; 64] = c
        .signature_value
        .data
        .as_ref()
        .try_into()
        .map_err(|_| Error::Certificate("bad signature".into()))?;
    VerifyingKey::from_bytes(issuer)
        .map_err(|_| Error::BadSignature)?
        .verify(c.tbs_certificate.as_ref(), &Signature::from_bytes(&sig))
        .map_err(|_| Error::BadSignature)
}

fn valid_at(i: &Info, now_ms: u64) -> Result<(), Error> {
    if now_ms < i.not_before_ms || now_ms >= i.not_after_ms {
        return Err(Error::Certificate("not valid at this time".into()));
    }
    Ok(())
}

/// Checks a root certificate: self-signed, a CA, valid at `now_ms`.
pub fn check_root(root: &[u8], now_ms: u64) -> Result<Info, Error> {
    let r = info(root)?;
    signed_by(root, &r.public_key)?;
    if !r.is_ca {
        return Err(Error::Certificate("not a CA certificate".into()));
    }
    valid_at(&r, now_ms)?;
    Ok(r)
}

/// Checks `root` (self-signed, a CA) and that `intermediate` is a CA
/// certificate signed by it, both valid now. Returns the intermediate.
pub fn check_intermediate(intermediate: &[u8], root: &[u8], now_ms: u64) -> Result<Info, Error> {
    let r = check_root(root, now_ms)?;
    let i = info(intermediate)?;
    signed_by(intermediate, &r.public_key)?;
    if !i.is_ca {
        return Err(Error::Certificate("not a CA certificate".into()));
    }
    valid_at(&i, now_ms)?;
    Ok(i)
}

/// Checks a node certificate's chain to `root` through `intermediate`.
/// Returns (the node certificate, the intermediate).
pub fn check_chain(
    leaf: &[u8],
    intermediate: &[u8],
    root: &[u8],
    now_ms: u64,
) -> Result<(Info, Info), Error> {
    let i = check_intermediate(intermediate, root, now_ms)?;
    let l = info(leaf)?;
    signed_by(leaf, &i.public_key)?;
    if l.is_ca {
        return Err(Error::Certificate("a node certificate is not a CA".into()));
    }
    valid_at(&l, now_ms)?;
    if l.not_after_ms > i.not_after_ms {
        return Err(Error::Certificate("outlives its intermediate".into()));
    }
    Ok((l, i))
}

/// The code a DR and an enrolling agent both show: 8 digits derived from
/// both node IDs, so a matching code proves the agent reached this DR.
pub fn enrollment_code(dr: &[u8; 32], agent: &[u8; 32]) -> String {
    let mut h = blake3::Hasher::new_derive_key("soor v1 enroll code");
    h.update(dr);
    h.update(agent);
    let mut n = [0u8; 8];
    n.copy_from_slice(&h.finalize().as_bytes()[..8]);
    format!("{:08}", u64::from_le_bytes(n) % 100_000_000)
}

/// A random positive certificate serial (16 bytes).
pub fn random_serial() -> Result<Vec<u8>, Error> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|_| Error::Random)?;
    b[0] = (b[0] & 0x7f) | 0x01;
    Ok(b.to_vec())
}

/// BLAKE3 of the root certificate: the fingerprint agents are given.
pub fn fingerprint(root: &[u8]) -> [u8; 32] {
    *blake3::hash(root).as_bytes()
}
