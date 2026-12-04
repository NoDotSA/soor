//! Keys sent to one node: encrypted to its Ed25519 node key (converted to
//! X25519), readable only with that node's secret key.
//!
//! ```text
//! version u8 (1) | ephemeral X25519 public 32 | nonce 24 | ciphertext
//! shared = X25519(ephemeral secret, recipient)     (the all-zero result is refused)
//! key    = blake3::derive_key("soor v1 key delivery",
//!            shared || ephemeral public || recipient X25519 public || node ID)
//! ciphertext = XChaCha20-Poly1305(key, nonce, aad = "soor v1 key delivery" || node ID, plain)
//! ```

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::{SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::Error;
use crate::keyfile::random;

const VERSION: u8 = 1;
const CONTEXT: &str = "soor v1 key delivery";

fn derive(
    shared: &MontgomeryPoint,
    eph: &[u8; 32],
    recipient: &[u8; 32],
    node: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, Error> {
    if shared.as_bytes() == &[0u8; 32] {
        return Err(Error::Malformed("key delivery (low-order point)"));
    }
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key(CONTEXT));
    h.update(shared.as_bytes());
    h.update(eph);
    h.update(recipient);
    h.update(node);
    Ok(Zeroizing::new(*h.finalize().as_bytes()))
}

fn aad(node: &[u8; 32]) -> Vec<u8> {
    let mut a = CONTEXT.as_bytes().to_vec();
    a.extend_from_slice(node);
    a
}

/// Encrypts `plain` for the node with Ed25519 `public_key` and ID `node`.
pub fn seal_for(public_key: &[u8; 32], node: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>, Error> {
    let recipient = VerifyingKey::from_bytes(public_key)
        .map_err(|_| Error::Malformed("node public key"))?
        .to_montgomery();
    let secret = Zeroizing::new(random::<32>()?);
    let eph = MontgomeryPoint::mul_base_clamped(*secret);
    let shared = recipient.mul_clamped(*secret);
    let key = derive(&shared, eph.as_bytes(), recipient.as_bytes(), node)?;
    let nonce: [u8; 24] = random()?;
    let ct = XChaCha20Poly1305::new_from_slice(key.as_slice())
        .map_err(|_| Error::Random)?
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plain,
                aad: &aad(node),
            },
        )
        .map_err(|_| Error::Random)?;
    let mut out = Vec::with_capacity(1 + 32 + 24 + ct.len());
    out.push(VERSION);
    out.extend_from_slice(eph.as_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Opens what [`seal_for`] made for this node (Ed25519 `seed`).
pub fn open_with(
    seed: &[u8; 32],
    node: &[u8; 32],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if sealed.first() != Some(&VERSION) {
        return Err(Error::Malformed("key delivery version"));
    }
    let eph: [u8; 32] = sealed
        .get(1..33)
        .and_then(|b| b.try_into().ok())
        .ok_or(Error::Malformed("key delivery"))?;
    let nonce: [u8; 24] = sealed
        .get(33..57)
        .and_then(|b| b.try_into().ok())
        .ok_or(Error::Malformed("key delivery"))?;
    let ct = sealed.get(57..).ok_or(Error::Malformed("key delivery"))?;
    let sk = SigningKey::from_bytes(seed);
    let scalar = Zeroizing::new(sk.to_scalar_bytes());
    let me = MontgomeryPoint::mul_base_clamped(*scalar);
    let shared = MontgomeryPoint(eph).mul_clamped(*scalar);
    let key = derive(&shared, &eph, me.as_bytes(), node)?;
    XChaCha20Poly1305::new_from_slice(key.as_slice())
        .map_err(|_| Error::Random)?
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: ct,
                aad: &aad(node),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Malformed("key delivery (not for this node, or damaged)"))
}
