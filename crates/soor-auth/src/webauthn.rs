//! Verifying passkey (WebAuthn) assertions without a browser.
//!
//! Checks: the client data says `webauthn.get`, carries the expected
//! challenge and the registered origin; the authenticator data's RP ID hash
//! matches; user presence and user verification are set; the signature over
//! `authenticatorData || SHA-256(clientDataJSON)` is valid for the
//! registered key (ES256 or EdDSA). Returns the signature counter; whether
//! it may not go back is the admitting DR's check.
//!
//! The origin is written by the client, not the authenticator: it guards
//! against phishing sites, not against malware on the admin's machine.

use base64::Engine;
use sha2::{Digest, Sha256};

use crate::Error;
use crate::pb::{WebAuthnAssertion, WebAuthnCredential};

/// COSE algorithm IDs.
pub const ES256: i32 = -7;
pub const EDDSA: i32 = -8;
const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_USER_VERIFIED: u8 = 0x04;

/// Verifies `a` against `cred` for `challenge`; returns the sign count.
pub fn verify(
    cred: &WebAuthnCredential,
    a: &WebAuthnAssertion,
    challenge: &[u8; 32],
) -> Result<u32, Error> {
    let client: serde_json::Value = serde_json::from_slice(&a.client_data_json)
        .map_err(|_| Error::Malformed("WebAuthn client data"))?;
    if client.get("type").and_then(|v| v.as_str()) != Some("webauthn.get") {
        return Err(Error::WebAuthn("not an assertion"));
    }
    let got = client
        .get("challenge")
        .and_then(|v| v.as_str())
        .and_then(|c| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(c)
                .ok()
        })
        .ok_or(Error::WebAuthn("no challenge"))?;
    if got != challenge {
        return Err(Error::WebAuthn("challenge does not match the action"));
    }
    if client.get("origin").and_then(|v| v.as_str()) != Some(cred.origin.as_str()) {
        return Err(Error::WebAuthn("wrong origin"));
    }
    let auth = &a.authenticator_data;
    if auth.len() < 37 {
        return Err(Error::Malformed("WebAuthn authenticator data"));
    }
    let rp_hash = Sha256::digest(cred.rp_id.as_bytes());
    if auth.get(..32) != Some(rp_hash.as_slice()) {
        return Err(Error::WebAuthn("wrong relying party"));
    }
    let flags = auth.get(32).copied().unwrap_or(0);
    if flags & FLAG_USER_PRESENT == 0 || flags & FLAG_USER_VERIFIED == 0 {
        return Err(Error::WebAuthn("user presence and verification required"));
    }
    let mut count = [0u8; 4];
    count.copy_from_slice(
        auth.get(33..37)
            .ok_or(Error::Malformed("WebAuthn counter"))?,
    );
    let mut signed = auth.clone();
    signed.extend_from_slice(&Sha256::digest(&a.client_data_json));
    match cred.alg {
        ES256 => {
            use p256::ecdsa::signature::Verifier;
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&cred.public_key)
                .map_err(|_| Error::Malformed("ES256 public key"))?;
            let sig = p256::ecdsa::Signature::from_der(&a.signature)
                .map_err(|_| Error::Malformed("ES256 signature"))?;
            key.verify(&signed, &sig).map_err(|_| Error::BadSignature)?;
        }
        EDDSA => {
            use ed25519_dalek::Verifier;
            let pk: [u8; 32] = cred
                .public_key
                .as_slice()
                .try_into()
                .map_err(|_| Error::Malformed("EdDSA public key"))?;
            let sig: [u8; 64] = a
                .signature
                .as_slice()
                .try_into()
                .map_err(|_| Error::Malformed("EdDSA signature"))?;
            ed25519_dalek::VerifyingKey::from_bytes(&pk)
                .map_err(|_| Error::Malformed("EdDSA public key"))?
                .verify(&signed, &ed25519_dalek::Signature::from_bytes(&sig))
                .map_err(|_| Error::BadSignature)?;
        }
        _ => return Err(Error::WebAuthn("unsupported algorithm")),
    }
    Ok(u32::from_be_bytes(count))
}
