//! Passkey registration (attestation object parsing) and sign-in proofs,
//! with a software authenticator.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use soor_auth::passkey;
use soor_auth::pb::WebAuthnAssertion;

const RP: &str = "manage.example.com";
const ORIGIN: &str = "https://manage.example.com";

fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// CBOR: a map of text keys / int keys, as authenticators write them.
fn cbor_head(major: u8, n: usize) -> Vec<u8> {
    if n < 24 {
        vec![(major << 5) | n as u8]
    } else if n < 256 {
        vec![(major << 5) | 24, n as u8]
    } else {
        let mut v = vec![(major << 5) | 25];
        v.extend_from_slice(&(n as u16).to_be_bytes());
        v
    }
}

fn registration(key: &SigningKey, id: &[u8], flags: u8) -> (Vec<u8>, Vec<u8>) {
    // COSE OKP Ed25519 key: {1: 1, 3: -8, -1: 6, -2: x}
    let mut cose = cbor_head(5, 4);
    cose.extend([0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21]);
    cose.extend(cbor_head(2, 32));
    cose.extend(key.verifying_key().to_bytes());
    let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
    auth.push(flags);
    auth.extend([0, 0, 0, 0]);
    auth.extend([0u8; 16]);
    auth.extend((id.len() as u16).to_be_bytes());
    auth.extend(id);
    auth.extend(cose);
    let mut att = cbor_head(5, 3);
    for (k, v) in [("fmt", None), ("attStmt", Some(())), ("authData", None)] {
        att.extend(cbor_head(3, k.len()));
        att.extend(k.as_bytes());
        match (k, v) {
            ("fmt", _) => {
                att.extend(cbor_head(3, 4));
                att.extend(b"none");
            }
            ("attStmt", _) => att.extend(cbor_head(5, 0)),
            _ => {
                att.extend(cbor_head(2, auth.len()));
                att.extend(&auth);
            }
        }
    }
    let client = format!(
        r#"{{"type":"webauthn.create","challenge":"{}","origin":"{ORIGIN}"}}"#,
        b64url(b"registration")
    );
    (att, client.into_bytes())
}

fn assertion(key: &SigningKey, id: &[u8], challenge: &[u8; 32]) -> WebAuthnAssertion {
    let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
    auth.push(0x05);
    auth.extend([0, 0, 0, 1]);
    let client = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"{ORIGIN}"}}"#,
        b64url(challenge)
    )
    .into_bytes();
    let mut signed = auth.clone();
    signed.extend(Sha256::digest(&client));
    WebAuthnAssertion {
        credential_id: id.to_vec(),
        authenticator_data: auth,
        client_data_json: client,
        signature: key.sign(&signed).to_bytes().to_vec(),
    }
}

#[test]
fn a_registered_passkey_signs_in_to_one_management_for_a_while() {
    let key = SigningKey::from_bytes(&[4; 32]);
    let id = b"credential-1".to_vec();
    let (att, client) = registration(&key, &id, 0x45);
    let cred = passkey::from_registration(&att, &client, RP, ORIGIN).unwrap();
    assert_eq!(cred.credential_id, id);
    assert_eq!(cred.alg, soor_auth::webauthn::EDDSA);
    assert_eq!(cred.public_key, key.verifying_key().to_bytes());
    let line = passkey::encode_credential(&cred);
    assert_eq!(passkey::decode_credential(&line).unwrap(), cred);
    // Another site, no user verification, wrong origin: refused.
    assert!(passkey::from_registration(&att, &client, "evil.example.com", ORIGIN).is_err());
    assert!(
        passkey::from_registration(&registration(&key, &id, 0x41).0, &client, RP, ORIGIN).is_err()
    );
    assert!(passkey::from_registration(&att, &client, RP, "https://evil.example.com").is_err());
    assert!(passkey::from_registration(&att[..att.len() - 3], &client, RP, ORIGIN).is_err());

    let mgmt = [7u8; 32];
    let nonce = [1u8; 16];
    let now = 1_000_000;
    let until = now + 3_600_000;
    let a = assertion(&key, &id, &passkey::sign_in_challenge(&mgmt, until, &nonce));
    let creds = [cred];
    assert!(passkey::verify_sign_in(&creds, &a, &mgmt, until, &nonce, now).is_ok());
    // Another management, after expiry, beyond 12 hours, another nonce: no.
    assert!(passkey::verify_sign_in(&creds, &a, &[8; 32], until, &nonce, now).is_err());
    assert!(passkey::verify_sign_in(&creds, &a, &mgmt, until, &nonce, until).is_err());
    assert!(passkey::verify_sign_in(&creds, &a, &mgmt, until, &[2; 16], now).is_err());
    let long = now + passkey::SESSION_MS + 1;
    let a2 = assertion(&key, &id, &passkey::sign_in_challenge(&mgmt, long, &nonce));
    assert!(passkey::verify_sign_in(&creds, &a2, &mgmt, long, &nonce, now).is_err());
}
