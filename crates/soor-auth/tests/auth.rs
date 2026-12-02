//! Admin actions, key files, recovery codes and passkey assertions.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use base64::Engine;
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use soor_auth::action::{self, Action, Signer, admin_id};
use soor_auth::keyfile::{self, Cost};
use soor_auth::pb::{AdminAssertion, WebAuthnAssertion, WebAuthnCredential, admin_assertion};
use soor_auth::{Error, recovery, webauthn};

const NOW: u64 = 1_700_000_000_000;

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn act(requester: [u8; 32]) -> Action {
    Action {
        action_type: "DrRemoved".into(),
        target: vec![7; 32],
        params: *blake3::hash(b"payload").as_bytes(),
        requester,
        nonce: [9; 16],
        not_after_ms: NOW + 300_000,
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn an_admin_key_signs_and_the_signature_binds_everything() {
    let k = key(5);
    let a = act(admin_id(&k.verifying_key().to_bytes()));
    let s = action::sign(&k, &a);
    let v = action::verify(&s, |_| None).unwrap();
    assert_eq!(v.action, a);
    assert!(matches!(v.signer, Signer::Key { .. }));
    assert!(a.authorises("DrRemoved", b"payload"));
    assert!(!a.authorises("DrRemoved", b"other payload"));
    assert!(!a.authorises("DrJoined", b"payload"));

    // Any change to the action breaks the signature.
    for at in 0..s.action.len() {
        let mut bad = s.clone();
        bad.action[at] ^= 1;
        assert!(action::verify(&bad, |_| None).is_err(), "byte {at}");
    }
    // Signed by a key other than the requester's.
    let other = action::sign(&key(6), &a);
    assert!(matches!(
        action::verify(&other, |_| None),
        Err(Error::WrongSigner)
    ));
}

#[test]
fn frozen_signature_vector() {
    let k = key(5);
    let s = action::sign(&k, &act(admin_id(&k.verifying_key().to_bytes())));
    let Some(admin_assertion::Signer::Ed25519(sig)) = &s.signer else {
        panic!()
    };
    assert_eq!(
        hex(&sig.signature),
        "6c941ef1b2fe3194ec1563b65cbb70d8d370fbe92abc285a5f54330a7bc93996a8e2ead4ffe227e352971cb3f09d8509ca8c0b1c986b807aff4b4d9cf599930a"
    );
}

#[test]
fn only_the_canonical_encoding_is_accepted() {
    let k = key(5);
    let a = act(admin_id(&k.verifying_key().to_bytes()));
    let mut bytes = a.encode();
    // The same fields plus an unknown one.
    bytes.extend_from_slice(&[0x40, 0x01]);
    assert!(Action::decode(&bytes).is_err());
    assert_eq!(Action::decode(&a.encode()).unwrap(), a);
}

#[test]
fn freshness_is_checked_on_admission() {
    let a = act([1; 32]);
    assert!(a.check_fresh(NOW).is_ok());
    assert!(matches!(a.check_fresh(NOW + 300_000), Err(Error::Expired)));
    let long = Action {
        not_after_ms: NOW + 3_600_000,
        ..a
    };
    assert!(matches!(long.check_fresh(NOW), Err(Error::TooLong)));
    let made = Action::new("X", vec![], b"p", [1; 32], NOW, 3_600_000).unwrap();
    assert_eq!(made.not_after_ms, NOW + action::MAX_LIFETIME_MS, "capped");
}

fn cheap() -> Cost {
    Cost {
        m_cost_kib: 64,
        t_cost: 1,
        p: 1,
    }
}

#[test]
fn key_files_unlock_with_their_passphrase_only() {
    let k = key(8);
    let file = keyfile::lock(&k, "correct horse battery", cheap()).unwrap();
    assert_eq!(
        keyfile::admin_of(&file).unwrap(),
        admin_id(&k.verifying_key().to_bytes())
    );
    let back = keyfile::unlock(&file, "correct horse battery").unwrap();
    assert_eq!(back.to_bytes(), k.to_bytes());
    assert!(matches!(
        keyfile::unlock(&file, "wrong horse battery"),
        Err(Error::WrongPassphrase)
    ));
    assert!(matches!(
        keyfile::lock(&k, "short", cheap()),
        Err(Error::Passphrase)
    ));
    let mut bad = file.clone();
    bad[70] ^= 1;
    assert!(keyfile::unlock(&bad, "correct horse battery").is_err());
    assert!(keyfile::admin_of(b"SOORKEY1-not-ours").is_err());
    // NFC: composed and decomposed forms are the same passphrase.
    let file = keyfile::lock(&k, "caf\u{e9} au lait bien chaud", cheap()).unwrap();
    assert!(keyfile::unlock(&file, "cafe\u{301} au lait bien chaud").is_ok());
}

#[test]
fn recovery_codes_round_trip_and_catch_typos() {
    let k = key(1);
    let code = recovery::encode(&k);
    let groups: Vec<&str> = code.split('-').collect();
    assert_eq!(groups.len(), 8);
    assert!(groups.iter().all(|g| g.len() == 7));
    assert_eq!(
        code.as_str(),
        "040G208-1040G20-81040G2-081040G-2081040-G208104-0G20810-40TEAR6"
    );
    assert_eq!(recovery::decode(&code).unwrap().to_bytes(), k.to_bytes());
    // Lower case, spaces, look-alike letters.
    let loose = code
        .to_lowercase()
        .replace('-', " ")
        .replace('0', "o")
        .replace('1', "l");
    assert_eq!(recovery::decode(&loose).unwrap().to_bytes(), k.to_bytes());
    // One character changed.
    let mut typo: Vec<char> = code.chars().collect();
    typo[3] = if typo[3] == 'A' { 'B' } else { 'A' };
    let typo: String = typo.into_iter().collect();
    assert!(recovery::decode(&typo).is_err());
    assert!(recovery::decode(&code[..40]).is_err());
}

// ---- passkeys --------------------------------------------------------------

const RP: &str = "manage.example.com";
const ORIGIN: &str = "https://manage.example.com";

fn client_data(challenge: &[u8], kind: &str, origin: &str) -> Vec<u8> {
    let c = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge);
    format!(r#"{{"type":"{kind}","challenge":"{c}","origin":"{origin}","crossOrigin":false}}"#)
        .into_bytes()
}

fn auth_data(rp: &str, flags: u8, count: u32) -> Vec<u8> {
    let mut a = Sha256::digest(rp.as_bytes()).to_vec();
    a.push(flags);
    a.extend_from_slice(&count.to_be_bytes());
    a
}

/// A passkey (ES256) and an assertion it made over `challenge`.
fn es256(
    challenge: &[u8; 32],
    client: Vec<u8>,
    auth: Vec<u8>,
) -> (WebAuthnCredential, WebAuthnAssertion) {
    use p256::ecdsa::signature::Signer;
    let sk = p256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
    let pk = sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();
    let mut signed = auth.clone();
    signed.extend_from_slice(&Sha256::digest(&client));
    let sig: p256::ecdsa::Signature = sk.sign(&signed);
    let _ = challenge;
    (
        WebAuthnCredential {
            credential_id: vec![0xc1; 16],
            alg: webauthn::ES256,
            public_key: pk,
            rp_id: RP.into(),
            origin: ORIGIN.into(),
        },
        WebAuthnAssertion {
            credential_id: vec![0xc1; 16],
            authenticator_data: auth,
            client_data_json: client,
            signature: sig.to_der().as_bytes().to_vec(),
        },
    )
}

#[test]
fn a_passkey_assertion_verifies_against_the_action() {
    let a = act([3; 32]);
    let ch = a.challenge();
    let (cred, w) = es256(
        &ch,
        client_data(&ch, "webauthn.get", ORIGIN),
        auth_data(RP, 0x05, 7),
    );
    assert_eq!(webauthn::verify(&cred, &w, &ch).unwrap(), 7);
    let assertion = AdminAssertion {
        action: a.encode(),
        signer: Some(admin_assertion::Signer::Webauthn(w.clone())),
    };
    let c2 = cred.clone();
    let v = action::verify(&assertion, move |id| {
        (id == c2.credential_id).then(|| c2.clone())
    })
    .unwrap();
    assert_eq!(
        v.signer,
        Signer::Passkey {
            credential_id: vec![0xc1; 16],
            sign_count: 7
        }
    );
    assert!(matches!(
        action::verify(&assertion, |_| None),
        Err(Error::UnknownCredential)
    ));

    // Every check refuses.
    let other = [0u8; 32];
    let cases = [
        es256(
            &ch,
            client_data(&other, "webauthn.get", ORIGIN),
            auth_data(RP, 0x05, 7),
        ),
        es256(
            &ch,
            client_data(&ch, "webauthn.create", ORIGIN),
            auth_data(RP, 0x05, 7),
        ),
        es256(
            &ch,
            client_data(&ch, "webauthn.get", "https://evil.example"),
            auth_data(RP, 0x05, 7),
        ),
        es256(
            &ch,
            client_data(&ch, "webauthn.get", ORIGIN),
            auth_data("evil.example", 0x05, 7),
        ),
        es256(
            &ch,
            client_data(&ch, "webauthn.get", ORIGIN),
            auth_data(RP, 0x01, 7),
        ),
    ];
    for (i, (cred, w)) in cases.iter().enumerate() {
        assert!(webauthn::verify(cred, w, &ch).is_err(), "case {i}");
    }
    let mut tampered = w;
    tampered.authenticator_data[36] ^= 1;
    assert!(webauthn::verify(&cred, &tampered, &ch).is_err());
}

#[test]
fn an_eddsa_passkey_verifies_too() {
    use ed25519_dalek::Signer;
    let ch = act([3; 32]).challenge();
    let client = client_data(&ch, "webauthn.get", ORIGIN);
    let auth = auth_data(RP, 0x05, 0);
    let mut signed = auth.clone();
    signed.extend_from_slice(&Sha256::digest(&client));
    let k = key(0x43);
    let cred = WebAuthnCredential {
        credential_id: vec![1],
        alg: webauthn::EDDSA,
        public_key: k.verifying_key().to_bytes().to_vec(),
        rp_id: RP.into(),
        origin: ORIGIN.into(),
    };
    let w = WebAuthnAssertion {
        credential_id: vec![1],
        authenticator_data: auth,
        client_data_json: client,
        signature: k.sign(&signed).to_bytes().to_vec(),
    };
    assert_eq!(webauthn::verify(&cred, &w, &ch).unwrap(), 0);
    let unsupported = WebAuthnCredential { alg: -257, ..cred };
    assert!(webauthn::verify(&unsupported, &w, &ch).is_err());
}
