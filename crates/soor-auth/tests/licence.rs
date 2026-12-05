//! Licence files: vendor signature, cluster binding, format and
//! feature rules, expiry and grace.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ed25519_dalek::SigningKey;
use prost::Message;
use soor_auth::licence::{self, Standing, TEST_VENDOR_KEY_ID, TEST_VENDOR_SEED};
use soor_auth::pb::{Feature, Licence, LicenceFile, feature};

const CLUSTER: [u8; 16] = [0xc1; 16];
const NOW: i64 = 1_700_000_000_000;

fn vendor() -> SigningKey {
    SigningKey::from_bytes(&TEST_VENDOR_SEED)
}

fn licence() -> Licence {
    Licence {
        format_version: 1,
        licence_id: vec![0x1d; 16],
        cluster_id: CLUSTER.to_vec(),
        company: "Example Co".into(),
        max_agents: 50,
        issued_ms: NOW,
        expires_ms: NOW + 365 * 86_400_000,
        features: vec![Feature {
            name: "quorum_mode".into(),
            value: Some(feature::Value::Flag(true)),
            critical: false,
        }],
        replaces_licence_id: vec![],
        replaces_cluster_id: vec![],
    }
}

fn keys() -> Vec<(u32, [u8; 32])> {
    licence::vendor_keys()
}

#[test]
fn a_vendor_signed_licence_for_this_cluster_verifies() {
    let file = licence::sign(&vendor(), TEST_VENDOR_KEY_ID, &licence());
    let l = licence::verify(&file, &keys(), &CLUSTER).unwrap();
    assert_eq!((l.company.as_str(), l.max_agents), ("Example Co", 50));
}

#[test]
fn refusals() {
    let ok = licence::sign(&vendor(), TEST_VENDOR_KEY_ID, &licence());
    // Another cluster.
    assert!(licence::verify(&ok, &keys(), &[0; 16]).is_err());
    // A key this build does not trust, or not the vendor's.
    assert!(licence::verify(&licence::sign(&vendor(), 1, &licence()), &keys(), &CLUSTER).is_err());
    let other = SigningKey::from_bytes(&[1; 32]);
    assert!(
        licence::verify(
            &licence::sign(&other, TEST_VENDOR_KEY_ID, &licence()),
            &keys(),
            &CLUSTER
        )
        .is_err()
    );
    // A changed payload (the agent limit raised) breaks the signature.
    let mut f = LicenceFile::decode(ok.as_slice()).unwrap();
    let mut l = Licence::decode(f.payload.as_slice()).unwrap();
    l.max_agents = 5000;
    f.payload = l.encode_to_vec();
    assert!(licence::verify(&f.encode_to_vec(), &keys(), &CLUSTER).is_err());
    // A newer format.
    let newer = Licence {
        format_version: 2,
        ..licence()
    };
    assert!(
        licence::verify(
            &licence::sign(&vendor(), TEST_VENDOR_KEY_ID, &newer),
            &keys(),
            &CLUSTER
        )
        .is_err()
    );
}

#[test]
fn unknown_features_are_ignored_unless_critical() {
    let mut l = licence();
    l.features.push(Feature {
        name: "future_nice_to_have".into(),
        value: Some(feature::Value::Number(3)),
        critical: false,
    });
    let file = licence::sign(&vendor(), TEST_VENDOR_KEY_ID, &l);
    assert!(licence::verify(&file, &keys(), &CLUSTER).is_ok());
    l.features.push(Feature {
        name: "future_restriction".into(),
        value: Some(feature::Value::Flag(true)),
        critical: true,
    });
    let file = licence::sign(&vendor(), TEST_VENDOR_KEY_ID, &l);
    assert!(licence::verify(&file, &keys(), &CLUSTER).is_err());
}

#[test]
fn expiry_has_a_thirty_day_grace() {
    let l = licence();
    let day = 86_400_000u64;
    let exp = u64::try_from(l.expires_ms).unwrap();
    assert_eq!(licence::standing(&l, exp - 1), Standing::Valid);
    assert_eq!(licence::standing(&l, exp + 29 * day), Standing::Grace);
    assert_eq!(licence::standing(&l, exp + 30 * day), Standing::Expired);
}

#[test]
fn vendor_keys_are_listed_by_an_id_derived_from_the_key() {
    let k = ed25519_dalek::SigningKey::from_bytes(&[3; 32])
        .verifying_key()
        .to_bytes();
    let id = licence::key_id(&k);
    let other = ed25519_dalek::SigningKey::from_bytes(&[4; 32])
        .verifying_key()
        .to_bytes();
    let text = format!(
        "# comment\n\n{id} {}\n{} {}\nnot a line\n",
        hex(&k),
        id,
        hex(&other)
    );
    // The second line names the wrong key for its ID: skipped.
    assert_eq!(licence::parse_vendor_keys(&text), vec![(id, k)]);
    // The built-in list (empty until the vendor's key exists) plus, in
    // tests, the test key.
    assert!(
        licence::vendor_keys()
            .iter()
            .any(|(i, _)| *i == TEST_VENDOR_KEY_ID)
    );
}

#[test]
fn a_vendor_key_file_is_not_an_admin_key_file() {
    use soor_auth::keyfile;
    let cost = keyfile::Cost {
        m_cost_kib: 8,
        t_cost: 1,
        p: 1,
    };
    let k = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
    let file = keyfile::lock_vendor(&k, "a long passphrase", cost).unwrap();
    assert_eq!(
        keyfile::unlock_vendor(&file, "a long passphrase")
            .unwrap()
            .to_bytes(),
        k.to_bytes()
    );
    assert!(keyfile::unlock_vendor(&file, "a wrong passphrase").is_err());
    assert!(keyfile::unlock(&file, "a long passphrase").is_err());
    let admin = keyfile::lock(&k, "a long passphrase", cost).unwrap();
    assert!(keyfile::unlock_vendor(&admin, "a long passphrase").is_err());
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
#[allow(clippy::expect_used)]
fn the_vendor_key_is_built_in() {
    let keys = licence::vendor_keys();
    let (id, key) = keys
        .iter()
        .find(|(id, _)| *id == 1_363_124_302)
        .expect("the vendor key from vendor-keys.txt");
    assert_eq!(licence::key_id(key), *id);
}
