//! The release key: its key file, its ID, and the public key file that
//! release builds and `minisign -V` read.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ed25519_dalek::SigningKey;
use soor_auth::keyfile;
use soor_auth::release::{self, PublicKey};

#[test]
fn a_release_key_signs_what_its_public_key_file_verifies() {
    let k = SigningKey::from_bytes(&[6; 32]);
    let pk = PublicKey {
        key_id: release::key_id(&k.verifying_key().to_bytes()),
        key: k.verifying_key().to_bytes(),
    };
    let file = release::public_key_file(&pk);
    let lines: Vec<&str> = file.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("untrusted comment: minisign public key "));
    assert_eq!(release::parse_public_key(lines[1]).unwrap(), pk);
    let data = b"soor binary";
    let sig = release::sign(&k, pk.key_id, data, "soor-release file=soor");
    let ok = release::verify(data, &sig, &[pk]).unwrap();
    assert_eq!(ok.trusted_comment, "soor-release file=soor");
    assert!(release::verify(b"other", &sig, &[pk]).is_err());
}

#[test]
fn a_release_key_file_is_its_own_kind() {
    let cost = keyfile::Cost {
        m_cost_kib: 8,
        t_cost: 1,
        p: 1,
    };
    let k = SigningKey::from_bytes(&[7; 32]);
    let file = keyfile::lock_release(&k, "a long passphrase", cost).unwrap();
    assert_eq!(
        keyfile::unlock_release(&file, "a long passphrase")
            .unwrap()
            .to_bytes(),
        k.to_bytes()
    );
    assert!(keyfile::unlock_vendor(&file, "a long passphrase").is_err());
    assert!(keyfile::unlock(&file, "a long passphrase").is_err());
}

#[test]
fn the_release_key_is_built_in() {
    let file = include_str!("../release-key.pub");
    let line = file.lines().nth(1).unwrap();
    let k = release::parse_public_key(line).unwrap();
    assert_eq!(
        release::key_id(&k.key),
        k.key_id,
        "its ID is derived from it"
    );
    assert!(release::release_keys().contains(&k));
    // install.sh reads the copy in packaging/ with minisign: the same key.
    assert_eq!(file, include_str!("../../../packaging/release-key.pub"));
}
