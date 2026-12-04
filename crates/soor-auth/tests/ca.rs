//! The cluster CA: root, DR intermediates, node certificates, chain
//! checks, and the root key file.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ed25519_dalek::SigningKey;
use soor_auth::{ca, keyfile};

const CLUSTER: [u8; 16] = [0xc1; 16];
const NOW: u64 = 1_700_000_000_000;
const DAY: u64 = 86_400_000;

struct Chain {
    root: Vec<u8>,
    inter: Vec<u8>,
    leaf: Vec<u8>,
    dr: SigningKey,
    agent: SigningKey,
}

fn chain() -> Chain {
    let rk = SigningKey::from_bytes(&[1; 32]);
    let dr = SigningKey::from_bytes(&[2; 32]);
    let agent = SigningKey::from_bytes(&[3; 32]);
    let root = ca::root(&rk, &CLUSTER, NOW).unwrap();
    let inter =
        ca::intermediate(&rk, &root, &dr.verifying_key().to_bytes(), &[0x10, 1], NOW).unwrap();
    let leaf = ca::leaf(
        &dr,
        &inter,
        &agent.verifying_key().to_bytes(),
        &[0x20, 1],
        NOW,
    )
    .unwrap();
    Chain {
        root,
        inter,
        leaf,
        dr,
        agent,
    }
}

#[test]
fn a_chain_verifies_and_names_its_keys() {
    let c = chain();
    let (l, i) = ca::check_chain(&c.leaf, &c.inter, &c.root, NOW + DAY).unwrap();
    assert_eq!(l.public_key, c.agent.verifying_key().to_bytes());
    assert_eq!(i.public_key, c.dr.verifying_key().to_bytes());
    assert!(i.is_ca && !l.is_ca);
    assert_eq!(l.serial, vec![0x20, 1]);
    assert_eq!(l.not_after_ms - l.not_before_ms, ca::LEAF_VALID_MS);
    assert_eq!(i.not_after_ms - i.not_before_ms, ca::INTERMEDIATE_VALID_MS);
    let r = ca::info(&c.root).unwrap();
    assert_eq!(r.not_after_ms - r.not_before_ms, ca::ROOT_VALID_MS);
}

#[test]
fn a_leaf_never_outlives_its_intermediate() {
    let c = chain();
    // Issued late in the intermediate's life: cut to its end.
    let late = NOW + ca::INTERMEDIATE_VALID_MS - 10 * DAY;
    let leaf = ca::leaf(&c.dr, &c.inter, &[9; 32], &[1], late).unwrap();
    let l = ca::info(&leaf).unwrap();
    assert_eq!(l.not_after_ms, ca::info(&c.inter).unwrap().not_after_ms);
}

#[test]
fn refusals() {
    let c = chain();
    // Expired, or not yet valid.
    assert!(ca::check_chain(&c.leaf, &c.inter, &c.root, NOW + ca::LEAF_VALID_MS).is_err());
    assert!(ca::check_chain(&c.leaf, &c.inter, &c.root, NOW - 1000).is_err());
    // Another cluster's root.
    let other_root = ca::root(&SigningKey::from_bytes(&[7; 32]), &CLUSTER, NOW).unwrap();
    assert!(ca::check_chain(&c.leaf, &c.inter, &other_root, NOW + DAY).is_err());
    // A leaf signed by a key other than its intermediate's.
    let rogue = ca::leaf(
        &SigningKey::from_bytes(&[8; 32]),
        &c.inter,
        &[9; 32],
        &[1],
        NOW,
    )
    .unwrap();
    assert!(ca::check_chain(&rogue, &c.inter, &c.root, NOW + DAY).is_err());
    // A leaf presented as an intermediate.
    assert!(ca::check_chain(&c.leaf, &c.leaf, &c.root, NOW + DAY).is_err());
    // A changed byte breaks the signature.
    let mut bent = c.leaf.clone();
    let n = bent.len();
    bent[n - 70] ^= 1;
    assert!(ca::check_chain(&bent, &c.inter, &c.root, NOW + DAY).is_err());
    // Trailing bytes.
    let mut long = c.leaf.clone();
    long.push(0);
    assert!(ca::info(&long).is_err());
}

#[test]
fn the_fingerprint_is_blake3_of_the_root() {
    let c = chain();
    assert_eq!(ca::fingerprint(&c.root), *blake3::hash(&c.root).as_bytes());
}

#[test]
fn root_key_files_are_not_admin_key_files() {
    let cost = keyfile::Cost {
        m_cost_kib: 8,
        t_cost: 1,
        p: 1,
    };
    let k = SigningKey::from_bytes(&[5; 32]);
    let pass = "correct horse battery";
    let f = keyfile::lock_root(&k, pass, cost).unwrap();
    assert_eq!(&f[..8], b"SOORCA01");
    assert_eq!(
        keyfile::unlock_root(&f, pass).unwrap().to_bytes(),
        k.to_bytes()
    );
    assert_eq!(
        keyfile::root_of(&f).unwrap(),
        *blake3::hash(&k.verifying_key().to_bytes()).as_bytes()
    );
    assert!(keyfile::unlock(&f, pass).is_err());
    assert!(keyfile::admin_of(&f).is_err());
    // An admin file with its magic swapped still fails: the AAD differs.
    let mut a = keyfile::lock(&k, pass, cost).unwrap();
    a[..8].copy_from_slice(b"SOORCA01");
    assert!(keyfile::unlock_root(&a, pass).is_err());
}

#[test]
fn chacha_comes_first_without_aes_instructions() {
    use soor_auth::tls::ordered;
    let first =
        |aes| ordered(rustls::crypto::ring::default_provider(), aes).cipher_suites[0].suite();
    assert_eq!(
        first(false),
        rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
    );
    assert_ne!(
        first(true),
        rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
    );
}
