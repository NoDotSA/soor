//! Master keys come from the operating system's secure random source.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use soor_core::{KeyRing, Kind, MasterKey, seal::CompressionMode};

#[test]
fn generated_keys_differ() {
    let a = KeyRing::new(MasterKey::generate().unwrap());
    let b = KeyRing::new(MasterKey::generate().unwrap());
    // keyed chunk IDs differ whenever the keys differ
    assert_ne!(a.chunk_id(b"same input"), b.chunk_id(b"same input"));
    assert_ne!(a.cdc_seed(), b.cdc_seed());
}

#[test]
fn generated_key_seals_and_opens() {
    let ring = KeyRing::new(MasterKey::generate().unwrap());
    let s = ring
        .seal(Kind::Data, b"hello", CompressionMode::Auto)
        .unwrap();
    assert_eq!(ring.open(&s.framed).unwrap().plaintext, b"hello");
}

#[test]
fn generated_key_is_not_all_zero() {
    // all-zero key and the generated key must give different IDs
    let zero = KeyRing::new(MasterKey::from_bytes([0; 32]));
    let ring = KeyRing::new(MasterKey::generate().unwrap());
    assert_ne!(zero.chunk_id(b"x"), ring.chunk_id(b"x"));
}
