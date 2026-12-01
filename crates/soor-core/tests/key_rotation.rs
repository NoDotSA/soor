//! Key rotation: dedup and cut points stay on key 1, new chunks use the newest key.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;
use common::*;
use soor_core::{KeyRing, Kind, MasterKey, format, seal::CompressionMode};

#[test]
fn rotation_keeps_dedup_and_old_chunks_readable() {
    let mut ring = KeyRing::new(MasterKey::from_bytes(test_master()));
    let old = ring
        .seal(Kind::Data, b"abc", CompressionMode::Never)
        .unwrap();
    let seed = ring.cdc_seed();

    ring.add_key(2, MasterKey::from_bytes([0x42; 32])).unwrap();
    assert_eq!(ring.current_key_id(), 2);
    assert_eq!(ring.cdc_seed(), seed, "cut points never change");

    let new = ring
        .seal(Kind::Data, b"abc", CompressionMode::Never)
        .unwrap();
    assert_eq!(new.chunk_id, old.chunk_id, "dedup ID is permanent");
    assert_ne!(new.framed, old.framed);
    assert_eq!(format::parse_framed(&new.framed).unwrap().key_id, 2);

    assert_eq!(ring.open(&old.framed).unwrap().plaintext, b"abc");
    assert_eq!(ring.open(&new.framed).unwrap().plaintext, b"abc");
}

#[test]
fn invalid_key_ids_refused() {
    let mut ring = KeyRing::new(MasterKey::from_bytes(test_master()));
    assert!(ring.add_key(0, MasterKey::from_bytes([1; 32])).is_err());
    assert!(ring.add_key(1, MasterKey::from_bytes([1; 32])).is_err());
    ring.add_key(3, MasterKey::from_bytes([1; 32])).unwrap();
    assert!(ring.add_key(3, MasterKey::from_bytes([2; 32])).is_err());
}

#[test]
fn secrets_are_redacted_in_debug_output() {
    let ring = KeyRing::new(MasterKey::from_bytes(test_master()));
    let dbg = format!("{ring:?} {:?}", MasterKey::from_bytes(test_master()));
    assert!(!dbg.contains("bf281def"), "id_key leaked: {dbg}");
    assert!(dbg.contains("redacted"));
}
