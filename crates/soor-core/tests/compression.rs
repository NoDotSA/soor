//! Compression decision and round trips.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;
use common::*;
use soor_core::{
    Compression, KeyRing, Kind, MasterKey, compress::should_store_compressed, seal::CompressionMode,
};

fn ring() -> KeyRing {
    KeyRing::new(MasterKey::from_bytes(test_master()))
}

#[test]
fn boundary_rule() {
    assert!(should_store_compressed(100, 97));
    assert!(!should_store_compressed(100, 98));
    assert!(!should_store_compressed(0, 0));
    // no overflow for the largest lengths
    assert!(should_store_compressed(u32::MAX as usize, 0));
    assert!(!should_store_compressed(
        u32::MAX as usize,
        u32::MAX as usize
    ));
}

#[test]
fn zeros_compress_and_keep_plaintext_chunk_id() {
    let zeros = vec![0u8; MIB];
    let s = ring()
        .seal(Kind::Data, &zeros, CompressionMode::Auto)
        .unwrap();
    assert_eq!(s.compression, Compression::Zstd);
    assert_eq!(
        hex::encode(s.chunk_id.as_bytes()),
        "0acd23e655808ab467b1372fefaa9df7f153a37aedbf3c8cd1c17552e15dc018"
    );
    let h = soor_core::format::parse_framed(&s.framed).unwrap();
    assert_eq!(
        h.plain_len as usize, MIB,
        "plain_len is the uncompressed length"
    );
    assert!(s.framed.len() < MIB / 10);
    assert_eq!(ring().open(&s.framed).unwrap().plaintext, zeros);
}

#[test]
fn random_data_stays_uncompressed() {
    let r = splitmix64(MIB);
    let s = ring().seal(Kind::Data, &r, CompressionMode::Auto).unwrap();
    assert_eq!(s.compression, Compression::None);
    // identical to sealing with compression disabled
    let n = ring().seal(Kind::Data, &r, CompressionMode::Never).unwrap();
    assert_eq!(s.framed, n.framed);
    assert_eq!(ring().open(&s.framed).unwrap().plaintext, r);
}

#[test]
fn empty_chunk_never_compressed() {
    let s = ring().seal(Kind::Data, b"", CompressionMode::Auto).unwrap();
    assert_eq!(s.compression, Compression::None);
}

#[test]
fn never_mode_disables_compression() {
    let s = ring()
        .seal(Kind::Data, &vec![0u8; MIB], CompressionMode::Never)
        .unwrap();
    assert_eq!(s.compression, Compression::None);
}
