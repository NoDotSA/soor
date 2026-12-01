//! Tampered or malformed framed chunks are rejected, never panic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;
use common::*;
use soor_core::{KeyRing, Kind, MasterKey, format, seal::CompressionMode};

fn ring() -> KeyRing {
    KeyRing::new(MasterKey::from_bytes(test_master()))
}

fn sealed_abc() -> Vec<u8> {
    ring()
        .seal(Kind::Data, b"abc", CompressionMode::Never)
        .unwrap()
        .framed
}

#[test]
fn flipping_any_byte_fails_open() {
    let framed = sealed_abc();
    for i in 0..framed.len() {
        let mut bad = framed.clone();
        bad[i] ^= 0x01;
        assert!(ring().open(&bad).is_err(), "byte {i} flip accepted");
    }
}

#[test]
fn kind_and_compression_flag_are_authenticated() {
    let framed = sealed_abc();
    let mut bad = framed.clone();
    bad[10] = 1; // kind -> catalogue (valid enum value)
    assert!(ring().open(&bad).is_err());
    let mut bad = framed;
    bad[47] = 1; // compression -> zstd (valid enum value)
    assert!(ring().open(&bad).is_err());
}

#[test]
fn truncated_and_extended_inputs_rejected() {
    let framed = sealed_abc();
    for n in 0..framed.len() {
        assert!(format::parse_framed(&framed[..n]).is_err(), "len {n}");
    }
    let mut longer = framed;
    longer.push(0);
    assert!(format::parse_framed(&longer).is_err());
}

#[test]
fn unknown_enum_values_and_versions_rejected() {
    let framed = sealed_abc();
    for (off, val) in [(10usize, 4u8), (10, 0xff), (47, 2), (4, 2), (5, 1)] {
        let mut bad = framed.clone();
        bad[off] = val;
        assert!(
            format::parse_framed(&bad).is_err(),
            "offset {off} value {val}"
        );
    }
    let mut bad = framed;
    bad[0] = b'X';
    assert!(format::parse_framed(&bad).is_err());
}

#[test]
fn oversized_plain_len_rejected_before_allocation() {
    let mut framed = sealed_abc();
    framed[43..47].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(format::parse_framed(&framed).is_err());
}

#[test]
fn unknown_key_id_rejected() {
    let mut framed = sealed_abc();
    framed[6..10].copy_from_slice(&7u32.to_le_bytes());
    assert!(ring().open(&framed).is_err());
}

#[test]
fn chunk_from_another_master_key_rejected() {
    let other = KeyRing::new(MasterKey::from_bytes([9u8; 32]));
    let framed = other
        .seal(Kind::Data, b"abc", CompressionMode::Never)
        .unwrap()
        .framed;
    assert!(ring().open(&framed).is_err());
}
