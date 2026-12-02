//! Signed DR chunks (a storage format: the vector is frozen).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use soor_core::signed::{SIGNED_EXTRA, open_signed};
use soor_core::{Error, KeyRing, Kind, MasterKey, NodeKey, format, seal::CompressionMode};

fn key() -> NodeKey {
    NodeKey::from_seed(&[9; 32])
}

#[test]
fn round_trip_names_the_signer() {
    let k = key();
    let s = k.seal_signed(Kind::IndexSnapshot, b"index part").unwrap();
    let v = open_signed(&s.framed).unwrap();
    assert_eq!(v.payload, b"index part");
    assert_eq!(v.kind, Kind::IndexSnapshot);
    assert_eq!(v.signer, k.node_id());
    assert_eq!(v.chunk_id, s.chunk_id);
    assert_eq!(
        s.framed.len(),
        format::PREFIX_LEN + b"index part".len() + SIGNED_EXTRA
    );
    let h = format::parse_framed(&s.framed).unwrap();
    assert_eq!((h.key_id, h.plain_len), (0, 10));
    // Log chunks too; empty payloads are fine.
    assert!(open_signed(&k.seal_signed(Kind::Log, b"").unwrap().framed).is_ok());
}

#[test]
fn frozen_vector() {
    let s = key().seal_signed(Kind::IndexSnapshot, b"soor").unwrap();
    let hex: String = s.framed.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "534f4f520100000000000213be135e7d156e0cc2b5de88fb0374d2f4823e7dc4cf70d9226e45208c0bce2c040000000064000000736f6f72fd1724385aa0c75b64fb78cd602fa1d991fdebf76b13c58ed702eac835e9f6180ff15599a6dde519bc22c707e1f0c80d6cc0920f48f6738d7994fdea19673fa10a19e9fabbd0ec4d4fb249b1d997884a9804c2b3077e217272b7a10f8538be0d"
    );
}

#[test]
fn any_change_is_detected() {
    let s = key().seal_signed(Kind::IndexSnapshot, &[7; 300]).unwrap();
    for at in 0..s.framed.len() {
        let mut bad = s.framed.clone();
        bad[at] ^= 0x01;
        assert!(open_signed(&bad).is_err(), "flip at {at}");
    }
    assert!(open_signed(&s.framed[..s.framed.len() - 1]).is_err());
}

#[test]
fn another_key_cannot_reuse_the_payload_signature() {
    // Swap in another key's public key and signature: the ID no longer
    // matches, so the copy is refused.
    let a = key().seal_signed(Kind::IndexSnapshot, b"same").unwrap();
    let b = NodeKey::from_seed(&[1; 32])
        .seal_signed(Kind::IndexSnapshot, b"same")
        .unwrap();
    assert_ne!(a.chunk_id, b.chunk_id, "the signer is part of the ID");
    let mut mixed = a.framed.clone();
    let n = mixed.len();
    mixed[n - SIGNED_EXTRA..].copy_from_slice(&b.framed[n - SIGNED_EXTRA..]);
    assert!(matches!(open_signed(&mixed), Err(Error::ChunkIdMismatch)));
}

#[test]
fn only_dr_kinds_are_signed_and_agent_chunks_are_not_signed_chunks() {
    let k = key();
    assert!(k.seal_signed(Kind::Data, b"x").is_err());
    assert!(k.seal_signed(Kind::Catalogue, b"x").is_err());
    let ring = KeyRing::new(MasterKey::from_bytes([2; 32]));
    let enc = ring
        .seal(Kind::Data, b"agent data", CompressionMode::Never)
        .unwrap();
    assert!(matches!(open_signed(&enc.framed), Err(Error::NotSigned)));
    // A signed chunk is not something a key ring opens.
    let s = k.seal_signed(Kind::Log, b"log").unwrap();
    assert!(ring.open(&s.framed).is_err());
}
