//! Large-input acceptance check. Slow; run with
//! `cargo test --release -p soor-core --test acceptance_large -- --ignored`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;
use common::*;
use soor_core::chunker::CdcStream;
use soor_core::{KeyRing, MasterKey};
use std::collections::HashSet;

fn ids(ring: &KeyRing, prefix: &[u8], len: u64) -> HashSet<soor_core::ChunkId> {
    CdcStream::new(SplitMixReader::new(prefix, len), ring.cdc_seed())
        .map(|r| ring.chunk_id(&r.unwrap().1))
        .collect()
}

#[test]
fn reader_matches_generator() {
    use std::io::Read;
    let mut got = Vec::new();
    SplitMixReader::new(&[1, 2], 1000)
        .read_to_end(&mut got)
        .unwrap();
    assert_eq!(&got[..2], &[1, 2]);
    assert_eq!(&got[2..], &splitmix64(1000)[..]);
}

#[test]
#[ignore = "slow: streams 2 x 10 GB"]
fn insert_ten_bytes_into_10gb() {
    let ring = KeyRing::new(MasterKey::from_bytes(test_master()));
    let len = 10_000_000_000u64;
    let a = ids(&ring, &[], len);
    let b = ids(&ring, &[0xFF; 10], len);
    let differ = b.difference(&a).count();
    eprintln!("{} chunks, {differ} differ", a.len());
    assert!(differ <= 3, "{differ} chunk IDs differ");
}
