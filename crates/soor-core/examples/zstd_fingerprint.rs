//! Prints a fingerprint of zstd's output for the test-vector inputs and a
//! few other data shapes: per input, the compressed length and BLAKE3 of the
//! compressed bytes, and the storage hash of the chunk sealed with automatic
//! compression. CI runs it on every architecture and compares the output:
//! dedup works on exact stored bytes, so all agents must compress alike.
//!
//! cargo run -p soor-core --example zstd_fingerprint
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

#[path = "../tests/common/mod.rs"]
mod common;

use common::*;
use soor_core::compress::{ZSTD_LEVEL, compress};
use soor_core::{KeyRing, Kind, MasterKey, seal::CompressionMode};

fn main() {
    let ring = KeyRing::new(MasterKey::from_bytes(test_master()));
    let r8 = splitmix64(R8_LEN);
    let text: Vec<u8> = splitmix64(4 * MIB)
        .iter()
        .map(|b| b" etaoinshrdlu\n"[(*b % 14) as usize])
        .collect();
    let inputs: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("abc", b"abc".to_vec()),
        ("zeros_1MiB", vec![0u8; MIB]),
        (
            "pattern251_1MiB",
            (0..MIB).map(|i| (i % 251) as u8).collect(),
        ),
        ("r8_first_1MiB", r8[..MIB].to_vec()),
        ("text_4MiB", text),
        ("half_random_1MiB", {
            let mut v = r8[..MIB].to_vec();
            v[..MIB / 2].fill(7);
            v
        }),
    ];
    // SAFETY: a no-argument C function returning a compile-time constant.
    let deterministic = unsafe { zstd_sys::ZSTD_isDeterministicBuild() };
    println!(
        "zstd {} level {ZSTD_LEVEL} deterministic_build={deterministic}",
        zstd::zstd_safe::version_number()
    );
    for (name, data) in &inputs {
        let c = compress(data).unwrap();
        let sealed = ring.seal(Kind::Data, data, CompressionMode::Auto).unwrap();
        println!(
            "{name} plain={} compressed={} blake3={} stored_flag={} storage_hash={}",
            data.len(),
            c.len(),
            blake3::hash(&c).to_hex(),
            sealed.compression as u8,
            hex::encode(sealed.storage_hash)
        );
    }
}
