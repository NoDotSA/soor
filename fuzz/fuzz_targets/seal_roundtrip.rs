//! Seal then open returns the input for any plaintext and either compression
//! mode, and sealing is deterministic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use soor_core::{KeyRing, Kind, MasterKey, format, seal::CompressionMode};

fuzz_target!(|input: (bool, Vec<u8>)| {
    let (compress, data) = input;
    if data.len() > format::MAX_PLAIN_LEN {
        return;
    }
    let mode = if compress {
        CompressionMode::Auto
    } else {
        CompressionMode::Never
    };
    let ring = KeyRing::new(MasterKey::from_bytes([7; 32]));
    let a = ring.seal(Kind::Data, &data, mode).expect("seal");
    let b = ring.seal(Kind::Data, &data, mode).expect("seal");
    assert_eq!(a.framed, b.framed);
    let o = ring.open(&a.framed).expect("own chunk must open");
    assert_eq!(o.plaintext, data);
});
