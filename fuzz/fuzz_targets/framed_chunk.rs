//! Framed-chunk parsing, opening and signature checks: never panics, and
//! anything that parses has self-consistent lengths.
#![no_main]

use libfuzzer_sys::fuzz_target;
use soor_core::{KeyRing, MasterKey, format, signed};

fuzz_target!(|data: &[u8]| {
    if let Ok(h) = format::parse_framed(data) {
        assert_eq!(data.len(), format::PREFIX_LEN + h.cipher_len as usize);
        assert!(h.plain_len as usize <= format::MAX_PLAIN_LEN);
    }
    let ring = KeyRing::new(MasterKey::from_bytes([7; 32]));
    if let Ok(o) = ring.open(data) {
        // only authentic chunks open; their ID must match the plaintext
        assert_eq!(ring.chunk_id(&o.plaintext), o.chunk_id);
    }
    if let Ok(v) = signed::open_signed(data) {
        // a verified signed chunk carries its payload exactly
        assert_eq!(
            data.len(),
            format::PREFIX_LEN + v.payload.len() + signed::SIGNED_EXTRA
        );
    }
});
