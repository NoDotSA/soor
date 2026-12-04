//! Key files, key rings and licence files from untrusted bytes: never
//! panic. Key files are opened with a recovery code (no Argon2 cost taken
//! from the input).
#![no_main]

use libfuzzer_sys::fuzz_target;
use soor_auth::ringfile::{self, Ring, Unlock};

const CODE: &str = "0000000-0000000-0000000-0000000-0000000-0000000-0000000-0000000";

fuzz_target!(|data: &[u8]| {
    let _ = ringfile::master_key_id_of(data);
    let _ = ringfile::open(data, Unlock::Recovery(CODE));
    if let Ok(r) = Ring::decode(data) {
        // a ring that decodes encodes back to the same bytes, sorted by ID
        let again = Ring::decode(&r.encode()).map(|x| x.keys());
        assert_eq!(again.ok(), Some(r.keys()));
    }
    let _ = soor_auth::licence::verify(data, &soor_auth::licence::vendor_keys(), &[0; 16]);
});
