//! Catalogue decoding: trees, snapshot records and chunk lists never panic;
//! a decoded tree re-encodes to bytes that decode to the same tree.
#![no_main]

use libfuzzer_sys::fuzz_target;
use soor_core::catalogue;

fuzz_target!(|data: &[u8]| {
    if let Ok(tree) = catalogue::decode_tree(data) {
        let bytes = catalogue::encode_tree(&tree).expect("valid tree must re-encode");
        let again = catalogue::decode_tree(&bytes).expect("re-encoded tree must decode");
        assert_eq!(tree, again);
        assert_eq!(
            catalogue::encode_tree(&again).ok(),
            Some(bytes),
            "canonical"
        );
    }
    let _ = catalogue::decode_snapshot_record(data);
    let _ = catalogue::decode_chunk_list(data);
});
