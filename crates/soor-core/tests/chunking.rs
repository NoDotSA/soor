//! Content-defined and fixed-size chunking.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;
use common::*;
use soor_core::chunker::{self, CDC_MAX, CDC_MIN, Cut, FIXED_SIZE};
use soor_core::{KeyRing, MasterKey};

const TEST_SEED: u64 = 0xb0a1_78fb_bd14_8f95;

#[test]
fn splitmix_self_checks() {
    assert_eq!(
        hex::encode(splitmix64(16)),
        "afcd1d7b39a820e2f465b9a16a9e786e"
    );
    assert_eq!(
        blake3::hash(&splitmix64(R8_LEN)).to_hex().as_str(),
        "34d6aa1f638ab4c5a6c98dfa758095187399d176525e49d71d94946ba050a9c6"
    );
}

#[test]
fn cdc_seed_for_test_key() {
    let m = MasterKey::from_bytes(test_master());
    assert_eq!(chunker::cdc_seed(&m), TEST_SEED);
}

#[test]
fn cdc_params_are_valid() {
    chunker::validate_cdc_params().unwrap();
}

fn assert_well_formed(cuts: &[Cut], len: usize) {
    let mut expect = 0usize;
    for (i, c) in cuts.iter().enumerate() {
        assert_eq!(c.offset, expect, "cut {i} not contiguous");
        assert!(c.length > 0);
        assert!(c.length <= CDC_MAX);
        if i + 1 < cuts.len() {
            assert!(c.length >= CDC_MIN, "cut {i} below min");
        }
        expect += c.length;
    }
    assert_eq!(expect, len);
}

#[test]
fn cdc_cuts_cover_input_within_bounds() {
    let data = splitmix64(R8_LEN);
    for seed in [0, TEST_SEED] {
        let cuts = chunker::cdc_cuts(&data, seed);
        assert_well_formed(&cuts, data.len());
        assert!(cuts.len() > 3, "expected several chunks of ~1 MiB");
    }
}

#[test]
fn seed_changes_cut_points() {
    let data = splitmix64(R8_LEN);
    assert_ne!(
        chunker::cdc_cuts(&data, 0),
        chunker::cdc_cuts(&data, TEST_SEED)
    );
}

#[test]
fn stream_and_buffer_give_identical_cuts() {
    let data = splitmix64(R8_LEN + 12_345);
    let buf = chunker::cdc_cuts(&data, TEST_SEED);
    let stream: Vec<Cut> = chunker::CdcStream::new(&data[..], TEST_SEED)
        .map(|r| {
            let (cut, bytes) = r.unwrap();
            assert_eq!(&bytes[..], &data[cut.offset..cut.offset + cut.length]);
            cut
        })
        .collect();
    assert_eq!(buf, stream);
}

#[test]
fn cdc_edge_cases() {
    assert!(chunker::cdc_cuts(&[], TEST_SEED).is_empty());
    assert_eq!(
        chunker::cdc_cuts(&[7], TEST_SEED),
        vec![Cut {
            offset: 0,
            length: 1
        }]
    );
    let min = splitmix64(CDC_MIN);
    assert_eq!(
        chunker::cdc_cuts(&min, TEST_SEED),
        vec![Cut {
            offset: 0,
            length: CDC_MIN
        }]
    );
    let zeros = vec![0u8; CDC_MAX];
    assert_eq!(
        chunker::cdc_cuts(&zeros, TEST_SEED),
        vec![Cut {
            offset: 0,
            length: CDC_MAX
        }]
    );
    let zeros = vec![0u8; 2 * CDC_MAX + 5];
    let cuts = chunker::cdc_cuts(&zeros, TEST_SEED);
    assert_eq!(
        cuts.iter().map(|c| c.length).collect::<Vec<_>>(),
        vec![CDC_MAX, CDC_MAX, 5]
    );
}

#[test]
fn inserting_ten_bytes_changes_few_chunk_ids() {
    let ring = KeyRing::new(MasterKey::from_bytes(test_master()));
    let data = splitmix64(R8_LEN);
    let mut shifted = vec![0xFFu8; 10];
    shifted.extend_from_slice(&data);

    let ids = |d: &[u8]| -> std::collections::HashSet<_> {
        chunker::cdc_cuts(d, TEST_SEED)
            .iter()
            .map(|c| ring.chunk_id(&d[c.offset..c.offset + c.length]))
            .collect()
    };
    let a = ids(&data);
    let b = ids(&shifted);
    let differ = b.difference(&a).count();
    assert!(
        differ <= 3,
        "{differ} chunk IDs differ after a 10-byte insert"
    );
}

#[test]
fn fixed_size_chunks() {
    let data = splitmix64(R8_LEN + 123);
    let cuts = chunker::fixed_cuts(data.len());
    assert_eq!(cuts.len(), 9);
    for (i, c) in cuts.iter().take(8).enumerate() {
        assert_eq!(
            *c,
            Cut {
                offset: i * FIXED_SIZE,
                length: FIXED_SIZE
            }
        );
    }
    assert_eq!(
        cuts[8],
        Cut {
            offset: 8 * FIXED_SIZE,
            length: 123
        }
    );
    assert!(chunker::fixed_cuts(0).is_empty());
    assert_eq!(chunker::fixed_cuts(FIXED_SIZE).len(), 1);

    let stream: Vec<Cut> = chunker::FixedStream::new(&data[..])
        .map(|r| {
            let (cut, bytes) = r.unwrap();
            assert_eq!(&bytes[..], &data[cut.offset..cut.offset + cut.length]);
            cut
        })
        .collect();
    assert_eq!(stream, cuts);
}
