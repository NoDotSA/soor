//! Chunking invariants on arbitrary input and seeds: cuts are contiguous,
//! cover the input, respect the size bounds, and streaming matches in-memory.
#![no_main]

use libfuzzer_sys::fuzz_target;
use soor_core::chunker::{self, CDC_MAX, CDC_MIN, CdcStream, FIXED_SIZE, FixedStream};

fuzz_target!(|input: (u64, Vec<u8>)| {
    let (seed, data) = input;
    let cuts = chunker::cdc_cuts(&data, seed);
    let mut off = 0;
    for (i, c) in cuts.iter().enumerate() {
        assert_eq!(c.offset, off);
        assert!(c.length > 0 && c.length <= CDC_MAX);
        if i + 1 < cuts.len() {
            assert!(c.length >= CDC_MIN);
        }
        off += c.length;
    }
    assert_eq!(off, data.len());

    let streamed: Vec<_> = CdcStream::new(&data[..], seed)
        .map(|r| r.expect("in-memory reader cannot fail").0)
        .collect();
    assert_eq!(streamed, cuts);

    let fixed: Vec<_> = FixedStream::new(&data[..])
        .map(|r| r.expect("in-memory reader cannot fail").0)
        .collect();
    assert_eq!(fixed, chunker::fixed_cuts(data.len()));
    assert!(fixed.iter().all(|c| c.length > 0 && c.length <= FIXED_SIZE));
});
