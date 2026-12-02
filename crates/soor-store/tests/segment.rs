//! Pack segments: append, seal, verify, read, recover after a crash.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use soor_core::{KeyRing, Kind, MasterKey, seal::CompressionMode};
use soor_store::segment::{self, SegmentId, SegmentWriter};
use std::fs;

fn ring() -> KeyRing {
    KeyRing::new(MasterKey::from_bytes([3; 32]))
}

fn framed(n: u8) -> Vec<u8> {
    ring()
        .seal(
            Kind::Data,
            &vec![n; 1000 + n as usize],
            CompressionMode::Never,
        )
        .unwrap()
        .framed
}

const ID: SegmentId = SegmentId([0xab; 16]);

#[test]
fn append_seal_verify_read() {
    let dir = tempfile::tempdir().unwrap();
    let mut w = SegmentWriter::create(dir.path(), ID).unwrap();
    let chunks: Vec<Vec<u8>> = (1..=3).map(framed).collect();
    let entries: Vec<_> = chunks.iter().map(|c| w.append(c).unwrap()).collect();
    w.sync().unwrap();
    assert!(segment::open_path(dir.path(), ID).exists());

    let sealed = w.seal().unwrap();
    assert!(!segment::open_path(dir.path(), ID).exists());
    assert_eq!(sealed, segment::sealed_path(dir.path(), ID));
    assert!(sealed.ends_with(format!("ab/{}.0", "ab".repeat(16))));

    let index = segment::verify_sealed(dir.path(), ID).unwrap();
    assert_eq!(index.segment_id, ID.0.to_vec());
    assert_eq!((index.k, index.m), (1, 0));
    assert_eq!(index.entries.len(), 3);
    let mut off = 0;
    for (e, c) in index.entries.iter().zip(&chunks) {
        assert_eq!(e.offset, off);
        assert_eq!(e.framed_len as usize, c.len());
        off += c.len() as u64;
    }
    assert_eq!(index.shard_size, off);

    for (e, c) in entries.iter().zip(&chunks) {
        let got =
            segment::read_chunk(dir.path(), ID, e.offset, e.framed_len, &e.storage_hash).unwrap();
        assert_eq!(&got, c);
    }
}

#[test]
fn trailer_layout() {
    let dir = tempfile::tempdir().unwrap();
    let mut w = SegmentWriter::create(dir.path(), ID).unwrap();
    let c = framed(1);
    w.append(&c).unwrap();
    let path = w.seal().unwrap();
    let bytes = fs::read(path).unwrap();
    let (body, sum) = bytes.split_at(bytes.len() - 32);
    assert_eq!(
        sum,
        blake3::hash(body).as_bytes(),
        "file ends with BLAKE3 of the rest"
    );
    let (rest, magic) = body.split_at(body.len() - 8);
    assert_eq!(magic, b"SOORSEG1");
    let (rest, len) = rest.split_at(rest.len() - 4);
    let index_len = u32::from_le_bytes(len.try_into().unwrap()) as usize;
    assert_eq!(rest.len(), c.len() + index_len, "chunks, then the index");
    assert_eq!(&rest[..c.len()], &c[..]);
}

#[test]
fn any_corruption_is_detected() {
    let dir = tempfile::tempdir().unwrap();
    let mut w = SegmentWriter::create(dir.path(), ID).unwrap();
    let e = w.append(&framed(1)).unwrap();
    let path = w.seal().unwrap();
    let good = fs::read(&path).unwrap();
    for i in (0..good.len()).step_by(97).chain([good.len() - 1]) {
        let mut bad = good.clone();
        bad[i] ^= 1;
        fs::write(&path, &bad).unwrap();
        let verify = segment::verify_sealed(dir.path(), ID);
        let read = segment::read_chunk(dir.path(), ID, e.offset, e.framed_len, &e.storage_hash);
        assert!(verify.is_err(), "flip at {i} passed verification");
        if (i as u64) < e.offset + e.framed_len as u64 {
            assert!(read.is_err(), "flip at {i} inside the chunk passed read");
        }
    }
}

#[test]
fn garbage_is_never_appended() {
    let dir = tempfile::tempdir().unwrap();
    let mut w = SegmentWriter::create(dir.path(), ID).unwrap();
    assert!(w.append(b"not a chunk").is_err());
    let mut c = framed(1);
    c.push(0); // trailing byte
    assert!(w.append(&c).is_err());
    assert_eq!(w.len(), 0);
    w.sync().unwrap();
    assert_eq!(
        fs::metadata(segment::open_path(dir.path(), ID))
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn torn_write_is_truncated_on_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let a = framed(1);
    let b = framed(2);
    let c = framed(3);
    {
        let mut w = SegmentWriter::create(dir.path(), ID).unwrap();
        w.append(&a).unwrap();
        w.append(&b).unwrap();
        w.sync().unwrap();
    } // crash: writer dropped without sealing
    // half of a third frame reached the disk
    let open = segment::open_path(dir.path(), ID);
    let mut bytes = fs::read(&open).unwrap();
    bytes.extend_from_slice(&c[..c.len() / 2]);
    fs::write(&open, &bytes).unwrap();

    let mut w = SegmentWriter::recover(dir.path(), ID).unwrap();
    assert_eq!(w.entries().len(), 2);
    assert_eq!(w.len(), (a.len() + b.len()) as u64);
    assert_eq!(
        fs::metadata(&open).unwrap().len(),
        w.len(),
        "torn tail removed"
    );

    w.append(&c).unwrap();
    w.seal().unwrap();
    let index = segment::verify_sealed(dir.path(), ID).unwrap();
    assert_eq!(index.entries.len(), 3);
}

#[test]
fn wrong_expected_hash_fails_read() {
    let dir = tempfile::tempdir().unwrap();
    let mut w = SegmentWriter::create(dir.path(), ID).unwrap();
    let e = w.append(&framed(1)).unwrap();
    w.sync().unwrap();
    // reads also work from the open segment
    assert!(segment::read_chunk(dir.path(), ID, e.offset, e.framed_len, &e.storage_hash).is_ok());
    assert!(segment::read_chunk(dir.path(), ID, e.offset, e.framed_len, &[0; 32]).is_err());
    assert!(
        segment::read_chunk(dir.path(), ID, e.offset + 1, e.framed_len, &e.storage_hash).is_err()
    );
}
