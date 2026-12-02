//! Segment buffers and the logical segment format.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use soor_core::{KeyRing, Kind, MasterKey, seal::CompressionMode};
use soor_store::segment::{self, BufferWriter, SegmentId};
use std::fs;

fn ring() -> KeyRing {
    KeyRing::new(MasterKey::from_bytes([1; 32]))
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

const ID: SegmentId = SegmentId([0x5e; 16]);

#[test]
fn append_read_and_build_the_logical_segment() {
    let dir = tempfile::tempdir().unwrap();
    let mut w = BufferWriter::create(dir.path(), ID).unwrap();
    let frames: Vec<_> = (1..=5).map(framed).collect();
    for f in &frames {
        w.append(f).unwrap();
    }
    w.sync().unwrap();
    assert!(segment::buffer_path(dir.path(), ID).exists());
    assert_eq!(w.entries().len(), 5);
    for (e, f) in w.entries().to_vec().iter().zip(&frames) {
        assert_eq!(&w.read(e.offset, e.framed_len, &e.storage_hash).unwrap(), f);
        assert!(
            w.read(e.offset, e.framed_len, &[0; 32]).is_err(),
            "wrong hash"
        );
    }

    let bytes = w.bytes().unwrap();
    assert_eq!(bytes, frames.concat());
    let logical = segment::logical_segment(ID, &bytes, w.entries()).unwrap();
    let parsed = segment::parse_logical(ID, &logical).unwrap();
    assert_eq!(parsed, w.entries());
    assert!(
        segment::parse_logical(SegmentId([1; 16]), &logical).is_err(),
        "other segment"
    );
    w.remove().unwrap();
    assert!(!segment::buffer_path(dir.path(), ID).exists());
}

#[test]
fn trailer_layout() {
    // chunks | SegmentIndex | index_len u32 LE | "SOORSEG1" | BLAKE3(all before)
    let f = framed(1);
    let (entries, _) = segment::scan_frames(&f);
    let logical = segment::logical_segment(ID, &f, &entries).unwrap();
    let n = logical.len();
    assert_eq!(&logical[n - 40..n - 32], b"SOORSEG1");
    assert_eq!(
        &logical[n - 32..],
        blake3::hash(&logical[..n - 32]).as_bytes()
    );
    let index_len = u32::from_le_bytes(logical[n - 44..n - 40].try_into().unwrap()) as usize;
    assert_eq!(f.len() + index_len + 44, n);
}

#[test]
fn any_corruption_of_the_logical_segment_is_detected() {
    let frames: Vec<_> = (1..=3).map(framed).collect();
    let bytes = frames.concat();
    let (entries, _) = segment::scan_frames(&bytes);
    let logical = segment::logical_segment(ID, &bytes, &entries).unwrap();
    for at in (0..logical.len()).step_by(97) {
        let mut bad = logical.clone();
        bad[at] ^= 0x01;
        assert!(segment::parse_logical(ID, &bad).is_err(), "flip at {at}");
    }
    assert!(segment::parse_logical(ID, &logical[..10]).is_err());
}

#[test]
fn garbage_is_never_appended() {
    let dir = tempfile::tempdir().unwrap();
    let mut w = BufferWriter::create(dir.path(), ID).unwrap();
    assert!(w.append(b"not a chunk").is_err());
    assert_eq!(w.len(), 0);
    assert_eq!(
        fs::metadata(segment::buffer_path(dir.path(), ID))
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn torn_write_is_truncated_on_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let frames: Vec<_> = (1..=3).map(framed).collect();
    {
        let mut w = BufferWriter::create(dir.path(), ID).unwrap();
        for f in &frames {
            w.append(f).unwrap();
        }
        w.sync().unwrap();
    }
    let path = segment::buffer_path(dir.path(), ID);
    let good_len = fs::metadata(&path).unwrap().len();
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(&framed(9)[..40]);
    fs::write(&path, &bytes).unwrap();

    let mut w = BufferWriter::recover(dir.path(), ID).unwrap();
    assert_eq!(w.len(), good_len);
    assert_eq!(w.entries().len(), 3);
    assert_eq!(fs::metadata(&path).unwrap().len(), good_len, "tail cut off");
    w.append(&framed(4)).unwrap();
    w.sync().unwrap();
    let w = BufferWriter::recover(dir.path(), ID).unwrap();
    assert_eq!(w.entries().len(), 4);
}
