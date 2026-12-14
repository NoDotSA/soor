//! Snapshots replicated from a peer's log.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::Arc;

use soor_core::{ChunkPtr, NodeKey};
use soor_log::entry::Entry;
use soor_store::Error;
use soor_store::store::{CommitInput, SessionKind, Store, announced};

mod common;
use common::*;

const AGENT: [u8; 32] = [0xad; 32];
const DAY: u64 = 24 * 3_600_000;

/// A DR that committed one snapshot of `ptrs`; returns its log entry.
fn origin(chunks: &[(ChunkPtr, Vec<u8>)]) -> (Rig, Entry) {
    let key = Arc::new(NodeKey::from_seed(&[0x61; 32]));
    let rig = Rig::for_node(1, key.node_id());
    let mut s = rig.open(40_000);
    s.set_signer(Arc::clone(&key));
    let frames: Vec<&[u8]> = chunks.iter().map(|(_, f)| f.as_slice()).collect();
    s.put_batch(&frames, 1, T0).unwrap();
    let ptrs: Vec<ChunkPtr> = chunks.iter().map(|(p, _)| *p).collect();
    let sess = s
        .open_session(AGENT, SessionKind::Backup, 1, &[], None, T0)
        .unwrap();
    s.pin(AGENT, &sess.id, &ptrs, T0).unwrap();
    s.commit(
        AGENT,
        CommitInput {
            session: sess.id,
            snapshot_id: [0x42; 16],
            snapshot_record: ptrs[0],
            root: Some(ptrs[0]),
            all_chunks: ptrs,
            partial: false,
            series_id: [0x5e; 16],
            retention: None,
            logical_bytes: 9,
        },
        T0,
    )
    .unwrap();
    let framed = s.log_entries(&key.node_id(), 0, 10).unwrap();
    let e = Entry::open(&framed[0]).unwrap().0;
    drop(s);
    (rig, e)
}

fn replica() -> (Rig, Store) {
    let rig = Rig::new(1);
    let s = rig.open(40_000);
    (rig, s)
}

#[test]
fn a_replicated_snapshot_is_recorded_once_its_chunks_are_here() {
    let chunks: Vec<_> = (0..8).map(chunk).collect();
    let (_o, e) = origin(&chunks);
    let a = announced(&e).unwrap().unwrap();
    assert_eq!(a.meta.snapshot_id, [0x42; 16]);
    assert_eq!(a.manifest_chunks, 8);
    let ptrs: Vec<ChunkPtr> = chunks.iter().map(|(p, _)| *p).collect();

    let (_r, mut s) = replica();
    // Chunks missing: refused.
    assert!(matches!(
        s.import_snapshot(&a, &ptrs, T0),
        Err(Error::ChunksMissing(8))
    ));
    // A list that is not the announced one: refused.
    let frames: Vec<&[u8]> = chunks.iter().map(|(_, f)| f.as_slice()).collect();
    s.put_batch(&frames, 1, T0).unwrap();
    assert!(s.import_snapshot(&a, &ptrs[..7], T0).is_err());
    let mut other = ptrs.clone();
    other[3] = chunk(99).0;
    assert!(s.import_snapshot(&a, &other, T0).is_err());

    s.import_snapshot(&a, &ptrs, T0).unwrap();
    assert!(s.has_snapshot(&[0x42; 16]).unwrap());
    let listed = s.list_snapshots(None).unwrap();
    assert_eq!(listed, std::slice::from_ref(&a.meta));
    // Its manifest protects its chunks from collection.
    assert_eq!(s.collect_garbage(T0 + 30 * DAY).unwrap().deleted_count, 0);
    // Importing again is harmless.
    s.import_snapshot(&a, &ptrs, T0).unwrap();
}

#[test]
fn other_entries_announce_nothing() {
    let e = Entry {
        dr_id: [1; 32],
        seq: 1,
        hlc: soor_log::hlc::Hlc {
            wall_ms: 1,
            logical: 0,
            node: [1; 32],
        },
        kind: "GcCompleted".into(),
        payload: vec![],
        admin_sigs: Vec::new(),
    };
    assert_eq!(announced(&e).unwrap(), None);
}

#[test]
fn a_replicated_log_segment_keeps_its_kind_and_database() {
    let chunks: Vec<_> = (0..3).map(chunk).collect();
    let key = Arc::new(NodeKey::from_seed(&[0x62; 32]));
    let rig = Rig::for_node(1, key.node_id());
    let mut s = rig.open(40_000);
    s.set_signer(Arc::clone(&key));
    let frames: Vec<&[u8]> = chunks.iter().map(|(_, f)| f.as_slice()).collect();
    s.put_batch(&frames, 0, T0).unwrap();
    let ptrs: Vec<ChunkPtr> = chunks.iter().map(|(p, _)| *p).collect();
    let sess = s
        .open_session(AGENT, SessionKind::Stream, 0, &[9; 16], None, T0)
        .unwrap();
    s.pin(AGENT, &sess.id, &ptrs, T0).unwrap();
    s.commit(
        AGENT,
        CommitInput {
            session: sess.id,
            snapshot_id: [0x43; 16],
            snapshot_record: ptrs[1],
            root: None,
            all_chunks: ptrs.clone(),
            partial: false,
            series_id: [0x5e; 16],
            retention: None,
            logical_bytes: 3,
        },
        T0,
    )
    .unwrap();
    let framed = s.log_entries(&key.node_id(), 0, 10).unwrap();
    let e = Entry::open(&framed[0]).unwrap().0;
    let a = announced(&e).unwrap().unwrap();
    assert_eq!(a.meta.kind, soor_store::store::CommitKind::LogSegment);
    assert_eq!(a.meta.database_id, [9; 16]);
    assert_eq!(
        a.meta.root, ptrs[1],
        "no root on the wire; the record stands in"
    );

    let (_r, mut r) = replica();
    r.put_batch(&frames, 0, T0).unwrap();
    r.import_snapshot(&a, &ptrs, T0).unwrap();
    let got = r.list_snapshots(None).unwrap();
    assert_eq!(got[0].kind, soor_store::store::CommitKind::LogSegment);
    assert_eq!(got[0].database_id, [9; 16]);
}

/// The entry `e` with its announced commit time or node changed.
fn forged(e: &Entry, f: impl FnOnce(&mut soor_log::pb::SnapshotCommitted)) -> Entry {
    use prost::Message;
    let mut c = soor_log::pb::SnapshotCommitted::decode(e.payload.as_slice()).unwrap();
    f(&mut c);
    Entry {
        payload: c.encode_to_vec(),
        ..e.clone()
    }
}

#[test]
fn a_commit_time_that_does_not_match_its_entry_is_refused() {
    // A peer DR must not choose the commit time retention judges by:
    // back-dated or future snapshots could push real ones out.
    let chunks: Vec<_> = (0..2).map(chunk).collect();
    let (_o, e) = origin(&chunks);
    assert!(announced(&e).unwrap().is_some());

    let back = forged(&e, |c| c.committed_wall_ms -= 3 * DAY);
    assert!(announced(&back).is_err());
    let ahead = forged(&e, |c| c.committed_wall_ms = e.hlc.wall_ms + DAY);
    assert!(announced(&ahead).is_err());
    let other = forged(&e, |c| c.committed_node = vec![0x77; 32]);
    assert!(announced(&other).is_err());
}

#[test]
fn a_future_start_time_is_clamped_to_the_commit() {
    let chunks: Vec<_> = (0..2).map(chunk).collect();
    let (_o, e) = origin(&chunks);
    let late = forged(&e, |c| c.opened_ms = c.committed_wall_ms + 30 * DAY);
    let a = announced(&late).unwrap().unwrap();
    assert_eq!(a.meta.opened_ms, a.meta.committed_at.wall_ms);
}
