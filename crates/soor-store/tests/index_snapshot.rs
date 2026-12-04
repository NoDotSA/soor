//! Index snapshots, and rebuilding a lost index from the newest snapshot
//! and the disks, or from the disks alone.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use soor_core::{ChunkPtr, NodeKey};
use soor_store::store::{CommitInput, SessionKind, Store};

mod common;
use common::*;

const AGENT: [u8; 32] = [0xab; 32];
const HOUR: u64 = 3_600_000;

fn key() -> NodeKey {
    NodeKey::from_seed(&[0x44; 32])
}

fn rig(n: usize) -> Rig {
    Rig::for_node(n, key().node_id())
}

fn lose_index(rig: &Rig) {
    std::fs::remove_file(rig.data.path().join("index.redb")).unwrap();
}

fn commit(s: &mut Store, snap: u8, ptrs: &[ChunkPtr], at: u64) {
    let sess = s
        .open_session(AGENT, SessionKind::Backup, 1, &[], None, at)
        .unwrap();
    s.pin(AGENT, &sess.id, ptrs, at).unwrap();
    s.commit(
        AGENT,
        CommitInput {
            session: sess.id,
            snapshot_id: [snap; 16],
            snapshot_record: ptrs[0],
            root: Some(ptrs[0]),
            all_chunks: ptrs.to_vec(),
            partial: false,
            series_id: [snap; 16],
            retention: None,
            logical_bytes: 0,
        },
        at,
    )
    .unwrap();
}

fn assert_readable(s: &Store, chunks: &[(ChunkPtr, Vec<u8>)]) {
    for (p, f) in chunks {
        assert_eq!(&s.get(p).unwrap().unwrap(), f);
    }
}

#[test]
fn a_lost_index_comes_back_from_the_snapshot_and_the_disks() {
    let rig = rig(4);
    let (before, after, buffered) = {
        let mut s = rig.open(40_000);
        let before = fill(&mut s, 30);
        let ptrs: Vec<ChunkPtr> = before.iter().map(|(p, _)| *p).collect();
        commit(&mut s, 1, &ptrs[..10], T0);
        let r = s.write_index_snapshot(&key(), T0 + HOUR).unwrap();
        assert_eq!(r.seq, 1);
        // After the snapshot: sealed data, and data still in a buffer.
        let after: Vec<_> = (100..120).map(chunk).collect();
        for c in after.chunks(5) {
            let refs: Vec<&[u8]> = c.iter().map(|(_, f)| f.as_slice()).collect();
            s.put_batch(&refs, 1, T0 + HOUR).unwrap();
        }
        s.maybe_seal(T0 + 2 * HOUR).unwrap();
        let buffered = chunk(200);
        s.put_batch(&[&buffered.1], 2, T0 + 2 * HOUR).unwrap();
        (before, after, buffered)
    };
    // Every label points at the snapshot.
    for d in &rig.disks {
        let l = soor_store::disk::LocalDisk::new(d.path())
            .read_label()
            .unwrap()
            .unwrap();
        assert_eq!(l.index_seq, 1);
    }
    lose_index(&rig);

    let s = rig.open(40_000);
    assert!(!s.manifests_missing().unwrap());
    assert_readable(&s, &before);
    assert_readable(&s, &after);
    assert_readable(&s, std::slice::from_ref(&buffered));
    let snaps = s.list_snapshots(Some(AGENT)).unwrap();
    assert_eq!(snaps.len(), 1);
    assert_eq!(s.manifest(&[1; 16]).unwrap().unwrap().len(), 10);
    for seg in s.sealed_segments().unwrap() {
        assert!(s.verify_segment(seg).unwrap().readable);
    }
}

#[test]
fn rebuilt_and_compacted_segments_are_found_where_they_are_now() {
    let rig = rig(5);
    let chunks = {
        let mut s = rig.open(400_000);
        let chunks = fill(&mut s, 20);
        let ptrs: Vec<ChunkPtr> = chunks.iter().map(|(p, _)| *p).collect();
        commit(&mut s, 1, &ptrs[..4], T0);
        s.write_index_snapshot(&key(), T0 + HOUR).unwrap();
        // After the snapshot: a disk dies and its shards are rebuilt; the
        // mostly dead segment is compacted.
        let seg = s.segment_of(&ptrs[0]).unwrap().unwrap();
        let dead = s.shard_disks(seg).unwrap()[0];
        rig.destroy(&dead);
        drop(s);
        let mut s = rig.open(400_000);
        s.mark_disk_dead(&dead).unwrap();
        s.rebuild(T0 + HOUR).unwrap();
        let t = T0 + 60 * HOUR;
        s.collect_garbage(t).unwrap();
        let r = s.compact(seg, t).unwrap();
        assert!(r.compacted.unwrap().1.is_some());
        chunks
    };
    lose_index(&rig);
    let s = rig.open(400_000);
    assert_readable(&s, &chunks[..4]);
    for seg in s.sealed_segments().unwrap() {
        let h = s.verify_segment(seg).unwrap();
        assert!(h.readable, "{h:?}");
    }
}

#[test]
fn without_a_snapshot_the_disks_alone_rebuild_it_and_cleanup_stays_off() {
    let rig = rig(4);
    let chunks = {
        let mut s = rig.open(40_000);
        let chunks = fill(&mut s, 30);
        commit(&mut s, 1, &[chunks[0].0], T0);
        chunks
    };
    lose_index(&rig);
    let mut s = rig.open(40_000);
    assert!(s.manifests_missing().unwrap());
    assert_readable(&s, &chunks);
    assert!(s.list_snapshots(None).unwrap().is_empty(), "manifests lost");
    // Nothing referenced is known: collection would delete everything.
    assert!(s.collect_garbage(T0 + 100 * HOUR).is_err());
    assert_readable(&s, &chunks);
    // The flag survives a restart.
    drop(s);
    assert!(rig.open(40_000).manifests_missing().unwrap());
}

#[test]
fn a_snapshot_not_signed_by_this_dr_is_not_used() {
    let rig = rig(3);
    let chunks = {
        let mut s = rig.open(40_000);
        let chunks = fill(&mut s, 10);
        commit(&mut s, 1, &[chunks[0].0], T0);
        // Signed with another key.
        s.write_index_snapshot(&NodeKey::from_seed(&[1; 32]), T0 + HOUR)
            .unwrap();
        chunks
    };
    lose_index(&rig);
    let s = rig.open(40_000);
    assert!(s.manifests_missing().unwrap(), "fell back to the disks");
    assert_readable(&s, &chunks);
}

#[test]
fn the_newest_two_snapshots_are_kept_as_gc_roots() {
    let rig = rig(3);
    let mut s = rig.open(40_000);
    fill(&mut s, 5);
    let mut seen = Vec::new();
    for i in 1..=3u64 {
        let r = s.write_index_snapshot(&key(), T0 + i * HOUR).unwrap();
        assert_eq!(r.seq, i);
        seen.push(s.stats().unwrap().chunks);
    }
    // Far past the grace period: data is unreferenced and goes; the two
    // newest snapshots stay.
    let g = s.collect_garbage(T0 + 200 * HOUR).unwrap();
    assert!(g.deleted_count > 5, "{g:?}");
    let left = s.stats().unwrap().chunks;
    assert!(left > 0, "kept snapshots remain");
    drop(s);
    lose_index(&rig);
    let s = rig.open(40_000);
    assert!(
        !s.manifests_missing().unwrap(),
        "the newest snapshot is usable"
    );
}

#[test]
fn a_large_index_is_split_into_parts() {
    let rig = rig(1);
    let mut s = rig.open(64 << 20);
    // About 30 000 tiny chunks: more rows than one 4 MiB part holds.
    let ring = soor_core::KeyRing::new(soor_core::MasterKey::from_bytes([5; 32]));
    let mut all = Vec::new();
    for batch in 0..30u32 {
        let framed: Vec<Vec<u8>> = (0..1000u32)
            .map(|i| {
                ring.seal(
                    soor_core::Kind::Data,
                    &(batch * 1000 + i).to_le_bytes(),
                    soor_core::seal::CompressionMode::Never,
                )
                .unwrap()
                .framed
            })
            .collect();
        let refs: Vec<&[u8]> = framed.iter().map(Vec::as_slice).collect();
        s.put_batch(&refs, 1, T0).unwrap();
        all.extend(framed);
    }
    let r = s.write_index_snapshot(&key(), T0 + HOUR).unwrap();
    assert!(r.parts >= 2, "{r:?}");
    assert!(r.rows >= 30_000);
    drop(s);
    lose_index(&rig);
    let s = rig.open(64 << 20);
    assert!(!s.manifests_missing().unwrap());
    assert!(s.stats().unwrap().chunks >= 30_000);
    let p = ChunkPtr::of_framed(&all[12_345]).unwrap();
    assert_eq!(s.get(&p).unwrap().unwrap(), all[12_345]);
}
