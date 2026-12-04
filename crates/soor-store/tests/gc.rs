//! Garbage collection (mark and sweep with a grace period) and segment
//! compaction.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::HashSet;

use soor_core::ChunkPtr;
use soor_store::store::{CommitInput, SessionKind, Store, StoreConfig};

mod common;
use common::*;

const AGENT: [u8; 32] = [0xa9; 32];
const HOUR: u64 = 3_600_000;
const GRACE: u64 = 48 * HOUR;

fn open_with(rig: &Rig, f: impl FnOnce(&mut StoreConfig)) -> Store {
    let mut cfg = rig.cfg(40_000);
    f(&mut cfg);
    Store::open(rig.data.path(), DR, cfg, T0).unwrap()
}

/// Commits a snapshot naming `ptrs` (all stored), in a session opened at
/// `opened` and committed at `at`.
fn commit(s: &mut Store, snap: u8, ptrs: &[ChunkPtr], opened: u64, at: u64) {
    let sess = s
        .open_session(AGENT, SessionKind::Backup, 1, &[], None, opened)
        .unwrap();
    s.pin(AGENT, &sess.id, ptrs, opened).unwrap();
    // A long backup keeps its session alive.
    let mut t = opened;
    while at - t > 12 * HOUR {
        t += 12 * HOUR;
        s.pin(AGENT, &sess.id, ptrs, t).unwrap();
    }
    s.commit(
        AGENT,
        CommitInput {
            session: sess.id,
            snapshot_id: [snap; 16],
            snapshot_record: ptrs[0],
            root: Some(ptrs[0]),
            all_chunks: ptrs.to_vec(),
            partial: false,
            series_id: [snap; 16], // its own series: retention keeps it
            retention: None,
            logical_bytes: 0,
        },
        at,
    )
    .unwrap();
}

fn stored(s: &Store, chunks: &[(ChunkPtr, Vec<u8>)]) -> Vec<bool> {
    let ptrs: Vec<ChunkPtr> = chunks.iter().map(|(p, _)| *p).collect();
    s.has(&ptrs).unwrap()
}

#[test]
fn only_old_unreferenced_copies_are_collected() {
    let rig = Rig::new(4);
    let mut s = rig.open(40_000);
    let chunks = fill(&mut s, 40); // first seen at T0
    let ptrs: Vec<ChunkPtr> = chunks.iter().map(|(p, _)| *p).collect();
    // 0..10 referenced by a snapshot, 10..15 pinned by an open session.
    commit(&mut s, 1, &ptrs[..10], T0, T0 + HOUR);
    let open = s
        .open_session(AGENT, SessionKind::Backup, 1, &[], None, T0 + GRACE)
        .unwrap();
    s.pin(AGENT, &open.id, &ptrs[10..15], T0 + GRACE).unwrap();

    // Inside the grace period nothing goes.
    let r = s.collect_garbage(T0 + GRACE - HOUR).unwrap();
    assert_eq!(r.deleted_count, 0);
    assert!(stored(&s, &chunks).iter().all(|x| *x));

    let r = s.collect_garbage(T0 + GRACE + HOUR).unwrap();
    assert_eq!(r.deleted_count, 25);
    let total: u64 = chunks[15..].iter().map(|(_, f)| f.len() as u64).sum();
    assert_eq!(r.freed_bytes, total);
    let have = stored(&s, &chunks);
    assert!(have[..15].iter().all(|x| *x), "referenced and pinned kept");
    assert!(have[15..].iter().all(|x| !*x));
    for (p, f) in &chunks[..15] {
        assert_eq!(&s.get(p).unwrap().unwrap(), f);
    }
    // Running again finds nothing more.
    assert_eq!(
        s.collect_garbage(T0 + GRACE + 2 * HOUR)
            .unwrap()
            .deleted_count,
        0
    );
}

#[test]
fn a_young_unreferenced_copy_survives_until_the_grace_period_ends() {
    let rig = Rig::new(1);
    let mut s = rig.open(40_000);
    let (p, f) = chunk(7);
    s.put_batch(&[&f], 1, T0 + 10 * HOUR).unwrap();
    assert_eq!(
        s.collect_garbage(T0 + GRACE + HOUR).unwrap().deleted_count,
        0
    );
    assert_eq!(
        s.collect_garbage(T0 + 10 * HOUR + GRACE + 1)
            .unwrap()
            .deleted_count,
        1
    );
    assert_eq!(s.get(&p).unwrap(), None);
}

#[test]
fn collection_is_refused_while_backups_take_half_the_grace_period() {
    let rig = Rig::new(1);
    let mut s = rig.open(40_000);
    let chunks = fill(&mut s, 2);
    // A backup that took 25 hours.
    commit(&mut s, 1, &[chunks[0].0], T0, T0 + 25 * HOUR);
    assert_eq!(
        s.longest_recent_backup_ms(T0 + 26 * HOUR).unwrap(),
        25 * HOUR
    );
    assert!(s.collect_garbage(T0 + 26 * HOUR).is_err());
    // Thirty days later it no longer counts.
    let later = T0 + 25 * HOUR + 31 * 24 * HOUR;
    assert_eq!(s.collect_garbage(later).unwrap().deleted_count, 1);
}

#[test]
fn nothing_is_collected_with_cleanup_disabled() {
    let rig = Rig::new(1);
    let mut s = open_with(&rig, |c| c.cleanup = false);
    let chunks = fill(&mut s, 5);
    assert_eq!(s.collect_garbage(T0 + 10 * GRACE).unwrap().deleted_count, 0);
    assert!(stored(&s, &chunks).iter().all(|x| *x));
    assert_eq!(s.compact_step(T0 + 10 * GRACE).unwrap().compacted, None);
}

#[test]
fn compaction_moves_live_chunks_and_retires_the_segment() {
    let rig = Rig::new(4);
    let mut s = rig.open(400_000);
    let chunks = fill(&mut s, 20);
    let sealed = s.sealed_segments().unwrap();
    assert_eq!(sealed.len(), 1);
    let old = sealed[0];
    let old_disks = s.shard_disks(old).unwrap();
    // Keep 5 of 20: the segment is a quarter live.
    let keep: Vec<ChunkPtr> = chunks[..5].iter().map(|(p, _)| *p).collect();
    commit(&mut s, 1, &keep, T0, T0 + HOUR);
    s.collect_garbage(T0 + GRACE + HOUR).unwrap();
    assert_eq!(s.compaction_candidate().unwrap(), Some(old));

    let r = s.compact(old, T0 + GRACE + HOUR).unwrap();
    let (gone, new) = r.compacted.unwrap();
    assert_eq!(gone, old);
    let new = new.unwrap();
    assert_eq!(r.moved_chunks, 5);
    assert_eq!(s.sealed_segments().unwrap(), [new]);
    for (p, f) in &chunks[..5] {
        assert_eq!(s.segment_of(p).unwrap(), Some(new));
        assert_eq!(&s.get(p).unwrap().unwrap(), f);
    }
    assert!(s.verify_segment(new).unwrap().bad_shards.is_empty());
    for (i, d) in old_disks.iter().enumerate() {
        assert!(!rig.shard_path(d, old, i as u8).exists(), "old shard {i}");
    }
    assert_eq!(
        s.compaction_candidate().unwrap(),
        None,
        "the new one is full"
    );
}

#[test]
fn an_empty_segment_is_simply_retired() {
    let rig = Rig::new(2);
    let mut s = rig.open(400_000);
    let chunks = fill(&mut s, 10);
    let old = s.sealed_segments().unwrap()[0];
    s.collect_garbage(T0 + GRACE + HOUR).unwrap();
    assert!(stored(&s, &chunks).iter().all(|x| !*x));
    let r = s.compact(old, T0 + GRACE + HOUR).unwrap();
    assert_eq!(r.compacted, Some((old, None)));
    assert!(s.sealed_segments().unwrap().is_empty());
}

#[test]
fn shards_of_a_retired_segment_on_a_returning_disk_are_swept() {
    let rig = Rig::new(4);
    let mut s = rig.open(400_000);
    let chunks = fill(&mut s, 20);
    let old = s.sealed_segments().unwrap()[0];
    let away = s.shard_disks(old).unwrap()[0];
    let saved = copy_dir(rig.path_of(&away));
    commit(&mut s, 1, &[chunks[0].0], T0, T0 + HOUR);
    s.collect_garbage(T0 + GRACE + HOUR).unwrap();
    drop(s);

    // The disk is away during compaction, then comes back.
    rig.destroy(&away);
    let mut s = rig.open(400_000);
    s.compact(old, T0 + GRACE + 2 * HOUR).unwrap();
    drop(s);
    restore_dir(rig.path_of(&away), saved);
    let mut s = rig.open(400_000);
    assert!(rig.shard_path(&away, old, 0).exists());
    let r = s.sweep_orphans().unwrap();
    assert!(r.removed >= 1, "{r:?}");
    assert!(!rig.shard_path(&away, old, 0).exists());
    assert_eq!(&s.get(&chunks[0].0).unwrap().unwrap(), &chunks[0].1);
}

#[test]
fn compaction_is_paced() {
    let rig = Rig::new(4);
    let mut s = open_with(&rig, |c| {
        c.segment_max_bytes = 400_000;
        c.compaction_rate = 10_000; // bytes per second
    });
    let chunks = fill(&mut s, 20);
    commit(&mut s, 1, &[chunks[0].0], T0, T0 + HOUR);
    let t = T0 + GRACE + HOUR;
    s.collect_garbage(t).unwrap();
    let mut done_at = None;
    for i in 0..200u64 {
        if s.compact_step(t + i * 1000).unwrap().compacted.is_some() {
            done_at = Some(i);
            break;
        }
    }
    let done_at = done_at.expect("compacted eventually");
    assert!(done_at >= 10, "waited for credit: {done_at} s");
    let live: HashSet<_> = s.sealed_segments().unwrap().into_iter().collect();
    assert_eq!(live.len(), 1);
}
