//! Rebuilding segments after disks die, re-encoding when too few disks are
//! left, repairing damaged shards, and sweeping shards nothing uses.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::HashSet;

use soor_core::ChunkPtr;
use soor_store::disk::DiskId;
use soor_store::segment::SegmentId;
use soor_store::store::{CommitInput, RebuildReport, SessionKind, Store};

mod common;
use common::*;

const MIN: u64 = 60_000;

/// Runs rebuild passes until the queue is empty.
fn rebuild_all(s: &mut Store, now: u64) -> RebuildReport {
    let mut total = RebuildReport::default();
    for _ in 0..20 {
        let r = s.rebuild(now).unwrap();
        total.rebuilt.extend(&r.rebuilt);
        total.reencoded.extend(&r.reencoded);
        total.waiting.extend(&r.waiting);
        total.unreadable.extend(&r.unreadable);
        if r.remaining == 0 || (r.rebuilt.is_empty() && r.reencoded.is_empty()) {
            total.remaining = r.remaining;
            return total;
        }
    }
    panic!("rebuild did not finish");
}

fn assert_all_readable(s: &Store, chunks: &[(ChunkPtr, Vec<u8>)]) {
    for (p, f) in chunks {
        assert_eq!(&s.get(p).unwrap().unwrap(), f);
    }
}

/// Shard files on healthy disks that the index does not reference.
fn stray_shards(rig: &Rig, s: &Store) -> Vec<String> {
    let mut wanted = HashSet::new();
    for seg in s.sealed_segments().unwrap() {
        for (i, d) in s.shard_disks(seg).unwrap().iter().enumerate() {
            if rig.ids.contains(d) {
                wanted.insert(rig.shard_path(d, seg, i as u8));
            }
        }
    }
    rig.disks
        .iter()
        .flat_map(|d| walk(d.path()))
        .filter(|f| f.contains("shards") && !wanted.contains(std::path::Path::new(f)))
        .collect()
}

#[test]
fn three_dead_of_eleven_disks_reencode_to_four_plus_two() {
    let rig = Rig::new(11);
    let (chunks, sealed) = {
        let mut s = rig.open(40_000);
        let c = fill(&mut s, 60);
        (c, s.sealed_segments().unwrap())
    };
    assert!(sealed.len() >= 3);
    let dead: Vec<DiskId> = rig.ids[..3].to_vec();
    for d in &dead {
        rig.destroy(d);
    }

    // Absent disks are not rebuilt before the timeout, across restarts.
    {
        let mut s = rig.open(40_000);
        let r = s.rebuild(T0).unwrap();
        assert_eq!(r, RebuildReport::default());
        assert!(s.rebuild_queue(T0).unwrap().is_empty());
    }
    let mut s = rig.open(40_000);
    assert!(s.rebuild_queue(T0 + 20 * MIN).unwrap().is_empty());
    assert_eq!(s.rebuild_queue(T0 + 31 * MIN).unwrap().len(), sealed.len());

    let r = rebuild_all(&mut s, T0 + 31 * MIN);
    assert_eq!(r.reencoded.len(), sealed.len(), "{r:?}");
    assert!(r.rebuilt.is_empty() && r.waiting.is_empty() && r.unreadable.is_empty());
    assert_eq!(r.remaining, 0);
    assert!(s.rebuild_queue(T0 + 31 * MIN).unwrap().is_empty());
    for seg in &sealed {
        let disks = s.shard_disks(*seg).unwrap();
        assert_eq!(disks.len(), 6, "4+2 on 8 disks");
        assert_eq!(disks.iter().collect::<HashSet<_>>().len(), 6);
        assert!(disks.iter().all(|d| !dead.contains(d)));
        let h = s.verify_segment(*seg).unwrap();
        assert!(h.readable && h.bad_shards.is_empty(), "{h:?}");
    }
    assert_all_readable(&s, &chunks);
    assert!(stray_shards(&rig, &s).is_empty(), "old shards deleted");
    drop(s);

    // The new layout is persisted, and survives two more lost disks.
    let s = rig.open(40_000);
    let seg = sealed[0];
    let more: Vec<DiskId> = s.shard_disks(seg).unwrap()[..2].to_vec();
    drop(s);
    for d in &more {
        rig.destroy(d);
    }
    let s = rig.open(40_000);
    assert_all_readable(&s, &chunks);
    for seg in &sealed {
        assert!(s.verify_segment(*seg).unwrap().readable);
    }
}

#[test]
fn lost_shards_move_to_free_disks_in_the_same_layout() {
    let rig = Rig::new(14);
    let mut s = rig.open(40_000);
    let chunks = fill(&mut s, 60);
    let sealed = s.sealed_segments().unwrap();
    let before: Vec<Vec<DiskId>> = sealed.iter().map(|g| s.shard_disks(*g).unwrap()).collect();
    let first = &before[0];
    let dead = [first[0], first[5]];
    for d in &dead {
        s.mark_disk_dead(d).unwrap();
    }
    let r = rebuild_all(&mut s, T0);
    assert!(r.reencoded.is_empty() && r.waiting.is_empty(), "{r:?}");
    assert!(r.rebuilt.contains(&sealed[0]));
    for (seg, old) in sealed.iter().zip(&before) {
        let now = s.shard_disks(*seg).unwrap();
        assert_eq!(now.len(), 11, "8+3 kept");
        assert_eq!(now.iter().collect::<HashSet<_>>().len(), 11);
        for (o, n) in old.iter().zip(&now) {
            if dead.contains(o) {
                assert!(!dead.contains(n), "moved off the dead disk");
            } else {
                assert_eq!(o, n, "surviving shards stay where they are");
            }
        }
        let h = s.verify_segment(*seg).unwrap();
        assert!(h.readable && h.bad_shards.is_empty(), "{h:?}");
    }
    assert_all_readable(&s, &chunks);
}

#[test]
fn a_damaged_shard_is_repaired_in_place() {
    let rig = Rig::new(11);
    let mut s = rig.open(40_000);
    let chunks = fill(&mut s, 20);
    let seg = s.segment_of(&chunks[0].0).unwrap().unwrap();
    let disks = s.shard_disks(seg).unwrap();
    let file = rig.shard_path(&disks[4], seg, 4);
    let mut bytes = std::fs::read(&file).unwrap();
    bytes[10] ^= 0x55;
    let _ = soor_store::disk::set_immutable(&file, false);
    std::fs::write(&file, &bytes).unwrap();
    assert_eq!(s.verify_segment(seg).unwrap().bad_shards, [4]);

    // Damage alone does not queue a segment; the scrubber repairs it.
    assert!(s.rebuild_queue(T0).unwrap().is_empty());
    let r = s.repair(&[seg], T0).unwrap();
    assert_eq!(r.rebuilt, [seg]);
    assert_eq!(s.shard_disks(seg).unwrap(), disks, "same disks");
    let h = s.verify_segment(seg).unwrap();
    assert!(h.readable && h.bad_shards.is_empty());
    assert_all_readable(&s, &chunks);
    // A healthy segment needs nothing.
    assert_eq!(s.repair(&[seg], T0).unwrap(), RebuildReport::default());
}

#[test]
fn a_disk_returning_after_rebuild_has_its_duplicates_swept() {
    let rig = Rig::new(12);
    let mut s = rig.open(40_000);
    let chunks = fill(&mut s, 60);
    let sealed = s.sealed_segments().unwrap();
    let gone = s.shard_disks(sealed[0]).unwrap()[3];
    let saved = copy_dir(rig.path_of(&gone));
    drop(s);
    rig.destroy(&gone);

    let mut s = rig.open(40_000);
    s.mark_disk_dead(&gone).unwrap();
    let r = rebuild_all(&mut s, T0);
    assert!(r.rebuilt.contains(&sealed[0]), "{r:?}");
    drop(s);

    // The disk comes back with its label and its old shards.
    restore_dir(rig.path_of(&gone), saved);
    let held = walk(rig.path_of(&gone))
        .iter()
        .filter(|f| f.contains("shards"))
        .count();
    assert!(held > 0);
    let mut s = rig.open(40_000);
    assert!(s.disks().get(&gone).unwrap().is_healthy());
    let stray = stray_shards(&rig, &s);
    assert_eq!(stray.len(), held, "every old shard is now a duplicate");
    let swept = s.sweep_orphans().unwrap();
    assert_eq!(swept.removed, held);
    assert_eq!(swept.unknown, 0);
    assert!(stray_shards(&rig, &s).is_empty());
    assert_all_readable(&s, &chunks);
    for seg in &sealed {
        assert!(s.verify_segment(*seg).unwrap().bad_shards.is_empty());
    }
    // Nothing more to sweep.
    assert_eq!(s.sweep_orphans().unwrap().removed, 0);
}

#[test]
fn sweep_keeps_files_of_unknown_segments_and_live_buffers() {
    let rig = Rig::new(4);
    let mut s = rig.open(64 << 20);
    let (p, f) = chunk(9);
    s.put_batch(&[&f], 1, T0).unwrap();
    let unknown = rig.shard_path(&rig.ids[0], SegmentId([0x77; 16]), 0);
    std::fs::create_dir_all(unknown.parent().unwrap()).unwrap();
    std::fs::write(&unknown, b"not ours to judge").unwrap();
    let r = s.sweep_orphans().unwrap();
    assert_eq!((r.removed, r.unknown), (0, 1));
    assert!(unknown.exists());
    assert_eq!(s.get(&p).unwrap().unwrap(), f, "buffer copies kept");
}

#[test]
fn a_mirror_that_lost_a_disk_waits_for_another() {
    let rig = Rig::new(2);
    let mut s = rig.open(40_000);
    let chunks = fill(&mut s, 20);
    let sealed = s.sealed_segments().unwrap();
    s.mark_disk_dead(&rig.ids[1]).unwrap();
    let r = s.rebuild(T0).unwrap();
    assert_eq!(r.waiting.len(), sealed.len(), "{r:?}");
    assert!(r.rebuilt.is_empty() && r.reencoded.is_empty());
    assert_eq!(r.remaining, sealed.len());
    assert_all_readable(&s, &chunks);
}

#[test]
fn queue_orders_by_shards_lost_then_priority() {
    let rig = Rig::new(14);
    let mut s = rig.open(40_000);
    fill(&mut s, 60);
    let sealed = s.sealed_segments().unwrap();
    for d in &rig.ids[..3] {
        s.mark_disk_dead(d).unwrap();
    }
    let lost = |s: &Store, g: &SegmentId| {
        s.shard_disks(*g)
            .unwrap()
            .iter()
            .filter(|d| rig.ids[..3].contains(d))
            .count()
    };
    let q = s.rebuild_queue(T0).unwrap();
    assert!(!q.is_empty());
    let counts: Vec<usize> = q.iter().map(|g| lost(&s, g)).collect();
    assert!(counts.windows(2).all(|w| w[0] >= w[1]), "{counts:?}");
    let expected = sealed.iter().filter(|g| lost(&s, g) > 0).count();
    assert_eq!(q.len(), expected);
}

#[test]
fn a_shared_chunk_raises_its_segment_priority() {
    let rig = Rig::new(11);
    let mut s = rig.open(64 << 20);
    let (low, fl) = chunk(1);
    let (normal, fn_) = chunk(2);
    s.put_batch(&[&fl], 2, T0).unwrap();
    s.put_batch(&[&fn_], 1, T0).unwrap();
    s.maybe_seal(T0 + MIN).unwrap();
    let seg_low = s.segment_of(&low).unwrap().unwrap();
    let seg_normal = s.segment_of(&normal).unwrap().unwrap();
    s.mark_disk_dead(&rig.ids[0]).unwrap();
    assert_eq!(s.rebuild_queue(T0).unwrap(), [seg_normal, seg_low]);

    // A high-priority snapshot references the low-priority chunk.
    let agent = [0xa1; 32];
    let sess = s
        .open_session(agent, SessionKind::Backup, 0, &[], None, T0)
        .unwrap();
    s.commit(
        agent,
        CommitInput {
            session: sess.id,
            snapshot_id: [0x51; 16],
            snapshot_record: low,
            root: Some(low),
            all_chunks: vec![low],
            partial: false,
            series_id: [0x5e; 16],
            retention: None,
            logical_bytes: 0,
        },
        T0,
    )
    .unwrap();
    assert_eq!(s.rebuild_queue(T0).unwrap(), [seg_low, seg_normal]);
}
