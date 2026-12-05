//! The scrubber: finds and repairs damaged shards, resumes after a
//! restart, and keeps to its pace and rate limit.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::HashSet;

use soor_core::seal::CompressionMode;
use soor_core::{KeyRing, Kind, MasterKey};
use soor_store::store::{Store, StoreConfig};

mod common;
use common::*;

fn open_with(rig: &Rig, f: impl FnOnce(&mut StoreConfig)) -> Store {
    let mut cfg = rig.cfg(40_000);
    f(&mut cfg);
    Store::open(rig.data.path(), DR, cfg, T0).unwrap()
}

fn damage(rig: &Rig, s: &Store, seg: soor_store::segment::SegmentId, index: u8) {
    let disk = s.shard_disks(seg).unwrap()[usize::from(index)];
    let file = rig.shard_path(&disk, seg, index);
    let mut bytes = std::fs::read(&file).unwrap();
    let at = bytes.len() / 2;
    bytes[at] ^= 0x80;
    let _ = soor_store::disk::set_immutable(&file, false);
    std::fs::write(&file, &bytes).unwrap();
}

#[test]
fn a_pass_finds_and_repairs_damage() {
    let rig = Rig::new(11);
    let mut s = rig.open(40_000);
    let chunks = fill(&mut s, 60);
    let sealed = s.sealed_segments().unwrap();
    damage(&rig, &s, sealed[0], 2);
    damage(&rig, &s, sealed[1], 9);

    let r = s.scrub_step(T0, u64::MAX).unwrap();
    assert!(r.pass_finished);
    assert_eq!(r.checked.len(), sealed.len());
    let repaired: HashSet<_> = r.repaired.iter().collect();
    assert_eq!(repaired, [&sealed[0], &sealed[1]].into_iter().collect());
    assert!(r.unreadable.is_empty());
    for seg in &sealed {
        assert!(s.verify_segment(*seg).unwrap().bad_shards.is_empty());
    }
    for (p, f) in &chunks {
        assert_eq!(&s.get(p).unwrap().unwrap(), f);
    }
    // The pass is over until the interval has passed.
    assert_eq!(s.scrub_step(T0 + 1, u64::MAX).unwrap().checked.len(), 0);
}

#[test]
fn a_pass_resumes_after_a_restart() {
    let rig = Rig::new(11);
    let sealed = {
        let mut s = rig.open(40_000);
        fill(&mut s, 60);
        s.sealed_segments().unwrap()
    };
    assert!(sealed.len() >= 3);
    let mut seen = Vec::new();
    for _ in 0..sealed.len() + 1 {
        let mut s = rig.open(40_000);
        // Budget for about one segment per step.
        let one = 11 * 8192;
        let r = s.scrub_step(T0, one).unwrap();
        seen.extend(r.checked);
        if r.pass_finished {
            break;
        }
    }
    let mut want = sealed.clone();
    want.sort();
    assert_eq!(seen, want, "every segment once, in ID order");
}

#[test]
fn the_pace_spreads_a_pass_over_the_interval() {
    let rig = Rig::new(11);
    let mut s = open_with(&rig, |c| c.scrub_interval_ms = 20_000);
    fill(&mut s, 60);
    let n = s.sealed_segments().unwrap().len();
    assert!(n >= 3);
    let mut done_at = None;
    let mut checked_by = Vec::new();
    for t in 0..=30u64 {
        let r = s.scrub(T0 + t * 1000).unwrap();
        checked_by.push(r.checked.len());
        if r.pass_finished && done_at.is_none() {
            done_at = Some(t);
        }
    }
    let done_at = done_at.expect("pass finished");
    assert!((15..=21).contains(&done_at), "finished at {done_at} s");
    let first_secs: usize = checked_by[..3].iter().sum();
    assert!(first_secs < n, "not all at once: {checked_by:?}");
    // The next pass starts 20 s after the first began.
    let started_again = checked_by[21..].iter().sum::<usize>();
    assert!(started_again > 0, "{checked_by:?}");
}

#[test]
fn the_rate_limit_holds() {
    let rig = Rig::new(11);
    let mut s = open_with(&rig, |c| {
        c.scrub_interval_ms = 1_000;
        c.scrub_rate_per_disk = 1_000; // 11 kB/s in all
    });
    fill(&mut s, 60);
    let mut bytes = 0;
    for t in 0..=10u64 {
        bytes += s.scrub(T0 + t * 1000).unwrap().bytes;
    }
    assert!(bytes <= 11 * 1_000 * 10, "{bytes}");
}

#[test]
fn a_late_pass_reads_at_the_rate_limit_even_when_its_plan_shrank() {
    // The pass is planned over one tiny segment, which is then collected;
    // the big segments sealed afterwards must still be read once the pass
    // is late, not at the tiny plan's pace. One disk, as on a small DR.
    let rig = Rig::new(1);
    let mut s = open_with(&rig, |c| {
        c.scrub_interval_ms = 1_000;
        // Room for one big segment.
        c.segment_max_bytes = 4 << 20;
    });
    let tiny = KeyRing::new(MasterKey::from_bytes([4; 32]))
        .seal(Kind::Data, b"tiny", CompressionMode::Never)
        .unwrap();
    s.put_batch(&[tiny.framed.as_slice()], 1, T0).unwrap();
    s.maybe_seal(T0 + 60_000).unwrap();
    let planned = s.sealed_segments().unwrap();
    assert_eq!(planned.len(), 1);
    // The pass begins (nothing read yet: no credit).
    assert!(s.scrub(T0).unwrap().checked.is_empty());
    let late = T0 + 72 * 3_600_000;
    s.collect_garbage(late).unwrap();
    while let Some(id) = s.compaction_candidate().unwrap() {
        s.compact(id, late).unwrap();
    }
    assert!(
        s.sealed_segments().unwrap().is_empty(),
        "the tiny one is gone"
    );
    fill(&mut s, 60);
    let big = s.sealed_segments().unwrap();
    assert_eq!(big.len(), 1, "one segment of about 600 kB");
    let mut finished = None;
    for t in 1..=5u64 {
        if s.scrub(late + t * 1000).unwrap().pass_finished {
            finished = Some(t);
            break;
        }
    }
    assert!(
        finished.is_some_and(|t| t <= 2),
        "finished after {finished:?} s"
    );
}
