//! Disks: shard store, labels, states, placement.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::HashMap;
use std::path::Path;

use soor_store::Error;
use soor_store::disk::{
    Candidate, DiskConfig, DiskId, DiskSet, DiskState, IO_ERROR_LIMIT, LocalDisk,
    MISSING_TIMEOUT_MS, ShardStore, place, shard_name,
};
use soor_store::segment::SegmentId;

const NODE: [u8; 32] = [0xd0; 32];
const T0: u64 = 1_700_000_000_000;

fn cfg(p: &Path) -> DiskConfig {
    DiskConfig {
        path: p.to_path_buf(),
        enclosure: None,
    }
}

#[test]
fn local_disk_stores_shards_durably() {
    let dir = tempfile::tempdir().unwrap();
    let d = LocalDisk::new(dir.path());
    let name = shard_name(SegmentId([0xab; 16]), 3);
    assert_eq!(name, format!("{}.3", "ab".repeat(16)));
    assert!(!d.exists(&name));
    d.put(&name, b"hello shard").unwrap();
    assert!(d.exists(&name));
    assert_eq!(d.read(&name).unwrap(), b"hello shard");
    assert_eq!(d.read_range(&name, 6, 5).unwrap(), b"shard");
    assert!(d.read_range(&name, 6, 50).is_err());
    assert!(d.put(&name, b"again").is_err(), "shards are written once");
    let other = shard_name(SegmentId([0xab; 16]), 4);
    d.put(&other, b"x").unwrap();
    assert_eq!(d.list().unwrap(), vec![name.clone(), other.clone()]);
    d.delete(&name).unwrap();
    d.delete(&name).unwrap();
    assert_eq!(d.list().unwrap(), vec![other]);
    assert!(d.space().unwrap().total > 0);
    for bad in ["", "../x", "a/b", "AB.0"] {
        assert!(d.put(bad, b"x").is_err(), "{bad:?}");
    }
}

#[test]
fn labels_identify_disks() {
    let data = tempfile::tempdir().unwrap();
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let mut set = DiskSet::open(NODE, &[], &HashMap::new(), T0);
    let ida = set
        .add(a.path(), Some("e1".into()), data.path(), true, T0)
        .unwrap();
    let idb = set.add(b.path(), None, data.path(), true, T0).unwrap();
    assert_ne!(ida, idb);
    assert!(matches!(
        set.add(a.path(), None, data.path(), true, T0),
        Err(Error::DiskRefused(_))
    ));

    // Reopened by label, whatever order the paths are listed in.
    let set = DiskSet::open(NODE, &[cfg(b.path()), cfg(a.path())], &HashMap::new(), T0);
    assert_eq!(set.disks()[0].id, Some(idb));
    assert_eq!(set.disks()[1].id, Some(ida));
    assert!(set.disks().iter().all(|d| d.state == DiskState::Healthy));
}

#[test]
fn unlabeled_foreign_and_missing_disks_are_not_used() {
    let data = tempfile::tempdir().unwrap();
    let empty = tempfile::tempdir().unwrap();
    let foreign = tempfile::tempdir().unwrap();
    let gone = data.path().join("not-mounted");
    let mut other = DiskSet::open([0x99; 32], &[], &HashMap::new(), T0);
    other
        .add(foreign.path(), None, data.path(), true, T0)
        .unwrap();

    let set = DiskSet::open(
        NODE,
        &[cfg(empty.path()), cfg(foreign.path()), cfg(&gone)],
        &HashMap::new(),
        T0,
    );
    let states: Vec<DiskState> = set.disks().iter().map(|d| d.state).collect();
    assert_eq!(
        states,
        [
            DiskState::Unlabeled,
            DiskState::Foreign,
            DiskState::Missing { since_ms: T0 }
        ]
    );
    assert_eq!(set.healthy().count(), 0);

    // Adding another DR's disk is refused.
    let mut set = set;
    assert!(matches!(
        set.add(foreign.path(), None, data.path(), true, T0),
        Err(Error::DiskRefused(_))
    ));
    // A corrupt label counts as no label.
    std::fs::create_dir_all(empty.path().join("soor")).unwrap();
    std::fs::write(LocalDisk::new(empty.path()).label_path(), b"garbage").unwrap();
    let set = DiskSet::open(NODE, &[cfg(empty.path())], &HashMap::new(), T0);
    assert_eq!(set.disks()[0].state, DiskState::Unlabeled);
}

#[test]
fn adding_a_path_on_the_data_filesystem_needs_force() {
    let data = tempfile::tempdir().unwrap();
    let disk = data.path().join("disk1");
    std::fs::create_dir(&disk).unwrap();
    let mut set = DiskSet::open(NODE, &[], &HashMap::new(), T0);
    assert!(matches!(
        set.add(&disk, None, data.path(), false, T0),
        Err(Error::DiskRefused(_))
    ));
    assert!(
        !LocalDisk::new(&disk).label_path().exists(),
        "nothing written"
    );
    set.add(&disk, None, data.path(), true, T0).unwrap();
}

#[test]
fn a_missing_disk_returns_or_is_declared_dead() {
    let data = tempfile::tempdir().unwrap();
    let a = tempfile::tempdir().unwrap();
    let mut set = DiskSet::open(NODE, &[], &HashMap::new(), T0);
    let id = set.add(a.path(), None, data.path(), true, T0).unwrap();
    let label = std::fs::read(LocalDisk::new(a.path()).label_path()).unwrap();

    // It disappears (unmounted): missing, then back within the timeout.
    std::fs::remove_file(LocalDisk::new(a.path()).label_path()).unwrap();
    assert_eq!(
        set.refresh(T0 + 1),
        [(0, DiskState::Missing { since_ms: T0 + 1 })]
    );
    std::fs::write(LocalDisk::new(a.path()).label_path(), &label).unwrap();
    assert_eq!(set.refresh(T0 + 2), [(0, DiskState::Healthy)]);

    // Gone again for longer than the timeout: dead, also across a restart.
    std::fs::remove_file(LocalDisk::new(a.path()).label_path()).unwrap();
    set.refresh(T0 + 10);
    let since = set.missing_since();
    assert_eq!(since[&id], T0 + 10);
    let mut set = DiskSet::open(NODE, &[cfg(a.path())], &since, T0 + 20);
    assert_eq!(
        set.disks()[0].state,
        DiskState::Unlabeled,
        "no label: not trusted"
    );
    std::fs::write(LocalDisk::new(a.path()).label_path(), &label).unwrap();
    set = DiskSet::open(NODE, &[cfg(a.path())], &since, T0 + 20);
    assert_eq!(set.disks()[0].state, DiskState::Healthy);
    std::fs::remove_file(LocalDisk::new(a.path()).label_path()).unwrap();
    set.refresh(T0 + 30);
    assert!(set.refresh(T0 + 30 + MISSING_TIMEOUT_MS - 1).is_empty());
    assert_eq!(
        set.refresh(T0 + 30 + MISSING_TIMEOUT_MS),
        [(0, DiskState::Dead)]
    );
    // A dead disk stays dead even if it comes back.
    std::fs::write(LocalDisk::new(a.path()).label_path(), &label).unwrap();
    assert!(set.refresh(T0 + 40 + MISSING_TIMEOUT_MS).is_empty());
}

#[test]
fn repeated_io_errors_declare_a_disk_dead() {
    let data = tempfile::tempdir().unwrap();
    let a = tempfile::tempdir().unwrap();
    let mut set = DiskSet::open(NODE, &[], &HashMap::new(), T0);
    let id = set.add(a.path(), None, data.path(), true, T0).unwrap();
    // Errors spread over more than the window do not add up.
    for i in 0..(IO_ERROR_LIMIT as u64 * 2) {
        assert_eq!(
            set.note_io_error(&id, T0 + i * 11 * 60 * 1000 / 10 * 2),
            DiskState::Healthy
        );
    }
    for i in 0..IO_ERROR_LIMIT as u64 {
        let s = set.note_io_error(&id, T0 + 10_000_000 + i);
        assert_eq!(
            s == DiskState::Dead,
            i + 1 >= IO_ERROR_LIMIT as u64,
            "error {i}"
        );
    }
    let other = DiskId([1; 16]);
    set.mark_dead(&other);
}

fn disks(n: u8, weight: u64) -> Vec<Candidate> {
    (0..n)
        .map(|i| Candidate {
            id: DiskId([i; 16]),
            weight,
            enclosure: None,
        })
        .collect()
}

#[test]
fn placement_is_deterministic_distinct_and_seeded() {
    let c = disks(20, 1_000);
    let seg = SegmentId([5; 16]);
    let a = place(&[1; 32], seg, &c, 11).unwrap();
    assert_eq!(a, place(&[1; 32], seg, &c, 11).unwrap());
    let mut uniq = a.clone();
    uniq.sort();
    uniq.dedup();
    assert_eq!(uniq.len(), 11, "11 distinct disks");
    assert_ne!(
        a,
        place(&[2; 32], seg, &c, 11).unwrap(),
        "other DR, other disks"
    );
    assert_ne!(a, place(&[1; 32], SegmentId([6; 16]), &c, 11).unwrap());
    assert!(
        place(&[1; 32], seg, &c[..10], 11).is_none(),
        "not enough disks"
    );
    let mut full = c.clone();
    for d in full.iter_mut().take(10) {
        d.weight = 0;
    }
    assert!(
        place(&[1; 32], seg, &full, 11).is_none(),
        "full disks are not candidates"
    );
}

#[test]
fn emptier_disks_attract_more_segments() {
    // Disk 0 has three times the free space of each other disk.
    let mut c = disks(10, 1_000);
    c[0].weight = 3_000;
    let mut hits = [0u32; 10];
    for s in 0..6_000u32 {
        let mut id = [0u8; 16];
        id[..4].copy_from_slice(&s.to_le_bytes());
        let first = place(&[9; 32], SegmentId(id), &c, 1).unwrap()[0];
        hits[first.0[0] as usize] += 1;
    }
    let others = hits[1..].iter().sum::<u32>() as f64 / 9.0;
    let ratio = f64::from(hits[0]) / others;
    assert!((2.5..3.5).contains(&ratio), "ratio {ratio}, hits {hits:?}");
}

#[test]
fn placement_spreads_over_enclosures_first() {
    // 3 enclosures with 4 disks each; a width of 3 uses one per enclosure.
    let c: Vec<Candidate> = (0..12u8)
        .map(|i| Candidate {
            id: DiskId([i; 16]),
            weight: 1_000,
            enclosure: Some(format!("e{}", i / 4)),
        })
        .collect();
    for s in 0..200u8 {
        let p = place(&[3; 32], SegmentId([s; 16]), &c, 3).unwrap();
        let mut encl: Vec<u8> = p.iter().map(|d| d.0[0] / 4).collect();
        encl.sort();
        assert_eq!(encl, [0, 1, 2], "segment {s}");
    }
    // Wider than the enclosures: still distinct disks.
    let p = place(&[3; 32], SegmentId([1; 16]), &c, 11).unwrap();
    let mut u = p.clone();
    u.sort();
    u.dedup();
    assert_eq!(u.len(), 11);
}
