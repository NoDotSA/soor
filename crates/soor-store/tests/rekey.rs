//! Snapshots swapped to re-sealed copies: staged from a session, swapped
//! once named by hash, old copies collected (or kept while immutable).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use soor_core::ChunkPtr;
use soor_store::store::{CommitInput, RekeyInput, SessionKind, Store, list_hash};

mod common;
use common::*;

const AGENT: [u8; 32] = [0xae; 32];
const OTHER: [u8; 32] = [0xbb; 32];
const HOUR: u64 = 3_600_000;
const GRACE: u64 = 48 * HOUR;
const SNAP: [u8; 16] = [7; 16];

fn commit(s: &mut Store, ptrs: &[ChunkPtr]) {
    let sess = s
        .open_session(AGENT, SessionKind::Backup, 1, &[], None, T0)
        .unwrap();
    s.pin(AGENT, &sess.id, ptrs, T0).unwrap();
    s.commit(
        AGENT,
        CommitInput {
            session: sess.id,
            snapshot_id: SNAP,
            snapshot_record: ptrs[0],
            root: Some(ptrs[1]),
            all_chunks: ptrs.to_vec(),
            partial: false,
            series_id: [1; 16],
            retention: None,
            logical_bytes: 0,
        },
        T0,
    )
    .unwrap();
}

/// Stages `new` for the snapshot through a session of another agent (the
/// trusted one doing the job).
fn stage(s: &mut Store, new: &[ChunkPtr], at: u64) -> ([u8; 32], u64) {
    let sess = s
        .open_session(OTHER, SessionKind::Backup, 1, &[], None, at)
        .unwrap();
    s.pin(OTHER, &sess.id, new, at).unwrap();
    s.stage_rekey(
        OTHER,
        &RekeyInput {
            session: sess.id,
            snapshot_id: SNAP,
            root: new[1],
            snapshot_record: new[0],
            all_chunks: new.to_vec(),
        },
        at,
    )
    .unwrap()
}

#[test]
fn a_swapped_snapshot_names_its_new_copies_and_the_old_ones_go() {
    let rig = Rig::new(1);
    let mut s = rig.open(40_000);
    let chunks = fill(&mut s, 20);
    let ptrs: Vec<ChunkPtr> = chunks.iter().map(|(p, _)| *p).collect();
    let (old, new) = (&ptrs[..8], &ptrs[8..16]);
    commit(&mut s, old);

    // A list missing a chunk, or without the new root, is refused.
    let sess = s
        .open_session(OTHER, SessionKind::Backup, 1, &[], None, T0)
        .unwrap();
    assert!(
        s.stage_rekey(
            OTHER,
            &RekeyInput {
                session: sess.id,
                snapshot_id: SNAP,
                root: ptrs[19],
                snapshot_record: new[0],
                all_chunks: new.to_vec(),
            },
            T0,
        )
        .is_err()
    );
    let (hash, count) = stage(&mut s, new, T0);
    assert_eq!((hash, count), list_hash(new));
    let staged = s.staged_rekey(&SNAP).unwrap().unwrap();
    assert_eq!((staged.root, staged.snapshot_record), (new[1], new[0]));
    assert_eq!(list_hash(&staged.chunks), (hash, count));

    // A list that does not match the entry's hash is refused.
    assert!(
        s.rekey_snapshot(&SNAP, new[1], new[0], &new[..7], hash, count, false)
            .is_err()
    );
    s.rekey_snapshot(&SNAP, new[1], new[0], &staged.chunks, hash, count, false)
        .unwrap();
    let m = s.snapshot(&SNAP).unwrap().unwrap();
    assert_eq!((m.root, m.snapshot_record), (new[1], new[0]));
    assert_eq!(m.committed_at.wall_ms, T0, "the snapshot keeps its time");
    assert_eq!(s.manifest_list_hash(&SNAP).unwrap(), Some((hash, count)));
    assert!(s.staged_rekey(&SNAP).unwrap().is_none());

    // The old copies are unreferenced now; the new ones stay.
    s.collect_garbage(T0 + GRACE + HOUR).unwrap();
    for p in old {
        assert_eq!(s.get(p).unwrap(), None);
    }
    for p in new {
        assert!(s.get(p).unwrap().is_some());
    }
}

#[test]
fn an_immutable_dr_keeps_the_old_copies_until_it_is_not() {
    let rig = Rig::new(1);
    let mut s = rig.open(40_000);
    let chunks = fill(&mut s, 16);
    let ptrs: Vec<ChunkPtr> = chunks.iter().map(|(p, _)| *p).collect();
    let (old, new) = (&ptrs[..8], &ptrs[8..16]);
    commit(&mut s, old);
    let (hash, count) = stage(&mut s, new, T0);
    s.rekey_snapshot(&SNAP, new[1], new[0], new, hash, count, true)
        .unwrap();
    s.collect_garbage(T0 + GRACE + HOUR).unwrap();
    for p in old {
        assert!(s.get(p).unwrap().is_some(), "kept while immutable");
    }
    s.tidy_rekeys(true, T0 + GRACE + 2 * HOUR).unwrap();
    s.collect_garbage(T0 + GRACE + 3 * HOUR).unwrap();
    assert!(s.get(&old[2]).unwrap().is_some());
    // No longer immutable: released, then collected.
    s.tidy_rekeys(false, T0 + GRACE + 4 * HOUR).unwrap();
    s.collect_garbage(T0 + GRACE + 5 * HOUR).unwrap();
    for p in old {
        assert_eq!(s.get(p).unwrap(), None);
    }
}

#[test]
fn staged_lists_expire_and_legal_deletion_takes_kept_copies_too() {
    let rig = Rig::new(1);
    let mut s = rig.open(40_000);
    let chunks = fill(&mut s, 24);
    let ptrs: Vec<ChunkPtr> = chunks.iter().map(|(p, _)| *p).collect();
    let (old, new) = (&ptrs[..8], &ptrs[8..16]);
    commit(&mut s, old);
    // Staged but never swapped: dropped after the waiting time.
    stage(&mut s, &ptrs[16..24], T0);
    s.tidy_rekeys(false, T0 + soor_store::store::REKEY_STAGED_MS + HOUR)
        .unwrap();
    assert!(s.staged_rekey(&SNAP).unwrap().is_none());

    let (hash, count) = stage(&mut s, new, T0 + HOUR);
    s.rekey_snapshot(&SNAP, new[1], new[0], new, hash, count, true)
        .unwrap();
    s.legal_delete(&SNAP, T0 + 2 * HOUR).unwrap();
    for p in old.iter().chain(new) {
        assert_eq!(s.get(p).unwrap(), None, "old and new copies are gone");
    }
}
