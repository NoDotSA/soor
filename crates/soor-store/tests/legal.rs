//! Legal deletion removes a snapshot's own bytes from the disks.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use soor_core::ChunkPtr;
use soor_store::store::{CommitInput, SessionKind, Store};

mod common;
use common::*;

const AGENT: [u8; 32] = [0xae; 32];

fn commit(s: &mut Store, snap: u8, ptrs: &[ChunkPtr]) {
    let sess = s
        .open_session(AGENT, SessionKind::Backup, 1, &[], None, T0)
        .unwrap();
    s.pin(AGENT, &sess.id, ptrs, T0).unwrap();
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
        T0,
    )
    .unwrap();
}

/// Whether any file on any disk contains `needle`.
fn on_disk(rig: &Rig, needle: &[u8]) -> bool {
    rig.disks.iter().flat_map(|d| walk(d.path())).any(|f| {
        let b = std::fs::read(&f).unwrap();
        b.windows(needle.len()).any(|w| w == needle)
    })
}

#[test]
fn a_legally_deleted_snapshot_leaves_no_bytes_behind() {
    let rig = Rig::new(1);
    let mut s = rig.open(1 << 20);
    let chunks = fill(&mut s, 12);
    let ptrs: Vec<ChunkPtr> = chunks.iter().map(|(p, _)| *p).collect();
    // Snapshot 1 has chunks 0..8, snapshot 2 shares 6..8 and has 8..12.
    commit(&mut s, 1, &ptrs[..8]);
    commit(&mut s, 2, &ptrs[6..]);
    s.maybe_seal(T0 + 120_000).unwrap();
    // A distinctive slice of a chunk only snapshot 1 holds.
    let own = &chunks[2].1[60..124];
    assert!(on_disk(&rig, own));

    let r = s.legal_delete(&[1; 16], T0 + 200_000).unwrap();
    assert!(r.snapshot_deleted);
    assert_eq!(r.copies_removed, 6, "only the copies nothing else uses");
    assert!(r.segments_compacted >= 1);
    assert!(!s.has_snapshot(&[1; 16]).unwrap());
    for (p, _) in &chunks[..6] {
        assert_eq!(s.get(p).unwrap(), None);
    }
    assert!(!on_disk(&rig, own), "the bytes are gone from the disks");
    // The other snapshot is whole.
    for (p, f) in &chunks[6..] {
        assert_eq!(&s.get(p).unwrap().unwrap(), f);
    }
    // Again: nothing to do.
    assert!(
        !s.legal_delete(&[1; 16], T0 + 300_000)
            .unwrap()
            .snapshot_deleted
    );
}
