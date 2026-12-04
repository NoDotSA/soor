//! The DR's log: entries written for commits, deletions and cleanup;
//! fetching; storing peers' entries in order; GC roots; recovery.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::Arc;

use prost::Message;
use soor_core::retention::Policy;
use soor_core::{ChunkPtr, NodeKey};
use soor_log::entry::{Entry, manifest_hash, types};
use soor_log::hlc::Hlc;
use soor_log::pb;
use soor_store::store::{CommitInput, PeerEntry, SessionKind, Store};

mod common;
use common::*;

const AGENT: [u8; 32] = [0xac; 32];
const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;

fn key() -> Arc<NodeKey> {
    Arc::new(NodeKey::from_seed(&[0x51; 32]))
}

fn open(rig: &Rig) -> Store {
    let mut s = rig.open(40_000);
    s.set_signer(key());
    s
}

fn commit(s: &mut Store, snap: u8, ptrs: &[ChunkPtr], at: u64, policy: Option<Policy>) {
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
            series_id: [0x5e; 16],
            retention: policy,
            logical_bytes: 0,
        },
        at,
    )
    .unwrap();
}

fn own_entries(s: &Store) -> Vec<Entry> {
    let me = key().node_id();
    s.log_entries(&me, 0, 1000)
        .unwrap()
        .iter()
        .map(|f| Entry::open(f).unwrap().0)
        .collect()
}

#[test]
fn commits_deletions_and_cleanup_are_logged() {
    let rig = Rig::for_node(3, key().node_id());
    let mut s = open(&rig);
    let chunks = fill(&mut s, 6);
    let ptrs: Vec<ChunkPtr> = chunks.iter().map(|(p, _)| *p).collect();
    let keep_one = Policy {
        keep_last: 1,
        ..Policy::default()
    };
    commit(&mut s, 1, &ptrs[..3], T0, Some(keep_one));
    commit(&mut s, 2, &ptrs[3..], T0 + DAY, Some(keep_one));
    s.collect_garbage(T0 + 10 * DAY).unwrap();

    let e = own_entries(&s);
    let kinds: Vec<&str> = e.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            types::SNAPSHOT_COMMITTED,
            types::SNAPSHOT_COMMITTED,
            types::SNAPSHOT_DELETED,
            types::GC_COMPLETED
        ]
    );
    let seqs: Vec<u64> = e.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, [1, 2, 3, 4]);
    assert!(e.windows(2).all(|w| w[0].hlc < w[1].hlc));

    let c = pb::SnapshotCommitted::decode(e[1].payload.as_slice()).unwrap();
    assert_eq!(c.snapshot_id, vec![2; 16]);
    let mut keys: Vec<[u8; 64]> = ptrs[3..].iter().map(ChunkPtr::key).collect();
    keys.sort_unstable();
    assert_eq!(c.manifest_hash, manifest_hash(&keys).to_vec());
    assert_eq!(c.manifest_chunks, 3);
    let d = pb::SnapshotDeleted::decode(e[2].payload.as_slice()).unwrap();
    assert_eq!(
        (d.snapshot_id, d.reason.as_str()),
        (vec![1; 16], "retention")
    );

    // Log entries are never collected.
    s.collect_garbage(T0 + 30 * DAY).unwrap();
    assert_eq!(own_entries(&s).len(), 5);
}

#[test]
fn fetching_pages_through_a_log() {
    let rig = Rig::for_node(1, key().node_id());
    let mut s = open(&rig);
    for i in 0..25u64 {
        s.append_log("Test", vec![i as u8], T0 + i).unwrap();
    }
    let me = key().node_id();
    assert_eq!(s.log_head(&me).unwrap(), 25);
    let page = s.log_entries(&me, 10, 5).unwrap();
    let seqs: Vec<u64> = page.iter().map(|f| Entry::open(f).unwrap().0.seq).collect();
    assert_eq!(seqs, [11, 12, 13, 14, 15]);
    assert!(s.log_entries(&me, 25, 5).unwrap().is_empty());
    assert!(s.log_entries(&[9; 32], 0, 5).unwrap().is_empty());
}

#[test]
fn without_a_key_nothing_is_logged() {
    let rig = Rig::new(1);
    let mut s = rig.open(40_000);
    assert_eq!(s.append_log("Test", vec![], T0).unwrap(), None);
}

fn peer_entry(k: &NodeKey, seq: u64, wall: u64, payload: &[u8]) -> Vec<u8> {
    Entry {
        dr_id: k.node_id(),
        seq,
        hlc: Hlc {
            wall_ms: wall,
            logical: 0,
            node: k.node_id(),
        },
        kind: "Test".into(),
        payload: payload.to_vec(),
        admin_sigs: Vec::new(),
    }
    .seal(k)
    .unwrap()
    .framed
}

#[test]
fn peer_entries_are_stored_in_order_only() {
    let rig = Rig::for_node(1, key().node_id());
    let mut s = open(&rig);
    let peer = NodeKey::from_seed(&[0x99; 32]);
    let e1 = peer_entry(&peer, 1, T0, b"a");
    let e2 = peer_entry(&peer, 2, T0 + 1, b"b");
    let e3 = peer_entry(&peer, 3, T0 + 2, b"c");
    assert_eq!(
        s.store_peer_entry(&e2, T0).unwrap(),
        PeerEntry::Gap { expected: 1 }
    );
    assert_eq!(s.store_peer_entry(&e1, T0).unwrap(), PeerEntry::Stored);
    assert_eq!(s.store_peer_entry(&e1, T0).unwrap(), PeerEntry::Known);
    let other1 = peer_entry(&peer, 1, T0, b"different");
    assert_eq!(
        s.store_peer_entry(&other1, T0).unwrap(),
        PeerEntry::Conflict
    );
    assert_eq!(s.store_peer_entry(&e2, T0).unwrap(), PeerEntry::Stored);
    // Far ahead of our clock: kept back, accepted once time catches up.
    let far = peer_entry(&peer, 3, T0 + 10 * HOUR, b"c");
    assert_eq!(s.store_peer_entry(&far, T0).unwrap(), PeerEntry::Deferred);
    assert_eq!(s.log_head(&peer.node_id()).unwrap(), 2);
    assert_eq!(s.store_peer_entry(&e3, T0).unwrap(), PeerEntry::Stored);
    // Our clock moved past what we read.
    let mine = s.append_log("Mine", vec![], T0).unwrap().unwrap();
    let own = own_entries(&s);
    assert_eq!(own[usize::try_from(mine).unwrap() - 1].hlc.wall_ms, T0 + 2);
    // Garbage is rejected outright.
    assert!(s.store_peer_entry(b"not an entry", T0).is_err());
}

#[test]
fn the_log_survives_losing_the_index() {
    let rig = Rig::for_node(3, key().node_id());
    {
        let mut s = open(&rig);
        let chunks = fill(&mut s, 3);
        commit(&mut s, 1, &[chunks[0].0], T0, None);
        s.write_index_snapshot(&key(), T0 + HOUR).unwrap();
        // After the snapshot, and still in an open buffer.
        s.append_log("Later", vec![1], T0 + 2 * HOUR).unwrap();
    }
    std::fs::remove_file(rig.data.path().join("index.redb")).unwrap();
    let mut s = open(&rig);
    let kinds: Vec<String> = own_entries(&s).into_iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        [types::SNAPSHOT_COMMITTED, types::INDEX_SNAPSHOT, "Later"]
    );
    // Appending continues the sequence.
    assert_eq!(
        s.append_log("Next", vec![], T0 + 3 * HOUR).unwrap(),
        Some(4)
    );
}

#[test]
fn a_backdated_entry_is_refused() {
    let rig = Rig::for_node(1, key().node_id());
    let mut s = open(&rig);
    let peer = NodeKey::from_seed(&[0x98; 32]);
    s.store_peer_entry(&peer_entry(&peer, 1, T0 + 100, b"a"), T0 + 200)
        .unwrap();
    // Seq 2 claiming an earlier time than seq 1.
    let back = peer_entry(&peer, 2, T0 + 50, b"b");
    assert_eq!(
        s.store_peer_entry(&back, T0 + 200).unwrap(),
        PeerEntry::Backdated
    );
    let same = peer_entry(&peer, 2, T0 + 100, b"b");
    assert_eq!(
        s.store_peer_entry(&same, T0 + 200).unwrap(),
        PeerEntry::Backdated
    );
    let ok = peer_entry(&peer, 2, T0 + 101, b"b");
    assert_eq!(
        s.store_peer_entry(&ok, T0 + 200).unwrap(),
        PeerEntry::Stored
    );
}
