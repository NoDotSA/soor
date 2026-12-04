//! The DR chunk store: uploads, dedup, durability, sessions, commits.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use soor_core::{ChunkPtr, KeyRing, Kind, MasterKey, seal::CompressionMode};
use soor_store::store::{
    BACKUP_SESSION_MS, CommitInput, CommitKind, Error, PutResult, SEED_SESSION_MS, SessionKind,
    Store, StoreConfig,
};
use std::path::Path;

const DR: [u8; 32] = [0xd0; 32];
const AGENT: [u8; 32] = [0xa1; 32];
const OTHER: [u8; 32] = [0xa2; 32];
const T0: u64 = 1_700_000_000_000;

fn ring() -> KeyRing {
    KeyRing::new(MasterKey::from_bytes([3; 32]))
}

fn chunk(n: u32) -> (ChunkPtr, Vec<u8>) {
    let s = ring()
        .seal(
            Kind::Data,
            &n.to_le_bytes().repeat(300),
            CompressionMode::Never,
        )
        .unwrap();
    (s.ptr(), s.framed)
}

/// Tests never depend on how full the host's disk is.
fn cfg() -> StoreConfig {
    StoreConfig {
        reserve: Some(0),
        pause_at_percent: [u64::MAX; 3],
        ..StoreConfig::default()
    }
}

fn open(dir: &Path) -> Store {
    Store::open(dir, DR, cfg(), T0).unwrap()
}

fn small_segments(dir: &Path) -> Store {
    let cfg = StoreConfig {
        segment_max_bytes: 4_000,
        ..cfg()
    };
    Store::open(dir, DR, cfg, T0).unwrap()
}

#[test]
fn put_has_get() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let (a, fa) = chunk(1);
    let (b, fb) = chunk(2);
    let (c, _) = chunk(3);
    let r = s.put_batch(&[&fa, &fb], 1, T0).unwrap();
    assert_eq!(r, vec![PutResult::Stored(a), PutResult::Stored(b)]);
    assert_eq!(s.has(&[a, c, b]).unwrap(), vec![true, false, true]);
    assert_eq!(s.get(&a).unwrap().unwrap(), fa);
    assert!(s.get(&c).unwrap().is_none());
}

#[test]
fn duplicates_are_stored_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let (a, fa) = chunk(1);
    let r = s.put_batch(&[&fa, &fa], 1, T0).unwrap();
    assert_eq!(r, vec![PutResult::Stored(a), PutResult::Duplicate(a)]);
    let r = s.put_batch(&[&fa], 0, T0).unwrap();
    assert_eq!(r, vec![PutResult::Duplicate(a)]);
    assert_eq!(s.stats().unwrap().chunks, 1);
}

#[test]
fn invalid_chunks_are_rejected_and_not_stored() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let (a, fa) = chunk(1);
    let r = s.put_batch(&[b"garbage", &fa], 1, T0).unwrap();
    assert!(matches!(r[0], PutResult::Rejected(_)));
    assert_eq!(r[1], PutResult::Stored(a));
    assert!(
        s.put_batch(&[&fa], 3, T0).is_err(),
        "priority must be 0..=2"
    );
}

#[test]
fn acknowledged_chunks_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (a, fa) = chunk(1);
    {
        let mut s = open(dir.path());
        s.put_batch(&[&fa], 1, T0).unwrap();
    } // dropped without sealing: like a crash after the acknowledgement
    let s = open(dir.path());
    assert_eq!(s.get(&a).unwrap().unwrap(), fa);
}

#[test]
fn chunk_on_disk_but_not_yet_indexed_is_recovered() {
    // crash after the segment fsync, before the index commit
    let dir = tempfile::tempdir().unwrap();
    let (a, fa) = chunk(1);
    let (b, fb) = chunk(2);
    let seg = {
        let mut s = open(dir.path());
        s.put_batch(&[&fa], 1, T0).unwrap();
        s.open_segments()[1].unwrap()
    };
    let path = {
        let s = open(dir.path());
        s.buffer_paths(seg).unwrap().remove(0)
    };
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(&fb);
    bytes.extend_from_slice(&fb[..10]); // and a torn tail
    std::fs::write(&path, &bytes).unwrap();

    let s = open(dir.path());
    assert_eq!(s.has(&[a, b]).unwrap(), vec![true, true]);
    assert_eq!(s.get(&b).unwrap().unwrap(), fb);
}

#[test]
fn segments_seal_by_size_and_by_age() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = small_segments(dir.path());
    let frames: Vec<_> = (0..6).map(chunk).collect();
    for (_, f) in &frames {
        s.put_batch(&[f], 2, T0).unwrap();
    }
    let st = s.stats().unwrap();
    assert!(st.sealed_segments >= 1, "size limit seals segments");
    for (id, f) in &frames {
        assert_eq!(&s.get(id).unwrap().unwrap(), f, "readable across seals");
    }

    let open_before = s.open_segments()[2];
    assert!(open_before.is_some());
    s.maybe_seal(T0 + 29_999).unwrap();
    assert_eq!(s.open_segments()[2], open_before, "not yet 30 s old");
    s.maybe_seal(T0 + 30_000).unwrap();
    assert!(s.open_segments()[2].is_none(), "sealed by age");
    for seg in s.sealed_segments().unwrap() {
        let h = s.verify_segment(seg).unwrap();
        assert!(h.readable && h.bad_shards.is_empty(), "{h:?}");
    }
}

#[test]
fn priorities_use_separate_segments() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    s.put_batch(&[&chunk(1).1], 0, T0).unwrap();
    s.put_batch(&[&chunk(2).1], 2, T0).unwrap();
    let o = s.open_segments();
    assert!(o[0].is_some() && o[1].is_none() && o[2].is_some());
    assert_ne!(o[0], o[2]);
}

// ---- sessions --------------------------------------------------------------

#[test]
fn session_limits_per_kind() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    // One per snapshot group, at most 8.
    for i in 0..8u8 {
        s.open_session(AGENT, SessionKind::Backup, i % 3, &[], None, T0)
            .unwrap();
    }
    assert!(matches!(
        s.open_session(AGENT, SessionKind::Backup, 0, &[], None, T0),
        Err(Error::SessionLimit)
    ));
    // other agents are independent
    s.open_session(OTHER, SessionKind::Backup, 0, &[], None, T0)
        .unwrap();
    // seed: one per agent
    s.open_session(AGENT, SessionKind::Seed, 1, &[], None, T0)
        .unwrap();
    assert!(
        s.open_session(AGENT, SessionKind::Seed, 1, &[], None, T0)
            .is_err()
    );
    // stream: one per database
    s.open_session(AGENT, SessionKind::Stream, 0, b"db1", None, T0)
        .unwrap();
    s.open_session(AGENT, SessionKind::Stream, 0, b"db2", None, T0)
        .unwrap();
    assert!(
        s.open_session(AGENT, SessionKind::Stream, 0, b"db1", None, T0)
            .is_err()
    );
    assert!(
        s.open_session(AGENT, SessionKind::Stream, 0, b"", None, T0)
            .is_err(),
        "stream needs a database"
    );
}

#[test]
fn sessions_expire_and_renew() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let a = s
        .open_session(AGENT, SessionKind::Backup, 1, &[], None, T0)
        .unwrap();
    assert_eq!(a.expires_ms, T0 + BACKUP_SESSION_MS);
    // any message renews a backup session
    let later = T0 + BACKUP_SESSION_MS - 1;
    let r = s.touch_session(AGENT, &a.id, later).unwrap();
    assert_eq!(r.expires_ms, later + BACKUP_SESSION_MS);
    assert!(
        s.touch_session(AGENT, &a.id, later + BACKUP_SESSION_MS)
            .is_err(),
        "expired"
    );

    // seed sessions last 30 days and are not extended
    let seed = s
        .open_session(AGENT, SessionKind::Seed, 1, &[], None, T0)
        .unwrap();
    assert_eq!(seed.expires_ms, T0 + SEED_SESSION_MS);
    assert_eq!(
        s.touch_session(AGENT, &seed.id, T0 + 1000)
            .unwrap()
            .expires_ms,
        T0 + SEED_SESSION_MS
    );

    // expired sessions do not count toward limits
    for p in 0..3 {
        s.open_session(OTHER, SessionKind::Backup, p, &[], None, T0)
            .unwrap();
    }
    let after = T0 + BACKUP_SESSION_MS + 1;
    s.open_session(OTHER, SessionKind::Backup, 0, &[], None, after)
        .unwrap();
}

#[test]
fn sessions_belong_to_their_agent() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let a = s
        .open_session(AGENT, SessionKind::Backup, 1, &[], None, T0)
        .unwrap();
    assert!(s.touch_session(OTHER, &a.id, T0).is_err());
    assert!(s.abort_session(OTHER, &a.id).is_err());
    assert!(
        s.touch_session(AGENT, &[0; 16], T0).is_err(),
        "unknown session"
    );
}

#[test]
fn resume_returns_the_same_session_while_valid() {
    let dir = tempfile::tempdir().unwrap();
    let a = {
        let mut s = open(dir.path());
        s.open_session(AGENT, SessionKind::Backup, 1, &[], None, T0)
            .unwrap()
    };
    let mut s = open(dir.path()); // sessions survive a DR restart
    let r = s
        .open_session(AGENT, SessionKind::Backup, 1, &[], Some(a.id), T0 + 5)
        .unwrap();
    assert_eq!(r.id, a.id);
    // expired: a fresh session instead
    let late = T0 + 5 + BACKUP_SESSION_MS + 1;
    let n = s
        .open_session(AGENT, SessionKind::Backup, 1, &[], Some(a.id), late)
        .unwrap();
    assert_ne!(n.id, a.id);
    // another agent cannot resume it
    let o = s
        .open_session(OTHER, SessionKind::Backup, 1, &[], Some(n.id), late)
        .unwrap();
    assert_ne!(o.id, n.id);
}

#[test]
fn aborted_session_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let a = s
        .open_session(AGENT, SessionKind::Backup, 1, &[], None, T0)
        .unwrap();
    s.pin(AGENT, &a.id, &[chunk(1).0], T0).unwrap();
    s.abort_session(AGENT, &a.id).unwrap();
    assert!(s.touch_session(AGENT, &a.id, T0).is_err());
    assert_eq!(s.stats().unwrap().pins, 0);
}

// ---- commits ---------------------------------------------------------------

fn upload(s: &mut Store, n: u32) -> (Vec<ChunkPtr>, [u8; 16]) {
    let sess = s
        .open_session(AGENT, SessionKind::Backup, 1, &[], None, T0)
        .unwrap();
    let frames: Vec<_> = (n..n + 3).map(chunk).collect();
    let refs: Vec<&[u8]> = frames.iter().map(|(_, f)| f.as_slice()).collect();
    s.put_batch(&refs, 1, T0).unwrap();
    let ids: Vec<ChunkPtr> = frames.iter().map(|(id, _)| *id).collect();
    s.pin(AGENT, &sess.id, &ids, T0).unwrap();
    (ids, sess.id)
}

fn commit_input(ids: &[ChunkPtr], session: [u8; 16], snap: u8) -> CommitInput {
    CommitInput {
        session,
        snapshot_id: [snap; 16],
        snapshot_record: ids[0],
        root: Some(ids[1]),
        all_chunks: ids.to_vec(),
        partial: false,
        series_id: [0x5e; 16],
        retention: None,
        logical_bytes: 1234,
    }
}

#[test]
fn commit_records_the_snapshot_and_closes_the_session() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let (ids, sess) = upload(&mut s, 1);
    let meta = s
        .commit(AGENT, commit_input(&ids, sess, 7), T0 + 10)
        .unwrap();
    assert_eq!(meta.snapshot_id, [7; 16]);
    assert_eq!(meta.priority, 1);
    assert!(meta.committed_at.wall_ms >= T0 + 10);
    assert_eq!(meta.committed_at.node, DR);

    assert!(
        s.touch_session(AGENT, &sess, T0 + 11).is_err(),
        "session closed"
    );
    assert_eq!(s.stats().unwrap().pins, 0, "pins become the manifest");
    let mut want = ids.clone();
    want.sort();
    assert_eq!(s.manifest(&[7; 16]).unwrap().unwrap(), want);

    let list = s.list_snapshots(Some(AGENT)).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(
        (list[0].logical_bytes, list[0].partial, list[0].root),
        (1234, false, ids[1])
    );
    assert!(s.list_snapshots(Some(OTHER)).unwrap().is_empty());

    // survives a restart
    drop(s);
    let s = open(dir.path());
    assert_eq!(s.list_snapshots(None).unwrap().len(), 1);
}

#[test]
fn commit_requires_every_chunk_to_be_present() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let (mut ids, sess) = upload(&mut s, 1);
    ids.push(chunk(99).0); // never uploaded
    match s.commit(AGENT, commit_input(&ids, sess, 7), T0) {
        Err(Error::ChunksMissing(n)) => assert_eq!(n, 1),
        other => panic!("expected ChunksMissing, got {other:?}"),
    }
    assert!(
        s.touch_session(AGENT, &sess, T0).is_ok(),
        "a failed commit keeps the session"
    );
}

#[test]
fn commit_validates_its_input() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let (ids, sess) = upload(&mut s, 1);

    let mut bad = commit_input(&ids, sess, 7);
    bad.all_chunks.retain(|c| *c != ids[0]);
    assert!(
        s.commit(AGENT, bad, T0).is_err(),
        "snapshot record must be in all_chunks"
    );
    let mut bad = commit_input(&ids, sess, 7);
    bad.all_chunks.retain(|c| *c != ids[1]);
    assert!(
        s.commit(AGENT, bad, T0).is_err(),
        "root must be in all_chunks"
    );
    assert!(
        s.commit(OTHER, commit_input(&ids, sess, 7), T0).is_err(),
        "not the owner"
    );

    s.commit(AGENT, commit_input(&ids, sess, 7), T0).unwrap();
    assert!(
        s.commit(AGENT, commit_input(&ids, sess, 7), T0).is_err(),
        "session already closed"
    );
    let (ids2, sess2) = upload(&mut s, 10);
    assert!(
        s.commit(AGENT, commit_input(&ids2, sess2, 7), T0).is_err(),
        "snapshot ID already used"
    );
}

#[test]
fn commit_timestamps_increase() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let (ids, sess) = upload(&mut s, 1);
    let a = s
        .commit(AGENT, commit_input(&ids, sess, 1), T0 + 100)
        .unwrap();
    let (ids_b, sess_b) = upload(&mut s, 10);
    let (ids_c, sess_c) = upload(&mut s, 20); // uploaded before the restart
    let b = s
        .commit(AGENT, commit_input(&ids_b, sess_b, 2), T0 + 50)
        .unwrap(); // clock went back
    assert!(b.committed_at > a.committed_at);
    s.maybe_seal(T0 + 60_000).unwrap(); // no open segment: recovery will not tick the clock
    assert_eq!(s.open_segments(), [None, None, None]);
    drop(s);
    // the commit is the first clock event after the restart: it must still
    // sort after the last commit before it
    let mut s = open(dir.path());
    let c = s
        .commit(AGENT, commit_input(&ids_c, sess_c, 3), T0)
        .unwrap();
    assert!(
        c.committed_at > b.committed_at,
        "the clock survives restarts"
    );
}

fn tiny(n: u32) -> (ChunkPtr, Vec<u8>) {
    let s = ring()
        .seal(Kind::Data, &n.to_le_bytes(), CompressionMode::Never)
        .unwrap();
    (s.ptr(), s.framed)
}

#[test]
fn manifests_are_staged_in_parts() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let sess = s
        .open_session(AGENT, SessionKind::Backup, 1, &[], None, T0)
        .unwrap();
    let frames: Vec<_> = (0..30).map(tiny).collect();
    let refs: Vec<&[u8]> = frames.iter().map(|(_, f)| f.as_slice()).collect();
    s.put_batch(&refs, 1, T0).unwrap();
    let ids: Vec<ChunkPtr> = frames.iter().map(|(id, _)| *id).collect();

    // A crashed run staged junk; the new run resets and stages in parts,
    // with repeats.
    s.stage_manifest(AGENT, &sess.id, &ids[25..], false, T0)
        .unwrap();
    s.stage_manifest(AGENT, &sess.id, &ids[..10], true, T0)
        .unwrap();
    s.stage_manifest(AGENT, &sess.id, &ids[5..20], false, T0)
        .unwrap();
    let mut input = commit_input(&ids, sess.id, 3);
    input.all_chunks = vec![ids[20]];
    s.commit(AGENT, input, T0 + 1).unwrap();

    let mut want = ids[..21].to_vec();
    want.sort();
    assert_eq!(s.manifest(&[3; 16]).unwrap().unwrap(), want);
    assert_eq!(s.manifest(&[4; 16]).unwrap(), None);
}

#[test]
fn a_failed_commit_keeps_the_staged_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let sess = s
        .open_session(AGENT, SessionKind::Backup, 1, &[], None, T0)
        .unwrap();
    let (a, b, c) = (tiny(1), tiny(2), tiny(3));
    s.put_batch(&[&a.1, &b.1], 1, T0).unwrap();
    s.stage_manifest(AGENT, &sess.id, &[a.0, b.0, c.0], true, T0)
        .unwrap();
    let mut input = commit_input(&[a.0, b.0], sess.id, 9);
    input.all_chunks = vec![];
    assert!(matches!(
        s.commit(AGENT, input.clone(), T0),
        Err(Error::ChunksMissing(1))
    ));
    assert!(s.list_snapshots(None).unwrap().is_empty());

    // Upload the missing chunk and commit again without re-staging.
    s.put_batch(&[&c.1], 1, T0).unwrap();
    s.commit(AGENT, input, T0).unwrap();
    assert_eq!(s.manifest(&[9; 16]).unwrap().unwrap().len(), 3);

    // The record and root must be in the manifest.
    let sess = s
        .open_session(AGENT, SessionKind::Backup, 1, &[], None, T0)
        .unwrap();
    s.stage_manifest(AGENT, &sess.id, &[a.0], true, T0).unwrap();
    let mut input = commit_input(&[a.0, b.0], sess.id, 10);
    input.all_chunks = vec![];
    assert!(matches!(
        s.commit(AGENT, input, T0),
        Err(Error::InvalidCommit(_))
    ));
}

#[test]
fn staging_needs_the_owning_session_and_abort_clears_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let sess = s
        .open_session(AGENT, SessionKind::Backup, 1, &[], None, T0)
        .unwrap();
    let a = tiny(1);
    s.put_batch(&[&a.1], 1, T0).unwrap();
    assert!(matches!(
        s.stage_manifest(OTHER, &sess.id, &[a.0], false, T0),
        Err(Error::SessionUnknown)
    ));
    s.stage_manifest(AGENT, &sess.id, &[a.0], false, T0)
        .unwrap();
    s.abort_session(AGENT, &sess.id).unwrap();
    assert!(
        s.stage_manifest(AGENT, &sess.id, &[a.0], false, T0)
            .is_err()
    );
}

#[test]
fn large_manifests_commit() {
    // More IDs than fit in one 8 MiB gRPC message (~240,000).
    const N: u32 = 260_000;
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let sess = s
        .open_session(AGENT, SessionKind::Backup, 1, &[], None, T0)
        .unwrap();
    let mut ids = Vec::with_capacity(N as usize);
    for start in (0..N).step_by(10_000) {
        let frames: Vec<_> = (start..(start + 10_000).min(N)).map(tiny).collect();
        let refs: Vec<&[u8]> = frames.iter().map(|(_, f)| f.as_slice()).collect();
        s.put_batch(&refs, 1, T0).unwrap();
        let part: Vec<ChunkPtr> = frames.iter().map(|(id, _)| *id).collect();
        s.stage_manifest(AGENT, &sess.id, &part, start == 0, T0)
            .unwrap();
        ids.extend(part);
    }
    let mut input = commit_input(&ids, sess.id, 5);
    input.all_chunks = vec![];
    s.commit(AGENT, input, T0).unwrap();
    assert_eq!(s.manifest(&[5; 16]).unwrap().unwrap().len(), N as usize);
}

/// A copy with the same chunk ID but different bytes, as a hostile agent
/// holding the cluster key could upload: the ciphertext is damaged.
fn poisoned(framed: &[u8]) -> Vec<u8> {
    let mut bad = framed.to_vec();
    let last = bad.len() - 1;
    bad[last] ^= 0x55;
    bad
}

#[test]
fn a_planted_copy_does_not_count_as_the_real_one() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let (real, framed) = chunk(42);
    let bad = poisoned(&framed);
    let bad_ptr = ChunkPtr::of_framed(&bad).unwrap();
    assert_eq!(bad_ptr.id, real.id);
    assert_ne!(bad_ptr.hash, real.hash);

    // The attacker uploads first.
    assert_eq!(
        s.put_batch(&[&bad], 1, T0).unwrap(),
        [PutResult::Stored(bad_ptr)]
    );
    // The honest agent asks for its exact copy: missing, so it uploads.
    assert_eq!(s.has(&[real]).unwrap(), [false]);
    assert_eq!(
        s.put_batch(&[&framed], 1, T0).unwrap(),
        [PutResult::Stored(real)]
    );
    assert_eq!(s.has(&[real, bad_ptr]).unwrap(), [true, true]);
    assert_eq!(s.copies_of(&real.id).unwrap(), 2);
    assert_eq!(s.get(&real).unwrap().unwrap(), framed);
    assert_eq!(s.get(&bad_ptr).unwrap().unwrap(), bad);

    // The exact copy again is a duplicate, not a third copy.
    assert_eq!(
        s.put_batch(&[&framed], 1, T0).unwrap(),
        [PutResult::Duplicate(real)]
    );
    assert_eq!(s.copies_of(&real.id).unwrap(), 2);

    // Both survive a restart and the recovery of the open segment.
    drop(s);
    let s = open(dir.path());
    assert_eq!(s.has(&[real, bad_ptr]).unwrap(), [true, true]);
    assert_eq!(s.get(&real).unwrap().unwrap(), framed);
}

#[test]
fn commits_and_manifests_name_exact_copies() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let sess = s
        .open_session(AGENT, SessionKind::Backup, 1, &[], None, T0)
        .unwrap();
    let (a, fa) = chunk(1);
    let (b, fb) = chunk(2);
    let bad = poisoned(&fb);
    let bad_ptr = ChunkPtr::of_framed(&bad).unwrap();
    s.put_batch(&[&fa, &bad], 1, T0).unwrap();

    // Only the planted copy of b is stored: committing the real b fails.
    let mut input = commit_input(&[a, b], sess.id, 1);
    input.all_chunks = vec![a, b];
    assert!(matches!(
        s.commit(AGENT, input.clone(), T0),
        Err(Error::ChunksMissing(1))
    ));
    s.put_batch(&[&fb], 1, T0).unwrap();
    s.commit(AGENT, input, T0).unwrap();
    let m = s.manifest(&[1; 16]).unwrap().unwrap();
    assert!(m.contains(&b) && !m.contains(&bad_ptr));
}

#[test]
fn a_stream_session_commits_log_segments_and_stays_open() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let sess = s
        .open_session(AGENT, SessionKind::Stream, 0, b"database-id-16b!", None, T0)
        .unwrap();
    let mut total_pins = Vec::new();
    for (n, seg) in [(10u32, 1u8), (20, 2)] {
        let frames: Vec<_> = (n..n + 3).map(chunk).collect();
        let refs: Vec<&[u8]> = frames.iter().map(|(_, f)| f.as_slice()).collect();
        s.put_batch(&refs, 0, T0).unwrap();
        let ids: Vec<ChunkPtr> = frames.iter().map(|(id, _)| *id).collect();
        s.pin(AGENT, &sess.id, &ids, T0).unwrap();
        let mut input = commit_input(&ids, sess.id, seg);
        // A log segment has no root tree.
        assert!(matches!(
            s.commit(AGENT, input.clone(), T0 + 5),
            Err(Error::InvalidCommit(_))
        ));
        input.root = None;
        let meta = s.commit(AGENT, input, T0 + u64::from(seg) * 10).unwrap();
        assert_eq!(meta.kind, CommitKind::LogSegment);
        assert_eq!(meta.database_id, b"database-id-16b!");
        assert_eq!(meta.root, ids[0], "its record stands in for a root");
        // Only this segment's chunks are its manifest.
        let mut want = ids.clone();
        want.sort();
        assert_eq!(s.manifest(&[seg; 16]).unwrap().unwrap(), want);
        assert_eq!(
            s.stats().unwrap().pins,
            0,
            "pins reset for the next segment"
        );
        // Still open.
        s.touch_session(AGENT, &sess.id, T0 + 100).unwrap();
        total_pins.extend(ids);
    }
    let list = s.list_snapshots(Some(AGENT)).unwrap();
    assert_eq!(list.len(), 2);
    assert!(list.iter().all(|m| m.kind == CommitKind::LogSegment));
    // A snapshot cannot leave out its root.
    let (ids, backup) = upload(&mut s, 40);
    let mut input = commit_input(&ids, backup, 9);
    input.root = None;
    assert!(matches!(
        s.commit(AGENT, input, T0 + 200),
        Err(Error::InvalidCommit(_))
    ));
    // Survives a restart with its kind.
    drop(s);
    let s = open(dir.path());
    let list = s.list_snapshots(Some(AGENT)).unwrap();
    assert!(list.iter().all(|m| m.kind == CommitKind::LogSegment));
}
