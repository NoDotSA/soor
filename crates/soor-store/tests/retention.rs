//! Retention: bucket rules, time zones, partial snapshots, and pruning a
//! series after each commit.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::HashSet;

use jiff::tz::TimeZone;
use soor_core::retention::Policy;
use soor_core::{ChunkPtr, KeyRing, Kind, MasterKey, seal::CompressionMode};
use soor_store::store::{
    CommitInput, CommitKind, LOG_MARGIN_MS, RetentionCandidate as Candidate, SessionKind, Store,
    StoreConfig, kept_snapshots,
};

const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;
/// 2023-11-14T00:00:00Z, a Tuesday.
const MIDNIGHT: u64 = 1_699_920_000_000;

fn snap(n: u8, at_ms: u64) -> Candidate {
    Candidate {
        id: [n; 16],
        at_ms,
        partial: false,
    }
}

/// Newest first.
fn keep(snaps: &mut [Candidate], p: Policy, tz: &TimeZone) -> Vec<u8> {
    snaps.sort_by_key(|s| std::cmp::Reverse(s.at_ms));
    let k = kept_snapshots(snaps, &p, tz);
    let mut v: Vec<u8> = k.iter().map(|id| id[0]).collect();
    v.sort_unstable();
    v
}

fn only(f: impl FnOnce(&mut Policy)) -> Policy {
    let mut p = Policy::default();
    f(&mut p);
    p
}

#[test]
fn daily_keeps_the_newest_of_each_recent_day() {
    // Two snapshots a day for ten days: 08:00 (odd n) and 20:00 (even n).
    let mut s: Vec<Candidate> = (0..20u8)
        .map(|n| {
            snap(
                n,
                MIDNIGHT + u64::from(n / 2) * DAY + if n % 2 == 0 { 8 } else { 20 } * HOUR,
            )
        })
        .collect();
    let kept = keep(&mut s, only(|p| p.daily = 3), &TimeZone::UTC);
    assert_eq!(kept, [15, 17, 19], "20:00 of the last three days");
}

#[test]
fn periods_without_snapshots_do_not_use_up_slots() {
    let mut s = vec![
        snap(1, MIDNIGHT),
        snap(2, MIDNIGHT + 10 * DAY),
        snap(3, MIDNIGHT + 20 * DAY),
    ];
    assert_eq!(
        keep(&mut s, only(|p| p.daily = 3), &TimeZone::UTC),
        [1, 2, 3]
    );
}

#[test]
fn keep_last_and_buckets_combine() {
    let mut s: Vec<Candidate> = (0..10u8)
        .map(|n| snap(n, MIDNIGHT + u64::from(n) * HOUR))
        .collect();
    let p = only(|p| {
        p.keep_last = 3;
        p.daily = 1;
    });
    // Same day: daily keeps the newest, keep_last the newest three.
    assert_eq!(keep(&mut s, p, &TimeZone::UTC), [7, 8, 9]);
    let p = only(|p| p.hourly = 4);
    assert_eq!(keep(&mut s, p, &TimeZone::UTC), [6, 7, 8, 9]);
}

#[test]
fn day_boundaries_follow_the_time_zone() {
    // 22:30 and 23:30 UTC on one day, 00:30 UTC the next.
    let mut s = vec![
        snap(1, MIDNIGHT + 22 * HOUR + HOUR / 2),
        snap(2, MIDNIGHT + 23 * HOUR + HOUR / 2),
        snap(3, MIDNIGHT + 24 * HOUR + HOUR / 2),
    ];
    let p = only(|p| p.daily = 5);
    assert_eq!(keep(&mut s, p, &TimeZone::UTC), [2, 3]);
    // UTC+3: 01:30, 02:30 and 03:30 on the same local day.
    let riyadh = TimeZone::get("Asia/Riyadh").unwrap();
    assert_eq!(keep(&mut s, p, &riyadh), [3]);
    // UTC-5: 17:30, 18:30, 19:30 the same local day too.
    let ny = TimeZone::get("America/New_York").unwrap();
    assert_eq!(keep(&mut s, p, &ny), [3]);
}

#[test]
fn weeks_are_iso_weeks_and_months_and_years_are_calendar() {
    // Sunday 2023-11-19 and Monday 2023-11-20 are in different ISO weeks.
    let sunday = MIDNIGHT + 5 * DAY + 12 * HOUR;
    let monday = sunday + DAY;
    let mut s = vec![snap(1, sunday - HOUR), snap(2, sunday), snap(3, monday)];
    assert_eq!(keep(&mut s, only(|p| p.weekly = 2), &TimeZone::UTC), [2, 3]);
    // 2023-11-30 and 2023-12-01; 2023-12-31 and 2024-01-01.
    let nov30 = MIDNIGHT + 16 * DAY;
    let dec31 = nov30 + 31 * DAY;
    let mut s = vec![
        snap(1, nov30),
        snap(2, nov30 + DAY),
        snap(3, dec31),
        snap(4, dec31 + DAY),
    ];
    assert_eq!(
        keep(&mut s, only(|p| p.monthly = 3), &TimeZone::UTC),
        [1, 3, 4]
    );
    assert_eq!(keep(&mut s, only(|p| p.yearly = 5), &TimeZone::UTC), [3, 4]);
}

#[test]
fn partial_snapshots_take_no_slot_but_the_newest_is_always_kept() {
    let mut s: Vec<Candidate> = (0..4u8)
        .map(|n| snap(n, MIDNIGHT + u64::from(n) * DAY))
        .collect();
    s[3].partial = true; // newest
    s[2].partial = true;
    let kept = keep(&mut s, only(|p| p.daily = 2), &TimeZone::UTC);
    assert_eq!(kept, [0, 1, 3], "two complete days plus the newest");
    // A policy keeping nothing still keeps the newest snapshot.
    assert_eq!(keep(&mut s, Policy::default(), &TimeZone::UTC), [3]);
    let forever = only(|p| p.keep_forever = true);
    assert_eq!(keep(&mut s, forever, &TimeZone::UTC), [0, 1, 2, 3]);
}

// ---- pruning in the store -------------------------------------------------

const DR: [u8; 32] = [0xd7; 32];
const AGENT: [u8; 32] = [0xa7; 32];
const SERIES: [u8; 16] = [0x5e; 16];

fn open(dir: &std::path::Path, cleanup: bool) -> Store {
    let cfg = StoreConfig {
        reserve: Some(0),
        pause_at_percent: [u64::MAX; 3],
        cleanup,
        ..StoreConfig::default()
    };
    Store::open(dir, DR, cfg, MIDNIGHT).unwrap()
}

/// Commits a snapshot of `SERIES` with one fresh chunk.
fn commit(s: &mut Store, n: u8, at: u64, policy: Policy) -> [u8; 16] {
    let sealed = KeyRing::new(MasterKey::from_bytes([3; 32]))
        .seal(Kind::Data, &[n; 100], CompressionMode::Never)
        .unwrap();
    let ptr: ChunkPtr = sealed.ptr();
    let sess = s
        .open_session(AGENT, SessionKind::Backup, 1, &[], None, at)
        .unwrap();
    s.put_batch(&[&sealed.framed], 1, at).unwrap();
    s.pin(AGENT, &sess.id, &[ptr], at).unwrap();
    let id = [n; 16];
    s.commit(
        AGENT,
        CommitInput {
            session: sess.id,
            snapshot_id: id,
            snapshot_record: ptr,
            root: Some(ptr),
            all_chunks: vec![ptr],
            partial: false,
            series_id: SERIES,
            retention: Some(policy),
            logical_bytes: 0,
        },
        at,
    )
    .unwrap();
    id
}

fn ids(s: &Store) -> HashSet<u8> {
    s.list_snapshots(Some(AGENT))
        .unwrap()
        .iter()
        .map(|m| m.snapshot_id[0])
        .collect()
}

#[test]
fn each_commit_prunes_its_series() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path(), true);
    let daily3 = only(|p| p.daily = 3);
    for n in 1..=6u8 {
        commit(&mut s, n, MIDNIGHT + u64::from(n) * DAY, daily3);
    }
    assert_eq!(ids(&s), HashSet::from([4, 5, 6]));
    assert!(s.manifest(&[1; 16]).unwrap().is_none(), "manifest removed");
    assert!(s.manifest(&[6; 16]).unwrap().is_some());

    // The series and its policy are recorded with each snapshot.
    let m = s.list_snapshots(Some(AGENT)).unwrap();
    assert!(
        m.iter()
            .all(|m| m.series_id == SERIES && m.retention == daily3)
    );
}

#[test]
fn a_shrinking_policy_is_not_applied() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path(), true);
    let daily3 = only(|p| p.daily = 3);
    for n in 1..=3u8 {
        commit(&mut s, n, MIDNIGHT + u64::from(n) * DAY, daily3);
    }
    // The newest snapshot asks for less: the longer policy stays.
    commit(&mut s, 4, MIDNIGHT + 4 * DAY, only(|p| p.daily = 1));
    assert_eq!(ids(&s), HashSet::from([2, 3, 4]));
    // Growing is applied at once.
    let daily5 = only(|p| p.daily = 5);
    commit(&mut s, 5, MIDNIGHT + 5 * DAY, daily5);
    commit(&mut s, 6, MIDNIGHT + 6 * DAY, daily5);
    assert_eq!(ids(&s), HashSet::from([2, 3, 4, 5, 6]));
}

#[test]
fn nothing_is_deleted_with_cleanup_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path(), false);
    for n in 1..=4u8 {
        commit(&mut s, n, MIDNIGHT + u64::from(n) * DAY, Policy::default());
    }
    assert_eq!(ids(&s).len(), 4);
}

#[test]
fn an_unknown_time_zone_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = StoreConfig {
        time_zone: "Mars/Olympus".to_owned(),
        ..StoreConfig::default()
    };
    assert!(Store::open(dir.path(), DR, cfg, MIDNIGHT).is_err());
}

/// Commits a log segment of `SERIES` on a stream session (its own: the
/// test jumps days, real streams commit every few seconds).
fn segment(s: &mut Store, n: u8, at: u64) {
    let sess = s
        .open_session(AGENT, SessionKind::Stream, 0, &[n; 16], None, at)
        .unwrap()
        .id;
    let sealed = KeyRing::new(MasterKey::from_bytes([3; 32]))
        .seal(Kind::Catalogue, &[n; 90], CompressionMode::Never)
        .unwrap();
    let ptr: ChunkPtr = sealed.ptr();
    s.put_batch(&[&sealed.framed], 0, at).unwrap();
    s.pin(AGENT, &sess, &[ptr], at).unwrap();
    s.commit(
        AGENT,
        CommitInput {
            session: sess,
            snapshot_id: [n; 16],
            snapshot_record: ptr,
            root: None,
            all_chunks: vec![ptr],
            partial: false,
            series_id: SERIES,
            retention: None,
            logical_bytes: 0,
        },
        at,
    )
    .unwrap();
}

#[test]
fn log_is_kept_as_long_as_a_base_backup_needs_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path(), true);
    // Log before any base backup is never deleted.
    for n in 100..105u8 {
        segment(&mut s, n, MIDNIGHT + u64::from(n - 100) * HOUR);
    }
    assert_eq!(ids(&s).len(), 5);
    // Base backups weekly, two kept; log every day.
    let keep2 = only(|p| p.keep_last = 2);
    let mut seg = 110u8;
    for week in 1..=3u64 {
        commit(
            &mut s,
            u8::try_from(week).unwrap(),
            MIDNIGHT + week * 7 * DAY,
            keep2,
        );
        for d in 1..7u64 {
            segment(&mut s, seg, MIDNIGHT + (week * 7 + d) * DAY);
            seg += 1;
        }
    }
    let have = ids(&s);
    // Base backups 2 and 3 kept; 1 pruned by the policy.
    assert!(have.contains(&2) && have.contains(&3) && !have.contains(&1));
    // Log from before backup 2 is gone; from backup 2 on it is all there.
    for n in 100..105u8 {
        assert!(!have.contains(&n), "early log {n} released");
    }
    for n in 110..116u8 {
        assert!(!have.contains(&n), "week-1 log {n} released");
    }
    for n in 116..seg {
        assert!(
            have.contains(&n),
            "log {n} after the oldest kept base backup"
        );
    }
    // Policy never counted segments: they are no snapshots.
    let kinds: Vec<CommitKind> = s
        .list_snapshots(Some(AGENT))
        .unwrap()
        .iter()
        .map(|m| m.kind)
        .collect();
    assert_eq!(
        kinds.iter().filter(|k| **k == CommitKind::Snapshot).count(),
        2
    );
}

#[test]
fn log_just_before_a_base_backup_is_kept_for_clock_differences() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path(), true);
    let keep1 = only(|p| p.keep_last = 1);
    commit(&mut s, 1, MIDNIGHT + DAY, keep1);
    let base2 = MIDNIGHT + 2 * DAY;
    segment(&mut s, 50, base2 - LOG_MARGIN_MS - 1);
    segment(&mut s, 51, base2 - LOG_MARGIN_MS / 2);
    commit(&mut s, 2, base2, keep1);
    let have = ids(&s);
    assert!(!have.contains(&50) && have.contains(&51), "{have:?}");
}

#[test]
fn a_snapshot_being_restored_is_kept_until_its_hold_ends() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path(), true);
    let keep1 = only(|p| p.keep_last = 1);
    commit(&mut s, 1, MIDNIGHT + DAY, keep1);
    // A restore of snapshot 1 starts and holds it for a day.
    s.hold(&[1; 16], MIDNIGHT + DAY + 24 * HOUR).unwrap();
    commit(&mut s, 2, MIDNIGHT + DAY + HOUR, keep1);
    assert_eq!(ids(&s), HashSet::from([1, 2]), "held: not pruned");
    // Done: released, and the next commit prunes it.
    s.release(&[1; 16]).unwrap();
    commit(&mut s, 3, MIDNIGHT + DAY + 2 * HOUR, keep1);
    assert_eq!(ids(&s), HashSet::from([3]));
    // A hold that ran out keeps nothing.
    s.hold(&[3; 16], MIDNIGHT + DAY + 3 * HOUR).unwrap();
    commit(&mut s, 4, MIDNIGHT + DAY + 4 * HOUR, keep1);
    assert_eq!(ids(&s), HashSet::from([4]));
}
