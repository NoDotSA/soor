//! Hybrid logical clock: local events, receives, ordering, clock attacks.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use soor_log::hlc::{Clock, Hlc, MAX_AHEAD_MS};

const A: [u8; 32] = [1; 32];
const B: [u8; 32] = [2; 32];

#[test]
fn local_events_are_strictly_increasing() {
    let mut c = Clock::new(A);
    let t1 = c.tick(1000);
    let t2 = c.tick(1000); // same wall time: logical counts up
    let t3 = c.tick(999); // wall clock went backwards: HLC does not
    let t4 = c.tick(2000); // wall moves on: logical resets
    assert_eq!((t1.wall_ms, t1.logical), (1000, 0));
    assert_eq!((t2.wall_ms, t2.logical), (1000, 1));
    assert_eq!((t3.wall_ms, t3.logical), (1000, 2));
    assert_eq!((t4.wall_ms, t4.logical), (2000, 0));
    assert!(t1 < t2 && t2 < t3 && t3 < t4);
}

#[test]
fn receive_moves_past_the_remote_event() {
    let mut c = Clock::new(A);
    c.tick(1000);
    let remote = Hlc {
        wall_ms: 5000,
        logical: 7,
        node: B,
    };
    let r = c.observe(&remote, 1200).unwrap();
    assert_eq!((r.wall_ms, r.logical), (5000, 8));
    assert!(r > remote, "reactions sort after causes");
    let next = c.tick(1300);
    assert!(next > r);
}

#[test]
fn receive_cases_follow_the_standard_rules() {
    // local wall wins
    let mut c = Clock::new(A);
    c.tick(9000);
    let r = c
        .observe(
            &Hlc {
                wall_ms: 100,
                logical: 50,
                node: B,
            },
            10,
        )
        .unwrap();
    assert_eq!((r.wall_ms, r.logical), (9000, 1));
    // both equal: max(logicals) + 1
    let mut c = Clock::new(A);
    c.tick(5000);
    c.tick(5000); // logical 1
    let r = c
        .observe(
            &Hlc {
                wall_ms: 5000,
                logical: 9,
                node: B,
            },
            10,
        )
        .unwrap();
    assert_eq!((r.wall_ms, r.logical), (5000, 10));
    // physical clock wins: logical resets
    let mut c = Clock::new(A);
    let r = c
        .observe(
            &Hlc {
                wall_ms: 10,
                logical: 9,
                node: B,
            },
            7000,
        )
        .unwrap();
    assert_eq!((r.wall_ms, r.logical), (7000, 0));
}

#[test]
fn far_future_messages_are_rejected() {
    let mut c = Clock::new(A);
    let now = 1_000_000;
    let ok = Hlc {
        wall_ms: now + MAX_AHEAD_MS,
        logical: 0,
        node: B,
    };
    assert!(c.observe(&ok, now).is_ok());
    let bad = Hlc {
        wall_ms: now + MAX_AHEAD_MS + 1,
        logical: 0,
        node: B,
    };
    let before = c.tick(now);
    assert!(c.observe(&bad, now).is_err());
    assert!(
        c.tick(now) > before,
        "a rejected message does not move the clock"
    );
    assert_eq!(MAX_AHEAD_MS, 300_000);
}

#[test]
fn total_order_breaks_ties_by_node() {
    let a = Hlc {
        wall_ms: 1,
        logical: 1,
        node: A,
    };
    let b = Hlc {
        wall_ms: 1,
        logical: 1,
        node: B,
    };
    assert!(a < b);
    assert!(
        Hlc {
            wall_ms: 1,
            logical: 2,
            node: A
        } > b
    );
    assert!(
        Hlc {
            wall_ms: 2,
            logical: 0,
            node: A
        } > b
    );
}

#[test]
fn restored_clock_never_goes_back() {
    let mut c = Clock::new(A);
    let last = c.tick(50_000);
    let mut restored = Clock::restore(A, last);
    assert!(restored.tick(10) > last, "restart with a slow wall clock");
}

#[test]
fn last_returns_the_latest_stamp_without_advancing() {
    let mut c = Clock::new(A);
    let t = c.tick(1000);
    assert_eq!(c.last(), t);
    assert_eq!(c.last(), t, "reading does not tick");
    assert!(c.tick(1000) > t);
}
