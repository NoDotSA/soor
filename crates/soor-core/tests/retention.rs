//! Retention policies and series IDs (a storage format: values are frozen).
#![allow(clippy::unwrap_used)]

use soor_core::retention::Policy;
use soor_core::{KeyRing, MasterKey};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn canonical_policy_bytes() {
    let p = Policy {
        keep_last: 1,
        hourly: 2,
        daily: 3,
        weekly: 4,
        monthly: 5,
        yearly: 0x0102_0304,
        keep_forever: true,
    };
    assert_eq!(
        hex(&p.canonical_bytes()),
        "01000000020000000300000004000000050000000403020101"
    );
}

#[test]
fn series_id_vector() {
    let ring = KeyRing::new(MasterKey::from_bytes([7; 32]));
    let id = ring.series_id(&[1; 32], 1, &Policy::default_for(1));
    assert_eq!(hex(&id), "bce36a361143eb3beada8c60c99c0422");
    // Every input changes it.
    assert_ne!(ring.series_id(&[2; 32], 1, &Policy::default_for(1)), id);
    assert_ne!(ring.series_id(&[1; 32], 0, &Policy::default_for(1)), id);
    assert_ne!(ring.series_id(&[1; 32], 1, &Policy::default_for(0)), id);
    let other = KeyRing::new(MasterKey::from_bytes([8; 32]));
    assert_ne!(other.series_id(&[1; 32], 1, &Policy::default_for(1)), id);
}

#[test]
fn defaults_by_priority() {
    let d = |p| {
        let x = Policy::default_for(p);
        (
            x.keep_last,
            x.hourly,
            x.daily,
            x.weekly,
            x.monthly,
            x.yearly,
        )
    };
    assert_eq!(d(0), (1, 48, 30, 12, 24, 7));
    assert_eq!(d(1), (1, 0, 14, 8, 12, 0));
    assert_eq!(d(2), (1, 0, 7, 4, 3, 0));
}

#[test]
fn shrinking_is_detected() {
    let high = Policy::default_for(0);
    let normal = Policy::default_for(1);
    assert!(normal.keeps_less_than(&high));
    assert!(!high.keeps_less_than(&normal));
    assert!(!high.keeps_less_than(&high));
    let forever = Policy {
        keep_forever: true,
        ..Policy::default()
    };
    assert!(high.keeps_less_than(&forever));
    assert!(!forever.keeps_less_than(&high));
    let mixed = Policy {
        daily: 60,
        ..normal
    };
    assert!(mixed.keeps_less_than(&high), "fewer hourly");
    let u = mixed.union(&high);
    assert!(!u.keeps_less_than(&high) && !u.keeps_less_than(&mixed));
}
