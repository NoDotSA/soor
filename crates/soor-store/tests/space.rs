//! A filling DR: uploads stop by priority, nothing stored is touched, and
//! uploads resume when space returns.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use soor_store::Error;
use soor_store::disk::Space;
use soor_store::store::{SessionKind, Store, StoreConfig};

mod common;
use common::*;

const TB: u64 = 1_000_000_000_000;

/// Every disk reports 1 TB with `used` per mille in use.
fn simulated(rig: &Rig) -> (Store, Arc<AtomicU64>) {
    let cfg = StoreConfig {
        pause_at_percent: StoreConfig::default().pause_at_percent,
        reserve: Some(0),
        ..rig.cfg(40_000)
    };
    let mut s = Store::open(rig.data.path(), DR, cfg, T0).unwrap();
    let used = Arc::new(AtomicU64::new(0));
    let u = Arc::clone(&used);
    s.set_space_probe(Box::new(move |_| {
        Ok(Space {
            total: TB,
            available: TB - TB / 1000 * u.load(Ordering::SeqCst),
        })
    }));
    (s, used)
}

fn try_open(s: &mut Store, priority: u8) -> Result<(), Error> {
    s.open_session([0xa1; 32], SessionKind::Seed, priority, &[], None, T0)
        .map(|_| ())
}

#[test]
fn uploads_pause_by_priority_as_the_dr_fills() {
    let rig = Rig::new(4);
    let (mut s, used) = simulated(&rig);
    let (stored, f) = chunk(1);
    s.put_batch(&[&f], 2, T0).unwrap();

    used.store(920, Ordering::SeqCst); // 92 %
    assert_eq!(s.fill().unwrap().percent, 92);
    let (_, low) = chunk(2);
    assert!(matches!(s.put_batch(&[&low], 2, T0), Err(Error::Full)));
    assert!(matches!(try_open(&mut s, 2), Err(Error::Full)));
    // A copy already stored is still acknowledged.
    assert!(s.put_batch(&[&f], 2, T0).is_ok());
    let (_, normal) = chunk(3);
    s.put_batch(&[&normal], 1, T0).unwrap();
    try_open(&mut s, 1).unwrap();

    used.store(960, Ordering::SeqCst);
    let (_, n2) = chunk(4);
    assert!(matches!(s.put_batch(&[&n2], 1, T0), Err(Error::Full)));
    let (_, high) = chunk(5);
    s.put_batch(&[&high], 0, T0).unwrap();

    used.store(1000, Ordering::SeqCst);
    let (_, h2) = chunk(6);
    assert!(matches!(s.put_batch(&[&h2], 0, T0), Err(Error::Full)));
    assert!(matches!(try_open(&mut s, 0), Err(Error::Full)));
    // Nothing stored was deleted to make room.
    assert_eq!(s.get(&stored).unwrap().unwrap(), f);

    // Space returns: uploads resume.
    used.store(500, Ordering::SeqCst);
    s.put_batch(&[&low], 2, T0).unwrap();
}

#[test]
fn fill_counts_against_usable_space_and_alerts() {
    let rig = Rig::new(4);
    let (s, used) = simulated(&rig);
    used.store(700, Ordering::SeqCst);
    let f = s.fill().unwrap();
    assert_eq!((f.total, f.percent, f.alert()), (4 * TB, 70, 70));
    used.store(850, Ordering::SeqCst);
    assert_eq!(s.fill().unwrap().alert(), 85);
    used.store(100, Ordering::SeqCst);
    assert_eq!(s.fill().unwrap().alert(), 0);

    // With a 1 TB reserve, 3 TB are usable: 2.25 TB used is 75 %.
    drop(s);
    let cfg = StoreConfig {
        reserve: Some(TB),
        ..rig.cfg(40_000)
    };
    let mut s = Store::open(rig.data.path(), DR, cfg, T0).unwrap();
    s.set_space_probe(Box::new(|_| {
        Ok(Space {
            total: TB,
            available: TB / 1000 * 437, // 56.25 % used per disk
        })
    }));
    assert_eq!(s.fill().unwrap().percent, 75);
}
