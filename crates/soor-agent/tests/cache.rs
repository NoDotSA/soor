//! Offline `cache` mode: a backup taken while no DR is reachable is kept
//! encrypted in the cache, then uploaded, committed and restorable once a
//! DR returns; the cache is size-capped.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::path::Path;

use common::{TestDr, soor, write_config};
use soor_agent::cache::Cache;

fn toml_path(p: &Path) -> String {
    p.display().to_string().replace('\\', "/")
}

#[test]
fn a_backup_taken_offline_is_uploaded_when_the_dr_returns() {
    let dr = TestDr::start(0);
    let addr = dr.addr.clone();
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("a.txt"), b"written while the DR was away").unwrap();
    let cache_dir = dir.path().join("cache");
    let cfg = write_config(
        dir.path(),
        &[addr.as_str()],
        &format!(
            "[offline]\nmode = \"cache\"\ncache_dir = \"{}\"\n[[folder]]\npath = \"{}\"\n",
            toml_path(&cache_dir),
            toml_path(&data)
        ),
    );
    let c = cfg.to_str().unwrap();
    assert_eq!(soor(&["init", "--config", c, "--silent"], "").0, 0);
    assert_eq!(soor(&["key", "init", "--config", c], "").0, 0);

    // The DR goes away: the backup lands in the cache, encrypted.
    let dr_dir = dr.stop();
    let (code, out) = soor(&["backup", "--config", c], "");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("offline cache"), "{out}");
    let snap = out.split_whitespace().nth(3).unwrap().to_owned();
    let cache = Cache::open(&cache_dir, u64::MAX).unwrap();
    assert_eq!(cache.pending().unwrap().len(), 1);
    for e in std::fs::read_dir(cache_dir.join("chunks")).unwrap() {
        let bytes = std::fs::read(e.unwrap().path()).unwrap();
        assert!(
            !bytes.windows(9).any(|w| w == b"while the"),
            "plaintext in the cache"
        );
    }

    // Back on the same port: the cached snapshot goes first, then a new one.
    std::fs::write(data.join("b.txt"), b"after the DR came back").unwrap();
    let _dr = TestDr::start_on(dr_dir, 0, &addr);
    let (code, out) = soor(&["backup", "--config", c], "");
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains("offline cache"), "{out}");
    assert!(cache.pending().unwrap().is_empty());
    assert_eq!(cache.used_bytes().unwrap(), 0, "uploaded chunks are freed");
    let (_, list) = soor(&["snapshots", "--config", c], "");
    assert_eq!(list.lines().count(), 2, "{list}");
    assert!(list.contains(&snap), "{list}");

    // The offline snapshot restores what it saw.
    let target = dir.path().join("restored");
    let (code, out) = soor(
        &[
            "restore",
            "--config",
            c,
            "--snapshot",
            &snap,
            "--target",
            target.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(code, 0, "{out}");
    let found: Vec<_> = walk(&target);
    assert!(found.iter().any(|p| p.ends_with("a.txt")), "{found:?}");
    assert!(!found.iter().any(|p| p.ends_with("b.txt")), "{found:?}");
}

fn walk(d: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(d).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

#[test]
fn the_cache_refuses_more_than_its_cap() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::open(dir.path(), 1_000).unwrap();
    let ring = soor_core::KeyRing::new(soor_core::MasterKey::from_bytes([7; 32]));
    let mut used = 0;
    let small = ring
        .seal(
            soor_core::Kind::Data,
            &[1; 100],
            soor_core::seal::CompressionMode::Never,
        )
        .unwrap();
    cache.put(&small, &mut used).unwrap();
    // The same chunk again costs nothing.
    cache.put(&small, &mut used).unwrap();
    assert_eq!(used, small.framed.len() as u64);
    let big = ring
        .seal(
            soor_core::Kind::Data,
            &[2; 2_000],
            soor_core::seal::CompressionMode::Never,
        )
        .unwrap();
    assert!(matches!(
        cache.put(&big, &mut used),
        Err(soor_agent::Error::CacheFull(1_000))
    ));
    // Nothing waits: everything is collected.
    assert!(cache.collect().unwrap() > 0);
    assert_eq!(cache.used_bytes().unwrap(), 0);
}
