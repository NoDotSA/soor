//! Durability acceptance, end to end: an agent backs up to a DR with 11
//! data disks. Three disks are destroyed and the DR rebuilds with no data
//! lost; the DR's index is deleted and comes back from its snapshot; the
//! disks fill up and new snapshots are refused while existing data stays
//! restorable.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use common::{TestDr, soor, write_config};
use soor_store::disk::{DiskConfig, DiskId, DiskSet, Space};
use soor_store::store::StoreConfig;

const TB: u64 = 1_000_000_000_000;

fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn tree(root: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if p.is_dir() {
                stack.push(p.clone());
                out.insert(rel, None);
            } else {
                out.insert(rel, Some(std::fs::read(&p).unwrap()));
            }
        }
    }
    out
}

/// Where `source` lands under a `--target` directory.
fn under(target: &Path, source: &Path) -> PathBuf {
    let rel: PathBuf = source
        .components()
        .filter_map(|c| match c {
            Component::Prefix(p) => Some(
                p.as_os_str()
                    .to_string_lossy()
                    .trim_end_matches(':')
                    .to_owned()
                    .into(),
            ),
            Component::Normal(n) => Some(n.to_os_string()),
            _ => None,
        })
        .collect();
    target.join(rel)
}

struct Agent {
    dir: tempfile::TempDir,
    cfg: String,
}

impl Agent {
    fn new(addr: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let folder = format!("[[folder]]\npath = {}\n", common::lit(&data));
        let cfg = write_config(dir.path(), &[addr], &folder)
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(soor(&["init", "--config", &cfg, "--silent"], "").0, 0);
        assert_eq!(soor(&["key", "init", "--config", &cfg], "").0, 0);
        Self { dir, cfg }
    }

    fn data(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    fn soor(&self, args: &[&str]) -> (i32, String) {
        let mut v = args.to_vec();
        v.extend_from_slice(&["--config", &self.cfg]);
        soor(&v, "")
    }

    /// Restores the latest snapshot and checks it matches the folder.
    fn restores_exactly(&self) {
        let out = tempfile::tempdir().unwrap();
        let t = out.path().to_str().unwrap();
        let (code, msg) = self.soor(&["restore", "--snapshot", "latest", "--target", t]);
        assert_eq!(code, 0, "{msg}");
        assert!(msg.contains("0 failed"), "{msg}");
        assert_eq!(tree(&under(out.path(), &self.data())), tree(&self.data()));
    }
}

/// A DR data directory with 11 labelled disks.
struct Dr11 {
    disks: Vec<tempfile::TempDir>,
    ids: Vec<DiskId>,
    used_per_mille: Arc<AtomicU64>,
}

impl Dr11 {
    fn new(data: &Path) -> Self {
        let node = soor_dr::init(data, soor_agent::client::now_ms()).unwrap();
        let disks: Vec<_> = (0..11).map(|_| tempfile::tempdir().unwrap()).collect();
        let mut set = DiskSet::open(node, &[], &HashMap::new(), 0);
        let ids = disks
            .iter()
            .map(|d| set.add(d.path(), None, data, true, 0).unwrap())
            .collect();
        Self {
            disks,
            ids,
            used_per_mille: Arc::new(AtomicU64::new(500)),
        }
    }

    fn start(&self, dir: tempfile::TempDir, listen: &str) -> TestDr {
        let disks: Vec<DiskConfig> = self
            .disks
            .iter()
            .map(|d| DiskConfig {
                path: d.path().to_path_buf(),
                enclosure: None,
            })
            .collect();
        let dr = TestDr::start_custom(dir, listen, |c: &mut StoreConfig| {
            c.disks = disks;
            c.segment_max_bytes = 1 << 20;
            c.segment_max_age_ms = 0;
            c.pause_at_percent = StoreConfig::default().pause_at_percent;
        });
        // Every disk reports 1 TB, filled as the test says.
        let used = Arc::clone(&self.used_per_mille);
        block_on(dr.dr.with_store(move |s, _| {
            s.set_space_probe(Box::new(move |_| {
                Ok(Space {
                    total: TB,
                    available: TB - TB / 1000 * used.load(Ordering::SeqCst),
                })
            }));
            Ok(())
        }))
        .unwrap();
        dr
    }

    fn destroy(&self, i: usize) {
        let p = self.disks[i].path();
        // Sealed shards are immutable where the system allows it (root on
        // Linux): released first.
        unlock_all(p);
        let _ = std::fs::remove_dir_all(p);
        std::fs::create_dir(p).unwrap();
    }
}

fn unlock_all(dir: &std::path::Path) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            unlock_all(&p);
        } else {
            let _ = soor_store::disk::set_immutable(&p, false);
        }
    }
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Runtime::new().unwrap().block_on(f)
}

#[test]
fn eleven_disks_survive_three_losses_an_index_loss_and_filling_up() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Dr11::new(dir.path());
    let dr = rig.start(dir, "127.0.0.1:0");
    let a = Agent::new(&dr.addr);
    for i in 0..8u64 {
        let p = a.data().join(format!("d{}/f{i}.bin", i % 3));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, noise(700_000 + i as usize * 1_111, i)).unwrap();
    }
    std::fs::write(a.data().join("small.txt"), b"small").unwrap();
    let (code, out) = a.soor(&["backup"]);
    assert_eq!(code, 0, "{out}");

    // All sealed segments use 8+3 over 11 distinct disks.
    let sealed = block_on(dr.dr.with_store(|s, now| {
        s.maybe_seal(now + 60_000)
            .map_err(|e| tonic::Status::internal(e.to_string()))?;
        let segs = s.sealed_segments().unwrap();
        for seg in &segs {
            let d = s.shard_disks(*seg).unwrap();
            assert_eq!(d.iter().collect::<HashSet<_>>().len(), 11);
        }
        Ok(segs)
    }))
    .unwrap();
    assert!(sealed.len() >= 4, "{}", sealed.len());

    // Destroy three disks: everything still restores at once.
    for i in [2, 5, 9] {
        rig.destroy(i);
    }
    a.restores_exactly();

    // The DR declares them dead and rebuilds into 4+2 on the 8 left.
    let dead: Vec<DiskId> = [2, 5, 9].iter().map(|i| rig.ids[*i]).collect();
    block_on(dr.dr.with_store(move |s, now| {
        for d in &dead {
            s.mark_disk_dead(d).unwrap();
        }
        for _ in 0..50 {
            let r = s.rebuild(now).unwrap();
            assert!(r.unreadable.is_empty(), "{r:?}");
            if r.remaining == 0 {
                break;
            }
        }
        assert!(s.rebuild_queue(now).unwrap().is_empty());
        for seg in s.sealed_segments().unwrap() {
            let disks = s.shard_disks(seg).unwrap();
            assert!(disks.iter().all(|d| !dead.contains(d)));
            let h = s.verify_segment(seg).unwrap();
            assert!(h.readable && h.bad_shards.is_empty(), "{h:?}");
        }
        Ok(())
    }))
    .unwrap();
    a.restores_exactly();

    // The index is lost: it comes back from the DR's own snapshot.
    let snap = block_on(dr.dr.write_index_snapshot()).unwrap();
    assert_eq!(snap.seq, 1);
    let addr = dr.addr.clone();
    let dir = dr.stop();
    std::fs::remove_file(dir.path().join("index.redb")).unwrap();
    let dr = rig.start(dir, &addr);
    let missing = block_on(dr.dr.with_store(|s, _| Ok(s.manifests_missing().unwrap()))).unwrap();
    assert!(!missing, "manifests restored from the snapshot");
    let (code, out) = a.soor(&["snapshots"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out.lines().count(), 1, "{out}");
    a.restores_exactly();

    // The disks fill up: a new snapshot is refused, nothing is lost.
    rig.used_per_mille.store(1000, Ordering::SeqCst);
    std::fs::write(a.data().join("new.txt"), noise(50_000, 99)).unwrap();
    let (code, out) = a.soor(&["backup"]);
    assert_ne!(code, 0, "{out}");
    let (_, list) = a.soor(&["snapshots"]);
    assert_eq!(list.lines().count(), 1, "no new snapshot: {list}");
    std::fs::remove_file(a.data().join("new.txt")).unwrap();
    a.restores_exactly();

    // Room again: backups resume.
    rig.used_per_mille.store(500, Ordering::SeqCst);
    let (code, out) = a.soor(&["backup"]);
    assert_eq!(code, 0, "{out}");
}
