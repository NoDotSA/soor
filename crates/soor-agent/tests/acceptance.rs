//! End-to-end acceptance: a folder of mixed files backed up to one DR,
//! changed by about 1 %, backed up again with only the changed chunks
//! uploaded; an agent killed mid-backup leaves no snapshot and the rerun
//! completes; everything restores byte for byte.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::{BTreeMap, HashMap};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use common::{TestDr, lit, soor, write_config};
use soor_agent::backup::Run;
use soor_agent::client::Dr;
use soor_agent::config::{self, Options};
use soor_agent::db::StateDb;
use soor_agent::state::StateDir;
use soor_core::ChunkId;
use soor_core::chunker::CdcStream;
use soor_proto::v1::ListSnapshotsReq;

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

fn text(n: usize, seed: u64) -> Vec<u8> {
    let words = ["backup ", "restore ", "chunk ", "soor ", "data ", "\n"];
    let mut x = seed | 1;
    let mut v = Vec::with_capacity(n);
    while v.len() < n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.extend_from_slice(words[(x % 6) as usize].as_bytes());
    }
    v.truncate(n);
    v
}

/// ~24 MB: many small text files, some compressible logs, binaries of a
/// few MB, empty files and directories, nested a few levels.
fn mixed(root: &Path) -> u64 {
    let mut total = 0u64;
    let mut put = |rel: &str, data: Vec<u8>| {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        total += data.len() as u64;
        std::fs::write(p, data).unwrap();
    };
    for i in 0..300u64 {
        put(
            &format!("docs/d{}/note{i}.txt", i % 10),
            text(2_000 + (i as usize * 37) % 9_000, i),
        );
    }
    for i in 0..6u64 {
        put(&format!("logs/app{i}.log"), text(600_000, 1_000 + i));
    }
    for i in 0..5u64 {
        put(
            &format!("media/v{i}.bin"),
            noise(3_000_000 + i as usize * 77_777, 2_000 + i),
        );
    }
    put("db/data.db", noise(2_500_000, 3_000));
    put("empty.txt", vec![]);
    std::fs::create_dir_all(root.join("empty-dir/inner")).unwrap();
    total
}

/// Every data chunk the folder chunks into (ID and plaintext length),
/// computed independently of the agent.
fn chunk_ids(root: &Path, seed: u64, ring: &soor_core::KeyRing) -> HashMap<ChunkId, u64> {
    let mut out = HashMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                for c in CdcStream::new(std::fs::File::open(&p).unwrap(), seed) {
                    let plain = c.unwrap().1;
                    out.insert(ring.chunk_id(&plain), plain.len() as u64);
                }
            }
        }
    }
    out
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
                stack.push(p);
                out.insert(rel, None);
            } else {
                out.insert(rel, Some(std::fs::read(&p).unwrap()));
            }
        }
    }
    out
}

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

struct Machine {
    _dir: tempfile::TempDir,
    data: PathBuf,
    cfg: PathBuf,
    state: PathBuf,
}

fn machine(dr: &str) -> Machine {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let cfg = write_config(
        dir.path(),
        &[dr],
        &format!("[[folder]]\npath = {}\n", lit(&data)),
    );
    let c = cfg.to_str().unwrap();
    assert_eq!(soor(&["init", "--config", c, "--silent"], "").0, 0);
    assert_eq!(soor(&["key", "init", "--config", c], "").0, 0);
    let state = dir.path().join("state");
    Machine {
        _dir: dir,
        data,
        cfg,
        state,
    }
}

impl Machine {
    fn backup(&self) -> soor_agent::backup::GroupReport {
        let cfg = config::load(&self.cfg, Options::default()).config.unwrap();
        let state = StateDir::open(&self.state).unwrap();
        let ring = state.key_ring().unwrap();
        let db = StateDb::open(&self.state).unwrap();
        let node = state.node_key().unwrap().node_id();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut r = rt
            .block_on(
                Run {
                    cfg: &cfg,
                    state: &state,
                    db: &db,
                    ring: &ring,
                    node,
                    only: vec![],
                }
                .run(),
            )
            .unwrap();
        assert_eq!(r.len(), 1);
        r.remove(0)
    }

    fn ring(&self) -> soor_core::KeyRing {
        StateDir::open(&self.state).unwrap().key_ring().unwrap()
    }

    fn snapshots(&self, addr: &str) -> usize {
        let node = StateDir::open(&self.state)
            .unwrap()
            .node_key()
            .unwrap()
            .node_id();
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let mut dr = Dr::connect(addr, &soor_agent::client::Identity::insecure_dev(node))
                .await
                .unwrap();
            dr.rpc
                .list_snapshots(ListSnapshotsReq { agent: None })
                .await
                .unwrap()
                .into_inner()
                .snapshots
                .len()
        })
    }

    fn restore_matches(&self) {
        let out = tempfile::tempdir().unwrap();
        let (code, text) = soor(
            &[
                "restore",
                "--config",
                self.cfg.to_str().unwrap(),
                "--snapshot",
                "latest",
                "--target",
                out.path().to_str().unwrap(),
            ],
            "",
        );
        assert_eq!(code, 0, "{text}");
        assert!(text.contains(" 0 failed"), "{text}");
        assert!(
            tree(&under(out.path(), &self.data)) == tree(&self.data),
            "restore differs"
        );
    }
}

/// Rewrites `len` bytes at `at` with new random bytes.
fn overwrite(p: &Path, at: usize, len: usize, seed: u64) {
    let mut d = std::fs::read(p).unwrap();
    d[at..at + len].copy_from_slice(&noise(len, seed));
    std::fs::write(p, d).unwrap();
}

#[test]
fn only_changed_chunks_are_uploaded() {
    let dr = TestDr::start(0);
    let m = machine(&dr.addr);
    let total = mixed(&m.data);
    let ring = m.ring();
    let seed = ring.cdc_seed();
    let before = chunk_ids(&m.data, seed, &ring);

    let first = m.backup();
    assert_eq!(first.uploaded_chunks as usize, before.len());
    assert_eq!(first.stats.logical_bytes, total);

    // About 1 % of the data changes: an in-place edit inside a large
    // binary, an insertion in the middle of another, an appended log, an
    // edited and a new small file, a deleted file.
    let changed_bytes = 120_000 + 64_000 + 50_000 + 10_000;
    overwrite(&m.data.join("media/v1.bin"), 1_500_000, 120_000, 9);
    let v3 = m.data.join("media/v3.bin");
    let mut d = std::fs::read(&v3).unwrap();
    let ins = noise(64_000, 10);
    d.splice(1_000_000..1_000_000, ins);
    std::fs::write(&v3, d).unwrap();
    let log = m.data.join("logs/app2.log");
    let mut d = std::fs::read(&log).unwrap();
    d.extend_from_slice(&text(50_000, 11));
    std::fs::write(&log, d).unwrap();
    overwrite(&m.data.join("docs/d3/note3.txt"), 0, 100, 12);
    std::fs::write(m.data.join("docs/new.txt"), text(9_900, 13)).unwrap();
    std::fs::remove_file(m.data.join("docs/d4/note4.txt")).unwrap();
    assert!(changed_bytes * 100 < total * 2, "change stays near 1 %");

    let after = chunk_ids(&m.data, seed, &ring);
    let new: Vec<u64> = after
        .iter()
        .filter(|(id, _)| !before.contains_key(id))
        .map(|(_, len)| *len)
        .collect();
    let second = m.backup();
    assert_eq!(
        second.uploaded_chunks as usize,
        new.len(),
        "exactly the new chunks are uploaded"
    );
    assert_eq!(second.uploaded_bytes, new.iter().sum::<u64>());
    // With 1 MiB average chunks each edit costs about one or two chunks.
    assert!(new.len() <= 2 * 6, "{} new chunks for 6 edits", new.len());
    assert_eq!(
        second.stats.unchanged,
        second.stats.files - 5,
        "5 files changed or are new"
    );
    assert_eq!(m.snapshots(&dr.addr), 2);
    m.restore_matches();
}

#[test]
fn killed_agents_leave_no_snapshot_and_reruns_complete() {
    let dr = TestDr::start(0);
    let m = machine(&dr.addr);
    mixed(&m.data);
    let exe = env!("CARGO_BIN_EXE_soor");
    let cfg = m.cfg.to_str().unwrap();

    // Killed at a fixed point: after its first acknowledged upload.
    let st = Command::new(exe)
        .args(["backup", "--config", cfg])
        .env("SOOR_TEST_ABORT_AFTER_PUTS", "1")
        .status()
        .unwrap();
    assert!(!st.success());
    assert_eq!(m.snapshots(&dr.addr), 0, "no partial snapshot is visible");

    // Killed from outside at arbitrary moments.
    for delay_ms in [50, 300, 900] {
        let mut child = Command::new(exe)
            .args(["backup", "--config", cfg])
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(delay_ms));
        let _ = child.kill();
        let st = child.wait().unwrap();
        // A run that finished before the kill committed one whole snapshot.
        let n = m.snapshots(&dr.addr);
        if st.success() {
            assert!(n >= 1);
        }
    }
    let before = m.snapshots(&dr.addr);

    let (code, out) = soor(&["backup", "--config", cfg], "");
    assert_eq!(code, 0, "{out}");
    assert_eq!(m.snapshots(&dr.addr), before + 1);
    m.restore_matches();
}
