//! `soor backup` against a real DR on loopback.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::path::PathBuf;

use common::{TestDr, lit, soor, write_config};
use soor_agent::backup::{GroupReport, Run};
use soor_agent::client::Dr;
use soor_agent::config::{self, Options, Priority};
use soor_agent::db::StateDb;
use soor_agent::state::StateDir;
use soor_proto::v1::{ListSnapshotsReq, SnapshotInfo};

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

/// One machine: its config, state and data folders.
struct Agent {
    dir: tempfile::TempDir,
    cfg: PathBuf,
}

impl Agent {
    /// Sets up an agent with `folders` (TOML, `@` = the agent's data dir).
    fn new(drs: &[&str], folders: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let base = data.to_str().unwrap().replace('\\', "/");
        let cfg = write_config(dir.path(), drs, &folders.replace('@', &base));
        let a = Self { dir, cfg };
        let (code, out) = soor(&["init", "--config", a.cfg_str(), "--silent"], "");
        assert_eq!(code, 0, "{out}");
        a
    }

    fn cfg_str(&self) -> &str {
        self.cfg.to_str().unwrap()
    }

    fn data(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    fn state(&self) -> StateDir {
        StateDir::open(&self.dir.path().join("state")).unwrap()
    }

    fn node(&self) -> [u8; 32] {
        self.state().node_key().unwrap().node_id()
    }

    fn write(&self, rel: &str, data: &[u8]) {
        let p = self.data().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }

    fn backup(&self) -> Result<Vec<GroupReport>, soor_agent::Error> {
        let cfg = config::load(&self.cfg, Options::default()).config.unwrap();
        let state = self.state();
        let ring = state.key_ring().unwrap();
        let db = StateDb::open(state.path()).unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(
            Run {
                cfg: &cfg,
                state: &state,
                db: &db,
                ring: &ring,
                node: self.node(),
                only: vec![],
            }
            .run(),
        )
    }

    fn snapshots(&self, addr: &str) -> Vec<SnapshotInfo> {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let mut dr = Dr::connect(
                addr,
                &soor_agent::client::Identity::insecure_dev(self.node()),
            )
            .await
            .unwrap();
            dr.rpc
                .list_snapshots(ListSnapshotsReq { agent: None })
                .await
                .unwrap()
                .into_inner()
                .snapshots
        })
    }
}

/// The series ID of the agent's normal-priority group with default retention.
fn normal_series(a: &Agent) -> [u8; 16] {
    let st = a.state();
    let node = st.node_key().unwrap().node_id();
    let policy = soor_core::retention::Policy::default_for(1);
    st.key_ring().unwrap().series_id(&node, 1, &policy)
}

fn share_key(from: &Agent, to: &Agent) {
    let key = from.dir.path().join("state").join("keyfile.soor");
    let (code, out) = soor(
        &[
            "key",
            "import",
            "--config",
            to.cfg_str(),
            "--from",
            key.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(code, 0, "{out}");
}

fn new_key(a: &Agent) {
    assert_eq!(soor(&["key", "init", "--config", a.cfg_str()], "").0, 0);
}

/// 40 files of 64 KiB-ish in a few directories.
fn fill(a: &Agent) {
    for i in 0..40u64 {
        a.write(
            &format!("dir{}/f{i}.bin", i % 4),
            &noise(60_000 + i as usize * 100, i + 1),
        );
    }
}

#[test]
fn first_backup_then_only_changes_are_uploaded() {
    let dr = TestDr::start(0);
    let a = Agent::new(
        &[&dr.addr],
        "[[folder]]\npath = \"@\"\nretention = { keep_forever = true }\n",
    );
    new_key(&a);
    fill(&a);

    let r = a.backup().unwrap();
    assert_eq!(r.len(), 1);
    let first = &r[0];
    assert_eq!(first.priority, Priority::Normal);
    assert_eq!(first.stats.files, 40);
    assert!(first.uploaded_chunks >= 40);
    assert!(
        first.uploaded_catalogue >= 5,
        "{}",
        first.uploaded_catalogue
    );
    assert!(!first.partial);

    // Nothing changed: no data, no catalogue; only a new snapshot record.
    let second = &a.backup().unwrap()[0];
    assert_eq!(second.stats.unchanged, 40);
    assert_eq!(second.uploaded_chunks, 0);
    assert_eq!(second.uploaded_catalogue, 0);

    // Change one file (~1.5 % of the data): only its chunks and the trees on
    // its path are new.
    a.write("dir1/f5.bin", &noise(60_500, 777));
    let third = &a.backup().unwrap()[0];
    assert_eq!(third.stats.unchanged, 39);
    assert!(third.uploaded_chunks >= 1 && third.uploaded_chunks <= 2);
    assert_eq!(
        third.uploaded_catalogue, 3,
        "dir1, the folder and the group root"
    );

    let snaps = a.snapshots(&dr.addr);
    assert_eq!(snaps.len(), 3);
    assert!(snaps.iter().all(|s| s.priority == 1 && !s.partial));
    assert_eq!(snaps[0].root, snaps[1].root);
    assert_ne!(snaps[1].root, snaps[2].root);
    assert_eq!(
        snaps[2].snapshot_id,
        third.snapshot_id.to_vec(),
        "listed in commit order"
    );
}

#[test]
fn machines_sharing_a_key_dedup_against_each_other() {
    let dr = TestDr::start(0);
    let a = Agent::new(&[&dr.addr], "[[folder]]\npath = \"@\"\n");
    let b = Agent::new(&[&dr.addr], "[[folder]]\npath = \"@\"\n");
    new_key(&a);
    share_key(&a, &b);
    let common = noise(500_000, 42);
    a.write("same.bin", &common);
    b.write("copy/of/same.bin", &common);
    b.write("own.txt", b"only on b");

    let ra = &a.backup().unwrap()[0];
    let rb = &b.backup().unwrap()[0];
    assert!(ra.uploaded_chunks >= 1);
    assert_eq!(rb.uploaded_chunks, 1, "only own.txt is new");
    assert_eq!(a.snapshots(&dr.addr).len(), 1);
    assert_eq!(b.snapshots(&dr.addr).len(), 1);
}

#[test]
fn each_priority_group_commits_its_own_snapshot() {
    let dr = TestDr::start(0);
    let a = Agent::new(
        &[&dr.addr],
        "[[folder]]\npath = \"@/docs\"\n[[folder]]\npath = \"@/db\"\npriority = \"high\"\n[[folder]]\npath = \"@/media\"\npriority = \"low\"\n",
    );
    new_key(&a);
    a.write("docs/a.txt", b"docs");
    a.write("db/data.db", &noise(10_000, 3));
    a.write("media/m.mp4", &noise(20_000, 4));
    let r = a.backup().unwrap();
    let order: Vec<Priority> = r.iter().map(|g| g.priority).collect();
    assert_eq!(order, [Priority::High, Priority::Normal, Priority::Low]);
    let snaps = a.snapshots(&dr.addr);
    let prios: Vec<u32> = snaps.iter().map(|s| s.priority).collect();
    assert_eq!(prios, [0, 1, 2]);
}

#[test]
fn a_folder_with_its_own_retention_gets_its_own_series() {
    let dr = TestDr::start_with_cleanup();
    let a = Agent::new(
        &[&dr.addr],
        "[[folder]]
path = \"@/docs\"
[[folder]]
path = \"@/logs\"
retention = { keep_last = 2, daily = 0, weekly = 0, monthly = 0 }
",
    );
    new_key(&a);
    a.write("docs/a.txt", b"docs");
    a.write("logs/l.txt", b"logs");
    for _ in 0..3 {
        let r = a.backup().unwrap();
        assert_eq!(r.len(), 2, "two groups of normal priority");
        assert_ne!(r[0].series_id, r[1].series_id);
    }
    let snaps = a.snapshots(&dr.addr);
    let normal = normal_series(&a);
    let (docs, logs): (Vec<_>, Vec<_>) = snaps.iter().partition(|s| s.series_id == normal);
    // Default normal policy: the newest of today (plus keep_last 1).
    assert_eq!(docs.len(), 1, "{snaps:?}");
    // keep_last 2 and no buckets.
    assert_eq!(logs.len(), 2);
    let p = logs[0].retention.unwrap();
    assert_eq!((p.keep_last, p.daily, p.weekly, p.monthly), (2, 0, 0, 0));
}

#[test]
fn killed_mid_backup_leaves_no_snapshot_and_the_rerun_completes() {
    let dr = TestDr::start(0);
    let a = Agent::new(&[&dr.addr], "[[folder]]\npath = \"@\"\n");
    new_key(&a);
    fill(&a);

    // The real binary, killed right after its first acknowledged upload
    // (the data chunks), before the catalogue and the commit.
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_soor"))
        .args(["backup", "--config", a.cfg_str()])
        .env("SOOR_TEST_ABORT_AFTER_PUTS", "1")
        .output()
        .unwrap();
    assert!(!status.status.success());
    assert!(
        a.snapshots(&dr.addr).is_empty(),
        "no partial snapshot is visible"
    );
    let db = StateDb::open(a.state().path()).unwrap();
    let series = normal_series(&a);
    let session = db.session(&series).unwrap();
    assert!(session.is_some(), "the session is remembered for resume");
    drop(db);

    let r = &a.backup().unwrap()[0];
    assert_eq!(r.uploaded_chunks, 0, "data from the killed run is reused");
    assert!(r.uploaded_catalogue > 0);
    assert_eq!(a.snapshots(&dr.addr).len(), 1);
    let db = StateDb::open(a.state().path()).unwrap();
    assert_eq!(db.session(&series).unwrap(), None);
}

#[test]
fn a_dr_that_lost_the_data_gets_everything_again() {
    let dr = TestDr::start(0);
    let a = Agent::new(&[&dr.addr], "[[folder]]\npath = \"@\"\n");
    new_key(&a);
    fill(&a);
    let first = a.backup().unwrap()[0].uploaded_chunks;

    // A fresh DR at a new address: the agent's file cache now points at
    // chunks it does not have.
    let fresh = TestDr::start(0);
    let cfg = std::fs::read_to_string(&a.cfg)
        .unwrap()
        .replace(&dr.addr, &fresh.addr);
    std::fs::write(&a.cfg, cfg).unwrap();
    assert_eq!(
        soor(&["init", "--config", a.cfg_str(), "--silent"], "").0,
        0
    );
    let r = &a.backup().unwrap()[0];
    assert_eq!(r.uploaded_chunks, first);
    assert_eq!(r.stats.unchanged, 0, "the second pass ignores the cache");
    assert_eq!(a.snapshots(&fresh.addr).len(), 1);
}

#[test]
fn refused_clock_stops_the_backup() {
    let dr = TestDr::start(0);
    let a = Agent::new(&[&dr.addr], "[[folder]]\npath = \"@\"\n");
    new_key(&a);
    a.write("f", b"x");
    dr.offset
        .store(400_000, std::sync::atomic::Ordering::SeqCst);
    let e = a.backup().unwrap_err();
    assert!(matches!(e, soor_agent::Error::ClockRefused { .. }), "{e}");
    dr.offset.store(0, std::sync::atomic::Ordering::SeqCst);
    assert!(a.snapshots(&dr.addr).is_empty());
}

#[test]
fn cli_backup_prints_a_summary() {
    let dr = TestDr::start(0);
    let a = Agent::new(&[&dr.addr], "[[folder]]\npath = \"@\"\n");
    // Without a master key the backup refuses with a hint.
    let (code, _) = soor(&["backup", "--config", a.cfg_str()], "");
    assert_eq!(code, 1);
    new_key(&a);
    a.write("hello.txt", b"hello");
    let (code, out) = soor(&["backup", "--config", a.cfg_str()], "");
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with("normal priority: snapshot "), "{out}");
    assert!(out.contains("1 files, 5 bytes"), "{out}");
    assert_eq!(
        soor(&["backup", "--config", a.cfg_str(), "--only", "urgent"], "").0,
        1
    );
}

#[test]
fn state_directory_inside_a_backed_up_folder_is_skipped() {
    let dr = TestDr::start(0);
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let cfg = root.join("agent.toml");
    std::fs::write(
        &cfg,
        format!(
            "config_version = 1\nstate_dir = {}\ninsecure_dev = true\nsnapshot = \"off\"\n[[dr]]\naddress = \"{}\"\n[[folder]]\npath = {}\n",
            lit(&root.join("state")),
            dr.addr,
            lit(&root)
        ),
    )
    .unwrap();
    let c = cfg.to_str().unwrap();
    assert_eq!(soor(&["init", "--config", c, "--silent"], "").0, 0);
    assert_eq!(soor(&["key", "init", "--config", c], "").0, 0);
    std::fs::write(root.join("doc.txt"), b"doc").unwrap();
    let (code, out) = soor(&["backup", "--config", c], "");
    assert_eq!(code, 0, "{out}");
    // agent.toml and doc.txt; nothing from state/.
    assert!(out.contains("2 files"), "{out}");
}
