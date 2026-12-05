//! Postgres against a real server: set SOOR_TEST_PG to a connection string
//! of a PostgreSQL 15+ server whose user may replicate.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use soor_agent::pg::conn::Conn;
use soor_agent::pg::conninfo;

fn server() -> Option<conninfo::ConnInfo> {
    match std::env::var("SOOR_TEST_PG") {
        Ok(s) if !s.is_empty() => Some(conninfo::parse(&s).unwrap()),
        _ => {
            eprintln!("skipped: set SOOR_TEST_PG to a Postgres connection string");
            None
        }
    }
}

#[tokio::test]
async fn logs_in_and_identifies_the_system() {
    let Some(ci) = server() else { return };
    let mut c = Conn::connect(&ci, false).await.unwrap();
    let major = c.server_major().unwrap();
    eprintln!("server major version {major}");
    let r = c
        .query("SELECT rolreplication, rolsuper FROM pg_roles WHERE rolname = current_user")
        .await
        .unwrap();
    eprintln!("replication/superuser: {:?}", r[0].rows);
    let r = c.query("SHOW wal_level").await.unwrap();
    eprintln!("wal_level: {:?}", r[0].rows);
    let r = c.query("SHOW max_replication_slots").await.unwrap();
    eprintln!("max_replication_slots: {:?}", r[0].rows);
    c.close().await;

    let mut r = Conn::connect(&ci, true).await.unwrap();
    let id = r.query("IDENTIFY_SYSTEM").await.unwrap();
    eprintln!("IDENTIFY_SYSTEM: {:?}", id[0]);
    assert!(id[0].first("systemid").is_some());
    r.close().await;
}

#[derive(Default)]
struct Mem {
    chunks: std::collections::HashMap<soor_core::ChunkPtr, Vec<u8>>,
    data_bytes: u64,
}

impl soor_agent::scan::Sink for Mem {
    fn data(&mut self, s: soor_core::seal::Sealed, n: u32) -> Result<(), soor_agent::Error> {
        self.data_bytes += u64::from(n);
        self.chunks.insert(s.ptr(), s.framed);
        Ok(())
    }
    fn reuse(&mut self, _: &[soor_core::ChunkPtr]) -> Result<(), soor_agent::Error> {
        Ok(())
    }
    fn catalogue(&mut self, s: soor_core::seal::Sealed) -> Result<(), soor_agent::Error> {
        self.chunks.insert(s.ptr(), s.framed);
        Ok(())
    }
}

#[tokio::test]
async fn a_base_backup_streams_into_a_tree() {
    use soor_agent::pg::{base, tar, tree};
    let Some(ci) = server() else { return };
    let ring = soor_core::KeyRing::new(soor_core::MasterKey::from_bytes([1; 32]));
    let mut c = Conn::connect(&ci, true).await.unwrap();
    let mut b = tree::TreeBuilder::new(&ring);
    let mut sink = Mem::default();
    let mut reader = tar::Reader::new();
    let mut archives = Vec::new();
    let info = base::run(&mut c, "soor test", |p| {
        match p {
            base::Part::Archive { name } => {
                archives.push(name.to_owned());
                let prefix = base::archive_prefix(name).ok_or(format!("archive {name}"))?;
                let prefix: Vec<&str> = prefix.iter().map(String::as_str).collect();
                b.archive(&prefix);
                reader = tar::Reader::new();
            }
            base::Part::Data(d) => {
                for e in reader.feed(d)? {
                    b.event(e, &mut sink).map_err(|e| e.to_string())?;
                }
            }
        }
        Ok(())
    })
    .await
    .unwrap();
    let (_root, totals) = b.finish(&mut sink).unwrap();
    eprintln!("archives {archives:?}, {info:?}, {totals:?}");
    assert!(archives.contains(&"base.tar".to_owned()));
    assert!(info.end_lsn >= info.start_lsn && info.timeline >= 1);
    assert!(totals.files > 100, "a data directory has many files");
    assert_eq!(sink.data_bytes, totals.bytes);
    c.close().await;
}

/// Drops a test replication slot even if the test fails (a forgotten slot
/// makes the server keep WAL forever).
struct SlotGuard(conninfo::ConnInfo, String);

impl Drop for SlotGuard {
    fn drop(&mut self) {
        let (ci, slot) = (self.0.clone(), self.1.clone());
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                for _ in 0..20 {
                    if let Ok(mut c) = Conn::connect(&ci, false).await {
                        let r = c
                            .query(&format!(
                                "SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = '{slot}' AND NOT active"
                            ))
                            .await;
                        let gone = c
                            .query(&format!(
                                "SELECT count(*) FROM pg_replication_slots WHERE slot_name = '{slot}'"
                            ))
                            .await
                            .ok()
                            .and_then(|r| r[0].rows[0][0].clone());
                        c.close().await;
                        if r.is_ok() && gone.as_deref() == Some("0") {
                            return;
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
                eprintln!("could not drop test slot {slot}");
            });
        })
        .join()
        .unwrap();
    }
}

async fn make_wal(ci: &conninfo::ConnInfo, tag: &str) {
    let mut c = Conn::connect(ci, false).await.unwrap();
    c.query(&format!(
        "CREATE TABLE soor_wal_test_{tag} (x int); INSERT INTO soor_wal_test_{tag} SELECT generate_series(1, 2000); DROP TABLE soor_wal_test_{tag}"
    ))
    .await
    .unwrap();
    c.close().await;
}

#[tokio::test]
async fn wal_streams_from_a_slot_in_contiguous_segments() {
    use soor_agent::pg::stream::Streamer;
    use std::time::Duration;
    let Some(ci) = server() else { return };
    let slot = format!("soor_test_{}", std::process::id());
    let _guard = SlotGuard(ci.clone(), slot.clone());
    let mut s = Streamer::start(&ci, &slot).await.unwrap();
    assert!(s.created_slot);
    assert_eq!(s.system.wal_segment_size % (1 << 20), 0);
    let start = s.confirmed();
    make_wal(&ci, "a").await;
    let a = s.next(Duration::from_secs(1), 16 << 20).await.unwrap();
    assert_eq!(a.start_lsn, start, "from the slot's position");
    assert_eq!(a.end_lsn - a.start_lsn, a.data.len() as u64);
    assert!(a.first_ms > 1_700_000_000_000 && a.last_ms >= a.first_ms);
    s.confirm(a.end_lsn).await.unwrap();
    make_wal(&ci, "b").await;
    let b = s.next(Duration::from_secs(1), 16 << 20).await.unwrap();
    assert_eq!(b.start_lsn, a.end_lsn, "contiguous");
    s.confirm(b.end_lsn).await.unwrap();
    drop(s);

    // A new streamer continues where the slot was confirmed.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let s2 = Streamer::start(&ci, &slot).await.unwrap();
    assert!(!s2.created_slot);
    assert_eq!(s2.confirmed(), b.end_lsn);
}

/// An agent with one database, backing up to a test DR.
struct DbAgent {
    _dir: tempfile::TempDir,
    cfg_path: std::path::PathBuf,
    cfg: soor_agent::config::Config,
    state: soor_agent::state::StateDir,
    db: soor_agent::db::StateDb,
    ring: soor_core::KeyRing,
    node: [u8; 32],
}

impl DbAgent {
    fn new(dr: &common::TestDr, slot: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let conn = std::env::var("SOOR_TEST_PG").unwrap();
        let cfg = common::write_config(
            dir.path(),
            &[&dr.addr],
            &format!(
                "[[database]]
engine = \"postgres\"
connection = {conn:?}
slot = \"{slot}\"
wal_flush_seconds = 1
"
            ),
        );
        let cfg_path = cfg.clone();
        let c = cfg.to_str().unwrap();
        assert_eq!(common::soor(&["init", "--config", c, "--silent"], "").0, 0);
        assert_eq!(common::soor(&["key", "init", "--config", c], "").0, 0);
        let cfg = soor_agent::config::load(&cfg, soor_agent::config::Options::default())
            .config
            .unwrap();
        let state = soor_agent::state::StateDir::open(&dir.path().join("state")).unwrap();
        let ring = state.key_ring().unwrap();
        let db = soor_agent::db::StateDb::open(state.path()).unwrap();
        let node = state.node_key().unwrap().node_id();
        Self {
            _dir: dir,
            cfg_path,
            cfg,
            state,
            db,
            ring,
            node,
        }
    }

    fn run(&self) -> soor_agent::backup::Run<'_> {
        soor_agent::backup::Run {
            cfg: &self.cfg,
            state: &self.state,
            db: &self.db,
            ring: &self.ring,
            node: self.node,
            only: vec![],
        }
    }
}

#[test]
fn base_backups_and_log_segments_reach_the_dr() {
    let Some(ci) = server() else { return };
    let dr = common::TestDr::start(0);
    let slot = format!("soor_test_e2e_{}", std::process::id());
    let _guard = SlotGuard(ci.clone(), slot.clone());
    let a = DbAgent::new(&dr, &slot);
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(e2e(&ci, &dr, &a, &slot));
}

async fn e2e(ci: &conninfo::ConnInfo, dr: &common::TestDr, a: &DbAgent, slot: &str) {
    use soor_agent::client::{Dr, Identity};
    use soor_agent::pg::stream::Streamer;
    use std::time::Duration;
    let ci = ci.clone();
    let run = a.run();
    let db = &a.cfg.databases[0];
    let mut d = Dr::connect(&dr.addr, &Identity::insecure_dev(a.node))
        .await
        .unwrap();
    d.handshake(soor_agent::client::now_ms()).await.unwrap();

    // Streaming first (the slot keeps WAL from here), then a base backup.
    let mut s = Streamer::start(&ci, slot).await.unwrap();
    let base = run.base_backup(&mut d, db).await.unwrap();
    assert!(base.stats.files > 100);
    let session = run.open_stream(&mut d, db).await.unwrap();
    make_wal(&ci, "e2e").await;
    // Until the stream has passed what the server had written by now.
    let mut c = Conn::connect(&ci, false).await.unwrap();
    let now = c.query("SELECT pg_current_wal_lsn()").await.unwrap()[0].rows[0][0]
        .clone()
        .unwrap();
    c.close().await;
    let now = soor_agent::pg::wire::parse_lsn(&now).unwrap();
    let mut segs = 0;
    while s.confirmed() < now {
        let seg = s.next(Duration::from_secs(1), 16 << 20).await.unwrap();
        run.store_segment(&mut d, &session, db, s.system, &seg)
            .await
            .unwrap();
        s.confirm(seg.end_lsn).await.unwrap();
        segs += 1;
    }
    drop(s);

    let list = soor_agent::cli::list_all(&mut d).await.unwrap();
    let id = run.database_id(db).unwrap();
    let bases: Vec<_> = list.iter().filter(|x| x.kind == 0).collect();
    let logs: Vec<_> = list.iter().filter(|x| x.kind == 1).collect();
    assert_eq!(bases.len(), 1);
    assert_eq!(bases[0].series_id, id);
    assert_eq!(logs.len(), segs);
    assert!(
        logs.iter()
            .all(|l| l.database_id == id && l.series_id == id && l.root.is_none())
    );
    restore_and_check(&a.ring, &d, list, id).await;

    // The same through `soor restore --database`: every DR with the base
    // backup ready serves it, under a hold.
    let out = tempfile::tempdir().unwrap();
    let target = out.path().join("pgdata");
    let (cfg, t, slot) = (
        a.cfg_path.to_str().unwrap().to_owned(),
        target.to_str().unwrap().to_owned(),
        slot.to_owned(),
    );
    let (code, text) = std::thread::spawn(move || {
        common::soor(
            &[
                "restore",
                "--database",
                &slot,
                "--target",
                &t,
                "--config",
                &cfg,
            ],
            "",
        )
    })
    .join()
    .unwrap();
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("restored base backup"), "{text}");
    assert!(target.join("PG_VERSION").exists());
}

async fn restore_and_check(
    ring: &soor_core::KeyRing,
    d: &soor_agent::client::Dr,
    list: Vec<soor_proto::v1::SnapshotInfo>,
    id: [u8; 16],
) {
    // Restore: the base backup and the log to replay.
    let out = tempfile::tempdir().unwrap();
    let data = out.path().join("pgdata");
    let wal = out.path().join("pgdata.wal");
    let fetch = soor_agent::restore::Fetcher::single(
        tokio::runtime::Handle::current(),
        d.address.clone(),
        d.rpc.clone(),
        None,
    );
    let summary = tokio::task::block_in_place(|| {
        soor_agent::pg::restore::restore(
            ring,
            &fetch,
            &list,
            &id,
            &soor_agent::pg::restore::Stop::Latest,
            &data,
            &wal,
        )
    })
    .unwrap();
    eprintln!("{summary:?}");
    assert!(summary.files > 100);
    for f in [
        "PG_VERSION",
        "backup_label",
        "recovery.signal",
        "global/pg_control",
    ] {
        assert!(data.join(f).exists(), "{f}");
    }
    let conf = std::fs::read_to_string(data.join("postgresql.auto.conf")).unwrap();
    assert!(conf.contains("restore_command = '"), "{conf}");
    // Every WAL page written carries its own address and timeline.
    let seg = 16u64 << 20;
    let mut checked = 0;
    for e in std::fs::read_dir(&wal).unwrap() {
        let e = e.unwrap();
        let name = e.file_name().into_string().unwrap();
        let Some((tli, start)) = soor_agent::pg::wire::parse_wal_file_name(&name, seg) else {
            continue;
        };
        let bytes = std::fs::read(e.path()).unwrap();
        assert_eq!(bytes.len() as u64, seg, "{name} is full size");
        for (i, page) in bytes.chunks(8192).enumerate() {
            if page.iter().all(|b| *b == 0) {
                continue;
            }
            let ptli = u32::from_le_bytes(page[4..8].try_into().unwrap());
            let addr = u64::from_le_bytes(page[8..16].try_into().unwrap());
            assert_eq!(addr, start + i as u64 * 8192, "{name} page {i}");
            assert_eq!(ptli, tli, "{name} page {i}");
            checked += 1;
        }
    }
    assert!(checked > 0, "WAL pages were written");
    assert!(summary.wal_files > 0);
}
