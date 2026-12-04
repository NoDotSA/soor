//! Postgres against a real server: set SOOR_TEST_PG to a connection string
//! of a PostgreSQL 15+ server whose user may replicate.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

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
