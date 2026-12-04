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
