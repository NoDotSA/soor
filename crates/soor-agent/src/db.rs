//! The agent's state database (`agent.redb`): the file cache of the last
//! committed run and the open upload session of each snapshot group (by
//! series ID), and the run history of each priority.

use std::path::Path;

use prost::Message;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use soor_core::catalogue::pb::ChunkRef;

use crate::Error;
use crate::config::Priority;
use crate::meta::{self, Stamp};
use crate::scan::{Cached, FileCache};

pub const DB_FILE: &str = "agent.redb";

/// (series, path bytes) -> cached file.
const FILES: TableDefinition<([u8; 16], &[u8]), &[u8]> = TableDefinition::new("series_files");
/// series -> open session ID.
const SESSIONS: TableDefinition<[u8; 16], [u8; 16]> = TableDefinition::new("series_sessions");
/// Tables of earlier versions, keyed by priority.
const OLD_TABLES: [&str; 2] = ["files", "sessions"];
/// priority -> (last start ms, consecutive skipped runs).
const RUNS: TableDefinition<u8, (u64, u32)> = TableDefinition::new("runs");

#[derive(Clone, PartialEq, prost::Message)]
struct CacheRow {
    #[prost(uint64, tag = "1")]
    size: u64,
    #[prost(int64, tag = "2")]
    mtime_ns: i64,
    #[prost(int64, tag = "3")]
    ctime_ns: i64,
    #[prost(uint64, tag = "4")]
    inode: u64,
    #[prost(message, repeated, tag = "5")]
    refs: Vec<ChunkRef>,
    #[prost(bool, tag = "6")]
    inconsistent: bool,
}

pub struct StateDb {
    db: Database,
}

fn db_err(e: impl Into<redb::Error>) -> Error {
    Error::Db(Box::new(e.into()))
}

impl StateDb {
    pub fn open(state_dir: &Path) -> Result<Self, Error> {
        let db = Database::create(state_dir.join(DB_FILE)).map_err(db_err)?;
        let tx = db.begin_write().map_err(db_err)?;
        tx.open_table(FILES).map_err(db_err)?;
        tx.open_table(SESSIONS).map_err(db_err)?;
        tx.open_table(RUNS).map_err(db_err)?;
        for old in OLD_TABLES {
            let def: TableDefinition<u8, ()> = TableDefinition::new(old);
            let _ = tx.delete_table(def);
        }
        tx.commit().map_err(db_err)?;
        Ok(Self { db })
    }

    /// The file cache of a group's last committed snapshot.
    pub fn load_cache(&self, series: &[u8; 16]) -> Result<FileCache, Error> {
        let g = *series;
        let tx = self.db.begin_read().map_err(db_err)?;
        let t = tx.open_table(FILES).map_err(db_err)?;
        let mut out = FileCache::new();
        let lo: ([u8; 16], &[u8]) = (g, &[]);
        for row in t.range(lo..).map_err(db_err)? {
            let (k, v) = row.map_err(db_err)?;
            let (kg, path) = k.value();
            if kg != g {
                break;
            }
            let Some(path) = meta::name_from_bytes(path) else {
                continue;
            };
            let Ok(r) = CacheRow::decode(v.value()) else {
                continue;
            };
            out.insert(
                path.into(),
                Cached {
                    stamp: Stamp {
                        size: r.size,
                        mtime_ns: r.mtime_ns,
                        ctime_ns: r.ctime_ns,
                        inode: r.inode,
                    },
                    refs: r.refs,
                    inconsistent: r.inconsistent,
                },
            );
        }
        Ok(out)
    }

    /// Replaces a group's file cache and forgets its session, atomically;
    /// called once the group's snapshot is committed.
    pub fn committed(&self, series: &[u8; 16], cache: &FileCache) -> Result<(), Error> {
        let g = *series;
        let tx = self.db.begin_write().map_err(db_err)?;
        {
            let mut t = tx.open_table(FILES).map_err(db_err)?;
            t.retain(|(kg, _), _| kg != g).map_err(db_err)?;
            for (path, c) in cache {
                let row = CacheRow {
                    size: c.stamp.size,
                    mtime_ns: c.stamp.mtime_ns,
                    ctime_ns: c.stamp.ctime_ns,
                    inode: c.stamp.inode,
                    refs: c.refs.clone(),
                    inconsistent: c.inconsistent,
                };
                let key = meta::name_bytes(path.as_os_str());
                t.insert((g, key.as_slice()), row.encode_to_vec().as_slice())
                    .map_err(db_err)?;
            }
            tx.open_table(SESSIONS)
                .map_err(db_err)?
                .remove(g)
                .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)
    }

    /// Drops a group's file cache (it referenced chunks the DR lacks).
    pub fn clear_cache(&self, series: &[u8; 16]) -> Result<(), Error> {
        let g = *series;
        let tx = self.db.begin_write().map_err(db_err)?;
        tx.open_table(FILES)
            .map_err(db_err)?
            .retain(|(kg, _), _| kg != g)
            .map_err(db_err)?;
        tx.commit().map_err(db_err)
    }

    /// When the group's last run started, and how many runs in a row were
    /// skipped because it was still busy.
    pub fn last_run(&self, group: Priority) -> Result<(Option<u64>, u32), Error> {
        let tx = self.db.begin_read().map_err(db_err)?;
        let t = tx.open_table(RUNS).map_err(db_err)?;
        Ok(match t.get(group as u8).map_err(db_err)? {
            Some(v) => {
                let (start, skips) = v.value();
                (Some(start), skips)
            }
            None => (None, 0),
        })
    }

    pub fn set_last_run(&self, group: Priority, start: u64, skips: u32) -> Result<(), Error> {
        let tx = self.db.begin_write().map_err(db_err)?;
        tx.open_table(RUNS)
            .map_err(db_err)?
            .insert(group as u8, (start, skips))
            .map_err(db_err)?;
        tx.commit().map_err(db_err)
    }

    pub fn session(&self, series: &[u8; 16]) -> Result<Option<[u8; 16]>, Error> {
        let tx = self.db.begin_read().map_err(db_err)?;
        let t = tx.open_table(SESSIONS).map_err(db_err)?;
        Ok(t.get(series).map_err(db_err)?.map(|v| v.value()))
    }

    pub fn set_session(&self, series: &[u8; 16], id: Option<[u8; 16]>) -> Result<(), Error> {
        let tx = self.db.begin_write().map_err(db_err)?;
        {
            let mut t = tx.open_table(SESSIONS).map_err(db_err)?;
            match id {
                Some(id) => {
                    t.insert(series, id).map_err(db_err)?;
                }
                None => {
                    t.remove(series).map_err(db_err)?;
                }
            }
        }
        tx.commit().map_err(db_err)
    }
}
