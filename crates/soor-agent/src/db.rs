//! The agent's state database (`agent.redb`): the file cache of the last
//! committed run and the open upload session of each snapshot group (by
//! series ID), and the run history of each priority.

use std::path::Path;

use prost::Message;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use soor_core::catalogue::pb::{AltStream, ChunkRef};

use crate::Error;
use crate::config::Priority;
use crate::meta::{self, Stamp};
use crate::scan::{Cached, DirCache, DirRecord, FileCache};

pub const DB_FILE: &str = "agent.redb";

/// (series, path bytes) -> cached file.
const FILES: TableDefinition<([u8; 16], &[u8]), &[u8]> = TableDefinition::new("series_files");
/// series -> open session ID.
const SESSIONS: TableDefinition<[u8; 16], [u8; 16]> = TableDefinition::new("series_sessions");
/// Tables of earlier versions, keyed by priority.
const OLD_TABLES: [&str; 2] = ["files", "sessions"];
/// priority -> (last start ms, consecutive skipped runs).
const RUNS: TableDefinition<u8, (u64, u32)> = TableDefinition::new("runs");
/// (series, directory path bytes) -> DirRow.
const DIRS: TableDefinition<([u8; 16], &[u8]), &[u8]> = TableDefinition::new("series_dirs");
/// (series, volume) -> (journal ID, next USN) as of the last committed run.
const JOURNALS: TableDefinition<([u8; 16], &str), (u64, i64)> =
    TableDefinition::new("series_journals");

#[derive(Clone, PartialEq, prost::Message)]
struct DirRow {
    /// id || hash of the tree.
    #[prost(bytes = "vec", tag = "1")]
    subtree: Vec<u8>,
    /// Concatenated id || hash of the directory's own chunks.
    #[prost(bytes = "vec", tag = "2")]
    chunks: Vec<u8>,
    #[prost(uint64, tag = "3")]
    files: u64,
    #[prost(uint64, tag = "4")]
    dirs: u64,
    #[prost(uint64, tag = "5")]
    bytes: u64,
    /// Directory identity (`meta::dir_identity`).
    #[prost(bytes = "vec", tag = "6")]
    ident: Vec<u8>,
}

fn ptr64(b: &[u8]) -> Option<soor_core::ChunkPtr> {
    let k: &[u8; 64] = b.try_into().ok()?;
    Some(soor_core::ChunkPtr::from_key(k))
}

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
    /// The file's named data streams (content unpacked).
    #[prost(message, repeated, tag = "7")]
    streams: Vec<AltStream>,
    /// Whether `streams` was read (false in rows from before).
    #[prost(bool, tag = "8")]
    streams_read: bool,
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
        tx.open_table(DIRS).map_err(db_err)?;
        tx.open_table(JOURNALS).map_err(db_err)?;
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
                    streams: r.streams_read.then_some(r.streams),
                },
            );
        }
        Ok(out)
    }

    /// The directory records of a group's last committed snapshot.
    pub fn load_dirs(&self, series: &[u8; 16]) -> Result<DirCache, Error> {
        let g = *series;
        let tx = self.db.begin_read().map_err(db_err)?;
        let t = tx.open_table(DIRS).map_err(db_err)?;
        let mut out = DirCache::new();
        let lo: ([u8; 16], &[u8]) = (g, &[]);
        for row in t.range(lo..).map_err(db_err)? {
            let (k, v) = row.map_err(db_err)?;
            let (kg, path) = k.value();
            if kg != g {
                break;
            }
            let (Some(path), Ok(r)) = (meta::name_from_bytes(path), DirRow::decode(v.value()))
            else {
                continue;
            };
            let Some(subtree) = ptr64(&r.subtree) else {
                continue;
            };
            let chunks: Option<Vec<_>> = r.chunks.chunks(64).map(ptr64).collect();
            let Some(chunks) = chunks else { continue };
            out.insert(
                path.into(),
                DirRecord {
                    subtree,
                    chunks,
                    files: r.files,
                    dirs: r.dirs,
                    bytes: r.bytes,
                    ident: r.ident,
                },
            );
        }
        Ok(out)
    }

    /// The change-journal positions recorded with a group's last snapshot.
    pub fn journals(&self, series: &[u8; 16]) -> Result<Vec<(String, u64, i64)>, Error> {
        let g = *series;
        let tx = self.db.begin_read().map_err(db_err)?;
        let t = tx.open_table(JOURNALS).map_err(db_err)?;
        let mut out = Vec::new();
        let lo: ([u8; 16], &str) = (g, "");
        for row in t.range(lo..).map_err(db_err)? {
            let (k, v) = row.map_err(db_err)?;
            let (kg, vol) = k.value();
            if kg != g {
                break;
            }
            let (id, usn) = v.value();
            out.push((vol.to_owned(), id, usn));
        }
        Ok(out)
    }

    /// Replaces a group's file cache and forgets its session, atomically;
    /// called once the group's snapshot is committed.
    pub fn committed(&self, series: &[u8; 16], cache: &FileCache) -> Result<(), Error> {
        self.committed_with(series, cache, None, &[])
    }

    /// As [`StateDb::committed`], with the directory records and journal
    /// positions of the run (`None` keeps no directory records).
    pub fn committed_with(
        &self,
        series: &[u8; 16],
        cache: &FileCache,
        dirs: Option<&DirCache>,
        journals: &[(String, u64, i64)],
    ) -> Result<(), Error> {
        let g = *series;
        let tx = self.db.begin_write().map_err(db_err)?;
        {
            let mut d = tx.open_table(DIRS).map_err(db_err)?;
            d.retain(|(kg, _), _| kg != g).map_err(db_err)?;
            for (path, r) in dirs.into_iter().flatten() {
                let row = DirRow {
                    subtree: r.subtree.key().to_vec(),
                    chunks: r.chunks.iter().flat_map(|c| c.key()).collect(),
                    files: r.files,
                    dirs: r.dirs,
                    bytes: r.bytes,
                    ident: r.ident.clone(),
                };
                let key = meta::name_bytes(path.as_os_str());
                d.insert((g, key.as_slice()), row.encode_to_vec().as_slice())
                    .map_err(db_err)?;
            }
            let mut j = tx.open_table(JOURNALS).map_err(db_err)?;
            j.retain(|(kg, _), _| kg != g).map_err(db_err)?;
            for (vol, id, usn) in journals {
                j.insert((g, vol.as_str()), (*id, *usn)).map_err(db_err)?;
            }
        }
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
                    streams: c.streams.clone().unwrap_or_default(),
                    streams_read: c.streams.is_some(),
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

    /// Drops a group's file cache (it referenced chunks the DR lacks), and
    /// its directory records with it.
    pub fn clear_cache(&self, series: &[u8; 16]) -> Result<(), Error> {
        let g = *series;
        let tx = self.db.begin_write().map_err(db_err)?;
        tx.open_table(FILES)
            .map_err(db_err)?
            .retain(|(kg, _), _| kg != g)
            .map_err(db_err)?;
        tx.open_table(DIRS)
            .map_err(db_err)?
            .retain(|(kg, _), _| kg != g)
            .map_err(db_err)?;
        tx.open_table(JOURNALS)
            .map_err(db_err)?
            .retain(|(kg, _), _| kg != g)
            .map_err(db_err)?;
        tx.commit().map_err(db_err)
    }

    /// Drops every group's file cache and directory records.
    pub fn clear_all_caches(&self) -> Result<(), Error> {
        let tx = self.db.begin_write().map_err(db_err)?;
        tx.open_table(FILES)
            .map_err(db_err)?
            .retain(|_, _| false)
            .map_err(db_err)?;
        tx.open_table(DIRS)
            .map_err(db_err)?
            .retain(|_, _| false)
            .map_err(db_err)?;
        tx.open_table(JOURNALS)
            .map_err(db_err)?
            .retain(|_, _| false)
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
