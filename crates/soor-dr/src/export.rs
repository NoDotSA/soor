//! Cold export, and rebuilding a DR from one after losing every DR.
//!
//! An export is a directory of write-once files, added to incrementally:
//!
//! ```text
//! chunks/<aa>/<storage hash hex>   framed chunk (already encrypted)
//! logs/<dr id hex>/<seq, 20 digits> signed log entry
//! manifests/<snapshot id hex>      sorted 64-byte chunk keys of a snapshot
//! ```
//!
//! Files already there are never rewritten, so the directory can sit on
//! write-once storage. Recovery imports everything into a fresh DR, checking
//! every entry's signature and every chunk's hash; the DR keeps the
//! cluster ID but is not a member until an admin readmits it.

use std::path::{Path, PathBuf};

use prost::Message;
use soor_core::ChunkPtr;
use soor_log::entry::{Entry, types};

use crate::Error;
use crate::service::{Dr, store_status};

/// Copies read from the store per step.
const BATCH: usize = 256;

/// What an export added.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExportReport {
    pub chunks_added: u64,
    pub chunks_total: u64,
    pub log_entries_added: u64,
    pub log_entries_total: u64,
    pub manifests_added: u64,
}

/// What a recovery imported.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecoverReport {
    pub log_entries: u64,
    pub chunks: u64,
    pub snapshots: u64,
    /// Files that failed their check and were skipped.
    pub rejected: u64,
}

fn io(p: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |e| Error::Io(p.to_path_buf(), e)
}

/// Writes `bytes` to `path` unless it exists (temporary file, fsync,
/// rename). Returns whether it wrote.
fn write_once(path: &Path, bytes: &[u8]) -> Result<bool, Error> {
    if path.exists() {
        return Ok(false);
    }
    let dir = path
        .parent()
        .ok_or_else(|| Error::Config(path.to_path_buf(), "bad path".into()))?;
    std::fs::create_dir_all(dir).map_err(io(dir))?;
    let tmp = path.with_extension("tmp");
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp).map_err(io(&tmp))?;
        f.write_all(bytes).map_err(io(&tmp))?;
        f.sync_all().map_err(io(&tmp))?;
    }
    std::fs::rename(&tmp, path).map_err(io(path))?;
    Ok(true)
}

fn chunk_path(dir: &Path, ptr: &ChunkPtr) -> PathBuf {
    let h = hex::encode(ptr.hash);
    dir.join("chunks").join(&h[..2]).join(h)
}

fn store_err(s: tonic::Status) -> Error {
    Error::Peer("store".into(), s.message().to_owned())
}

impl Dr {
    /// Adds to the export at `dir` everything it lacks, then logs
    /// `ExportCompleted`.
    pub async fn export_to(&self, dir: &Path) -> Result<ExportReport, Error> {
        let mut r = ExportReport::default();
        // Chunks.
        let mut after: Option<ChunkPtr> = None;
        loop {
            let a = after;
            let batch = self
                .with_store(move |s, _| s.copies_after(a.as_ref(), BATCH).map_err(store_status))
                .await
                .map_err(store_err)?;
            let Some(last) = batch.last().copied() else {
                break;
            };
            after = Some(last);
            r.chunks_total += batch.len() as u64;
            let todo: Vec<ChunkPtr> = batch
                .into_iter()
                .filter(|p| !chunk_path(dir, p).exists())
                .collect();
            if todo.is_empty() {
                continue;
            }
            let frames = self
                .with_store(move |s, _| {
                    todo.iter()
                        .map(|p| Ok((*p, s.get(p).map_err(store_status)?)))
                        .collect::<Result<Vec<_>, tonic::Status>>()
                })
                .await
                .map_err(store_err)?;
            for (p, framed) in frames {
                if let Some(f) = framed
                    && write_once(&chunk_path(dir, &p), &f)?
                {
                    r.chunks_added += 1;
                }
            }
        }
        // Logs.
        let heads = self
            .with_store(|s, _| s.log_heads().map_err(store_status))
            .await
            .map_err(store_err)?;
        for (dr, head) in heads {
            let logdir = dir.join("logs").join(hex::encode(dr));
            let mut seq = 0u64;
            while seq < head {
                let after = seq;
                let frames = self
                    .with_store(move |s, _| s.log_entries(&dr, after, 1000).map_err(store_status))
                    .await
                    .map_err(store_err)?;
                if frames.is_empty() {
                    break;
                }
                for f in frames {
                    seq += 1;
                    r.log_entries_total += 1;
                    if write_once(&logdir.join(format!("{seq:020}")), &f)? {
                        r.log_entries_added += 1;
                    }
                }
            }
        }
        // Manifests.
        let snaps = self
            .with_store(|s, _| s.list_snapshots(None).map_err(store_status))
            .await
            .map_err(store_err)?;
        for m in snaps {
            let path = dir.join("manifests").join(hex::encode(m.snapshot_id));
            if path.exists() {
                continue;
            }
            let id = m.snapshot_id;
            let Some(chunks) = self
                .with_store(move |s, _| s.manifest(&id).map_err(store_status))
                .await
                .map_err(store_err)?
            else {
                continue;
            };
            let mut keys: Vec<[u8; 64]> = chunks.iter().map(ChunkPtr::key).collect();
            keys.sort_unstable();
            if write_once(&path, &keys.concat())? {
                r.manifests_added += 1;
            }
        }
        let entry = soor_log::pb::ExportCompleted {
            target: dir.display().to_string(),
            time_ms: self.now_ms(),
            chunks: r.chunks_total,
            log_entries: r.log_entries_total,
        };
        self.with_store(move |s, now| {
            s.append_log(types::EXPORT_COMPLETED, entry.encode_to_vec(), now)
                .map_err(store_status)
        })
        .await
        .map_err(store_err)?;
        Ok(r)
    }

    /// Imports an export into this (fresh) DR.
    pub async fn recover_from(&self, dir: &Path) -> Result<RecoverReport, Error> {
        let mut r = RecoverReport::default();
        // Logs, in order per DR; each entry's signature is checked.
        let mut announced = std::collections::HashMap::new();
        let logs = dir.join("logs");
        let mut owners: Vec<PathBuf> = read_dir(&logs)?;
        owners.sort();
        for owner in owners {
            let mut files = read_dir(&owner)?;
            files.sort();
            for f in files {
                let framed = std::fs::read(&f).map_err(io(&f))?;
                let Ok((e, _)) = Entry::open(&framed) else {
                    r.rejected += 1;
                    continue;
                };
                if let Ok(Some(a)) = soor_store::store::announced(&e) {
                    announced.insert(a.meta.snapshot_id, a);
                }
                let outcome = self
                    .with_store(move |s, now| {
                        s.store_peer_entry(&framed, now).map_err(store_status)
                    })
                    .await
                    .map_err(store_err)?;
                match outcome {
                    soor_store::store::PeerEntry::Stored => r.log_entries += 1,
                    soor_store::store::PeerEntry::Known => {}
                    _ => r.rejected += 1,
                }
            }
        }
        // Chunks: each file must hash to its name.
        let mut batch: Vec<Vec<u8>> = Vec::new();
        for sub in read_dir(&dir.join("chunks"))? {
            for f in read_dir(&sub)? {
                let framed = std::fs::read(&f).map_err(io(&f))?;
                let name = f.file_name().and_then(|n| n.to_str()).unwrap_or_default();
                let ok = ChunkPtr::of_framed(&framed).is_ok_and(|p| hex::encode(p.hash) == name);
                if !ok {
                    r.rejected += 1;
                    continue;
                }
                batch.push(framed);
                if batch.len() >= 64 {
                    r.chunks += self.put_frames(std::mem::take(&mut batch)).await?;
                }
            }
        }
        r.chunks += self.put_frames(batch).await?;
        // Snapshots: a manifest whose announcing entry is in the logs.
        for f in read_dir(&dir.join("manifests"))? {
            let name = f.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            let mut id = [0u8; 16];
            if hex::decode_to_slice(name, &mut id).is_err() {
                continue;
            }
            let Some(a) = announced.get(&id).cloned() else {
                r.rejected += 1;
                continue;
            };
            let bytes = std::fs::read(&f).map_err(io(&f))?;
            let chunks: Vec<ChunkPtr> = bytes
                .as_chunks::<64>()
                .0
                .iter()
                .map(ChunkPtr::from_key)
                .collect();
            let imported = self
                .with_store(move |s, now| Ok(s.import_snapshot(&a, &chunks, now).is_ok()))
                .await
                .map_err(store_err)?;
            if imported {
                r.snapshots += 1;
            } else {
                r.rejected += 1;
            }
        }
        // Nothing left to replicate from the logs imported.
        self.with_store(|s, _| {
            for (dr, head) in s.log_heads().map_err(store_status)? {
                s.set_replication_cursor(&dr, head).map_err(store_status)?;
            }
            Ok(())
        })
        .await
        .map_err(store_err)?;
        Ok(r)
    }

    async fn put_frames(&self, frames: Vec<Vec<u8>>) -> Result<u64, Error> {
        if frames.is_empty() {
            return Ok(0);
        }
        let n = frames.len() as u64;
        self.with_store(move |s, now| {
            let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
            s.put_batch(&refs, 1, now).map_err(store_status)?;
            Ok(())
        })
        .await
        .map_err(store_err)?;
        Ok(n)
    }
}

/// Entries of a directory (empty when it does not exist).
fn read_dir(dir: &Path) -> Result<Vec<PathBuf>, Error> {
    match std::fs::read_dir(dir) {
        Ok(rd) => rd
            .map(|e| e.map(|e| e.path()).map_err(io(dir)))
            .filter(|p| {
                !p.as_ref()
                    .is_ok_and(|p| p.extension().is_some_and(|x| x == "tmp"))
            })
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(Error::Io(dir.to_path_buf(), e)),
    }
}
