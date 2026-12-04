//! The DR's copy of every log: its own, written here, and its peers',
//! pulled from them. Entries are signed chunks stored like any data; the
//! index maps `(dr_id, seq)` to the copy, and keeps membership entries in
//! HLC order to fold the cluster's members.

use std::sync::Arc;

use prost::Message;
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use soor_core::{ChunkPtr, NodeKey};
use soor_log::cluster::Cluster;
use soor_log::entry::{Entry, types};

use super::{Error, Store};

/// dr_id (32) || seq (u64 BE) -> chunk key of the entry.
pub(super) const LOG: TableDefinition<[u8; 40], [u8; 64]> = TableDefinition::new("log_entries");
/// hlc wall (u64 BE) || logical (u32 BE) || dr_id || seq (u64 BE) -> chunk
/// key, for membership entries only.
pub(super) const LOG_MEMBERSHIP: TableDefinition<[u8; 52], [u8; 64]> =
    TableDefinition::new("log_membership");

const META_REMOVED: &str = "removed_from_cluster";

/// How a pulled entry was handled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerEntry {
    Stored,
    /// Already held (same copy).
    Known,
    /// Not the next entry of that log: an earlier one is missing.
    Gap {
        expected: u64,
    },
    /// A different entry under a sequence number already held.
    Conflict,
    /// Stamped too far ahead of our clock: kept back, retried later.
    Deferred,
    /// Stamped no later than the log's previous entry: refused (a log's
    /// clock never goes back, so this is a forged or broken log).
    Backdated,
}

pub(super) fn log_key(dr: &[u8; 32], seq: u64) -> [u8; 40] {
    let mut k = [0u8; 40];
    k[..32].copy_from_slice(dr);
    k[32..].copy_from_slice(&seq.to_be_bytes());
    k
}

pub(super) fn membership_key(e: &Entry) -> [u8; 52] {
    let mut k = [0u8; 52];
    k[..8].copy_from_slice(&e.hlc.wall_ms.to_be_bytes());
    k[8..12].copy_from_slice(&e.hlc.logical.to_be_bytes());
    k[12..44].copy_from_slice(&e.dr_id);
    k[44..].copy_from_slice(&e.seq.to_be_bytes());
    k
}

impl Store {
    /// The key this DR signs its log and index snapshots with.
    pub fn set_signer(&mut self, key: Arc<NodeKey>) {
        self.signer = Some(key);
    }

    /// The highest sequence number held of `dr`'s log (0: none).
    pub fn log_head(&self, dr: &[u8; 32]) -> Result<u64, Error> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(LOG)?;
        let last = t.range(log_key(dr, 0)..=log_key(dr, u64::MAX))?.next_back();
        Ok(match last {
            Some(r) => {
                let k = r?.0.value();
                u64::from_be_bytes(
                    k[32..]
                        .try_into()
                        .map_err(|_| Error::Corrupt("bad log key"))?,
                )
            }
            None => 0,
        })
    }

    /// Up to `limit` stored entries of `dr`'s log after `after_seq`.
    pub fn log_entries(
        &self,
        dr: &[u8; 32],
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<Vec<u8>>, Error> {
        let keys: Vec<[u8; 64]> = {
            let tx = self.db.begin_read()?;
            let t = tx.open_table(LOG)?;
            let mut v = Vec::new();
            if after_seq == u64::MAX {
                return Ok(Vec::new());
            }
            for r in t.range(log_key(dr, after_seq + 1)..=log_key(dr, u64::MAX))? {
                if v.len() >= limit {
                    break;
                }
                v.push(r?.1.value());
            }
            v
        };
        keys.iter()
            .map(|k| {
                self.get(&ChunkPtr::from_key(k))?
                    .ok_or(Error::Corrupt("log entry chunk missing"))
            })
            .collect()
    }

    /// Stores a verified entry's chunk and indexes it.
    fn index_log_entry(
        &mut self,
        e: &Entry,
        ptr: &ChunkPtr,
        framed: &[u8],
        now_ms: u64,
    ) -> Result<(), Error> {
        self.put_batch(&[framed], 0, now_ms)?;
        let tx = self.db.begin_write()?;
        {
            tx.open_table(LOG)?
                .insert(log_key(&e.dr_id, e.seq), ptr.key())?;
            if e.is_control() {
                tx.open_table(LOG_MEMBERSHIP)?
                    .insert(membership_key(e), ptr.key())?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Appends an entry to this DR's own log. Does nothing (returns `None`)
    /// when the store has no signing key.
    pub fn append_log(
        &mut self,
        kind: &str,
        payload: Vec<u8>,
        now_ms: u64,
    ) -> Result<Option<u64>, Error> {
        self.append_log_signed(kind, payload, Vec::new(), now_ms)
    }

    /// Appends an entry carrying admin signatures (checked by the caller).
    pub fn append_log_signed(
        &mut self,
        kind: &str,
        payload: Vec<u8>,
        admin_sigs: Vec<Vec<u8>>,
        now_ms: u64,
    ) -> Result<Option<u64>, Error> {
        let Some(key) = self.signer.clone() else {
            return Ok(None);
        };
        let seq = self.log_head(&self.node)? + 1;
        let hlc = self.clock.tick(now_ms);
        let e = Entry {
            dr_id: self.node,
            seq,
            hlc,
            kind: kind.to_owned(),
            payload,
            admin_sigs,
        };
        let sealed = e
            .seal(&key)
            .map_err(|_| Error::Corrupt("cannot sign log entry"))?;
        self.index_log_entry(&e, &sealed.ptr(), &sealed.framed, now_ms)?;
        let tx = self.db.begin_write()?;
        self.save_clock(&tx)?;
        tx.commit()?;
        Ok(Some(seq))
    }

    /// Stores an entry pulled from a peer, in order, after checking its
    /// signature. Moves our clock past it.
    pub fn store_peer_entry(&mut self, framed: &[u8], now_ms: u64) -> Result<PeerEntry, Error> {
        let (e, ptr) = Entry::open(framed).map_err(|_| Error::Corrupt("invalid log entry"))?;
        let head = self.log_head(&e.dr_id)?;
        if e.seq <= head {
            let tx = self.db.begin_read()?;
            let held = tx
                .open_table(LOG)?
                .get(log_key(&e.dr_id, e.seq))?
                .map(|v| v.value());
            return Ok(if held == Some(ptr.key()) {
                PeerEntry::Known
            } else {
                PeerEntry::Conflict
            });
        }
        if e.seq != head + 1 {
            return Ok(PeerEntry::Gap { expected: head + 1 });
        }
        if head > 0 {
            let prev = self
                .log_entries(&e.dr_id, head - 1, 1)?
                .into_iter()
                .next()
                .ok_or(Error::Corrupt("log entry chunk missing"))?;
            let (p, _) = Entry::open(&prev).map_err(|_| Error::Corrupt("invalid log entry"))?;
            if e.hlc <= p.hlc {
                return Ok(PeerEntry::Backdated);
            }
        }
        if self.clock.observe(&e.hlc, now_ms).is_err() {
            return Ok(PeerEntry::Deferred);
        }
        self.index_log_entry(&e, &ptr, framed, now_ms)?;
        let tx = self.db.begin_write()?;
        self.save_clock(&tx)?;
        tx.commit()?;
        Ok(PeerEntry::Stored)
    }

    /// Records that a peer showed this DR its removal from the cluster
    /// (the signed `DrRemoved` entry).
    pub fn set_removed(&mut self, removal: &[u8]) -> Result<(), Error> {
        let tx = self.db.begin_write()?;
        tx.open_table(super::META)?.insert(META_REMOVED, removal)?;
        tx.commit()?;
        Ok(())
    }

    /// The entry that removed this DR from the cluster, if a peer showed it.
    pub fn removal(&self) -> Result<Option<Vec<u8>>, Error> {
        let tx = self.db.begin_read()?;
        Ok(tx
            .open_table(super::META)?
            .get(META_REMOVED)?
            .map(|v| v.value().to_vec()))
    }

    /// Every membership entry held, as stored, in HLC order.
    pub fn membership_chunks(&self) -> Result<Vec<Vec<u8>>, Error> {
        let keys: Vec<[u8; 64]> = {
            let tx = self.db.begin_read()?;
            let mut v = Vec::new();
            for r in tx.open_table(LOG_MEMBERSHIP)?.iter()? {
                v.push(r?.1.value());
            }
            v
        };
        keys.iter()
            .map(|k| {
                self.get(&ChunkPtr::from_key(k))?
                    .ok_or(Error::Corrupt("log entry chunk missing"))
            })
            .collect()
    }

    /// Every membership entry held, in HLC order.
    pub fn membership_entries(&self) -> Result<Vec<Entry>, Error> {
        let keys: Vec<[u8; 64]> = {
            let tx = self.db.begin_read()?;
            let mut v = Vec::new();
            for r in tx.open_table(LOG_MEMBERSHIP)?.iter()? {
                v.push(r?.1.value());
            }
            v
        };
        let mut out = Vec::with_capacity(keys.len());
        for k in &keys {
            let framed = self
                .get(&ChunkPtr::from_key(k))?
                .ok_or(Error::Corrupt("log entry chunk missing"))?;
            out.push(
                Entry::open(&framed)
                    .map_err(|_| Error::Corrupt("invalid log entry"))?
                    .0,
            );
        }
        Ok(out)
    }

    /// The cluster as the logs held describe it.
    pub fn cluster(&self) -> Result<Cluster, Error> {
        // Refolded only when the control entries change.
        let (count, last) = {
            let tx = self.db.begin_read()?;
            let t = tx.open_table(LOG_MEMBERSHIP)?;
            let count = redb::ReadableTableMetadata::len(&t)?;
            let last = t.last()?.map(|(k, _)| k.value());
            (count, last)
        };
        if let Ok(cache) = self.cluster_cache.lock()
            && let Some((c, l, cluster)) = cache.as_ref()
            && *c == count
            && *l == last
        {
            return Ok(cluster.clone());
        }
        let cluster = Cluster::from_entries(&self.membership_entries()?);
        if let Ok(mut cache) = self.cluster_cache.lock() {
            *cache = Some((count, last, cluster.clone()));
        }
        Ok(cluster)
    }

    /// Every log held: its owner and highest sequence number.
    pub fn log_heads(&self) -> Result<Vec<([u8; 32], u64)>, Error> {
        let tx = self.db.begin_read()?;
        let mut out: Vec<([u8; 32], u64)> = Vec::new();
        for r in tx.open_table(LOG)?.iter()? {
            let k = r?.0.value();
            let mut dr = [0u8; 32];
            dr.copy_from_slice(&k[..32]);
            let seq = u64::from_be_bytes(
                k[32..]
                    .try_into()
                    .map_err(|_| Error::Corrupt("bad log key"))?,
            );
            match out.last_mut() {
                Some((d, s)) if *d == dr => *s = seq,
                _ => out.push((dr, seq)),
            }
        }
        Ok(out)
    }

    /// Chunk keys of every stored log entry (GC roots).
    pub(super) fn log_chunk_keys(&self) -> Result<Vec<[u8; 64]>, Error> {
        let tx = self.db.begin_read()?;
        let mut v = Vec::new();
        for r in tx.open_table(LOG)?.iter()? {
            v.push(r?.1.value());
        }
        Ok(v)
    }

    /// The `SnapshotCommitted` entry for a snapshot just committed.
    pub(super) fn log_commit(
        &mut self,
        meta: &super::SnapshotMeta,
        now_ms: u64,
    ) -> Result<(), Error> {
        if self.signer.is_none() {
            return Ok(());
        }
        let keys: Vec<[u8; 64]> = {
            let tx = self.db.begin_read()?;
            let t = tx.open_table(super::MANIFESTS)?;
            let mut v = Vec::new();
            for r in t.range(super::prefix_range(&meta.snapshot_id))? {
                let k = r?.0.value();
                let mut c = [0u8; 64];
                c.copy_from_slice(&k[16..]);
                v.push(c);
            }
            v
        };
        let entry = soor_log::pb::SnapshotCommitted {
            snapshot_id: meta.snapshot_id.to_vec(),
            agent: Some(soor_core::catalogue::pb::NodeId {
                id: meta.agent.to_vec(),
            }),
            priority: u32::from(meta.priority),
            committed_wall_ms: meta.committed_at.wall_ms,
            committed_logical: meta.committed_at.logical,
            committed_node: meta.committed_at.node.to_vec(),
            partial: meta.partial,
            // A log segment has no root tree.
            root: (meta.kind == super::CommitKind::Snapshot).then(|| meta.root.into()),
            logical_bytes: meta.logical_bytes,
            snapshot_record: Some(meta.snapshot_record.into()),
            series_id: meta.series_id.to_vec(),
            retention: Some(meta.retention.into()),
            opened_ms: meta.opened_ms,
            manifest_hash: soor_log::entry::manifest_hash(&keys).to_vec(),
            manifest_chunks: keys.len() as u64,
            kind: meta.kind.to_wire(),
            database_id: meta.database_id.clone(),
        };
        self.append_log(types::SNAPSHOT_COMMITTED, entry.encode_to_vec(), now_ms)?;
        Ok(())
    }
}

/// Indexes the log entries among a segment's chunks (`data` holds the
/// chunks at their offsets): used when the index is rebuilt or a buffer is
/// recovered. A `(dr_id, seq)` already indexed is left as it is.
pub(super) fn index_log_frames(
    tx: &redb::WriteTransaction,
    data: &[u8],
    entries: &[crate::segment::Entry],
) -> Result<(), Error> {
    let mut log = tx.open_table(LOG)?;
    let mut membership = tx.open_table(LOG_MEMBERSHIP)?;
    for e in entries {
        let start = e.offset as usize;
        let Some(framed) = data.get(start..start + e.framed_len as usize) else {
            continue;
        };
        if framed.get(10) != Some(&(soor_core::Kind::Log as u8)) {
            continue;
        }
        let Ok((entry, ptr)) = Entry::open(framed) else {
            continue;
        };
        let key = log_key(&entry.dr_id, entry.seq);
        if log.get(key)?.is_none() {
            log.insert(key, ptr.key())?;
            if entry.is_control() {
                membership.insert(membership_key(&entry), ptr.key())?;
            }
        }
    }
    Ok(())
}
