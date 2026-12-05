//! Snapshots swapped to re-sealed copies (after a key leak).
//!
//! A trusted agent uploads the re-sealed copies in a session and stages the
//! new chunk list here under the snapshot's ID. Once an admin's
//! `SnapshotRekeyed` entry names that list (by hash), the snapshot's root,
//! record and chunk list are swapped; the old copies are then unreferenced
//! and go through garbage collection, except on an immutable DR, which
//! keeps them pinned while it stays immutable.

use std::collections::HashSet;

use prost::Message;
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use soor_core::ChunkPtr;
use soor_log::entry::manifest_hash;

use super::{
    CHUNKS, Error, MANIFESTS, REF_KEY, SNAPSHOTS, STAGED, SnapshotMeta, Store, chunk_of, pin_key,
    prefix_range, to_meta,
};
use crate::pb::SnapshotMeta as PbSnapshotMeta;

/// (snapshot, chunk): a staged re-sealed chunk list.
pub(super) const REKEY_STAGED: TableDefinition<[u8; REF_KEY], ()> =
    TableDefinition::new("rekey_staged_copies");
/// snapshot -> root key (64) || record key (64) || staged at (ms, u64 LE).
const REKEY_META: TableDefinition<[u8; 16], &[u8]> = TableDefinition::new("rekey_staged");
/// (snapshot, chunk): old copies an immutable DR keeps after a swap.
pub(super) const KEPT: TableDefinition<[u8; REF_KEY], ()> = TableDefinition::new("kept_copies");

/// How long a staged list waits for its swap (Quorum mode requests
/// included) before it is dropped.
pub const REKEY_STAGED_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// What an agent stages for a snapshot's swap.
#[derive(Clone, Debug)]
pub struct RekeyInput {
    pub session: [u8; 16],
    pub snapshot_id: [u8; 16],
    pub root: ChunkPtr,
    pub snapshot_record: ChunkPtr,
    /// Added to what the session staged (like a commit's `all_chunks`).
    pub all_chunks: Vec<ChunkPtr>,
}

/// A staged list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedRekey {
    pub root: ChunkPtr,
    pub snapshot_record: ChunkPtr,
    pub chunks: Vec<ChunkPtr>,
    pub staged_ms: u64,
}

/// (hash, count) of a chunk list, as `SnapshotRekeyed` names it.
pub fn list_hash(chunks: &[ChunkPtr]) -> ([u8; 32], u64) {
    let mut keys: Vec<[u8; 64]> = chunks.iter().map(ChunkPtr::key).collect();
    keys.sort_unstable();
    keys.dedup();
    (manifest_hash(&keys), keys.len() as u64)
}

impl Store {
    pub(super) fn open_rekey_tables(tx: &redb::WriteTransaction) -> Result<(), Error> {
        tx.open_table(REKEY_STAGED)?;
        tx.open_table(REKEY_META)?;
        tx.open_table(KEPT)?;
        Ok(())
    }

    /// One committed snapshot's metadata.
    pub fn snapshot(&self, id: &[u8; 16]) -> Result<Option<SnapshotMeta>, Error> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(SNAPSHOTS)?;
        let Some(v) = t.get(id)? else {
            return Ok(None);
        };
        let pb = PbSnapshotMeta::decode(v.value())
            .map_err(|_| Error::Corrupt("malformed snapshot metadata"))?;
        Ok(Some(to_meta(&pb)?))
    }

    /// Stages a re-sealed chunk list for a committed snapshot and closes the
    /// session. Every chunk must be stored here; the list must hold the new
    /// root and record. Returns the list's (hash, count).
    pub fn stage_rekey(
        &mut self,
        agent: [u8; 32],
        input: &RekeyInput,
        now_ms: u64,
    ) -> Result<([u8; 32], u64), Error> {
        self.touch_session(agent, &input.session, now_ms)?;
        if self.snapshot(&input.snapshot_id)?.is_none() {
            return Err(Error::InvalidCommit("no such snapshot here"));
        }
        let tx = self.db.begin_write()?;
        let list = {
            let mut staged = tx.open_table(STAGED)?;
            for c in &input.all_chunks {
                staged.insert(pin_key(&input.session, c), ())?;
            }
            let chunks = tx.open_table(CHUNKS)?;
            let mut list = Vec::new();
            let mut missing = 0usize;
            for row in staged.range(prefix_range(&input.session))? {
                let c = chunk_of(&row?.0.value());
                if chunks.get(&c.key())?.is_none() {
                    missing += 1;
                }
                list.push(c);
            }
            if missing > 0 {
                return Err(Error::ChunksMissing(missing));
            }
            if !list.contains(&input.root) || !list.contains(&input.snapshot_record) {
                return Err(Error::InvalidCommit(
                    "the list must include the new root and record",
                ));
            }
            let mut rows = tx.open_table(REKEY_STAGED)?;
            rows.retain_in(prefix_range(&input.snapshot_id), |_, _| false)?;
            for c in &list {
                rows.insert(pin_key(&input.snapshot_id, c), ())?;
            }
            let mut m = Vec::with_capacity(136);
            m.extend_from_slice(&input.root.key());
            m.extend_from_slice(&input.snapshot_record.key());
            m.extend_from_slice(&now_ms.to_le_bytes());
            tx.open_table(REKEY_META)?
                .insert(&input.snapshot_id, m.as_slice())?;
            list
        };
        self.drop_session(&tx, &input.session)?;
        tx.commit()?;
        Ok(list_hash(&list))
    }

    /// The list staged for `id`, if any.
    pub fn staged_rekey(&self, id: &[u8; 16]) -> Result<Option<StagedRekey>, Error> {
        let tx = self.db.begin_read()?;
        let Some(m) = tx
            .open_table(REKEY_META)?
            .get(id)?
            .map(|v| v.value().to_vec())
        else {
            return Ok(None);
        };
        let bad = || Error::Corrupt("malformed staged rekey");
        let key = |r: std::ops::Range<usize>| -> Result<ChunkPtr, Error> {
            let k: [u8; 64] = m.get(r).and_then(|b| b.try_into().ok()).ok_or_else(bad)?;
            Ok(ChunkPtr::from_key(&k))
        };
        let staged_ms = m
            .get(128..136)
            .and_then(|b| b.try_into().ok())
            .map(u64::from_le_bytes)
            .ok_or_else(bad)?;
        let mut chunks = Vec::new();
        for row in tx.open_table(REKEY_STAGED)?.range(prefix_range(id))? {
            chunks.push(chunk_of(&row?.0.value()));
        }
        Ok(Some(StagedRekey {
            root: key(0..64)?,
            snapshot_record: key(64..128)?,
            chunks,
            staged_ms,
        }))
    }

    /// Swaps snapshot `id` to `chunks` (which must hash to `hash`/`count`,
    /// all be stored here, and hold `root` and `record`). With `keep_old`
    /// the copies it no longer references stay pinned (immutable DR).
    #[allow(clippy::too_many_arguments)]
    pub fn rekey_snapshot(
        &mut self,
        id: &[u8; 16],
        root: ChunkPtr,
        record: ChunkPtr,
        chunks: &[ChunkPtr],
        hash: [u8; 32],
        count: u64,
        keep_old: bool,
    ) -> Result<(), Error> {
        if list_hash(chunks) != (hash, count) {
            return Err(Error::Corrupt("chunk list does not match its log entry"));
        }
        if !chunks.contains(&root) || !chunks.contains(&record) {
            return Err(Error::InvalidCommit(
                "the list must include the new root and record",
            ));
        }
        let missing = self.has(chunks)?.iter().filter(|h| !**h).count();
        if missing > 0 {
            return Err(Error::ChunksMissing(missing));
        }
        let tx = self.db.begin_write()?;
        {
            let mut snaps = tx.open_table(SNAPSHOTS)?;
            let Some(v) = snaps.get(id)?.map(|v| v.value().to_vec()) else {
                return Ok(());
            };
            let mut pb = PbSnapshotMeta::decode(v.as_slice())
                .map_err(|_| Error::Corrupt("malformed snapshot metadata"))?;
            let mut manifest = tx.open_table(MANIFESTS)?;
            let new: HashSet<ChunkPtr> = chunks.iter().copied().collect();
            if keep_old {
                let mut kept = tx.open_table(KEPT)?;
                for row in manifest.range(prefix_range(id))? {
                    let c = chunk_of(&row?.0.value());
                    if !new.contains(&c) {
                        kept.insert(pin_key(id, &c), ())?;
                    }
                }
            }
            manifest.retain_in(prefix_range(id), |_, _| false)?;
            for c in &new {
                manifest.insert(pin_key(id, c), ())?;
            }
            pb.root = Some(root.into());
            pb.snapshot_record = Some(record.into());
            snaps.insert(id, pb.encode_to_vec().as_slice())?;
            tx.open_table(REKEY_STAGED)?
                .retain_in(prefix_range(id), |_, _| false)?;
            tx.open_table(REKEY_META)?.remove(id)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// (hash, count) of the chunk list a snapshot references here now.
    pub fn manifest_list_hash(&self, id: &[u8; 16]) -> Result<Option<([u8; 32], u64)>, Error> {
        Ok(self.manifest(id)?.map(|c| list_hash(&c)))
    }

    /// Drops lists staged longer than [`REKEY_STAGED_MS`] ago and, unless
    /// this DR is immutable, the old copies kept after swaps.
    pub fn tidy_rekeys(&mut self, immutable: bool, now_ms: u64) -> Result<(), Error> {
        let old: Vec<[u8; 16]> = {
            let tx = self.db.begin_read()?;
            let mut v = Vec::new();
            for row in tx.open_table(REKEY_META)?.iter()? {
                let (k, m) = row?;
                let at = m
                    .value()
                    .get(128..136)
                    .and_then(|b| b.try_into().ok())
                    .map_or(0, u64::from_le_bytes);
                if now_ms.saturating_sub(at) > REKEY_STAGED_MS {
                    v.push(k.value());
                }
            }
            v
        };
        let tx = self.db.begin_write()?;
        {
            let mut rows = tx.open_table(REKEY_STAGED)?;
            let mut meta = tx.open_table(REKEY_META)?;
            for id in &old {
                rows.retain_in(prefix_range(id), |_, _| false)?;
                meta.remove(id)?;
            }
            if !immutable {
                tx.open_table(KEPT)?.retain(|_, _| false)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Drops what a deleted snapshot had staged or kept.
    pub(super) fn drop_rekey_rows(tx: &redb::WriteTransaction, id: &[u8; 16]) -> Result<(), Error> {
        tx.open_table(REKEY_STAGED)?
            .retain_in(prefix_range(id), |_, _| false)?;
        tx.open_table(REKEY_META)?.remove(id)?;
        tx.open_table(KEPT)?
            .retain_in(prefix_range(id), |_, _| false)?;
        Ok(())
    }

    /// Old copies and staged copies of `id` (for a legal deletion).
    pub(super) fn rekey_copies(&self, id: &[u8; 16]) -> Result<Vec<ChunkPtr>, Error> {
        let tx = self.db.begin_read()?;
        let mut v = Vec::new();
        for t in [REKEY_STAGED, KEPT] {
            for row in tx.open_table(t)?.range(prefix_range(id))? {
                v.push(chunk_of(&row?.0.value()));
            }
        }
        Ok(v)
    }
}
