//! Snapshots replicated from peers.
//!
//! A peer's `SnapshotCommitted` entry names a snapshot and the hash of its
//! chunk list. Once the list has been fetched and checked against that
//! hash, and every chunk is stored here, the snapshot is recorded like a
//! local commit (its manifest is a GC root), without a log entry of our
//! own: the origin DR's entry is the record. Each DR then applies its own
//! retention to it.

use prost::Message;
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use soor_core::ChunkPtr;
use soor_log::entry::{Entry, manifest_hash, types};
use soor_log::hlc::Hlc;

use super::{CommitKind, Error, MANIFESTS, SNAPSHOTS, SnapshotMeta, Store, pin_key};
use crate::pb::SnapshotMeta as PbSnapshotMeta;

/// dr_id -> highest entry of its log already acted on here.
pub(super) const CURSORS: TableDefinition<[u8; 32], u64> =
    TableDefinition::new("replication_cursors");

/// A snapshot a peer's log says was committed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announced {
    pub seq: u64,
    pub meta: SnapshotMeta,
    pub manifest_hash: [u8; 32],
    pub manifest_chunks: u64,
}

fn ptr_of(p: Option<&soor_core::catalogue::pb::ChunkPtr>) -> Result<ChunkPtr, Error> {
    p.and_then(|c| ChunkPtr::try_from(c).ok())
        .ok_or(Error::Corrupt("malformed SnapshotCommitted entry"))
}

/// The most a commit's time may lie before the log entry announcing it.
/// Both are stamped in one call, so a real gap is milliseconds.
pub const COMMIT_LOG_GAP_MS: u64 = 5 * 60 * 1000;

/// The snapshot a `SnapshotCommitted` entry announces.
pub fn announced(e: &Entry) -> Result<Option<Announced>, Error> {
    if e.kind != types::SNAPSHOT_COMMITTED {
        return Ok(None);
    }
    let bad = || Error::Corrupt("malformed SnapshotCommitted entry");
    let c = soor_log::pb::SnapshotCommitted::decode(e.payload.as_slice()).map_err(|_| bad())?;
    let kind = CommitKind::from_wire(c.kind).ok_or_else(bad)?;
    let record = ptr_of(c.snapshot_record.as_ref())?;
    let meta = SnapshotMeta {
        snapshot_id: c.snapshot_id.as_slice().try_into().map_err(|_| bad())?,
        agent: c
            .agent
            .as_ref()
            .and_then(|a| a.id.as_slice().try_into().ok())
            .ok_or_else(bad)?,
        priority: u8::try_from(c.priority).map_err(|_| bad())?,
        committed_at: Hlc {
            wall_ms: c.committed_wall_ms,
            logical: c.committed_logical,
            node: c.committed_node.as_slice().try_into().map_err(|_| bad())?,
        },
        partial: c.partial,
        root: match kind {
            CommitKind::Snapshot => ptr_of(c.root.as_ref())?,
            CommitKind::LogSegment => record,
        },
        logical_bytes: c.logical_bytes,
        snapshot_record: record,
        series_id: c.series_id.as_slice().try_into().map_err(|_| bad())?,
        retention: c.retention.map(Into::into).ok_or_else(bad)?,
        // No later than the commit: a peer cannot use a future start to
        // make retention drop real database log segments.
        opened_ms: c.opened_ms.min(c.committed_wall_ms),
        kind,
        database_id: c.database_id,
    };
    // The DR that wrote the entry stamped the commit just before it. A
    // commit time it did not stamp, or far from the entry's own time, is
    // refused: retention judges snapshots by it, so a peer that could pick
    // it could push real snapshots out with back-dated or future ones.
    let at = &meta.committed_at;
    if at.node != e.dr_id
        || (at.wall_ms, at.logical) >= (e.hlc.wall_ms, e.hlc.logical)
        || e.hlc.wall_ms.saturating_sub(at.wall_ms) > COMMIT_LOG_GAP_MS
    {
        return Err(Error::Corrupt(
            "SnapshotCommitted time does not match its log entry",
        ));
    }
    Ok(Some(Announced {
        seq: e.seq,
        meta,
        manifest_hash: c.manifest_hash.as_slice().try_into().map_err(|_| bad())?,
        manifest_chunks: c.manifest_chunks,
    }))
}

impl Store {
    /// How far `dr`'s log has been acted on here.
    pub fn replication_cursor(&self, dr: &[u8; 32]) -> Result<u64, Error> {
        let tx = self.db.begin_read()?;
        Ok(tx.open_table(CURSORS)?.get(dr)?.map_or(0, |v| v.value()))
    }

    pub fn set_replication_cursor(&mut self, dr: &[u8; 32], seq: u64) -> Result<(), Error> {
        let tx = self.db.begin_write()?;
        tx.open_table(CURSORS)?.insert(dr, seq)?;
        tx.commit()?;
        Ok(())
    }

    /// Whether a committed snapshot is recorded here.
    pub fn has_snapshot(&self, id: &[u8; 16]) -> Result<bool, Error> {
        let tx = self.db.begin_read()?;
        Ok(tx.open_table(SNAPSHOTS)?.get(id)?.is_some())
    }

    /// Records a replicated snapshot. `chunks` must match the announced
    /// manifest hash and all be stored here.
    pub fn import_snapshot(
        &mut self,
        a: &Announced,
        chunks: &[ChunkPtr],
        now_ms: u64,
    ) -> Result<(), Error> {
        if self.has_snapshot(&a.meta.snapshot_id)? {
            return Ok(());
        }
        let mut keys: Vec<[u8; 64]> = chunks.iter().map(ChunkPtr::key).collect();
        keys.sort_unstable();
        keys.dedup();
        if keys.len() as u64 != a.manifest_chunks || manifest_hash(&keys) != a.manifest_hash {
            return Err(Error::Corrupt("manifest does not match its log entry"));
        }
        let missing = self.has(chunks)?.iter().filter(|h| !**h).count();
        if missing > 0 {
            return Err(Error::ChunksMissing(missing));
        }
        let m = &a.meta;
        let pb = PbSnapshotMeta {
            snapshot_id: m.snapshot_id.to_vec(),
            agent: m.agent.to_vec(),
            priority: u32::from(m.priority),
            committed_wall_ms: m.committed_at.wall_ms,
            committed_logical: m.committed_at.logical,
            committed_node: m.committed_at.node.to_vec(),
            partial: m.partial,
            root: Some(m.root.into()),
            logical_bytes: m.logical_bytes,
            snapshot_record: Some(m.snapshot_record.into()),
            series_id: m.series_id.to_vec(),
            retention: Some(m.retention.into()),
            opened_ms: m.opened_ms,
            kind: m.kind.to_wire(),
            database_id: m.database_id.clone(),
        };
        let tx = self.db.begin_write()?;
        {
            let mut manifest = tx.open_table(MANIFESTS)?;
            for k in &keys {
                manifest.insert(pin_key(&m.snapshot_id, &ChunkPtr::from_key(k)), ())?;
            }
            tx.open_table(SNAPSHOTS)?
                .insert(&m.snapshot_id, pb.encode_to_vec().as_slice())?;
        }
        tx.commit()?;
        self.apply_retention(m.agent, m.series_id, now_ms)?;
        Ok(())
    }
}
