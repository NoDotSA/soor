//! Garbage collection and segment compaction.
//!
//! Collection is mark-and-sweep, never reference counting:
//!
//! 1. `gc_start` = now (HLC).
//! 2. Mark every chunk copy named by a committed snapshot's manifest, a
//!    session's pins or a session's staged manifest (open sessions are
//!    roots until they commit or expire).
//! 3. Unmarked copies first seen before `gc_start - grace` are deleted
//!    from the index; their bytes become dead space in their segments.
//!
//! Marking and deleting happen in one index transaction, so nothing can
//! pin or reference a copy in between. The grace period must be more than
//! twice the longest backup of the last 30 days, or collection is refused.
//!
//! Compaction then rewrites sealed segments whose live bytes fell below
//! half: their live chunks go into a new segment, the index points at it
//! in one transaction, and the old shards are deleted. A segment no longer
//! in use is kept in the index as a tombstone, so its shards are removed
//! from disks that were away (see the orphan sweep).

use std::collections::HashMap;

use prost::Message;
use redb::{ReadableDatabase, ReadableTable, TableDefinition};

use super::{
    CHUNKS, Error, LOC_LEN, MANIFESTS, PINS, SEG_DELETED, SEG_SEALED, SEGMENTS, STAGED, Store,
    decode_loc, decode_record, disk_ids, loc_segment,
};
use crate::disk::{self, ShardStore};
use crate::ec::{self, Layout, ShardInfo};
use crate::pb::SegmentRecord;
use crate::segment::{self, Entry, SegmentId};

/// Marks of one collection, dropped in the same transaction.
const MARKS: TableDefinition<[u8; 64], ()> = TableDefinition::new("gc_marks");
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// Window of backups whose duration bounds the grace period.
const DURATION_WINDOW_MS: u64 = 30 * DAY_MS;
/// Segments with less than this share of live bytes are compacted.
const COMPACT_BELOW_PERCENT: u64 = 50;
/// Longest gap between paced compaction calls that earns credit.
const MAX_GAP_MS: u64 = 10_000;

/// What one collection did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GcReport {
    pub gc_start_ms: u64,
    pub deleted_count: u64,
    /// Framed bytes of the deleted copies (dead space until compaction).
    pub freed_bytes: u64,
}

/// What one compaction did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompactReport {
    /// The old segment and, unless nothing in it was live, its replacement.
    pub compacted: Option<(SegmentId, Option<SegmentId>)>,
    pub moved_chunks: u64,
    /// Shard bytes read and written.
    pub bytes: u64,
}

/// In-memory pacing of compaction.
#[derive(Default)]
pub(super) struct Pacer {
    last_ms: Option<u64>,
    credit: u64,
    /// When to look for a segment to compact next (a full index scan).
    pub(super) next_search_ms: u64,
}

/// How long to wait before looking again when nothing needed compacting.
const SEARCH_INTERVAL_MS: u64 = 10 * 60 * 1000;

fn random_segment() -> Result<SegmentId, Error> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|_| Error::Random)?;
    Ok(SegmentId(b))
}

impl Store {
    /// The longest backup (session open to commit) among snapshots
    /// committed in the last 30 days.
    pub fn longest_recent_backup_ms(&self, now_ms: u64) -> Result<u64, Error> {
        let since = now_ms.saturating_sub(DURATION_WINDOW_MS);
        Ok(self
            .list_snapshots(None)?
            .iter()
            .filter(|m| m.committed_at.wall_ms >= since)
            .map(|m| m.committed_at.wall_ms.saturating_sub(m.opened_ms))
            .max()
            .unwrap_or(0))
    }

    /// Runs one collection. Refused while the grace period is not more than
    /// twice the longest recent backup; does nothing with cleanup disabled.
    pub fn collect_garbage(&mut self, now_ms: u64) -> Result<GcReport, Error> {
        if !self.cfg.cleanup {
            return Ok(GcReport::default());
        }
        if self.manifests_missing()? {
            return Err(Error::InvalidConfig(
                "snapshot manifests were lost with the index; cleanup stays off until they are restored",
            ));
        }
        let mut index_chunks = self.index_snapshot_chunks()?;
        index_chunks.extend(self.log_chunk_keys()?);
        let longest = self.longest_recent_backup_ms(now_ms)?;
        if self.cfg.gc_grace_ms <= longest.saturating_mul(2) {
            return Err(Error::InvalidConfig(
                "the cleanup grace period must exceed twice the longest backup of the last 30 days",
            ));
        }
        let gc_start = self.clock.tick(now_ms).wall_ms;
        let cutoff = gc_start.saturating_sub(self.cfg.gc_grace_ms);
        let mut report = GcReport {
            gc_start_ms: gc_start,
            ..GcReport::default()
        };
        let tx = self.db.begin_write()?;
        {
            let mut marks = tx.open_table(MARKS)?;
            for k in &index_chunks {
                marks.insert(k, ())?;
            }
            for table in [
                MANIFESTS,
                PINS,
                STAGED,
                super::rekey::REKEY_STAGED,
                super::rekey::KEPT,
            ] {
                let t = tx.open_table(table)?;
                for row in t.iter()? {
                    let key = row?.0.value();
                    let mut chunk = [0u8; 64];
                    chunk.copy_from_slice(&key[16..]);
                    marks.insert(chunk, ())?;
                }
            }
            let mut chunks = tx.open_table(CHUNKS)?;
            let mut doomed = Vec::new();
            for row in chunks.iter()? {
                let (k, v) = row?;
                let (key, loc) = (k.value(), v.value());
                let first_seen = u64::from_le_bytes(
                    loc[60..68]
                        .try_into()
                        .map_err(|_| Error::Corrupt("bad location"))?,
                );
                if first_seen < cutoff && marks.get(&key)?.is_none() {
                    report.freed_bytes += u64::from(decode_loc(&loc).framed_len);
                    doomed.push(key);
                }
            }
            for key in &doomed {
                chunks.remove(key)?;
            }
            report.deleted_count = doomed.len() as u64;
        }
        tx.delete_table(MARKS)?;
        self.save_clock(&tx)?;
        tx.commit()?;
        self.compaction.next_search_ms = 0;
        let entry = soor_log::pb::GcCompleted {
            gc_start_ms: report.gc_start_ms,
            freed_bytes: report.freed_bytes,
            deleted_count: report.deleted_count,
        };
        self.append_log(
            soor_log::entry::types::GC_COMPLETED,
            entry.encode_to_vec(),
            now_ms,
        )?;
        if report.deleted_count > 0 {
            tracing::info!(
                gc_start = report.gc_start_ms,
                deleted = report.deleted_count,
                freed_bytes = report.freed_bytes,
                "garbage collection completed"
            );
        }
        Ok(report)
    }

    /// Live framed bytes per sealed segment, and the segments' records.
    fn live_bytes(&self) -> Result<Vec<(SegmentId, SegmentRecord, u64)>, Error> {
        let tx = self.db.begin_read()?;
        let mut live: HashMap<SegmentId, u64> = HashMap::new();
        for row in tx.open_table(CHUNKS)?.iter()? {
            let loc = row?.1.value();
            *live.entry(loc_segment(&loc)).or_default() += u64::from(decode_loc(&loc).framed_len);
        }
        let mut out = Vec::new();
        for row in tx.open_table(SEGMENTS)?.iter()? {
            let (k, v) = row?;
            let rec = decode_record(v.value())?;
            if rec.state == SEG_SEALED {
                let id = SegmentId(k.value());
                let l = live.get(&id).copied().unwrap_or(0);
                out.push((id, rec, l));
            }
        }
        Ok(out)
    }

    /// The sealed segment most worth compacting: the lowest live share
    /// below half.
    pub fn compaction_candidate(&self) -> Result<Option<SegmentId>, Error> {
        Ok(self
            .live_bytes()?
            .into_iter()
            .filter(|(_, rec, live)| {
                live.saturating_mul(100) < rec.logical_len.saturating_mul(COMPACT_BELOW_PERCENT)
            })
            .min_by_key(|(id, rec, live)| {
                (
                    u128::from(*live) * 1_000_000 / u128::from(rec.logical_len.max(1)),
                    *id,
                )
            })
            .map(|(id, _, _)| id))
    }

    /// Rewrites one segment's live chunks into a new segment and retires
    /// it. A crash at any point leaves the old segment in use, and at most
    /// a tombstoned new one whose shards the sweep removes.
    pub fn compact(&mut self, id: SegmentId, now_ms: u64) -> Result<CompactReport, Error> {
        let rec = self.record(id)?.ok_or(Error::NotFound)?;
        if rec.state != SEG_SEALED {
            return Err(Error::NotFound);
        }
        let mut report = CompactReport::default();
        let old_bytes = u64::from(rec.shard_size) * u64::from(rec.k + rec.m);
        // Live copies in this segment, in offset order.
        let mut live: Vec<([u8; 64], [u8; LOC_LEN])> = {
            let tx = self.db.begin_read()?;
            let mut v = Vec::new();
            for row in tx.open_table(CHUNKS)?.iter()? {
                let (k, l) = row?;
                let loc = l.value();
                if loc_segment(&loc) == id {
                    v.push((k.value(), loc));
                }
            }
            v
        };
        live.sort_by_key(|(_, loc)| decode_loc(loc).offset);

        let new_id = if live.is_empty() {
            None
        } else {
            let logical = self.rebuild_logical(id, &rec)?.0;
            let mut chunks = Vec::new();
            let mut entries = Vec::new();
            for (_, loc) in &live {
                let l = decode_loc(loc);
                let start = usize::try_from(l.offset).map_err(|_| Error::Corrupt("bad offset"))?;
                let framed = logical
                    .get(start..start + l.framed_len as usize)
                    .ok_or(Error::Corrupt("chunk outside its segment"))?;
                segment::check_chunk(framed, &l.storage_hash)?;
                let header = soor_core::format::parse_framed(framed)?;
                entries.push(Entry {
                    chunk_id: header.chunk_id,
                    offset: chunks.len() as u64,
                    framed_len: l.framed_len,
                    storage_hash: l.storage_hash,
                });
                chunks.extend_from_slice(framed);
            }
            let new_id = random_segment()?;
            let logical = segment::logical_segment(new_id, &chunks, &entries)?;
            let candidates = self.candidates(now_ms, true);
            let layout = Layout::for_disks(candidates.iter().filter(|c| c.weight > 0).count())
                .ok_or(Error::NoSpace("no disk can take a segment"))?;
            let disks = disk::place(&self.seed, new_id, &candidates, layout.width())
                .ok_or(Error::NoSpace("not enough disks with free space"))?;
            let shard_size = u32::try_from(layout.shard_size(logical.len()))
                .map_err(|_| Error::Corrupt("shard too large"))?;
            let new_rec = SegmentRecord {
                state: SEG_DELETED, // not live until the switch below
                priority: rec.priority,
                opened_ms: now_ms,
                buffer_disks: Vec::new(),
                k: u32::from(layout.k),
                m: u32::from(layout.m),
                logical_len: logical.len() as u64,
                shard_size,
                shard_disks: disks.iter().map(|d| d.0.to_vec()).collect(),
            };
            self.save_record(new_id, &new_rec)?;
            for (i, (bytes, d)) in ec::encode(layout, &logical)?.iter().zip(&disks).enumerate() {
                let info = ShardInfo {
                    segment: new_id,
                    layout,
                    index: u8::try_from(i).map_err(|_| Error::Corrupt("too many shards"))?,
                    shard_size,
                    logical_len: logical.len() as u64,
                };
                if let Err(e) = self.write_shard(d, &info, bytes) {
                    self.disks.note_io_error(d, now_ms);
                    return Err(e);
                }
            }
            report.bytes += u64::from(shard_size) * layout.width() as u64;
            report.moved_chunks = entries.len() as u64;

            // The switch: new segment live, chunks moved, old one retired.
            let tx = self.db.begin_write()?;
            {
                let mut segs = tx.open_table(SEGMENTS)?;
                let live_rec = SegmentRecord {
                    state: SEG_SEALED,
                    ..new_rec
                };
                segs.insert(new_id.0, live_rec.encode_to_vec().as_slice())?;
                let mut t = tx.open_table(CHUNKS)?;
                for ((key, old), e) in live.iter().zip(&entries) {
                    // Only copies still pointing at the old segment move.
                    let still = t.get(key)?.map(|v| v.value());
                    if still.as_ref() != Some(old) {
                        continue;
                    }
                    let mut loc = *old;
                    loc[..16].copy_from_slice(&new_id.0);
                    loc[16..24].copy_from_slice(&e.offset.to_le_bytes());
                    t.insert(key, loc)?;
                }
            }
            Self::retire_in(&tx, id, &rec)?;
            tx.commit()?;
            Some(new_id)
        };
        if new_id.is_none() {
            let tx = self.db.begin_write()?;
            {
                // Nothing may have become live meanwhile; the &mut store
                // excludes writers, so the segment is still empty.
                Self::retire_in(&tx, id, &rec)?;
            }
            tx.commit()?;
        }
        for (i, d) in disk_ids(&rec.shard_disks).iter().enumerate() {
            if let (Some(disk), Ok(i)) = (
                self.disks.get(d).filter(|d| d.is_healthy()),
                u8::try_from(i),
            ) {
                let _ = disk.store.delete(&disk::shard_name(id, i));
            }
        }
        report.bytes += old_bytes;
        report.compacted = Some((id, new_id));
        Ok(report)
    }

    /// Marks a segment deleted (a tombstone the sweep acts on).
    fn retire_in(
        tx: &redb::WriteTransaction,
        id: SegmentId,
        rec: &SegmentRecord,
    ) -> Result<(), Error> {
        let dead = SegmentRecord {
            state: SEG_DELETED,
            ..rec.clone()
        };
        tx.open_table(SEGMENTS)?
            .insert(id.0, dead.encode_to_vec().as_slice())?;
        Ok(())
    }

    /// Compacts at most one segment, paced to the compaction rate. Meant
    /// to be called every second or so.
    pub fn compact_step(&mut self, now_ms: u64) -> Result<CompactReport, Error> {
        let elapsed = self
            .compaction
            .last_ms
            .map_or(0, |t| now_ms.saturating_sub(t).min(MAX_GAP_MS));
        self.compaction.last_ms = Some(now_ms);
        if !self.cfg.cleanup {
            return Ok(CompactReport::default());
        }
        let earned = self.cfg.compaction_rate.saturating_mul(elapsed) / 1000;
        self.compaction.credit = self.compaction.credit.saturating_add(earned);
        if now_ms < self.compaction.next_search_ms {
            return Ok(CompactReport::default());
        }
        let Some(id) = self.compaction_candidate()? else {
            self.compaction.credit = 0;
            self.compaction.next_search_ms = now_ms.saturating_add(SEARCH_INTERVAL_MS);
            return Ok(CompactReport::default());
        };
        let rec = self.record(id)?.ok_or(Error::NotFound)?;
        // Reading the old shards plus writing at most as much again.
        let cost = u64::from(rec.shard_size) * u64::from(rec.k + rec.m) * 2;
        if self.compaction.credit < cost {
            return Ok(CompactReport::default());
        }
        let r = self.compact(id, now_ms)?;
        self.compaction.next_search_ms = now_ms;
        self.compaction.credit = self.compaction.credit.saturating_sub(r.bytes);
        Ok(r)
    }
}
