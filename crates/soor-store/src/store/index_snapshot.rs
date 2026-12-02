//! Index snapshots, and rebuilding a lost index from them and the disks.
//!
//! Every hour the DR writes its durable index tables (chunk locations,
//! segment records, committed snapshots and their manifests, series
//! policies, clock) as signed parts plus a signed head, stored as chunks in
//! its own segments like any data. Every disk label points at the newest
//! head. The newest two snapshots are kept; older ones are freed by GC.
//!
//! When the DR opens with an empty index while its disks hold data, it
//! restores the newest snapshot it can read and verify, then brings the
//! index up to date from the disks: shard footers give every segment's
//! layout and placement, and segments the snapshot does not know are read
//! and their chunks indexed. Without a usable snapshot the index is
//! rebuilt from the disks alone; snapshot manifests cannot be recovered
//! that way, so garbage collection and retention stay off ("manifests
//! missing") until they are restored.

use std::collections::{HashMap, HashSet};

use prost::Message;
use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata};
use soor_core::signed::{self, MAX_PAYLOAD};
use soor_core::{ChunkPtr, Kind, NodeKey};

use super::{
    CHUNKS, Error, LOC_LEN, MANIFESTS, META, META_CLOCK, REF_KEY, SEG_DELETED, SEG_OPEN,
    SEG_SEALED, SEGMENTS, SERIES, SNAPSHOTS, Store, decode_loc, decode_record, encode_loc,
    loc_segment, ptr_of,
};
use crate::disk::{self, DiskId, ShardStore};
use crate::ec::{self, FOOTER_LEN, Layout, ShardInfo};
use crate::pb::{
    ChunkPlace, IndexHead, IndexPart, IndexRow, IndexSnapshotRef, IndexSnapshots, SegmentRecord,
};
use crate::segment::{self, SegmentId};

const META_INDEX: &str = "index_snapshots";
const META_MANIFESTS_MISSING: &str = "manifests_missing";
/// Snapshots kept.
const KEEP: usize = 2;
/// Encoded rows per part stay below this, leaving room for the part header.
const PART_TARGET: usize = MAX_PAYLOAD - 64 * 1024;

const T_CHUNKS: u32 = 1;
const T_SEGMENTS: u32 = 2;
const T_SNAPSHOTS: u32 = 3;
const T_MANIFESTS: u32 = 4;
const T_SERIES: u32 = 5;
const T_META: u32 = 6;
const T_LOG: u32 = 7;
const T_LOG_MEMBERSHIP: u32 = 8;

/// What writing a snapshot did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IndexSnapshotReport {
    pub seq: u64,
    pub parts: usize,
    pub rows: u64,
}

/// How a lost index was rebuilt.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreReport {
    /// Sequence number of the snapshot restored; 0 when rebuilt from the
    /// disks alone.
    pub from_seq: u64,
    /// Segments read because the snapshot did not know them.
    pub scanned_segments: usize,
    /// Chunk copies indexed from those segments.
    pub indexed_chunks: usize,
    /// Snapshot manifests could not be recovered: cleanup stays off.
    pub manifests_missing: bool,
    /// Segments found compacted since the snapshot.
    pub moved_from: HashSet<SegmentId>,
}

/// Shard and buffer files found on the healthy disks, by segment.
#[derive(Default)]
struct Inventory {
    shards: HashMap<SegmentId, Vec<(DiskId, u8)>>,
    buffers: HashMap<SegmentId, Vec<DiskId>>,
}

fn place_ptr(p: &ChunkPlace) -> Result<ChunkPtr, Error> {
    p.ptr
        .as_ref()
        .and_then(|c| ChunkPtr::try_from(c).ok())
        .ok_or(Error::Corrupt("bad chunk place"))
}

fn place_segment(p: &ChunkPlace) -> Result<SegmentId, Error> {
    Ok(SegmentId(
        p.segment
            .as_slice()
            .try_into()
            .map_err(|_| Error::Corrupt("bad chunk place"))?,
    ))
}

impl Store {
    fn kept_snapshots(&self) -> Result<IndexSnapshots, Error> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(META)?;
        t.get(META_INDEX)?
            .map(|v| IndexSnapshots::decode(v.value()))
            .transpose()
            .map_err(|_| Error::Corrupt("malformed index snapshot list"))
            .map(Option::unwrap_or_default)
    }

    /// Chunk copies of the kept index snapshots (GC roots).
    pub(super) fn index_snapshot_chunks(&self) -> Result<Vec<[u8; 64]>, Error> {
        let mut out = Vec::new();
        for r in self.kept_snapshots()?.kept {
            for c in &r.chunks {
                out.push(
                    ChunkPtr::try_from(c)
                        .map_err(|_| Error::Corrupt("bad index snapshot chunk"))?
                        .key(),
                );
            }
        }
        Ok(out)
    }

    /// Whether snapshot manifests were lost with the index (cleanup off).
    pub fn manifests_missing(&self) -> Result<bool, Error> {
        let tx = self.db.begin_read()?;
        Ok(tx.open_table(META)?.get(META_MANIFESTS_MISSING)?.is_some())
    }

    /// Where a stored copy is, from the index.
    fn place_of(&self, ptr: &ChunkPtr) -> Result<ChunkPlace, Error> {
        let tx = self.db.begin_read()?;
        let loc = tx
            .open_table(CHUNKS)?
            .get(&ptr.key())?
            .map(|v| v.value())
            .ok_or(Error::Corrupt("index snapshot chunk not stored"))?;
        let l = decode_loc(&loc);
        Ok(ChunkPlace {
            ptr: Some((*ptr).into()),
            segment: l.segment.0.to_vec(),
            offset: l.offset,
            framed_len: l.framed_len,
        })
    }

    /// Stores signed chunks durably: written, then sealed into shards.
    fn store_signed(&mut self, framed: &[Vec<u8>], now_ms: u64) -> Result<(), Error> {
        for batch in framed.chunks(16) {
            let refs: Vec<&[u8]> = batch.iter().map(Vec::as_slice).collect();
            self.put_batch(&refs, 0, now_ms)?;
        }
        self.seal_slot(0, 0, now_ms)
    }

    /// Writes an index snapshot signed with the DR's key, points every
    /// healthy disk's label at it, and keeps the newest two.
    pub fn write_index_snapshot(
        &mut self,
        key: &NodeKey,
        now_ms: u64,
    ) -> Result<IndexSnapshotReport, Error> {
        let mut kept = self.kept_snapshots()?;
        let seq = kept.kept.iter().map(|r| r.seq).max().unwrap_or(0) + 1;
        let stamp = self.clock.tick(now_ms);
        let dr_id = self.node.to_vec();
        let new_part = |part: u32| IndexPart {
            dr_id: dr_id.clone(),
            seq,
            hlc_wall_ms: stamp.wall_ms,
            hlc_logical: stamp.logical,
            part,
            rows: Vec::new(),
        };

        // One consistent read of every durable table, cut into parts.
        let mut sealed = Vec::new();
        let mut rows = 0u64;
        {
            let tx = self.db.begin_read()?;
            let mut part = new_part(0);
            let mut size = 0usize;
            let mut push = |row: IndexRow, part: &mut IndexPart| -> Result<(), Error> {
                let n = row.encoded_len() + 8;
                if size + n > PART_TARGET && !part.rows.is_empty() {
                    let next = new_part(part.part + 1);
                    let done = std::mem::replace(part, next);
                    sealed.push(key.seal_signed(Kind::IndexSnapshot, &done.encode_to_vec())?);
                    size = 0;
                }
                size += n;
                rows += 1;
                part.rows.push(row);
                Ok(())
            };
            let row = |table, key: &[u8], value: &[u8]| IndexRow {
                table,
                key: key.to_vec(),
                value: value.to_vec(),
            };
            for r in tx.open_table(CHUNKS)?.iter()? {
                let (k, v) = r?;
                push(row(T_CHUNKS, &k.value(), &v.value()), &mut part)?;
            }
            for r in tx.open_table(SEGMENTS)?.iter()? {
                let (k, v) = r?;
                push(row(T_SEGMENTS, &k.value(), v.value()), &mut part)?;
            }
            for r in tx.open_table(SNAPSHOTS)?.iter()? {
                let (k, v) = r?;
                push(row(T_SNAPSHOTS, &k.value(), v.value()), &mut part)?;
            }
            for r in tx.open_table(MANIFESTS)?.iter()? {
                let (k, _) = r?;
                push(row(T_MANIFESTS, &k.value(), &[]), &mut part)?;
            }
            for r in tx.open_table(SERIES)?.iter()? {
                let (k, v) = r?;
                push(row(T_SERIES, &k.value(), v.value()), &mut part)?;
            }
            for r in tx.open_table(super::log::LOG)?.iter()? {
                let (k, v) = r?;
                push(row(T_LOG, &k.value(), &v.value()), &mut part)?;
            }
            for r in tx.open_table(super::log::LOG_MEMBERSHIP)?.iter()? {
                let (k, v) = r?;
                push(row(T_LOG_MEMBERSHIP, &k.value(), &v.value()), &mut part)?;
            }
            let meta = tx.open_table(META)?;
            if let Some(v) = meta.get(META_CLOCK)? {
                push(row(T_META, META_CLOCK.as_bytes(), v.value()), &mut part)?;
            }
            if !part.rows.is_empty() || sealed.is_empty() {
                sealed.push(key.seal_signed(Kind::IndexSnapshot, &part.encode_to_vec())?);
            }
        }
        let framed: Vec<Vec<u8>> = sealed.iter().map(|s| s.framed.clone()).collect();
        self.store_signed(&framed, now_ms)?;
        let mut places = Vec::with_capacity(sealed.len());
        for s in &sealed {
            places.push(self.place_of(&s.ptr())?);
        }
        let head = IndexHead {
            dr_id: self.node.to_vec(),
            seq,
            hlc_wall_ms: stamp.wall_ms,
            hlc_logical: stamp.logical,
            parts: places,
            rows,
        };
        let head_chunk = key.seal_signed(Kind::IndexSnapshot, &head.encode_to_vec())?;
        self.store_signed(std::slice::from_ref(&head_chunk.framed), now_ms)?;
        let head_place = self.place_of(&head_chunk.ptr())?;
        let entry = soor_log::pb::IndexSnapshot {
            head: Some(head_chunk.ptr().into()),
            seq,
            covered_until_ms: stamp.wall_ms,
        };
        self.append_log(
            soor_log::entry::types::INDEX_SNAPSHOT,
            entry.encode_to_vec(),
            now_ms,
        )?;

        let mut chunks: Vec<_> = sealed.iter().map(|s| s.ptr().into()).collect();
        chunks.push(head_chunk.ptr().into());
        kept.kept.push(IndexSnapshotRef {
            seq,
            head: Some(head_place.clone()),
            chunks,
        });
        kept.kept.sort_by_key(|r| r.seq);
        while kept.kept.len() > KEEP {
            kept.kept.remove(0);
        }
        let tx = self.db.begin_write()?;
        tx.open_table(META)?
            .insert(META_INDEX, kept.encode_to_vec().as_slice())?;
        self.save_clock(&tx)?;
        tx.commit()?;

        for d in self.disks.healthy() {
            if let Ok(Some(mut label)) = d.store.read_label() {
                label.index_seq = seq;
                label.index_head = Some(head_place.clone());
                d.store.write_label(&label)?;
            }
        }
        Ok(IndexSnapshotReport {
            seq,
            parts: sealed.len(),
            rows,
        })
    }

    // ---- restore -----------------------------------------------------------

    fn inventory(&self) -> Result<Inventory, Error> {
        let mut inv = Inventory::default();
        for d in self.disks.healthy() {
            let Some(id) = d.id else { continue };
            for name in d.store.list()? {
                let Some((hex, suffix)) = name.split_once('.') else {
                    continue;
                };
                let Some(seg) = super::rebuild::parse_segment(hex) else {
                    continue;
                };
                if suffix == "buf" {
                    inv.buffers.entry(seg).or_default().push(id);
                } else if let Ok(i) = suffix.parse::<u8>() {
                    inv.shards.entry(seg).or_default().push((id, i));
                }
            }
        }
        Ok(inv)
    }

    /// A segment's record as its shard footers describe it (placement and
    /// layout; priority and age unknown).
    fn record_from_disks(
        &self,
        seg: SegmentId,
        files: &[(DiskId, u8)],
    ) -> Result<Option<SegmentRecord>, Error> {
        let mut found: Vec<(ShardInfo, DiskId)> = Vec::new();
        for (disk, i) in files {
            let Some(d) = self.disks.get(disk).filter(|d| d.is_healthy()) else {
                continue;
            };
            let name = disk::shard_name(seg, *i);
            let Ok(len) = d.store.len(&name) else {
                continue;
            };
            let at = len.saturating_sub((FOOTER_LEN + ec::CHECKSUM_LEN) as u64);
            let Ok(footer) = d.store.read_range(&name, at, FOOTER_LEN) else {
                continue;
            };
            if let Ok(info) = ec::parse_footer(&footer)
                && info.segment == seg
                && info.index == *i
            {
                found.push((info, *disk));
            }
        }
        // The layout most shards agree on.
        let mut votes: HashMap<(u8, u8, u32, u64), usize> = HashMap::new();
        for (info, _) in &found {
            *votes
                .entry((
                    info.layout.k,
                    info.layout.m,
                    info.shard_size,
                    info.logical_len,
                ))
                .or_default() += 1;
        }
        let Some(((k, m, shard_size, logical_len), _)) =
            votes.into_iter().max_by_key(|(key, n)| (*n, *key))
        else {
            return Ok(None);
        };
        let layout = Layout::new(k, m)?;
        let mut disks = vec![Vec::new(); layout.width()];
        for (info, disk) in &found {
            if (info.layout, info.shard_size, info.logical_len) == (layout, shard_size, logical_len)
                && let Some(slot) = disks.get_mut(usize::from(info.index))
                && slot.is_empty()
            {
                *slot = disk.0.to_vec();
            }
        }
        // A shard with no copy is placed on no disk; reads treat it as lost.
        for slot in &mut disks {
            if slot.is_empty() {
                *slot = vec![0u8; 16];
            }
        }
        Ok(Some(SegmentRecord {
            state: SEG_SEALED,
            priority: 1,
            opened_ms: 0,
            buffer_disks: Vec::new(),
            k: u32::from(k),
            m: u32::from(m),
            logical_len,
            shard_size,
            shard_disks: disks,
        }))
    }

    /// Reads one chunk without the index, from its segment's shards.
    fn read_place(&self, place: &ChunkPlace, inv: &Inventory) -> Result<Vec<u8>, Error> {
        let seg = place_segment(place)?;
        let files = inv
            .shards
            .get(&seg)
            .ok_or(Error::Corrupt("index snapshot segment not found"))?;
        let rec = self
            .record_from_disks(seg, files)?
            .ok_or(Error::Corrupt("index snapshot segment not readable"))?;
        let logical = self.rebuild_logical(seg, &rec)?.0;
        let start = usize::try_from(place.offset).map_err(|_| Error::Corrupt("bad offset"))?;
        let framed = logical
            .get(start..start + place.framed_len as usize)
            .ok_or(Error::Corrupt("chunk outside its segment"))?
            .to_vec();
        let ptr = place_ptr(place)?;
        segment::check_chunk(&framed, &ptr.hash)?;
        Ok(framed)
    }

    /// Verifies a signed index chunk as written by this DR.
    fn open_own(&self, framed: &[u8]) -> Result<Vec<u8>, Error> {
        let v = signed::open_signed(framed)?;
        if v.signer != self.node || v.kind != Kind::IndexSnapshot {
            return Err(Error::Corrupt("index snapshot not signed by this DR"));
        }
        Ok(v.payload)
    }

    /// Loads one snapshot's rows into the (empty) index. Returns its
    /// sequence number and chunks.
    fn load_snapshot(
        &mut self,
        head_place: &ChunkPlace,
        inv: &Inventory,
    ) -> Result<(u64, Vec<ChunkPtr>), Error> {
        let head = IndexHead::decode(
            self.open_own(&self.read_place(head_place, inv)?)?
                .as_slice(),
        )
        .map_err(|_| Error::Corrupt("malformed index snapshot head"))?;
        let mut chunks = vec![place_ptr(head_place)?];
        if head.dr_id != self.node {
            return Err(Error::Corrupt("index snapshot of another DR"));
        }
        let mut parts = Vec::with_capacity(head.parts.len());
        for (i, p) in head.parts.iter().enumerate() {
            let part = IndexPart::decode(self.open_own(&self.read_place(p, inv)?)?.as_slice())
                .map_err(|_| Error::Corrupt("malformed index snapshot part"))?;
            if part.seq != head.seq || part.part as usize != i || part.dr_id != self.node {
                return Err(Error::Corrupt(
                    "index snapshot part does not match its head",
                ));
            }
            chunks.push(place_ptr(p)?);
            parts.push(part);
        }
        let tx = self.db.begin_write()?;
        {
            let mut chunks = tx.open_table(CHUNKS)?;
            let mut segs = tx.open_table(SEGMENTS)?;
            let mut snaps = tx.open_table(SNAPSHOTS)?;
            let mut manifests = tx.open_table(MANIFESTS)?;
            let mut series = tx.open_table(SERIES)?;
            let mut meta = tx.open_table(META)?;
            let mut log = tx.open_table(super::log::LOG)?;
            let mut membership = tx.open_table(super::log::LOG_MEMBERSHIP)?;
            let bad = || Error::Corrupt("malformed index snapshot row");
            for row in parts.iter().flat_map(|p| &p.rows) {
                let k = row.key.as_slice();
                match row.table {
                    T_CHUNKS => {
                        let key: [u8; 64] = k.try_into().map_err(|_| bad())?;
                        let v: [u8; LOC_LEN] =
                            row.value.as_slice().try_into().map_err(|_| bad())?;
                        chunks.insert(&key, v)?;
                    }
                    T_SEGMENTS => {
                        let key: [u8; 16] = k.try_into().map_err(|_| bad())?;
                        segs.insert(key, row.value.as_slice())?;
                    }
                    T_SNAPSHOTS => {
                        let key: [u8; 16] = k.try_into().map_err(|_| bad())?;
                        snaps.insert(&key, row.value.as_slice())?;
                    }
                    T_MANIFESTS => {
                        let key: [u8; REF_KEY] = k.try_into().map_err(|_| bad())?;
                        manifests.insert(key, ())?;
                    }
                    T_SERIES => {
                        let key: [u8; 48] = k.try_into().map_err(|_| bad())?;
                        series.insert(&key, row.value.as_slice())?;
                    }
                    T_LOG => {
                        let key: [u8; 40] = k.try_into().map_err(|_| bad())?;
                        let v: [u8; 64] = row.value.as_slice().try_into().map_err(|_| bad())?;
                        log.insert(key, v)?;
                    }
                    T_LOG_MEMBERSHIP => {
                        let key: [u8; 52] = k.try_into().map_err(|_| bad())?;
                        let v: [u8; 64] = row.value.as_slice().try_into().map_err(|_| bad())?;
                        membership.insert(key, v)?;
                    }
                    T_META if k == META_CLOCK.as_bytes() => {
                        meta.insert(META_CLOCK, row.value.as_slice())?;
                    }
                    _ => return Err(bad()),
                }
            }
        }
        tx.commit()?;
        Ok((head.seq, chunks))
    }

    fn clear_index(&self) -> Result<(), Error> {
        let tx = self.db.begin_write()?;
        tx.open_table(CHUNKS)?.retain(|_, _| false)?;
        tx.open_table(SEGMENTS)?.retain(|_, _| false)?;
        tx.open_table(SNAPSHOTS)?.retain(|_, _| false)?;
        tx.open_table(MANIFESTS)?.retain(|_, _| false)?;
        tx.open_table(SERIES)?.retain(|_, _| false)?;
        tx.open_table(super::log::LOG)?.retain(|_, _| false)?;
        tx.open_table(super::log::LOG_MEMBERSHIP)?
            .retain(|_, _| false)?;
        tx.commit()?;
        Ok(())
    }

    /// Whether the index is empty while the disks hold data.
    pub(super) fn index_lost(&self) -> Result<bool, Error> {
        {
            let tx = self.db.begin_read()?;
            if !tx.open_table(SEGMENTS)?.is_empty()? || !tx.open_table(CHUNKS)?.is_empty()? {
                return Ok(false);
            }
        }
        let inv = self.inventory()?;
        Ok(!inv.shards.is_empty() || !inv.buffers.is_empty())
    }

    /// Rebuilds a lost index: the newest readable snapshot, then the disks.
    pub fn restore_index(&mut self, now_ms: u64) -> Result<RestoreReport, Error> {
        let inv = self.inventory()?;
        let mut report = RestoreReport::default();
        let mut heads: Vec<(u64, ChunkPlace)> = Vec::new();
        for d in self.disks.healthy() {
            if let Ok(Some(l)) = d.store.read_label()
                && let Some(h) = l.index_head
                && l.index_seq > 0
            {
                heads.push((l.index_seq, h));
            }
        }
        heads.sort_by_key(|(seq, _)| std::cmp::Reverse(*seq));
        heads.dedup_by_key(|(seq, _)| *seq);
        for (seq, head) in &heads {
            match self.load_snapshot(head, &inv) {
                Ok((s, chunks)) => {
                    report.from_seq = s;
                    // Kept as a GC root until newer snapshots exist.
                    let kept = IndexSnapshots {
                        kept: vec![IndexSnapshotRef {
                            seq: *seq,
                            head: Some(head.clone()),
                            chunks: chunks.into_iter().map(Into::into).collect(),
                        }],
                    };
                    let tx = self.db.begin_write()?;
                    tx.open_table(META)?
                        .insert(META_INDEX, kept.encode_to_vec().as_slice())?;
                    tx.commit()?;
                    break;
                }
                Err(e) => {
                    tracing::warn!(seq, error = %e, "index snapshot unusable");
                    self.clear_index()?;
                }
            }
        }
        report.manifests_missing = report.from_seq == 0;
        self.reconcile_with_disks(&inv, now_ms, &mut report)?;
        if report.manifests_missing {
            let tx = self.db.begin_write()?;
            tx.open_table(META)?
                .insert(META_MANIFESTS_MISSING, [1u8].as_slice())?;
            tx.commit()?;
        }
        tracing::warn!(
            from_seq = report.from_seq,
            scanned = report.scanned_segments,
            indexed = report.indexed_chunks,
            manifests_missing = report.manifests_missing,
            "index rebuilt"
        );
        Ok(report)
    }

    /// Brings restored records in line with the disks, and indexes the
    /// segments the snapshot did not know.
    fn reconcile_with_disks(
        &mut self,
        inv: &Inventory,
        now_ms: u64,
        report: &mut RestoreReport,
    ) -> Result<(), Error> {
        let known: HashMap<SegmentId, SegmentRecord> = {
            let tx = self.db.begin_read()?;
            let mut m = HashMap::new();
            for row in tx.open_table(SEGMENTS)?.iter()? {
                let (k, v) = row?;
                m.insert(SegmentId(k.value()), decode_record(v.value())?);
            }
            m
        };
        let all_healthy = self.disks.disks().iter().all(|d| d.is_healthy());
        // Sealed segments that cannot be read from the disks now (fewer
        // than k shards found): their chunks may have moved (compaction)
        // into a segment found on the disks.
        let gone: HashSet<SegmentId> = known
            .iter()
            .filter(|(seg, rec)| {
                rec.state == SEG_SEALED
                    && !inv.buffers.contains_key(seg)
                    && inv.shards.get(seg).map_or(0, Vec::len) < rec.k as usize
            })
            .map(|(seg, _)| *seg)
            .collect();
        // Known segments: placement from the disks; vanished ones retired.
        for (seg, rec) in &known {
            // Buffer copies left: still open (a seal may have been cut short).
            let open = inv.buffers.contains_key(seg);
            match (rec.state, inv.shards.get(seg)) {
                (SEG_OPEN, _) if open => {
                    let mut r = rec.clone();
                    r.buffer_disks = inv
                        .buffers
                        .get(seg)
                        .map(|v| v.iter().map(|d| d.0.to_vec()).collect())
                        .unwrap_or_default();
                    self.save_record(*seg, &r)?;
                }
                (SEG_SEALED | SEG_OPEN, Some(files)) => {
                    if let Some(mut fresh) = self.record_from_disks(*seg, files)? {
                        fresh.priority = rec.priority;
                        fresh.opened_ms = rec.opened_ms;
                        if rec.state == SEG_OPEN {
                            // Sealed after the snapshot: its chunks may be new.
                            self.index_segment(*seg, &fresh, &gone, now_ms, report)?;
                        }
                        self.save_record(*seg, &fresh)?;
                    }
                }
                (SEG_SEALED, None) if all_healthy => {
                    let mut r = rec.clone();
                    r.state = SEG_DELETED;
                    self.save_record(*seg, &r)?;
                }
                _ => {}
            }
        }
        // Segments the snapshot did not know.
        for (seg, files) in &inv.shards {
            if known.contains_key(seg) || inv.buffers.contains_key(seg) {
                continue;
            }
            if let Some(rec) = self.record_from_disks(*seg, files)? {
                self.index_segment(*seg, &rec, &gone, now_ms, report)?;
                self.save_record(*seg, &rec)?;
            }
        }
        // An unreadable segment some of whose chunks turned up in a newer
        // segment was compacted after the snapshot: compaction moves every
        // live copy, so copies still pointing at it had been collected.
        // One no copy points at is retired too.
        if !gone.is_empty() {
            let mut used: HashSet<SegmentId> = HashSet::new();
            let tx = self.db.begin_write()?;
            {
                let mut t = tx.open_table(CHUNKS)?;
                let compacted = &report.moved_from;
                t.retain(|_, loc| !compacted.contains(&loc_segment(&loc)))?;
                for row in t.iter()? {
                    let seg = loc_segment(&row?.1.value());
                    if gone.contains(&seg) {
                        used.insert(seg);
                    }
                }
            }
            tx.commit()?;
            for seg in gone.difference(&used) {
                if let Some(rec) = known.get(seg) {
                    let mut r = rec.clone();
                    r.state = SEG_DELETED;
                    self.save_record(*seg, &r)?;
                }
            }
        }
        // Open buffers of segments the index does not know: recovered on
        // open like any open segment.
        for (seg, disks) in &inv.buffers {
            if known.contains_key(seg) {
                continue;
            }
            self.save_record(
                *seg,
                &SegmentRecord {
                    state: SEG_OPEN,
                    priority: 1,
                    opened_ms: now_ms,
                    buffer_disks: disks.iter().map(|d| d.0.to_vec()).collect(),
                    ..SegmentRecord::default()
                },
            )?;
        }
        Ok(())
    }

    /// Reads a sealed segment and indexes its chunks: copies the index does
    /// not know, or knows in a segment that is gone.
    fn index_segment(
        &mut self,
        seg: SegmentId,
        rec: &SegmentRecord,
        gone: &HashSet<SegmentId>,
        now_ms: u64,
        report: &mut RestoreReport,
    ) -> Result<(), Error> {
        let Ok((logical, _)) = self.rebuild_logical(seg, rec) else {
            tracing::error!(segment = %seg.hex(), "segment unreadable while rebuilding the index");
            return Ok(());
        };
        let Ok(entries) = segment::parse_logical(seg, &logical) else {
            tracing::error!(segment = %seg.hex(), "segment invalid while rebuilding the index");
            return Ok(());
        };
        report.scanned_segments += 1;
        let priority = u8::try_from(rec.priority).unwrap_or(1);
        let tx = self.db.begin_write()?;
        super::log::index_log_frames(&tx, &logical, &entries)?;
        {
            let mut t = tx.open_table(CHUNKS)?;
            for e in &entries {
                let key = ptr_of(e).key();
                let replace = match t.get(&key)?.map(|v| v.value()) {
                    None => true,
                    Some(old) => gone.contains(&loc_segment(&old)),
                };
                if replace {
                    if let Some(old) = t.get(&key)?.map(|v| v.value()) {
                        report.moved_from.insert(loc_segment(&old));
                    }
                    t.insert(&key, encode_loc(seg, e, now_ms, priority))?;
                    report.indexed_chunks += 1;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }
}
