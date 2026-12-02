//! Rebuilding segments that lost shards, and removing shards no segment
//! uses any more.
//!
//! A shard is lost when its disk is dead, or has been absent from the
//! configured disks for longer than the missing timeout. Lost shards are
//! rewritten from the surviving ones onto other disks in the same layout.
//! When too few disks are left for the segment's width, the segment is
//! re-encoded into the layout for the disks left: all its new shards are
//! written, the segment record is switched in one transaction, and only
//! then are the old shards deleted. Chunk locations never change.
//!
//! Damaged shards on healthy disks are rewritten in place.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

use super::{
    CHUNKS, Error, LOC_LEN, SEG_DELETED, SEG_OPEN, SEG_SEALED, SEGMENTS, Store, decode_record,
    disk_ids, loc_segment,
};
use crate::disk::{self, Candidate, DiskId, DiskState, MISSING_TIMEOUT_MS, ShardStore};
use crate::ec::{self, Layout, ShardInfo};
use crate::pb::SegmentRecord;
use crate::segment::{self, SegmentId};
use redb::{ReadableDatabase, ReadableTable};

/// Most segments rebuilt at once.
const MAX_CONCURRENT: usize = 16;

/// What a rebuild pass did, by segment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RebuildReport {
    /// Lost or damaged shards rewritten in the segment's own layout.
    pub rebuilt: Vec<SegmentId>,
    /// Re-encoded into a narrower layout for the disks left.
    pub reencoded: Vec<SegmentId>,
    /// Cannot be rebuilt now (too few disks, no space, or a write failed);
    /// still readable, retried later.
    pub waiting: Vec<SegmentId>,
    /// Fewer good shards than the layout needs.
    pub unreadable: Vec<SegmentId>,
    /// Segments still queued after this pass.
    pub remaining: usize,
}

/// What an orphan sweep did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// Shard and buffer files no segment uses, removed.
    pub removed: usize,
    /// Files of segments the index does not know, kept.
    pub unknown: usize,
}

enum Outcome {
    Nothing,
    /// New record; old shards to delete once it is saved.
    Done {
        rec: SegmentRecord,
        delete: Vec<(DiskId, u8)>,
        reencoded: bool,
    },
    Waiting,
    Unreadable,
    WriteFailed(DiskId),
}

fn layout_of(rec: &SegmentRecord) -> Result<Layout, Error> {
    Layout::new(
        u8::try_from(rec.k).map_err(|_| Error::Corrupt("bad layout"))?,
        u8::try_from(rec.m).map_err(|_| Error::Corrupt("bad layout"))?,
    )
}

/// Gives each chosen disk a shard index so that no disk receives the index
/// of a shard it already holds for the segment: the old shard keeps its
/// file name until the new record is saved. Always possible with two or
/// more disks, since each disk holds at most one old shard.
fn assign_indices(disks: &[DiskId], old: &[DiskId]) -> Option<Vec<u8>> {
    let n = disks.len();
    let allowed = |p: usize, i: usize| old.get(i) != disks.get(p);
    // Kuhn's augmenting paths: owner[i] = disk position holding index i.
    let mut owner: Vec<Option<usize>> = vec![None; n];
    fn augment(
        p: usize,
        seen: &mut [bool],
        owner: &mut [Option<usize>],
        allowed: &dyn Fn(usize, usize) -> bool,
    ) -> bool {
        for i in 0..owner.len() {
            if !allowed(p, i) || seen.get(i) != Some(&false) {
                continue;
            }
            if let Some(s) = seen.get_mut(i) {
                *s = true;
            }
            let held = owner.get(i).copied().flatten();
            if held.is_none_or(|q| augment(q, seen, owner, allowed)) {
                if let Some(o) = owner.get_mut(i) {
                    *o = Some(p);
                }
                return true;
            }
        }
        false
    }
    for p in 0..n {
        let mut seen = vec![false; n];
        if !augment(p, &mut seen, &mut owner, &allowed) {
            return None;
        }
    }
    let mut out = vec![0u8; n];
    for (i, o) in owner.iter().enumerate() {
        *out.get_mut((*o)?)? = u8::try_from(i).ok()?;
    }
    Some(out)
}

impl Store {
    /// Whether the shards on `id` count as lost: the disk is dead, or has
    /// been missing or absent past the timeout. Starts the clock for a disk
    /// seen absent for the first time.
    fn disk_lost(&mut self, id: &DiskId, now_ms: u64) -> bool {
        match self.disks.get(id).map(|d| d.state) {
            Some(DiskState::Healthy) => false,
            Some(DiskState::Missing { since_ms }) => {
                now_ms.saturating_sub(since_ms) >= MISSING_TIMEOUT_MS
            }
            Some(_) => true,
            None => {
                let since = *self.absent.entry(*id).or_insert(now_ms);
                now_ms.saturating_sub(since) >= MISSING_TIMEOUT_MS
            }
        }
    }

    /// Sealed segments with lost shards, most urgent first: most shards
    /// lost, then priority (a segment takes the highest priority of its
    /// chunks), then oldest.
    pub fn rebuild_queue(&mut self, now_ms: u64) -> Result<Vec<SegmentId>, Error> {
        let records: Vec<(SegmentId, SegmentRecord)> = {
            let tx = self.db.begin_read()?;
            let t = tx.open_table(SEGMENTS)?;
            let mut v = Vec::new();
            for row in t.iter()? {
                let (k, rec) = row?;
                let rec = decode_record(rec.value())?;
                if rec.state == SEG_SEALED {
                    v.push((SegmentId(k.value()), rec));
                }
            }
            v
        };
        let absent_before = self.absent.len();
        let mut lost_disk: HashMap<DiskId, bool> = HashMap::new();
        let mut queue = Vec::new();
        for (id, rec) in records {
            let mut lost = 0usize;
            for d in disk_ids(&rec.shard_disks) {
                let l = match lost_disk.get(&d) {
                    Some(l) => *l,
                    None => {
                        let l = self.disk_lost(&d, now_ms);
                        lost_disk.insert(d, l);
                        l
                    }
                };
                lost += usize::from(l);
            }
            if lost > 0 {
                queue.push((id, rec, lost));
            }
        }
        if self.absent.len() != absent_before {
            self.save_missing()?;
        }
        if queue.is_empty() {
            return Ok(Vec::new());
        }
        let wanted: HashSet<SegmentId> = queue.iter().map(|(id, _, _)| *id).collect();
        let mut top: HashMap<SegmentId, u8> = HashMap::new();
        {
            let tx = self.db.begin_read()?;
            let t = tx.open_table(CHUNKS)?;
            for row in t.iter()? {
                let loc = row?.1.value();
                let seg = loc_segment(&loc);
                if wanted.contains(&seg) {
                    let p = top.entry(seg).or_insert(u8::MAX);
                    *p = (*p).min(loc[LOC_LEN - 1]);
                }
            }
        }
        let prio = |id: &SegmentId, rec: &SegmentRecord| {
            let own = u8::try_from(rec.priority).unwrap_or(u8::MAX);
            top.get(id).map_or(own, |p| (*p).min(own))
        };
        queue.sort_by_key(|(id, rec, lost)| (Reverse(*lost), prio(id, rec), rec.opened_ms, *id));
        Ok(queue.into_iter().map(|(id, _, _)| id).collect())
    }

    /// Rebuilds the most urgent segments of the queue, up to
    /// min(16, disks) at once.
    pub fn rebuild(&mut self, now_ms: u64) -> Result<RebuildReport, Error> {
        let queue = self.rebuild_queue(now_ms)?;
        let n = MAX_CONCURRENT.min(self.disks.disks().len()).max(1);
        let mut report = RebuildReport::default();
        // Segments that must wait are skipped cheaply, so a stuck head of
        // the queue does not hold up the rest.
        for batch in queue.chunks(n) {
            let r = self.repair(batch, now_ms)?;
            let progress = !r.rebuilt.is_empty() || !r.reencoded.is_empty();
            report.rebuilt.extend(r.rebuilt);
            report.reencoded.extend(r.reencoded);
            report.waiting.extend(r.waiting);
            report.unreadable.extend(r.unreadable);
            if progress {
                break;
            }
        }
        report.remaining = queue.len() - report.rebuilt.len() - report.reencoded.len();
        Ok(report)
    }

    /// Rewrites the lost or damaged shards of these segments (also used by
    /// the scrubber for damaged shards on healthy disks).
    pub fn repair(&mut self, ids: &[SegmentId], now_ms: u64) -> Result<RebuildReport, Error> {
        let candidates = self.candidates(now_ms, true);
        let mut lost: HashSet<DiskId> = HashSet::new();
        let mut work = Vec::new();
        for id in ids {
            let Some(rec) = self.record(*id)? else {
                continue;
            };
            if rec.state != SEG_SEALED {
                continue;
            }
            for d in disk_ids(&rec.shard_disks) {
                if self.disk_lost(&d, now_ms) {
                    lost.insert(d);
                }
            }
            work.push((*id, rec));
        }
        let this = &*self;
        let outcomes: Vec<(SegmentId, Result<Outcome, Error>)> = std::thread::scope(|s| {
            let handles: Vec<_> = work
                .iter()
                .map(|(id, rec)| {
                    let (lost, candidates) = (&lost, &candidates);
                    (
                        *id,
                        s.spawn(move || this.plan_and_write(*id, rec, candidates, lost)),
                    )
                })
                .collect();
            handles
                .into_iter()
                .map(|(id, h)| {
                    (
                        id,
                        h.join()
                            .unwrap_or(Err(Error::Corrupt("rebuild thread panicked"))),
                    )
                })
                .collect()
        });

        let mut report = RebuildReport::default();
        for (id, outcome) in outcomes {
            match outcome? {
                Outcome::Nothing => {}
                Outcome::Done {
                    rec,
                    delete,
                    reencoded,
                } => {
                    self.save_record(id, &rec)?;
                    for (d, i) in delete {
                        if let Some(disk) = self.disks.get(&d).filter(|d| d.is_healthy()) {
                            // A shard left behind is removed by the sweep.
                            let _ = disk.store.delete(&disk::shard_name(id, i));
                        }
                    }
                    if reencoded {
                        report.reencoded.push(id);
                    } else {
                        report.rebuilt.push(id);
                    }
                }
                Outcome::Waiting => report.waiting.push(id),
                Outcome::Unreadable => report.unreadable.push(id),
                Outcome::WriteFailed(d) => {
                    self.disks.note_io_error(&d, now_ms);
                    report.waiting.push(id);
                }
            }
        }
        Ok(report)
    }

    /// Writes one shard file, replacing whatever is there under its name.
    pub(super) fn write_shard(
        &self,
        disk: &DiskId,
        info: &ShardInfo,
        bytes: &[u8],
    ) -> Result<(), Error> {
        let d = self
            .disks
            .get(disk)
            .filter(|d| d.is_healthy())
            .ok_or(Error::Corrupt("shard disk unavailable"))?;
        let name = disk::shard_name(info.segment, info.index);
        d.store.delete(&name)?;
        d.store.put(&name, &ec::shard_file(info, bytes)?)
    }

    /// Works out how to restore one segment and writes its new shards. The
    /// index is not touched; the caller saves the returned record.
    fn plan_and_write(
        &self,
        id: SegmentId,
        rec: &SegmentRecord,
        candidates: &[Candidate],
        lost: &HashSet<DiskId>,
    ) -> Result<Outcome, Error> {
        let layout = layout_of(rec)?;
        let old = disk_ids(&rec.shard_disks);
        let on_lost: Vec<usize> = old
            .iter()
            .enumerate()
            .filter(|(_, d)| lost.contains(d))
            .map(|(i, _)| i)
            .collect();
        let usable: Vec<Candidate> = candidates
            .iter()
            .filter(|c| c.weight > 0)
            .cloned()
            .collect();
        let free: Vec<Candidate> = usable
            .iter()
            .filter(|c| !old.contains(&c.id))
            .cloned()
            .collect();
        // Re-encoding needs two disks and a narrower layout than now.
        let narrower = Layout::for_disks(usable.len())
            .filter(|l| usable.len() >= 2 && l.width() < layout.width());
        if free.len() < on_lost.len() && narrower.is_none() {
            return Ok(Outcome::Waiting);
        }
        let (logical, bad) = match self.rebuild_logical(id, rec) {
            Ok(x) => x,
            Err(Error::Unrecoverable) => return Ok(Outcome::Unreadable),
            Err(e) => return Err(e),
        };
        if segment::parse_logical(id, &logical).is_err() {
            return Ok(Outcome::Unreadable);
        }
        let damaged: Vec<usize> = bad
            .iter()
            .map(|i| usize::from(*i))
            .filter(|i| old.get(*i).is_some_and(|d| self.disk_root(d).is_some()))
            .collect();
        if on_lost.is_empty() && damaged.is_empty() {
            return Ok(Outcome::Nothing);
        }
        let logical_len = logical.len() as u64;

        if free.len() >= on_lost.len() {
            // Same layout: lost shards to new disks, damaged ones in place.
            let new_disks = if on_lost.is_empty() {
                Vec::new()
            } else {
                match disk::place(&self.seed, id, &free, on_lost.len()) {
                    Some(d) => d,
                    None => return Ok(Outcome::Waiting),
                }
            };
            let shards = ec::encode(layout, &logical)?;
            let mut targets = old.clone();
            let writes = on_lost
                .iter()
                .zip(&new_disks)
                .map(|(i, d)| (*i, *d))
                .chain(damaged.iter().filter_map(|i| Some((*i, *old.get(*i)?))));
            for (i, d) in writes {
                let info = ShardInfo {
                    segment: id,
                    layout,
                    index: u8::try_from(i).map_err(|_| Error::Corrupt("bad layout"))?,
                    shard_size: rec.shard_size,
                    logical_len,
                };
                let bytes = shards.get(i).ok_or(Error::Corrupt("bad layout"))?;
                if self.write_shard(&d, &info, bytes).is_err() {
                    return Ok(Outcome::WriteFailed(d));
                }
                if let Some(t) = targets.get_mut(i) {
                    *t = d;
                }
            }
            let mut rec = rec.clone();
            rec.shard_disks = targets.iter().map(|d| d.0.to_vec()).collect();
            return Ok(Outcome::Done {
                rec,
                delete: Vec::new(),
                reencoded: false,
            });
        }

        // Too few disks for this width: re-encode for the disks left. A
        // single disk keeps the degraded segment as it is.
        let Some(new_layout) = narrower else {
            return Ok(Outcome::Waiting);
        };
        let Some(disks) = disk::place(&self.seed, id, &usable, new_layout.width()) else {
            return Ok(Outcome::Waiting);
        };
        let indices = assign_indices(&disks, &old).ok_or(Error::Corrupt("no shard assignment"))?;
        let shards = ec::encode(new_layout, &logical)?;
        let shard_size = u32::try_from(new_layout.shard_size(logical.len()))
            .map_err(|_| Error::Corrupt("shard too large"))?;
        let mut targets = vec![DiskId([0; 16]); disks.len()];
        for (d, i) in disks.iter().zip(&indices) {
            let info = ShardInfo {
                segment: id,
                layout: new_layout,
                index: *i,
                shard_size,
                logical_len,
            };
            let bytes = shards
                .get(usize::from(*i))
                .ok_or(Error::Corrupt("bad layout"))?;
            if self.write_shard(d, &info, bytes).is_err() {
                return Ok(Outcome::WriteFailed(*d));
            }
            if let Some(t) = targets.get_mut(usize::from(*i)) {
                *t = *d;
            }
        }
        let delete = old
            .iter()
            .enumerate()
            .filter(|(_, d)| !lost.contains(d))
            .filter_map(|(i, d)| Some((*d, u8::try_from(i).ok()?)))
            .collect();
        let mut rec = rec.clone();
        rec.k = u32::from(new_layout.k);
        rec.m = u32::from(new_layout.m);
        rec.shard_size = shard_size;
        rec.shard_disks = targets.iter().map(|d| d.0.to_vec()).collect();
        Ok(Outcome::Done {
            rec,
            delete,
            reencoded: true,
        })
    }

    /// Removes shard and buffer files on healthy disks that their segment
    /// no longer uses: duplicates left on a disk that returned after its
    /// shards were rebuilt, old shards of a re-encoded segment, and buffer
    /// copies of sealed segments. Files of segments the index does not know
    /// are kept.
    pub fn sweep_orphans(&mut self) -> Result<SweepReport, Error> {
        let mut report = SweepReport::default();
        let mut records: HashMap<SegmentId, Option<SegmentRecord>> = HashMap::new();
        for d in self.disks.healthy() {
            let Some(disk_id) = d.id else { continue };
            for name in d.store.list()? {
                let Some((hex, suffix)) = name.split_once('.') else {
                    continue;
                };
                let Some(seg) = parse_segment(hex) else {
                    continue;
                };
                let rec = match records.get(&seg) {
                    Some(r) => r.clone(),
                    None => {
                        let r = self.record(seg)?;
                        records.insert(seg, r.clone());
                        r
                    }
                };
                let Some(rec) = rec else {
                    report.unknown += 1;
                    continue;
                };
                let mine = |list: &[Vec<u8>], i: Option<usize>| match i {
                    Some(i) => list.get(i).is_some_and(|b| b.as_slice() == disk_id.0),
                    None => list.iter().any(|b| b.as_slice() == disk_id.0),
                };
                let keep = match (rec.state, suffix) {
                    (SEG_OPEN, "buf") => mine(&rec.buffer_disks, None),
                    (SEG_OPEN, _) => false,
                    (SEG_SEALED, "buf") => false,
                    (SEG_SEALED, i) => match i.parse::<usize>() {
                        Ok(i) => mine(&rec.shard_disks, Some(i)),
                        Err(_) => true,
                    },
                    (SEG_DELETED, _) => false,
                    _ => true,
                };
                if !keep {
                    d.store.delete(&name)?;
                    report.removed += 1;
                }
            }
        }
        Ok(report)
    }
}

pub(super) fn parse_segment(hex: &str) -> Option<SegmentId> {
    if hex.len() != 32 {
        return None;
    }
    let mut b = [0u8; 16];
    for (i, out) in b.iter_mut().enumerate() {
        *out = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(SegmentId(b))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn indices_avoid_the_old_shard_on_each_disk() {
        let d = |n: u8| DiskId([n; 16]);
        // Every chosen disk already holds old shard i at position i.
        let old: Vec<DiskId> = (0..11).map(d).collect();
        for n in 2..=11usize {
            let chosen: Vec<DiskId> = (0..n as u8).map(d).collect();
            let a = assign_indices(&chosen, &old).unwrap();
            let mut sorted = a.clone();
            sorted.sort_unstable();
            assert_eq!(sorted, (0..n as u8).collect::<Vec<_>>(), "a permutation");
            for (p, i) in a.iter().enumerate() {
                assert_ne!(old[usize::from(*i)], chosen[p], "n = {n}");
            }
        }
        assert!(assign_indices(&[d(0)], &old).is_none());
        assert_eq!(assign_indices(&[d(5)], &old), Some(vec![0]));
    }

    #[test]
    fn segment_names_parse() {
        let id = SegmentId([0xab; 16]);
        assert_eq!(parse_segment(&id.hex()), Some(id));
        assert_eq!(parse_segment("zz"), None);
    }
}
