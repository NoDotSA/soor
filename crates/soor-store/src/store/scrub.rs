//! The scrubber: re-reads every sealed segment once per scrub interval,
//! checking each shard's checksum and every chunk's storage hash, and
//! repairs damaged shards from the others.
//!
//! A pass walks the sealed segments in ID order from a persisted cursor,
//! so a restart resumes where it stopped. Reading is paced to finish the
//! pass in time, never faster than the per-disk rate limit.

use std::ops::Bound;

use prost::Message;
use redb::{ReadableDatabase, ReadableTable};

use super::{Error, META, META_SCRUB, SEG_SEALED, SEGMENTS, Store, decode_record, disk_ids};
use crate::pb::{ScrubState, SegmentRecord};
use crate::segment::SegmentId;

/// Longest gap between two paced calls that earns reading credit, so a
/// DR that was down does not scrub in one burst.
const MAX_GAP_MS: u64 = 10_000;

/// In-memory pacing of the scrubber.
#[derive(Default)]
pub(super) struct Pacer {
    last_ms: Option<u64>,
    credit: u64,
}

/// What a scrub step did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScrubReport {
    /// Segments checked, in order.
    pub checked: Vec<SegmentId>,
    /// Shard bytes read.
    pub bytes: u64,
    /// Segments whose damaged shards were rewritten.
    pub repaired: Vec<SegmentId>,
    /// Segments with too few good shards to read or repair.
    pub unreadable: Vec<SegmentId>,
    /// This step finished the pass.
    pub pass_finished: bool,
}

/// Bytes of all shards of a sealed segment.
fn shard_bytes(rec: &SegmentRecord) -> u64 {
    u64::from(rec.shard_size) * u64::from(rec.k + rec.m)
}

impl Store {
    fn scrub_state(&self) -> Result<ScrubState, Error> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(META)?;
        t.get(META_SCRUB)?
            .map(|v| ScrubState::decode(v.value()))
            .transpose()
            .map_err(|_| Error::Corrupt("malformed scrub state"))
            .map(Option::unwrap_or_default)
    }

    fn save_scrub(&self, st: &ScrubState) -> Result<(), Error> {
        let tx = self.db.begin_write()?;
        tx.open_table(META)?
            .insert(META_SCRUB, st.encode_to_vec().as_slice())?;
        tx.commit()?;
        Ok(())
    }

    /// Starts a new pass when none ran yet, or the last one finished and
    /// its interval is over.
    fn scrub_begin(&mut self, now_ms: u64) -> Result<ScrubState, Error> {
        let st = self.scrub_state()?;
        let due = st.pass_started_ms == 0
            || (st.finished_ms != 0
                && now_ms
                    >= st
                        .pass_started_ms
                        .saturating_add(self.cfg.scrub_interval_ms));
        if !due {
            return Ok(st);
        }
        let mut pass_bytes = 0u64;
        {
            let tx = self.db.begin_read()?;
            let t = tx.open_table(SEGMENTS)?;
            for row in t.iter()? {
                let rec = decode_record(row?.1.value())?;
                if rec.state == SEG_SEALED {
                    pass_bytes += shard_bytes(&rec);
                }
            }
        }
        let st = ScrubState {
            pass_started_ms: now_ms,
            cursor: Vec::new(),
            pass_bytes,
            done_bytes: 0,
            finished_ms: 0,
        };
        self.save_scrub(&st)?;
        Ok(st)
    }

    /// The next sealed segment after `cursor`.
    fn next_sealed(&self, cursor: &[u8]) -> Result<Option<(SegmentId, SegmentRecord)>, Error> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(SEGMENTS)?;
        let start: Bound<[u8; 16]> = match <[u8; 16]>::try_from(cursor) {
            Ok(c) => Bound::Excluded(c),
            Err(_) => Bound::Unbounded,
        };
        for row in t.range((start, Bound::Unbounded))? {
            let (k, v) = row?;
            let rec = decode_record(v.value())?;
            if rec.state == SEG_SEALED {
                return Ok(Some((SegmentId(k.value()), rec)));
            }
        }
        Ok(None)
    }

    /// Checks segments of the current pass while their shard bytes fit in
    /// `budget`, repairing damage. Starts a pass when one is due.
    pub fn scrub_step(&mut self, now_ms: u64, budget: u64) -> Result<ScrubReport, Error> {
        let mut st = self.scrub_begin(now_ms)?;
        let mut report = ScrubReport::default();
        if st.finished_ms != 0 {
            return Ok(report);
        }
        let mut left = budget;
        loop {
            let Some((id, rec)) = self.next_sealed(&st.cursor)? else {
                st.finished_ms = now_ms.max(1);
                report.pass_finished = true;
                break;
            };
            let size = shard_bytes(&rec);
            if size > left {
                break;
            }
            left -= size;
            let health = self.verify_segment(id)?;
            let disks = disk_ids(&rec.shard_disks);
            let damaged = health.bad_shards.iter().any(|i| {
                disks
                    .get(usize::from(*i))
                    .is_some_and(|d| self.disk_root(d).is_some())
            });
            if !health.readable {
                report.unreadable.push(id);
            } else if damaged {
                let r = self.repair(&[id], now_ms)?;
                report.repaired.extend(r.rebuilt);
                report.unreadable.extend(r.unreadable);
            }
            report.checked.push(id);
            report.bytes += size;
            st.done_bytes += size;
            st.cursor = id.0.to_vec();
        }
        self.save_scrub(&st)?;
        Ok(report)
    }

    /// Scrubs as much as the pace allows since the last call: fast enough
    /// to finish the pass within the scrub interval, at most the rate limit
    /// per healthy disk. Meant to be called every second or so.
    pub fn scrub(&mut self, now_ms: u64) -> Result<ScrubReport, Error> {
        let st = self.scrub_begin(now_ms)?;
        let elapsed = self
            .scrub
            .last_ms
            .map_or(0, |t| now_ms.saturating_sub(t).min(MAX_GAP_MS));
        self.scrub.last_ms = Some(now_ms);
        if st.finished_ms != 0 {
            self.scrub.credit = 0;
            return Ok(ScrubReport::default());
        }
        let healthy = self.disks.healthy().count() as u64;
        let cap = u128::from(self.cfg.scrub_rate_per_disk) * u128::from(healthy);
        let deadline = st
            .pass_started_ms
            .saturating_add(self.cfg.scrub_interval_ms);
        let left_ms = deadline.saturating_sub(now_ms).max(1000);
        let left_bytes = st.pass_bytes.saturating_sub(st.done_bytes);
        // Bytes per second that finish the pass on time; segments sealed
        // since the pass began are checked at the full rate. A late pass
        // reads at the full rate too: its plan (bytes counted at its start)
        // no longer says what is left once segments come and go.
        let needed = u128::from(left_bytes) * 1000 / u128::from(left_ms);
        let rate = if left_bytes == 0 || now_ms >= deadline {
            cap
        } else {
            needed.min(cap)
        };
        let earned = u64::try_from(rate * u128::from(elapsed) / 1000).unwrap_or(u64::MAX);
        self.scrub.credit = self.scrub.credit.saturating_add(earned);
        let report = self.scrub_step(now_ms, self.scrub.credit)?;
        self.scrub.credit = if report.pass_finished {
            0
        } else {
            self.scrub.credit.saturating_sub(report.bytes)
        };
        Ok(report)
    }
}
