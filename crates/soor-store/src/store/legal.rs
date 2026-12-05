//! Legal deletion: a snapshot removed down to its bytes.
//!
//! The snapshot is deleted; each of its chunk copies that nothing else
//! references (another snapshot, an open session) leaves the index at
//! once, without the cleanup grace period; and every segment that held
//! one is compacted, so the bytes are gone from the disks. Copies other
//! snapshots share stay: they are those snapshots' data.

use std::collections::{BTreeSet, HashSet};

use redb::{ReadableDatabase, ReadableTable};

use super::{CHUNKS, Error, MANIFESTS, PINS, SNAPSHOTS, STAGED, Store, loc_segment, prefix_range};
use crate::segment::SegmentId;

/// What a legal deletion removed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LegalReport {
    pub snapshot_deleted: bool,
    pub copies_removed: u64,
    pub segments_compacted: u64,
}

impl Store {
    /// Carries out a legal deletion of one snapshot on this DR.
    pub fn legal_delete(&mut self, snapshot: &[u8; 16], now_ms: u64) -> Result<LegalReport, Error> {
        let mut report = LegalReport::default();
        let Some(mut chunks) = self.manifest(snapshot)? else {
            return Ok(report);
        };
        // Copies kept after a swap to re-sealed ones, or staged for one.
        chunks.extend(self.rekey_copies(snapshot)?);
        // Everything else still referenced.
        let mut other: HashSet<[u8; 64]> = HashSet::new();
        {
            let tx = self.db.begin_read()?;
            let mine = [true, false, false, true, true];
            for (i, table) in [
                MANIFESTS,
                PINS,
                STAGED,
                super::rekey::REKEY_STAGED,
                super::rekey::KEPT,
            ]
            .into_iter()
            .enumerate()
            {
                for r in tx.open_table(table)?.iter()? {
                    let k = r?.0.value();
                    if mine.get(i) == Some(&true) && k[..16] == snapshot[..] {
                        continue;
                    }
                    let mut c = [0u8; 64];
                    c.copy_from_slice(&k[16..]);
                    other.insert(c);
                }
            }
        }
        let mut segments: BTreeSet<SegmentId> = BTreeSet::new();
        let tx = self.db.begin_write()?;
        {
            tx.open_table(SNAPSHOTS)?.remove(snapshot)?;
            tx.open_table(MANIFESTS)?
                .retain_in(prefix_range(snapshot), |_, _| false)?;
            Self::drop_rekey_rows(&tx, snapshot)?;
            let mut t = tx.open_table(CHUNKS)?;
            for c in &chunks {
                let key = c.key();
                if other.contains(&key) {
                    continue;
                }
                if let Some(loc) = t.remove(&key)?.map(|v| v.value()) {
                    segments.insert(loc_segment(&loc));
                    report.copies_removed += 1;
                }
            }
        }
        tx.commit()?;
        report.snapshot_deleted = true;
        // Copies still in an open buffer are sealed first, so they too are
        // compacted away.
        for slot in 0..super::PRIORITIES {
            let p = u8::try_from(slot).map_err(|_| Error::InvalidPriority)?;
            self.seal_slot(slot, p, now_ms)?;
        }
        let sealed: HashSet<SegmentId> = self.sealed_segments()?.into_iter().collect();
        for seg in segments {
            if sealed.contains(&seg) {
                self.compact(seg, now_ms)?;
                report.segments_compacted += 1;
            }
        }
        let hex: String = snapshot.iter().map(|b| format!("{b:02x}")).collect();
        tracing::warn!(
            snapshot = %hex,
            copies = report.copies_removed,
            segments = report.segments_compacted,
            "legal deletion carried out"
        );
        Ok(report)
    }
}
