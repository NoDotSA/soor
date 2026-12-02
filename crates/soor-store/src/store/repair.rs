//! Repair from peers: copies a segment lost beyond its parity are fetched
//! from other DRs by their exact pointer, stored again, and the segment is
//! retired once nothing points at it.

use redb::{ReadableDatabase, ReadableTable};
use soor_core::ChunkPtr;

use super::{CHUNKS, Error, SEG_DELETED, Store, loc_segment};
use crate::disk::{self, ShardStore};
use crate::segment::SegmentId;

impl Store {
    /// The copies the index places in `seg`.
    pub fn chunks_in(&self, seg: SegmentId) -> Result<Vec<ChunkPtr>, Error> {
        let tx = self.db.begin_read()?;
        let mut v = Vec::new();
        for row in tx.open_table(CHUNKS)?.iter()? {
            let (k, loc) = row?;
            if loc_segment(&loc.value()) == seg {
                v.push(ChunkPtr::from_key(&k.value()));
            }
        }
        Ok(v)
    }

    /// Retires a segment no copy points at any more: a tombstone in the
    /// index, its shards deleted where reachable. Returns whether it did.
    pub fn retire_if_unused(&mut self, seg: SegmentId) -> Result<bool, Error> {
        if !self.chunks_in(seg)?.is_empty() {
            return Ok(false);
        }
        let Some(mut rec) = self.record(seg)? else {
            return Ok(false);
        };
        let disks = super::disk_ids(&rec.shard_disks);
        rec.state = SEG_DELETED;
        self.save_record(seg, &rec)?;
        for (i, d) in disks.iter().enumerate() {
            if let (Some(disk), Ok(i)) = (
                self.disks.get(d).filter(|d| d.is_healthy()),
                u8::try_from(i),
            ) {
                let _ = disk.store.delete(&disk::shard_name(seg, i));
            }
        }
        Ok(true)
    }
}
