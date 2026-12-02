//! Which release each peer, agent and this DR runs, and since when (for
//! upgrade warnings and soak periods).

use prost::Message;
use redb::{ReadableDatabase, ReadableTable, TableDefinition};

use super::{Error, META, Store};
use crate::pb::VersionRecord;

/// node -> the release it last reported.
pub(super) const VERSIONS: TableDefinition<[u8; 32], &[u8]> = TableDefinition::new("seen_versions");
const META_OWN_VERSION: &str = "own_version";

fn decode(b: &[u8]) -> Result<VersionRecord, Error> {
    VersionRecord::decode(b).map_err(|_| Error::Corrupt("malformed version record"))
}

fn updated(old: Option<VersionRecord>, agent: bool, software: &str, now_ms: u64) -> VersionRecord {
    match old {
        Some(r) if r.software == software => VersionRecord {
            seen_ms: now_ms,
            agent,
            ..r
        },
        _ => VersionRecord {
            agent,
            software: software.to_owned(),
            since_ms: now_ms,
            seen_ms: now_ms,
        },
    }
}

impl Store {
    /// Records the release a peer or agent reported.
    pub fn note_version(
        &mut self,
        node: &[u8; 32],
        agent: bool,
        software: &str,
        now_ms: u64,
    ) -> Result<(), Error> {
        if software.is_empty() {
            return Ok(());
        }
        let tx = self.db.begin_write()?;
        {
            let mut t = tx.open_table(VERSIONS)?;
            let old = t.get(node)?.map(|v| decode(v.value())).transpose()?;
            let rec = updated(old, agent, software, now_ms);
            t.insert(node, rec.encode_to_vec().as_slice())?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Every release seen, by node.
    pub fn versions(&self) -> Result<Vec<([u8; 32], VersionRecord)>, Error> {
        let tx = self.db.begin_read()?;
        let mut v = Vec::new();
        for r in tx.open_table(VERSIONS)?.iter()? {
            let (k, val) = r?;
            v.push((k.value(), decode(val.value())?));
        }
        Ok(v)
    }

    /// Records this DR's own release; returns it with the time it was
    /// first started with it.
    pub fn own_version(&mut self, software: &str, now_ms: u64) -> Result<VersionRecord, Error> {
        let tx = self.db.begin_write()?;
        let rec = {
            let mut t = tx.open_table(META)?;
            let old = t
                .get(META_OWN_VERSION)?
                .map(|v| decode(v.value()))
                .transpose()?;
            let rec = updated(old, false, software, now_ms);
            t.insert(META_OWN_VERSION, rec.encode_to_vec().as_slice())?;
            rec
        };
        tx.commit()?;
        Ok(rec)
    }
}
