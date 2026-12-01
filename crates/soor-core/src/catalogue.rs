//! Catalogue: the encrypted tree describing a snapshot.
//!
//! Each directory is a [`pb::Tree`] serialised with canonical protobuf
//! encoding (fields in tag order, no unknown fields), then sealed like any
//! data chunk with kind = catalogue. Entries are sorted by raw name bytes and
//! names are unique, so the same directory always encodes to the same bytes.

use prost::Message;

use crate::format::MAX_PLAIN_LEN;
use crate::seal::{CompressionMode, Sealed};
use crate::{ChunkId, Error, KeyRing, Kind};

/// Generated protobuf types (package `soor.v1`).
#[allow(
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::restriction,
    missing_docs
)]
pub mod pb {
    include!(concat!(env!("OUT_DIR"), "/soor.v1.rs"));
}

use pb::{ChunkRef, Entry, SnapshotRecord, Tree, entry::Type};

const CHUNK_ID_LEN: usize = 32;
const NODE_ID_LEN: usize = 32;
const SNAPSHOT_ID_LEN: usize = 16;

impl From<ChunkId> for pb::ChunkId {
    fn from(id: ChunkId) -> Self {
        Self {
            id: id.as_bytes().to_vec(),
        }
    }
}

impl TryFrom<&pb::ChunkId> for ChunkId {
    type Error = Error;
    fn try_from(p: &pb::ChunkId) -> Result<Self, Error> {
        <[u8; CHUNK_ID_LEN]>::try_from(p.id.as_slice())
            .map(ChunkId::from_bytes)
            .map_err(|_| Error::InvalidCatalogue("chunk ID must be 32 bytes"))
    }
}

/// Sorts entries by raw name bytes; fails if two entries share a name.
pub fn sort_entries(entries: &mut [Entry]) -> Result<(), Error> {
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    if entries
        .windows(2)
        .any(|w| matches!(w, [a, b] if a.name == b.name))
    {
        return Err(Error::InvalidCatalogue("duplicate entry name"));
    }
    Ok(())
}

fn check_chunk_id(id: &pb::ChunkId) -> Result<(), Error> {
    ChunkId::try_from(id).map(|_| ())
}

fn check_refs(refs: &[ChunkRef]) -> Result<(), Error> {
    for r in refs {
        match (&r.id, r.hole) {
            (Some(id), false) => check_chunk_id(id)?,
            (None, true) => {}
            (Some(_), true) => {
                return Err(Error::InvalidCatalogue("hole must not have a chunk ID"));
            }
            (None, false) => {
                return Err(Error::InvalidCatalogue("data reference without chunk ID"));
            }
        }
    }
    Ok(())
}

/// Structural validation of a tree (applied on encode and decode).
pub fn validate_tree(tree: &Tree) -> Result<(), Error> {
    if tree
        .entries
        .windows(2)
        .any(|w| matches!(w, [a, b] if a.name >= b.name))
    {
        return Err(Error::InvalidCatalogue(
            "entries not sorted by name or not unique",
        ));
    }
    for e in &tree.entries {
        Type::try_from(e.r#type).map_err(|_| Error::InvalidCatalogue("unknown entry type"))?;
        if let Some(sub) = &e.subtree {
            check_chunk_id(sub)?;
        }
        check_refs(&e.content)?;
        for ads in &e.ads {
            check_refs(&ads.content)?;
        }
    }
    Ok(())
}

/// Canonical encoding without validation or size checks.
pub fn encode_tree_unchecked(tree: &Tree) -> Vec<u8> {
    tree.encode_to_vec()
}

/// Validates and encodes a tree; fails if it would not fit in one chunk.
pub fn encode_tree(tree: &Tree) -> Result<Vec<u8>, Error> {
    validate_tree(tree)?;
    let len = tree.encoded_len();
    if len > MAX_PLAIN_LEN {
        return Err(Error::TreeTooLarge(len));
    }
    Ok(tree.encode_to_vec())
}

/// Decodes and validates a tree.
pub fn decode_tree(bytes: &[u8]) -> Result<Tree, Error> {
    if bytes.len() > MAX_PLAIN_LEN {
        return Err(Error::TreeTooLarge(bytes.len()));
    }
    let tree = Tree::decode(bytes).map_err(|_| Error::InvalidCatalogue("malformed tree"))?;
    validate_tree(&tree)?;
    Ok(tree)
}

fn validate_snapshot_record(r: &SnapshotRecord) -> Result<(), Error> {
    if r.snapshot_id.len() != SNAPSHOT_ID_LEN {
        return Err(Error::InvalidCatalogue("snapshot ID must be 16 bytes"));
    }
    if let Some(agent) = &r.agent
        && agent.id.len() != NODE_ID_LEN
    {
        return Err(Error::InvalidCatalogue("node ID must be 32 bytes"));
    }
    if let Some(root) = &r.root {
        check_chunk_id(root)?;
    }
    Ok(())
}

pub fn encode_snapshot_record(r: &SnapshotRecord) -> Vec<u8> {
    r.encode_to_vec()
}

pub fn decode_snapshot_record(bytes: &[u8]) -> Result<SnapshotRecord, Error> {
    let r = SnapshotRecord::decode(bytes)
        .map_err(|_| Error::InvalidCatalogue("malformed snapshot record"))?;
    validate_snapshot_record(&r)?;
    Ok(r)
}

impl KeyRing {
    fn open_catalogue(&self, framed: &[u8]) -> Result<Vec<u8>, Error> {
        let opened = self.open(framed)?;
        if opened.kind != Kind::Catalogue {
            return Err(Error::WrongKind {
                expected: Kind::Catalogue,
                found: opened.kind,
            });
        }
        Ok(opened.plaintext)
    }

    /// Validates, encodes and seals a tree as a catalogue chunk.
    pub fn seal_tree(&self, tree: &Tree) -> Result<Sealed, Error> {
        self.seal(Kind::Catalogue, &encode_tree(tree)?, CompressionMode::Auto)
    }

    pub fn open_tree(&self, framed: &[u8]) -> Result<Tree, Error> {
        decode_tree(&self.open_catalogue(framed)?)
    }

    pub fn seal_snapshot_record(&self, r: &SnapshotRecord) -> Result<Sealed, Error> {
        validate_snapshot_record(r)?;
        self.seal(
            Kind::Catalogue,
            &encode_snapshot_record(r),
            CompressionMode::Auto,
        )
    }

    pub fn open_snapshot_record(&self, framed: &[u8]) -> Result<SnapshotRecord, Error> {
        decode_snapshot_record(&self.open_catalogue(framed)?)
    }
}
