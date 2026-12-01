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

// ---------------------------------------------------------------------------
// Splitting directories larger than one chunk.
//
// A directory whose tree would exceed the chunk limit is packed, in name
// order, into parts that each fit. A parent tree then holds only DIR-type
// continuation entries named `\0cont\0<n>` (n in decimal ASCII from 0, no
// leading zeros) whose `subtree` is the part. Parts are read in numeric order
// of n, not in the parent's byte order ("10" sorts before "2"). If the parent
// is itself too large it is split the same way.

/// Name prefix of continuation entries. Real Linux names cannot contain NUL.
pub const CONT_PREFIX: &[u8] = b"\0cont\0";
/// Deepest nesting of continuation trees a reader follows.
pub const MAX_SPLIT_DEPTH: usize = 8;

/// A sealed directory: every catalogue chunk it needs, parts first and the
/// root last.
#[derive(Clone, Debug)]
pub struct SealedDir {
    pub root: ChunkId,
    pub chunks: Vec<Sealed>,
}

fn cont_name(n: usize) -> Vec<u8> {
    let mut v = CONT_PREFIX.to_vec();
    v.extend_from_slice(n.to_string().as_bytes());
    v
}

/// `None` if `name` is not a continuation name; otherwise its number, or an
/// error if the number is not canonical decimal.
fn parse_cont(name: &[u8]) -> Option<Result<u64, Error>> {
    let digits = name.strip_prefix(CONT_PREFIX)?;
    let canonical = !digits.is_empty()
        && digits.iter().all(u8::is_ascii_digit)
        && (digits == b"0" || digits.first() != Some(&b'0'));
    let n = canonical
        .then(|| std::str::from_utf8(digits).ok()?.parse::<u64>().ok())
        .flatten();
    Some(n.ok_or(Error::InvalidCatalogue("malformed continuation name")))
}

/// Bytes an entry adds to an encoded `Tree` (tag + length + body).
fn tree_entry_len(e: &Entry) -> usize {
    let l = e.encoded_len();
    1 + prost::encoding::encoded_len_varint(l as u64) + l
}

fn pack(entries: Vec<Entry>, limit: usize) -> Result<Vec<Vec<Entry>>, Error> {
    let mut parts = Vec::new();
    let mut cur = Vec::new();
    let mut cur_len = 0usize;
    for e in entries {
        let n = tree_entry_len(&e);
        if n > limit {
            return Err(Error::EntryTooLarge(n));
        }
        if cur_len + n > limit && !cur.is_empty() {
            parts.push(std::mem::take(&mut cur));
            cur_len = 0;
        }
        cur_len += n;
        cur.push(e);
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    Ok(parts)
}

fn cont_entry(n: usize, part: ChunkId) -> Entry {
    Entry {
        name: cont_name(n),
        r#type: Type::Dir as i32,
        subtree: Some(part.into()),
        ..Default::default()
    }
}

/// A continuation tree over `parts`, numbered 0..n and sorted by name bytes.
fn cont_tree(parts: &[ChunkId]) -> Result<Tree, Error> {
    let mut entries: Vec<Entry> = parts
        .iter()
        .enumerate()
        .map(|(n, id)| cont_entry(n, *id))
        .collect();
    sort_entries(&mut entries)?;
    Ok(Tree { entries })
}

type Fetch<'a> = dyn FnMut(&ChunkId) -> Result<Vec<u8>, Error> + 'a;

impl KeyRing {
    /// Sorts, validates and seals one directory, splitting it into
    /// continuation trees if it does not fit in one chunk.
    pub fn seal_dir(&self, entries: Vec<Entry>) -> Result<SealedDir, Error> {
        self.seal_dir_with_limit(entries, MAX_PLAIN_LEN)
    }

    fn seal_dir_with_limit(
        &self,
        mut entries: Vec<Entry>,
        limit: usize,
    ) -> Result<SealedDir, Error> {
        sort_entries(&mut entries)?;
        if entries.iter().any(|e| e.name.starts_with(CONT_PREFIX)) {
            return Err(Error::InvalidCatalogue(
                "entry name uses the reserved continuation prefix",
            ));
        }
        let mut chunks = Vec::new();
        let root = self.seal_level(entries, limit, &mut chunks, 0)?;
        Ok(SealedDir { root, chunks })
    }

    fn seal_one(&self, tree: &Tree, chunks: &mut Vec<Sealed>) -> Result<ChunkId, Error> {
        let s = self.seal(
            Kind::Catalogue,
            &tree.encode_to_vec(),
            CompressionMode::Auto,
        )?;
        let id = s.chunk_id;
        chunks.push(s);
        Ok(id)
    }

    fn seal_level(
        &self,
        entries: Vec<Entry>,
        limit: usize,
        chunks: &mut Vec<Sealed>,
        depth: usize,
    ) -> Result<ChunkId, Error> {
        let tree = Tree { entries };
        validate_tree(&tree)?;
        let len = tree.encoded_len();
        if len <= limit {
            return self.seal_one(&tree, chunks);
        }
        if depth >= MAX_SPLIT_DEPTH {
            return Err(Error::TreeTooLarge(len));
        }
        let mut parts = Vec::new();
        for part in pack(tree.entries, limit)? {
            parts.push(self.seal_one(&Tree { entries: part }, chunks)?);
        }
        self.seal_parent(&parts, limit, chunks, depth + 1)
    }

    /// Seals a continuation tree over `parts` (in reading order), numbered
    /// locally 0..n. If it does not fit, the parts are grouped in order and
    /// each group gets its own locally numbered continuation tree.
    fn seal_parent(
        &self,
        parts: &[ChunkId],
        limit: usize,
        chunks: &mut Vec<Sealed>,
        depth: usize,
    ) -> Result<ChunkId, Error> {
        let tree = cont_tree(parts)?;
        let len = tree.encoded_len();
        if len <= limit {
            return self.seal_one(&tree, chunks);
        }
        if depth >= MAX_SPLIT_DEPTH {
            return Err(Error::TreeTooLarge(len));
        }
        let mut groups: Vec<ChunkId> = Vec::new();
        let mut cur: Vec<ChunkId> = Vec::new();
        let mut cur_len = 0usize;
        for id in parts {
            let n = tree_entry_len(&cont_entry(cur.len(), *id));
            if cur_len + n > limit && !cur.is_empty() {
                groups.push(self.seal_one(&cont_tree(&cur)?, chunks)?);
                cur.clear();
                cur_len = 0;
            }
            cur_len += tree_entry_len(&cont_entry(cur.len(), *id));
            cur.push(*id);
        }
        if !cur.is_empty() {
            groups.push(self.seal_one(&cont_tree(&cur)?, chunks)?);
        }
        self.seal_parent(&groups, limit, chunks, depth + 1)
    }

    /// Reads a directory starting at its root tree chunk, following
    /// continuation trees. `fetch` returns the framed chunk for an ID.
    pub fn read_dir<F>(&self, root: &ChunkId, mut fetch: F) -> Result<Vec<Entry>, Error>
    where
        F: FnMut(&ChunkId) -> Result<Vec<u8>, Error>,
    {
        let mut out = Vec::new();
        self.expand(root, &mut fetch, 0, &mut out)?;
        Ok(out)
    }

    fn fetch_tree(&self, id: &ChunkId, fetch: &mut Fetch<'_>) -> Result<Tree, Error> {
        use subtle::ConstantTimeEq;
        let framed = fetch(id)?;
        let header = crate::format::parse_framed(&framed)?;
        if !bool::from(header.chunk_id.as_bytes().ct_eq(id.as_bytes())) {
            return Err(Error::ChunkIdMismatch);
        }
        self.open_tree(&framed)
    }

    fn expand(
        &self,
        id: &ChunkId,
        fetch: &mut Fetch<'_>,
        depth: usize,
        out: &mut Vec<Entry>,
    ) -> Result<(), Error> {
        if depth > MAX_SPLIT_DEPTH {
            return Err(Error::InvalidCatalogue(
                "continuation trees nested too deep",
            ));
        }
        let tree = self.fetch_tree(id, fetch)?;
        let conts: Vec<_> = tree.entries.iter().map(|e| parse_cont(&e.name)).collect();

        if conts.iter().all(Option::is_none) {
            if let (Some(last), Some(first)) = (out.last(), tree.entries.first())
                && first.name <= last.name
            {
                return Err(Error::InvalidCatalogue("continuation parts out of order"));
            }
            out.extend(tree.entries);
            return Ok(());
        }
        if conts.iter().any(Option::is_none) {
            return Err(Error::InvalidCatalogue(
                "continuation entries mixed with real entries",
            ));
        }

        let mut parts = Vec::with_capacity(tree.entries.len());
        for (e, n) in tree.entries.iter().zip(conts) {
            let n = n.ok_or(Error::InvalidCatalogue("continuation"))??;
            let sub = match (&e.subtree, Type::try_from(e.r#type)) {
                (Some(sub), Ok(Type::Dir)) => ChunkId::try_from(sub)?,
                _ => {
                    return Err(Error::InvalidCatalogue(
                        "continuation entry must be a DIR with a subtree",
                    ));
                }
            };
            parts.push((n, sub));
        }
        parts.sort_by_key(|(n, _)| *n);
        if parts.iter().enumerate().any(|(i, (n, _))| *n != i as u64) {
            return Err(Error::InvalidCatalogue(
                "continuation numbers must run 0..n without gaps",
            ));
        }
        for (_, sub) in parts {
            let before = out.len();
            self.expand(&sub, fetch, depth + 1, out)?;
            if out.len() == before {
                return Err(Error::InvalidCatalogue("empty continuation part"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn entry(i: u32) -> Entry {
        Entry {
            name: format!("n{i:04}").into_bytes(),
            r#type: Type::Fifo as i32,
            ..Default::default()
        }
    }

    fn ring() -> KeyRing {
        KeyRing::new(crate::MasterKey::from_bytes([7; 32]))
    }

    #[test]
    fn parent_that_is_itself_too_large_splits_again() {
        let ring = ring();
        let entries: Vec<Entry> = (0..400).map(entry).collect();
        // ~10 bytes per entry, ~50 per continuation entry: a 200-byte limit
        // forces a second level of continuation trees.
        let sealed = ring.seal_dir_with_limit(entries.clone(), 200).unwrap();
        let m: HashMap<_, _> = sealed
            .chunks
            .iter()
            .map(|s| (s.chunk_id, s.framed.clone()))
            .collect();

        let root = ring.open_tree(&m[&sealed.root]).unwrap();
        let first = ChunkId::try_from(root.entries[0].subtree.as_ref().unwrap()).unwrap();
        let level1 = ring.open_tree(&m[&first]).unwrap();
        assert!(
            level1.entries[0].name.starts_with(CONT_PREFIX),
            "expected two levels of continuation trees"
        );

        let got = ring
            .read_dir(&sealed.root, |id| {
                m.get(id).cloned().ok_or(Error::InvalidCatalogue("missing"))
            })
            .unwrap();
        assert_eq!(got, entries);
    }

    #[test]
    fn nesting_deeper_than_the_limit_is_rejected() {
        // A chain of single-part continuation trees, MAX_SPLIT_DEPTH + 2 deep.
        let ring = ring();
        let mut m = HashMap::new();
        let leaf = ring
            .seal_tree(&Tree {
                entries: vec![entry(1)],
            })
            .unwrap();
        let mut top = leaf.chunk_id;
        m.insert(leaf.chunk_id, leaf.framed);
        for _ in 0..MAX_SPLIT_DEPTH + 2 {
            let p = ring
                .seal_tree(&Tree {
                    entries: vec![Entry {
                        name: cont_name(0),
                        r#type: Type::Dir as i32,
                        subtree: Some(top.into()),
                        ..Default::default()
                    }],
                })
                .unwrap();
            top = p.chunk_id;
            m.insert(p.chunk_id, p.framed);
        }
        let r = ring.read_dir(&top, |id| {
            m.get(id).cloned().ok_or(Error::InvalidCatalogue("missing"))
        });
        assert!(r.is_err());
    }

    #[test]
    fn cont_names_parse_canonically() {
        assert_eq!(parse_cont(&cont_name(0)).unwrap().unwrap(), 0);
        assert_eq!(parse_cont(&cont_name(123)).unwrap().unwrap(), 123);
        assert!(parse_cont(b"plain").is_none());
        for bad in [
            &b"\0cont\0"[..],
            b"\0cont\x0001",
            b"\0cont\0-1",
            b"\0cont\0 1",
        ] {
            assert!(parse_cont(bad).unwrap().is_err(), "{bad:?}");
        }
    }
}
