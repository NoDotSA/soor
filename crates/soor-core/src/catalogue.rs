//! Catalogue: the encrypted tree describing a snapshot.
//!
//! Each directory is a [`pb::Tree`] serialised with canonical protobuf
//! encoding (fields in tag order, no unknown fields), then sealed like any
//! data chunk with kind = catalogue. Entries are sorted by raw name bytes and
//! names are unique, so the same directory always encodes to the same bytes.

use prost::Message;

use crate::format::MAX_PLAIN_LEN;
use crate::seal::{CompressionMode, Sealed};
use crate::{ChunkId, ChunkPtr, Error, KeyRing, Kind};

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

use pb::{ChunkList, ChunkRef, Entry, SnapshotRecord, Tree, entry::Type};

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

impl From<ChunkPtr> for pb::ChunkPtr {
    fn from(p: ChunkPtr) -> Self {
        Self {
            id: Some(p.id.into()),
            hash: p.hash.to_vec(),
        }
    }
}

impl TryFrom<&pb::ChunkPtr> for ChunkPtr {
    type Error = Error;
    fn try_from(p: &pb::ChunkPtr) -> Result<Self, Error> {
        let id =
            p.id.as_ref()
                .ok_or(Error::InvalidCatalogue("chunk pointer without an ID"))
                .and_then(ChunkId::try_from)?;
        let hash = <[u8; 32]>::try_from(p.hash.as_slice())
            .map_err(|_| Error::InvalidCatalogue("chunk hash must be 32 bytes"))?;
        Ok(Self { id, hash })
    }
}

impl ChunkRef {
    /// The copy a data reference points at (`None` for a hole).
    pub fn ptr(&self) -> Result<Option<ChunkPtr>, Error> {
        match (&self.id, self.hole) {
            (None, true) => Ok(None),
            (Some(id), false) => {
                let hash = <[u8; 32]>::try_from(self.hash.as_slice())
                    .map_err(|_| Error::InvalidCatalogue("chunk hash must be 32 bytes"))?;
                Ok(Some(ChunkPtr {
                    id: ChunkId::try_from(id)?,
                    hash,
                }))
            }
            (Some(_), true) => Err(Error::InvalidCatalogue("hole must not have a chunk ID")),
            (None, false) => Err(Error::InvalidCatalogue("data reference without chunk ID")),
        }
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

fn check_ptr(p: &pb::ChunkPtr) -> Result<(), Error> {
    ChunkPtr::try_from(p).map(|_| ())
}

fn check_refs(refs: &[ChunkRef]) -> Result<(), Error> {
    for r in refs {
        if r.hole && !r.hash.is_empty() {
            return Err(Error::InvalidCatalogue("hole must not have a chunk hash"));
        }
        r.ptr()?;
    }
    Ok(())
}

/// A file's content is either inline (at most [`CHUNK_LIST_REFS`] refs) or
/// in two or more chunk lists, never both.
fn check_content(content: &[ChunkRef], lists: &[pb::ChunkPtr]) -> Result<(), Error> {
    check_refs(content)?;
    if content.len() > CHUNK_LIST_REFS {
        return Err(Error::InvalidCatalogue(
            "too many inline chunk references; use chunk lists",
        ));
    }
    if !lists.is_empty() && !content.is_empty() {
        return Err(Error::InvalidCatalogue(
            "content and content_lists are both set",
        ));
    }
    if lists.len() == 1 {
        return Err(Error::InvalidCatalogue(
            "a single chunk list fits inline and must not be used",
        ));
    }
    lists.iter().try_for_each(check_ptr)
}

/// Validates the part references of a continuation tree: DIR entries with a
/// subtree, named `\0cont\0<n>` with n running 0..len without gaps.
fn validate_continuation(tree: &Tree) -> Result<Vec<ChunkPtr>, Error> {
    if tree.entries.is_empty() {
        return Err(Error::InvalidCatalogue("empty continuation tree"));
    }
    let mut parts = vec![None; tree.entries.len()];
    for e in &tree.entries {
        let n = parse_cont(&e.name).ok_or(Error::InvalidCatalogue(
            "continuation tree entry without a continuation name",
        ))??;
        let sub = match (&e.subtree, Type::try_from(e.r#type)) {
            (Some(sub), Ok(Type::Dir)) => ChunkPtr::try_from(sub)?,
            _ => {
                return Err(Error::InvalidCatalogue(
                    "continuation entry must be a DIR with a subtree",
                ));
            }
        };
        let slot = usize::try_from(n)
            .ok()
            .and_then(|i| parts.get_mut(i))
            .ok_or(Error::InvalidCatalogue(
                "continuation numbers must run 0..n without gaps",
            ))?;
        if slot.replace(sub).is_some() {
            return Err(Error::InvalidCatalogue("duplicate continuation number"));
        }
    }
    parts
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or(Error::InvalidCatalogue(
            "continuation numbers must run 0..n without gaps",
        ))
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
    if tree.continuation {
        return validate_continuation(tree).map(|_| ());
    }
    for e in &tree.entries {
        Type::try_from(e.r#type).map_err(|_| Error::InvalidCatalogue("unknown entry type"))?;
        if let Some(sub) = &e.subtree {
            check_ptr(sub)?;
        }
        check_content(&e.content, &e.content_lists)?;
        for ads in &e.ads {
            check_content(&ads.content, &ads.content_lists)?;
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
        check_ptr(root)?;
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

    pub fn seal_wal_segment(&self, w: &pb::WalSegment) -> Result<Sealed, Error> {
        validate_wal_segment(w)?;
        self.seal(Kind::Catalogue, &w.encode_to_vec(), CompressionMode::Auto)
    }

    pub fn open_wal_segment(&self, framed: &[u8]) -> Result<pb::WalSegment, Error> {
        let w = pb::WalSegment::decode(self.open_catalogue(framed)?.as_slice())
            .map_err(|_| Error::InvalidCatalogue("malformed WAL segment"))?;
        validate_wal_segment(&w)?;
        Ok(w)
    }
}

fn validate_wal_segment(w: &pb::WalSegment) -> Result<(), Error> {
    if w.database_id.len() != 16 || w.segment_id.len() != SNAPSHOT_ID_LEN {
        return Err(Error::InvalidCatalogue(
            "database and segment IDs must be 16 bytes",
        ));
    }
    if w.end_lsn < w.start_lsn {
        return Err(Error::InvalidCatalogue("WAL segment ends before it starts"));
    }
    let total: u64 = w.data.iter().map(|r| u64::from(r.plain_len)).sum();
    if total != w.end_lsn - w.start_lsn {
        return Err(Error::InvalidCatalogue(
            "WAL segment data does not cover its LSN range",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Splitting directories larger than one chunk.
//
// A directory whose tree would exceed the chunk limit is packed, in name
// order, into parts that each fit. A parent tree with `continuation = true`
// then holds only DIR-type entries named `\0cont\0<n>` (n in decimal ASCII
// from 0, no leading zeros) whose `subtree` is the part. Parts are read in
// numeric order of n, not in the parent's byte order ("10" sorts before "2").
// Every continuation tree is numbered locally from 0. If the parent is itself
// too large it is split the same way. Only the flag marks a split tree, so a
// real entry may have any name.

/// Name prefix of continuation entries (meaningful only in flagged trees).
pub const CONT_PREFIX: &[u8] = b"\0cont\0";
/// Deepest nesting of continuation trees a reader follows.
pub const MAX_SPLIT_DEPTH: usize = 8;

/// A sealed directory: every catalogue chunk it needs, parts first and the
/// root last.
#[derive(Clone, Debug)]
pub struct SealedDir {
    pub root: ChunkPtr,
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

fn cont_entry(n: usize, part: ChunkPtr) -> Entry {
    Entry {
        name: cont_name(n),
        r#type: Type::Dir as i32,
        subtree: Some(part.into()),
        ..Default::default()
    }
}

/// A continuation tree over `parts`, numbered 0..n and sorted by name bytes.
fn cont_tree(parts: &[ChunkPtr]) -> Result<Tree, Error> {
    let mut entries: Vec<Entry> = parts
        .iter()
        .enumerate()
        .map(|(n, id)| cont_entry(n, *id))
        .collect();
    sort_entries(&mut entries)?;
    Ok(Tree {
        entries,
        continuation: true,
    })
}

type Fetch<'a> = dyn FnMut(&ChunkPtr) -> Result<Vec<u8>, Error> + 'a;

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
        let mut chunks = Vec::new();
        let root = self.seal_level(entries, limit, &mut chunks, 0)?;
        Ok(SealedDir { root, chunks })
    }

    fn seal_one(&self, tree: &Tree, chunks: &mut Vec<Sealed>) -> Result<ChunkPtr, Error> {
        let s = self.seal(
            Kind::Catalogue,
            &tree.encode_to_vec(),
            CompressionMode::Auto,
        )?;
        let ptr = s.ptr();
        chunks.push(s);
        Ok(ptr)
    }

    fn seal_level(
        &self,
        entries: Vec<Entry>,
        limit: usize,
        chunks: &mut Vec<Sealed>,
        depth: usize,
    ) -> Result<ChunkPtr, Error> {
        let tree = Tree {
            entries,
            continuation: false,
        };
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
            parts.push(self.seal_one(
                &Tree {
                    entries: part,
                    continuation: false,
                },
                chunks,
            )?);
        }
        self.seal_parent(&parts, limit, chunks, depth + 1)
    }

    /// Seals a continuation tree over `parts` (in reading order), numbered
    /// locally 0..n. If it does not fit, the parts are grouped in order and
    /// each group gets its own locally numbered continuation tree.
    fn seal_parent(
        &self,
        parts: &[ChunkPtr],
        limit: usize,
        chunks: &mut Vec<Sealed>,
        depth: usize,
    ) -> Result<ChunkPtr, Error> {
        let tree = cont_tree(parts)?;
        let len = tree.encoded_len();
        if len <= limit {
            return self.seal_one(&tree, chunks);
        }
        if depth >= MAX_SPLIT_DEPTH {
            return Err(Error::TreeTooLarge(len));
        }
        let mut groups: Vec<ChunkPtr> = Vec::new();
        let mut cur: Vec<ChunkPtr> = Vec::new();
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
    /// continuation trees. `fetch` returns the framed chunk for a pointer;
    /// every chunk is checked to be exactly that copy.
    pub fn read_dir<F>(&self, root: &ChunkPtr, mut fetch: F) -> Result<Vec<Entry>, Error>
    where
        F: FnMut(&ChunkPtr) -> Result<Vec<u8>, Error>,
    {
        let mut out = Vec::new();
        self.expand(root, &mut fetch, 0, &mut out)?;
        Ok(out)
    }

    fn fetch_tree(&self, id: &ChunkPtr, fetch: &mut Fetch<'_>) -> Result<Tree, Error> {
        let framed = self.fetch_checked(id, fetch)?;
        self.open_tree(&framed)
    }

    fn expand(
        &self,
        id: &ChunkPtr,
        fetch: &mut Fetch<'_>,
        depth: usize,
        out: &mut Vec<Entry>,
    ) -> Result<(), Error> {
        if depth > MAX_SPLIT_DEPTH {
            return Err(Error::InvalidCatalogue(
                "continuation trees nested too deep",
            ));
        }
        // open_tree has validated the tree, including its continuation layout
        let tree = self.fetch_tree(id, fetch)?;
        if !tree.continuation {
            if let (Some(last), Some(first)) = (out.last(), tree.entries.first())
                && first.name <= last.name
            {
                return Err(Error::InvalidCatalogue("continuation parts out of order"));
            }
            out.extend(tree.entries);
            return Ok(());
        }
        for sub in validate_continuation(&tree)? {
            let before = out.len();
            self.expand(&sub, fetch, depth + 1, out)?;
            if out.len() == before {
                return Err(Error::InvalidCatalogue("empty continuation part"));
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Chunk lists for large files.
//
// A file with more than CHUNK_LIST_REFS references stores them in ChunkList
// chunks of exactly CHUNK_LIST_REFS refs (the last may be shorter). With
// fixed-size chunking ref i is always at offset i MiB, so a change inside one
// 64 GiB range changes only that range's list and the rest deduplicate.

/// References per chunk list, and the most a file may hold inline. With
/// 32-byte hashes a reference encodes to at most 84 bytes, so a full list is
/// about 2.75 MB, inside the 4 MiB chunk limit.
pub const CHUNK_LIST_REFS: usize = 32_768;

/// A file's content ready for its catalogue entry: either `content` or
/// `content_lists` is set, and `chunks` holds the sealed lists to upload.
#[derive(Clone, Debug, Default)]
pub struct PackedContent {
    pub content: Vec<ChunkRef>,
    pub content_lists: Vec<pb::ChunkPtr>,
    pub chunks: Vec<Sealed>,
}

pub fn encode_chunk_list(list: &ChunkList) -> Vec<u8> {
    list.encode_to_vec()
}

/// Decodes and validates one chunk list (1..=CHUNK_LIST_REFS valid refs).
pub fn decode_chunk_list(bytes: &[u8]) -> Result<ChunkList, Error> {
    if bytes.len() > MAX_PLAIN_LEN {
        return Err(Error::TreeTooLarge(bytes.len()));
    }
    let list =
        ChunkList::decode(bytes).map_err(|_| Error::InvalidCatalogue("malformed chunk list"))?;
    if list.refs.is_empty() || list.refs.len() > CHUNK_LIST_REFS {
        return Err(Error::InvalidCatalogue(
            "chunk list must hold 1..=32768 references",
        ));
    }
    check_refs(&list.refs)?;
    Ok(list)
}

impl KeyRing {
    /// Fetches the framed chunk for `ptr` and checks it is exactly that
    /// copy: same stored bytes (storage hash) and same chunk ID.
    fn fetch_checked(&self, ptr: &ChunkPtr, fetch: &mut Fetch<'_>) -> Result<Vec<u8>, Error> {
        use subtle::ConstantTimeEq;
        let framed = fetch(ptr)?;
        if !bool::from(crate::storage_hash(&framed).ct_eq(&ptr.hash)) {
            return Err(Error::WrongCopy);
        }
        let header = crate::format::parse_framed(&framed)?;
        if !bool::from(header.chunk_id.as_bytes().ct_eq(ptr.id.as_bytes())) {
            return Err(Error::ChunkIdMismatch);
        }
        Ok(framed)
    }

    /// Lays out a file's chunk references: inline when there are at most
    /// [`CHUNK_LIST_REFS`], otherwise in sealed chunk lists.
    pub fn pack_content(&self, refs: Vec<ChunkRef>) -> Result<PackedContent, Error> {
        check_refs(&refs)?;
        if refs.len() <= CHUNK_LIST_REFS {
            return Ok(PackedContent {
                content: refs,
                ..Default::default()
            });
        }
        let mut packed = PackedContent::default();
        for block in refs.chunks(CHUNK_LIST_REFS) {
            let list = ChunkList {
                refs: block.to_vec(),
            };
            let s = self.seal(
                Kind::Catalogue,
                &encode_chunk_list(&list),
                CompressionMode::Auto,
            )?;
            packed.content_lists.push(s.ptr().into());
            packed.chunks.push(s);
        }
        Ok(packed)
    }

    pub fn open_chunk_list(&self, framed: &[u8]) -> Result<ChunkList, Error> {
        decode_chunk_list(&self.open_catalogue(framed)?)
    }

    /// Returns a file's full ordered reference list, fetching its chunk
    /// lists if it has them.
    pub fn read_content<F>(
        &self,
        content: &[ChunkRef],
        content_lists: &[pb::ChunkPtr],
        mut fetch: F,
    ) -> Result<Vec<ChunkRef>, Error>
    where
        F: FnMut(&ChunkPtr) -> Result<Vec<u8>, Error>,
    {
        check_content(content, content_lists)?;
        if content_lists.is_empty() {
            return Ok(content.to_vec());
        }
        let mut out = Vec::new();
        let last = content_lists.len() - 1;
        for (i, id) in content_lists.iter().enumerate() {
            let framed = self.fetch_checked(&ChunkPtr::try_from(id)?, &mut fetch)?;
            let list = self.open_chunk_list(&framed)?;
            if i < last && list.refs.len() != CHUNK_LIST_REFS {
                return Err(Error::InvalidCatalogue(
                    "every chunk list but the last must be full",
                ));
            }
            out.extend(list.refs);
        }
        Ok(out)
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
            .map(|s| (s.ptr(), s.framed.clone()))
            .collect();

        let root = ring.open_tree(&m[&sealed.root]).unwrap();
        let first = ChunkPtr::try_from(root.entries[0].subtree.as_ref().unwrap()).unwrap();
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
                continuation: false,
            })
            .unwrap();
        let mut top = leaf.ptr();
        m.insert(leaf.ptr(), leaf.framed);
        for _ in 0..MAX_SPLIT_DEPTH + 2 {
            let p = ring
                .seal_tree(&Tree {
                    entries: vec![Entry {
                        name: cont_name(0),
                        r#type: Type::Dir as i32,
                        subtree: Some(top.into()),
                        ..Default::default()
                    }],
                    continuation: true,
                })
                .unwrap();
            top = p.ptr();
            m.insert(p.ptr(), p.framed);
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
