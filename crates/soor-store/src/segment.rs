//! Pack segments.
//!
//! Chunks are appended to one segment file per shard:
//! `<root>/<aa>/<segment_id_hex>.<shard>` (`<aa>` = first ID byte in hex),
//! with the suffix `.open` until sealed. Single-node storage writes one shard
//! (k = 1, m = 0).
//!
//! A shard file is the framed chunks back to back, then a trailer:
//!
//! ```text
//! SegmentIndex (protobuf) | index_len u32 LE | "SOORSEG1" | BLAKE3 of all preceding bytes
//! ```
//!
//! Framed chunks are self-describing, so an open segment can be rescanned
//! after a crash; a torn final frame is cut off.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use prost::Message;
use soor_core::{ChunkId, format};

use crate::Error;
use crate::pb::{SegmentEntry, SegmentIndex};

pub const MAGIC: &[u8; 8] = b"SOORSEG1";
const CHECKSUM_LEN: usize = 32;
const TRAILER_FIXED: usize = 4 + MAGIC.len() + CHECKSUM_LEN;
/// Largest index we accept when reading a trailer.
const MAX_INDEX_LEN: usize = 64 * 1024 * 1024;

/// 16 random bytes naming a segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SegmentId(pub [u8; 16]);

impl SegmentId {
    pub fn hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// One chunk's place in a segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub chunk_id: ChunkId,
    pub offset: u64,
    pub framed_len: u32,
    pub storage_hash: [u8; 32],
}

fn shard_dir(root: &Path, id: SegmentId) -> PathBuf {
    root.join(format!("{:02x}", id.0[0]))
}

/// Path of shard 0 of a sealed segment.
pub fn sealed_path(root: &Path, id: SegmentId) -> PathBuf {
    shard_dir(root, id).join(format!("{}.0", id.hex()))
}

/// Path of shard 0 while the segment is open.
pub fn open_path(root: &Path, id: SegmentId) -> PathBuf {
    shard_dir(root, id).join(format!("{}.0.open", id.hex()))
}

/// fsync a directory so a rename or create in it is durable. Directory
/// handles cannot be synced on Windows; DRs run on Linux.
fn sync_dir(dir: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Validates one complete framed chunk and describes it at `offset`.
fn describe(framed: &[u8], offset: u64) -> Result<Entry, Error> {
    let header = format::parse_framed(framed)?;
    Ok(Entry {
        chunk_id: header.chunk_id,
        offset,
        framed_len: u32::try_from(framed.len()).map_err(|_| Error::Corrupt("frame too large"))?,
        storage_hash: soor_core::storage_hash(framed),
    })
}

/// Splits `data` into consecutive valid frames; returns them and the length
/// of the valid prefix. Stops at the first incomplete or invalid frame.
fn scan_frames(data: &[u8]) -> (Vec<Entry>, u64) {
    let mut entries = Vec::new();
    let mut off = 0usize;
    while let Some(rest) = data.get(off..) {
        let Some(len_bytes) = rest.get(format::HEADER_LEN..format::PREFIX_LEN) else {
            break;
        };
        let mut b = [0u8; 4];
        b.copy_from_slice(len_bytes);
        let frame_len = format::PREFIX_LEN + u32::from_le_bytes(b) as usize;
        let Some(frame) = rest.get(..frame_len) else {
            break;
        };
        match describe(frame, off as u64) {
            Ok(e) => entries.push(e),
            Err(_) => break,
        }
        off += frame_len;
    }
    (entries, off as u64)
}

/// Appends chunks to an open segment.
pub struct SegmentWriter {
    root: PathBuf,
    id: SegmentId,
    file: File,
    len: u64,
    entries: Vec<Entry>,
    checksum: blake3::Hasher,
}

impl SegmentWriter {
    /// Creates a new, empty open segment.
    pub fn create(root: &Path, id: SegmentId) -> Result<Self, Error> {
        let dir = shard_dir(root, id);
        fs::create_dir_all(&dir)?;
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(open_path(root, id))?;
        sync_dir(&dir)?;
        Ok(Self {
            root: root.to_path_buf(),
            id,
            file,
            len: 0,
            entries: Vec::new(),
            checksum: blake3::Hasher::new(),
        })
    }

    /// Reopens an open segment after a crash: rescans its frames and cuts
    /// off a torn tail.
    pub fn recover(root: &Path, id: SegmentId) -> Result<Self, Error> {
        let path = open_path(root, id);
        let mut file = OpenOptions::new().read(true).write(true).open(&path)?;
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;
        let (entries, good) = scan_frames(&data);
        if good != data.len() as u64 {
            file.set_len(good)?;
            file.sync_all()?;
        }
        let mut checksum = blake3::Hasher::new();
        checksum.update(data.get(..good as usize).unwrap_or_default());
        file.seek(SeekFrom::Start(good))?;
        Ok(Self {
            root: root.to_path_buf(),
            id,
            file,
            len: good,
            entries,
            checksum,
        })
    }

    pub fn id(&self) -> SegmentId {
        self.id
    }

    /// Bytes of chunk data written so far.
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Validates and appends one framed chunk. Not durable until [`sync`].
    ///
    /// [`sync`]: SegmentWriter::sync
    pub fn append(&mut self, framed: &[u8]) -> Result<Entry, Error> {
        let entry = describe(framed, self.len)?;
        self.file.write_all(framed)?;
        self.checksum.update(framed);
        self.len += framed.len() as u64;
        self.entries.push(entry);
        Ok(entry)
    }

    /// Makes every appended chunk durable.
    pub fn sync(&mut self) -> Result<(), Error> {
        self.file.sync_data()?;
        Ok(())
    }

    /// Writes the trailer, makes the segment durable and gives it its final
    /// name. Returns the sealed path.
    pub fn seal(mut self) -> Result<PathBuf, Error> {
        let index = SegmentIndex {
            segment_id: self.id.0.to_vec(),
            k: 1,
            m: 0,
            shard_size: self.len,
            entries: self
                .entries
                .iter()
                .map(|e| SegmentEntry {
                    id: Some(e.chunk_id.into()),
                    offset: e.offset,
                    framed_len: e.framed_len,
                    storage_hash: e.storage_hash.to_vec(),
                })
                .collect(),
        };
        let mut trailer = index.encode_to_vec();
        let index_len =
            u32::try_from(trailer.len()).map_err(|_| Error::Corrupt("index too large"))?;
        trailer.extend_from_slice(&index_len.to_le_bytes());
        trailer.extend_from_slice(MAGIC);
        self.checksum.update(&trailer);
        trailer.extend_from_slice(self.checksum.finalize().as_bytes());
        self.file.write_all(&trailer)?;
        self.file.sync_all()?;

        let sealed = sealed_path(&self.root, self.id);
        fs::rename(open_path(&self.root, self.id), &sealed)?;
        sync_dir(&shard_dir(&self.root, self.id))?;
        Ok(sealed)
    }
}

/// Fully verifies a sealed segment: checksum, trailer, index, and every
/// chunk's frame and storage hash.
pub fn verify_sealed(root: &Path, id: SegmentId) -> Result<SegmentIndex, Error> {
    let data = fs::read(sealed_path(root, id))?;
    if data.len() < TRAILER_FIXED {
        return Err(Error::Corrupt("segment shorter than its trailer"));
    }
    let (body, sum) = data.split_at(data.len() - CHECKSUM_LEN);
    if blake3::hash(body).as_bytes() != sum {
        return Err(Error::Corrupt("segment checksum mismatch"));
    }
    let (rest, magic) = body.split_at(body.len() - MAGIC.len());
    if magic != MAGIC {
        return Err(Error::Corrupt("bad segment magic"));
    }
    let (rest, len) = rest.split_at(rest.len() - 4);
    let mut b = [0u8; 4];
    b.copy_from_slice(len);
    let index_len = u32::from_le_bytes(b) as usize;
    if index_len > MAX_INDEX_LEN || index_len > rest.len() {
        return Err(Error::Corrupt("bad segment index length"));
    }
    let (chunks, index_bytes) = rest.split_at(rest.len() - index_len);
    let index =
        SegmentIndex::decode(index_bytes).map_err(|_| Error::Corrupt("malformed segment index"))?;
    if index.segment_id != id.0 || index.shard_size != chunks.len() as u64 {
        return Err(Error::Corrupt("segment index does not match its file"));
    }
    let (found, good) = scan_frames(chunks);
    let matches = good == chunks.len() as u64
        && found.len() == index.entries.len()
        && found.iter().zip(&index.entries).all(|(f, e)| {
            e.offset == f.offset
                && e.framed_len == f.framed_len
                && e.storage_hash == f.storage_hash
                && e.id.as_ref().and_then(|p| ChunkId::try_from(p).ok()) == Some(f.chunk_id)
        });
    if !matches {
        return Err(Error::Corrupt("segment index does not match its chunks"));
    }
    Ok(index)
}

/// Reads one framed chunk from a sealed or open segment and checks its
/// storage hash.
pub fn read_chunk(
    root: &Path,
    id: SegmentId,
    offset: u64,
    framed_len: u32,
    expected_hash: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut file = match File::open(sealed_path(root, id)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => File::open(open_path(root, id))?,
        Err(e) => return Err(e.into()),
    };
    file.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; framed_len as usize];
    file.read_exact(&mut buf)?;
    if soor_core::storage_hash(&buf).as_slice() != expected_hash {
        return Err(Error::Corrupt("chunk storage hash mismatch"));
    }
    format::parse_framed(&buf)?;
    Ok(buf)
}
