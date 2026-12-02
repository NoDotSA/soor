//! Segment buffers and the logical segment format.
//!
//! Incoming chunks are appended to an open **buffer** per priority, kept as
//! identical copies on several disks (`<disk>/soor/shards/<aa>/<hex>.buf`)
//! so acknowledged chunks survive as many lost disks as a sealed segment.
//! Framed chunks are self-describing, so a buffer is rescanned after a
//! crash and a torn final frame is cut off.
//!
//! When sealed, a segment's **logical bytes** are the framed chunks back to
//! back, then a trailer:
//!
//! ```text
//! SegmentIndex (protobuf) | index_len u32 LE | "SOORSEG1" | BLAKE3 of all preceding bytes
//! ```
//!
//! The logical segment is then erasure coded into shards (see `ec`).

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

/// Path of a buffer copy under a disk's shard directory.
pub fn buffer_path(shards: &Path, id: SegmentId) -> PathBuf {
    shards
        .join(format!("{:02x}", id.0[0]))
        .join(format!("{}.buf", id.hex()))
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
pub fn scan_frames(data: &[u8]) -> (Vec<Entry>, u64) {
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

/// One copy of an open segment buffer.
pub struct BufferWriter {
    path: PathBuf,
    id: SegmentId,
    file: File,
    len: u64,
    entries: Vec<Entry>,
}

impl BufferWriter {
    /// Creates a new, empty buffer copy under `shards`.
    pub fn create(shards: &Path, id: SegmentId) -> Result<Self, Error> {
        let path = buffer_path(shards, id);
        let dir = path.parent().ok_or(Error::Corrupt("bad buffer path"))?;
        fs::create_dir_all(dir)?;
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)?;
        sync_dir(dir)?;
        Ok(Self {
            path,
            id,
            file,
            len: 0,
            entries: Vec::new(),
        })
    }

    /// Reopens a buffer copy after a crash: rescans its frames and cuts off
    /// a torn tail.
    pub fn recover(shards: &Path, id: SegmentId) -> Result<Self, Error> {
        let path = buffer_path(shards, id);
        let mut file = OpenOptions::new().read(true).write(true).open(&path)?;
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;
        let (entries, good) = scan_frames(&data);
        if good != data.len() as u64 {
            file.set_len(good)?;
            file.sync_all()?;
        }
        file.seek(SeekFrom::Start(good))?;
        Ok(Self {
            path,
            id,
            file,
            len: good,
            entries,
        })
    }

    pub fn id(&self) -> SegmentId {
        self.id
    }

    pub fn path(&self) -> &Path {
        &self.path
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
    /// [`sync`]: BufferWriter::sync
    pub fn append(&mut self, framed: &[u8]) -> Result<Entry, Error> {
        let entry = describe(framed, self.len)?;
        self.file.write_all(framed)?;
        self.len += framed.len() as u64;
        self.entries.push(entry);
        Ok(entry)
    }

    /// Makes every appended chunk durable.
    pub fn sync(&mut self) -> Result<(), Error> {
        self.file.sync_data()?;
        Ok(())
    }

    /// The chunk bytes written so far.
    pub fn bytes(&mut self) -> Result<Vec<u8>, Error> {
        let mut buf =
            vec![0u8; usize::try_from(self.len).map_err(|_| Error::Corrupt("buffer too large"))?];
        self.file.seek(SeekFrom::Start(0))?;
        self.file.read_exact(&mut buf)?;
        self.file.seek(SeekFrom::Start(self.len))?;
        Ok(buf)
    }

    /// Reads one framed chunk back and checks its storage hash.
    pub fn read(
        &mut self,
        offset: u64,
        framed_len: u32,
        hash: &[u8; 32],
    ) -> Result<Vec<u8>, Error> {
        let mut buf = vec![0u8; framed_len as usize];
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(&mut buf)?;
        self.file.seek(SeekFrom::Start(self.len))?;
        check_chunk(&buf, hash)?;
        Ok(buf)
    }

    /// Deletes this copy.
    pub fn remove(self) -> Result<(), Error> {
        drop(self.file);
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

/// Checks a read chunk: its storage hash and frame.
pub fn check_chunk(framed: &[u8], hash: &[u8; 32]) -> Result<(), Error> {
    if &soor_core::storage_hash(framed) != hash {
        return Err(Error::Corrupt("chunk storage hash mismatch"));
    }
    format::parse_framed(framed)?;
    Ok(())
}

/// The logical bytes of a sealed segment: `chunks` then the trailer.
pub fn logical_segment(id: SegmentId, chunks: &[u8], entries: &[Entry]) -> Result<Vec<u8>, Error> {
    let index = SegmentIndex {
        segment_id: id.0.to_vec(),
        k: 0,
        m: 0,
        shard_size: chunks.len() as u64,
        entries: entries
            .iter()
            .map(|e| SegmentEntry {
                id: Some(e.chunk_id.into()),
                offset: e.offset,
                framed_len: e.framed_len,
                storage_hash: e.storage_hash.to_vec(),
            })
            .collect(),
    };
    let mut out = Vec::with_capacity(chunks.len() + 64 + entries.len() * 80);
    out.extend_from_slice(chunks);
    let idx = index.encode_to_vec();
    let index_len = u32::try_from(idx.len()).map_err(|_| Error::Corrupt("index too large"))?;
    out.extend_from_slice(&idx);
    out.extend_from_slice(&index_len.to_le_bytes());
    out.extend_from_slice(MAGIC);
    let sum = blake3::hash(&out);
    out.extend_from_slice(sum.as_bytes());
    Ok(out)
}

/// Fully verifies a logical segment: checksum, trailer, index, and every
/// chunk's frame and storage hash. Returns its chunks.
pub fn parse_logical(id: SegmentId, data: &[u8]) -> Result<Vec<Entry>, Error> {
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
    Ok(found)
}
