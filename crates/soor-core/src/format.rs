//! Framed chunk layout (format version 1), little-endian:
//!
//! | Offset | Size | Field |
//! | --- | --- | --- |
//! | 0 | 4 | magic `SOOR` |
//! | 4 | 2 | version (u16) |
//! | 6 | 4 | key_id (u32) |
//! | 10 | 1 | kind |
//! | 11 | 32 | chunk_id |
//! | 43 | 4 | plain_len (u32, uncompressed length) |
//! | 47 | 1 | compression |
//! | 48 | 4 | cipher_len (u32, ciphertext + 16-byte tag) |
//! | 52 | n | cipher |
//!
//! Bytes 0..48 are the AEAD associated data. Parsing needs no key, so a DR
//! can validate and index chunks it cannot read.

use crate::Error;
use crate::compress::should_store_compressed;

pub const MAGIC: [u8; 4] = *b"SOOR";
pub const FORMAT_VERSION: u16 = 1;
/// Length of the authenticated header.
pub const HEADER_LEN: usize = 48;
/// Header plus the `cipher_len` field.
pub const PREFIX_LEN: usize = HEADER_LEN + 4;
pub const TAG_LEN: usize = 16;
/// Largest plaintext a single chunk may hold (the CDC maximum).
pub const MAX_PLAIN_LEN: usize = 4 * 1024 * 1024;
/// Largest framed chunk accepted from the network.
pub const MAX_FRAMED_LEN: usize = 5 * 1024 * 1024;

/// Keyed BLAKE3 of a chunk's plaintext. Visible to DRs; used for dedup.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChunkId([u8; 32]);

impl ChunkId {
    pub const fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// One exact stored copy of a chunk: its ID and `storage_hash` (BLAKE3 of
/// the framed bytes). Dedup, restore and cleanup always name a copy, never
/// just an ID, so a bad copy uploaded under someone else's ID harms no one
/// else.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChunkPtr {
    pub id: ChunkId,
    pub hash: [u8; 32],
}

impl ChunkPtr {
    pub const KEY_LEN: usize = 64;

    /// `id || hash`, the index key of the copy.
    pub fn key(&self) -> [u8; 64] {
        let mut k = [0u8; 64];
        k[..32].copy_from_slice(self.id.as_bytes());
        k[32..].copy_from_slice(&self.hash);
        k
    }

    pub fn from_key(k: &[u8; 64]) -> Self {
        let (id, hash) = k.split_at(32);
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        a.copy_from_slice(id);
        b.copy_from_slice(hash);
        Self {
            id: ChunkId::from_bytes(a),
            hash: b,
        }
    }

    /// The pointer to a framed chunk, after validating its header.
    pub fn of_framed(framed: &[u8]) -> Result<Self, Error> {
        let header = parse_framed(framed)?;
        Ok(Self {
            id: header.chunk_id,
            hash: crate::storage_hash(framed),
        })
    }
}

impl std::fmt::Debug for ChunkPtr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ChunkPtr({:?}, ", self.id)?;
        for b in self.hash.iter().take(8) {
            write!(f, "{b:02x}")?;
        }
        write!(f, "..)")
    }
}

impl std::fmt::Debug for ChunkId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ChunkId(")?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Data = 0,
    Catalogue = 1,
    IndexSnapshot = 2,
    Log = 3,
}

impl TryFrom<u8> for Kind {
    type Error = Error;
    fn try_from(v: u8) -> Result<Self, Error> {
        match v {
            0 => Ok(Kind::Data),
            1 => Ok(Kind::Catalogue),
            2 => Ok(Kind::IndexSnapshot),
            3 => Ok(Kind::Log),
            other => Err(Error::UnknownKind(other)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Compression {
    None = 0,
    Zstd = 1,
}

impl TryFrom<u8> for Compression {
    type Error = Error;
    fn try_from(v: u8) -> Result<Self, Error> {
        match v {
            0 => Ok(Compression::None),
            1 => Ok(Compression::Zstd),
            other => Err(Error::UnknownCompression(other)),
        }
    }
}

/// Parsed, validated framed-chunk header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub version: u16,
    pub key_id: u32,
    pub kind: Kind,
    pub chunk_id: ChunkId,
    pub plain_len: u32,
    pub compression: Compression,
    pub cipher_len: u32,
}

impl Header {
    /// The 48 authenticated header bytes.
    pub(crate) fn aad(&self) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        let (magic, rest) = h.split_at_mut(4);
        magic.copy_from_slice(&MAGIC);
        let (version, rest) = rest.split_at_mut(2);
        version.copy_from_slice(&self.version.to_le_bytes());
        let (key_id, rest) = rest.split_at_mut(4);
        key_id.copy_from_slice(&self.key_id.to_le_bytes());
        let (kind, rest) = rest.split_at_mut(1);
        kind.copy_from_slice(&[self.kind as u8]);
        let (chunk_id, rest) = rest.split_at_mut(32);
        chunk_id.copy_from_slice(self.chunk_id.as_bytes());
        let (plain_len, compression) = rest.split_at_mut(4);
        plain_len.copy_from_slice(&self.plain_len.to_le_bytes());
        compression.copy_from_slice(&[self.compression as u8]);
        h
    }
}

fn take<const N: usize>(buf: &[u8], at: usize) -> Result<[u8; N], Error> {
    buf.get(at..at + N)
        .and_then(|s| s.try_into().ok())
        .ok_or(Error::Truncated)
}

/// Parses and validates a complete framed chunk without any key. The slice
/// must be exactly one framed chunk: trailing bytes are rejected.
pub fn parse_framed(framed: &[u8]) -> Result<Header, Error> {
    if framed.len() < PREFIX_LEN {
        return Err(Error::Truncated);
    }
    if framed.len() > MAX_FRAMED_LEN {
        return Err(Error::LengthMismatch);
    }
    if take::<4>(framed, 0)? != MAGIC {
        return Err(Error::BadMagic);
    }
    let version = u16::from_le_bytes(take(framed, 4)?);
    if version != FORMAT_VERSION {
        return Err(Error::UnsupportedVersion(version));
    }
    let key_id = u32::from_le_bytes(take(framed, 6)?);
    let [kind] = take::<1>(framed, 10)?;
    let kind = Kind::try_from(kind)?;
    let chunk_id = ChunkId(take(framed, 11)?);
    let plain_len = u32::from_le_bytes(take(framed, 43)?);
    if plain_len as usize > MAX_PLAIN_LEN {
        return Err(Error::PlainTooLarge(plain_len.into()));
    }
    let [compression] = take::<1>(framed, 47)?;
    let compression = Compression::try_from(compression)?;
    let cipher_len = u32::from_le_bytes(take(framed, 48)?);

    let cipher_len_us = cipher_len as usize;
    if framed.len() - PREFIX_LEN != cipher_len_us || cipher_len_us < TAG_LEN {
        return Err(Error::LengthMismatch);
    }
    let body_len = cipher_len_us - TAG_LEN;
    let consistent = if key_id == crate::signed::SIGNED_KEY_ID {
        // Signed DR chunk: payload, public key and signature, uncompressed.
        matches!(kind, Kind::IndexSnapshot | Kind::Log)
            && compression == Compression::None
            && cipher_len_us == plain_len as usize + crate::signed::SIGNED_EXTRA
    } else {
        match compression {
            Compression::None => body_len == plain_len as usize,
            Compression::Zstd => should_store_compressed(plain_len as usize, body_len),
        }
    };
    if !consistent {
        return Err(Error::LengthMismatch);
    }
    Ok(Header {
        version,
        key_id,
        kind,
        chunk_id,
        plain_len,
        compression,
        cipher_len,
    })
}
