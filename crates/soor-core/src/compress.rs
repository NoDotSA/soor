//! zstd compression applied before encryption.
//!
//! Level 3, one frame per chunk, no dictionary, single-threaded (no worker
//! threads). A chunk is stored compressed only if that saves at least 3%.
//!
//! Dedup matches exact stored bytes, so every agent must compress alike: the
//! zstd library is pinned (1.6.0, checked at compile time below) and must be
//! a standard build. Another version would still be correct, only dedup
//! against other agents' copies would be lost.

use crate::Error;

pub const ZSTD_LEVEL: i32 = 3;

/// The pinned zstd release; changing it changes stored bytes.
const _: () = assert!(zstd_sys::ZSTD_VERSION_NUMBER == 10600);

/// The storage decision, in integer arithmetic only:
/// compress iff `p > 0 && c * 100 <= p * 97`.
pub fn should_store_compressed(plain_len: usize, compressed_len: usize) -> bool {
    let (p, c) = (plain_len as u128, compressed_len as u128);
    p > 0 && c * 100 <= p * 97
}

/// One zstd frame at [`ZSTD_LEVEL`], single-threaded.
pub fn compress(plain: &[u8]) -> Result<Vec<u8>, Error> {
    zstd::bulk::compress(plain, ZSTD_LEVEL).map_err(|_| Error::Compress)
}

/// Decompresses into at most `plain_len` bytes and requires exactly that many.
pub(crate) fn decompress(compressed: &[u8], plain_len: usize) -> Result<Vec<u8>, Error> {
    let out = zstd::bulk::decompress(compressed, plain_len).map_err(|_| Error::Decompress)?;
    if out.len() != plain_len {
        return Err(Error::Decompress);
    }
    Ok(out)
}
