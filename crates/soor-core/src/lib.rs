//! SOOR core: chunking, hashing, crypto, chunk format, catalogue types.
//!
//! Everything here is a storage format. Context strings, constants and byte
//! layouts must never change for format version 1: existing repositories and
//! the frozen test vectors depend on them.

pub mod catalogue;
pub mod chunker;
pub mod compress;
mod error;
pub mod format;
pub mod keys;
pub mod node;
pub mod retention;
pub mod seal;
pub mod secret_file;
pub mod signed;

pub use error::Error;
pub use format::{ChunkId, ChunkPtr, Compression, Kind};
pub use keys::{KeyRing, MasterKey};
pub use node::NodeKey;
pub use seal::{Opened, Sealed};

/// DR-side integrity hash of a framed chunk: plain BLAKE3, no key needed.
pub fn storage_hash(framed: &[u8]) -> [u8; 32] {
    *blake3::hash(framed).as_bytes()
}
