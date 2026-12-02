//! SOOR DR storage: pack segments, placement, erasure coding, index.

pub mod disk;
pub mod ec;
mod error;
pub mod segment;
pub mod store;

pub use error::Error;

/// Generated storage records (`soor.v1`).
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
