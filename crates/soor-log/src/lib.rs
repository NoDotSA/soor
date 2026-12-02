//! SOOR signed per-DR log, hybrid logical clock, log replication.

pub mod cluster;
pub mod entry;
pub mod hlc;

/// Log records (`proto/soor/v1/log.proto`).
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
