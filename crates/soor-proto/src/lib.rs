//! SOOR wire protocol: gRPC messages and services, version negotiation and
//! protocol limits.

/// Generated protobuf messages and tonic client/server code (`soor.v1`).
#[allow(
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::restriction,
    missing_docs
)]
pub mod v1 {
    include!(concat!(env!("OUT_DIR"), "/soor.v1.rs"));
}

use v1::hello_reply::SkewVerdict;

/// Protocol versions this build speaks. Each side supports the current and
/// the previous version.
pub mod disk;
pub mod lane;

pub const PROTOCOL_MIN: u32 = 1;
pub const PROTOCOL_MAX: u32 = 1;

/// Most chunk IDs in one `HaveChunks` call.
pub const MAX_HAVE_IDS: usize = 10_000;
/// Largest framed chunk accepted on the wire.
pub const MAX_FRAMED_ON_WIRE: usize = 5 * 1024 * 1024;
/// Largest gRPC message.
pub const MAX_GRPC_MESSAGE: usize = 8 * 1024 * 1024;

/// Clock skew below this is fine.
pub const SKEW_OK_MS: i64 = 1_000;
/// Clock skew above this refuses backups (agents) and pulls (DRs).
pub const SKEW_REFUSE_MS: i64 = 300_000;

/// Machine-readable error strings, sent in the `soor-error` metadata key.
pub mod errors {
    pub const METADATA_KEY: &str = "soor-error";
    pub const SKEW_REFUSED: &str = "SKEW_REFUSED";
    pub const NOT_APPROVED: &str = "NOT_APPROVED";
    pub const QUOTA_FULL: &str = "QUOTA_FULL";
    pub const LICENCE_LIMIT: &str = "LICENCE_LIMIT";
    pub const VERSION_MISMATCH: &str = "VERSION_MISMATCH";
    pub const SESSION_UNKNOWN: &str = "SESSION_UNKNOWN";
    pub const SESSION_LIMIT: &str = "SESSION_LIMIT";
    pub const CHUNK_INVALID: &str = "CHUNK_INVALID";
    pub const CHUNKS_MISSING: &str = "CHUNKS_MISSING";
    pub const TOO_MANY_IDS: &str = "TOO_MANY_IDS";
}

/// Picks the protocol version for two `(min, max)` ranges: the highest
/// version both support. Fails if the ranges do not overlap.
pub fn negotiate(a: (u32, u32), b: (u32, u32)) -> Result<u32, VersionMismatch> {
    if a.0 > a.1 || b.0 > b.1 {
        return Err(VersionMismatch);
    }
    let low = a.0.max(b.0);
    let high = a.1.min(b.1);
    if low > high {
        return Err(VersionMismatch);
    }
    Ok(high)
}

/// No protocol version is supported by both sides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("no common protocol version")]
pub struct VersionMismatch;

/// Verdict for a clock difference in milliseconds: under 1 s OK, up to
/// 300 s WARN, beyond that REFUSE.
pub fn skew_verdict(skew_ms: i64) -> SkewVerdict {
    let abs = skew_ms.unsigned_abs();
    if abs < SKEW_OK_MS.unsigned_abs() {
        SkewVerdict::Ok
    } else if abs <= SKEW_REFUSE_MS.unsigned_abs() {
        SkewVerdict::Warn
    } else {
        SkewVerdict::Refuse
    }
}
