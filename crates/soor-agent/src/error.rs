use std::path::PathBuf;

/// Errors from the agent.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("{0}: {1}")]
    Io(PathBuf, #[source] std::io::Error),
    #[error("the configuration is invalid; run `soor config check`")]
    InvalidConfig,
    #[error("{0} not found; run `soor init` first")]
    NotInitialized(PathBuf),
    #[error(
        "no master key at {0}; run `soor key init` on the first machine and `soor key import` on the others"
    )]
    NoMasterKey(PathBuf),
    #[error("updated to {0}; restart to run it")]
    Updated(String),
    #[error("key: {0}")]
    Key(String),
    #[error("{0} already exists")]
    Exists(PathBuf),
    #[error("cannot restrict access to {0}: {1}")]
    Permissions(PathBuf, String),
    #[error("cannot reach any DR: {0}")]
    Unreachable(String),
    #[error(
        "no `cluster_fingerprint` in the configuration: set it to what `soor-dr admin ca-init` printed"
    )]
    NoClusterFingerprint,
    #[error("enrollment: {0}")]
    Enroll(String),
    #[error("pre hook: {0}")]
    Hook(String),
    #[error("snapshot (set `snapshot = \"auto\"` to read live files instead): {0}")]
    Snapshot(String),
    #[error("the offline cache is full ({0} bytes); the backup waits for a DR")]
    CacheFull(u64),
    #[error("DR {addr}: {status}")]
    Dr {
        addr: String,
        status: Box<tonic::Status>,
    },
    #[error(
        "the clocks differ by {skew_ms} ms (more than 300 s); fix the time on this machine or the DR"
    )]
    ClockRefused { skew_ms: i64 },
    #[error("the clock check was not confirmed")]
    ClockNotConfirmed,
    #[error(transparent)]
    Core(#[from] soor_core::Error),
    #[error("state database: {0}")]
    Db(Box<redb::Error>),
    #[error("the DR rejected {0} chunks")]
    Rejected(usize),
    #[error("{0}")]
    Usage(String),
    #[error("restore: {0}")]
    Restore(String),
    #[error("protocol error: {0}")]
    Protocol(&'static str),
    #[error("database: {0}")]
    Database(String),
}

impl Error {
    /// The DR refused new data because it is full; retry later.
    pub fn is_dr_full(&self) -> bool {
        matches!(self, Self::Dr { status, .. }
            if status.metadata().get(soor_proto::errors::METADATA_KEY)
                .and_then(|v| v.to_str().ok()) == Some(soor_proto::errors::QUOTA_FULL))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_full_dr_is_recognised() {
        let mut md = tonic::metadata::MetadataMap::new();
        md.insert(
            soor_proto::errors::METADATA_KEY,
            "QUOTA_FULL".parse().unwrap(),
        );
        let full = Error::Dr {
            addr: "a:1".into(),
            status: Box::new(tonic::Status::with_metadata(
                tonic::Code::ResourceExhausted,
                "full",
                md,
            )),
        };
        assert!(full.is_dr_full());
        let other = Error::Dr {
            addr: "a:1".into(),
            status: Box::new(tonic::Status::internal("x")),
        };
        assert!(!other.is_dr_full());
    }
}
