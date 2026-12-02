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
    #[error("{0} already exists")]
    Exists(PathBuf),
    #[error("cannot restrict access to {0}: {1}")]
    Permissions(PathBuf, String),
    #[error("cannot reach any DR: {0}")]
    Unreachable(String),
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
}
