/// Errors from `soor-store`.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("invalid chunk: {0}")]
    Chunk(#[from] soor_core::Error),
    #[error("storage is corrupt: {0}")]
    Corrupt(&'static str),
    #[error("not found")]
    NotFound,
    #[error("too many shards of the segment are lost to rebuild it")]
    Unrecoverable,
    #[error("out of space: {0}")]
    NoSpace(&'static str),
    #[error("the DR is too full to accept new data of this priority")]
    Full,
    #[error("disk refused: {0}")]
    DiskRefused(&'static str),
    #[error("index database error: {0}")]
    Db(#[from] redb::Error),
    #[error("priority must be 0, 1 or 2")]
    InvalidPriority,
    #[error("session limit reached for this agent")]
    SessionLimit,
    #[error("unknown session")]
    SessionUnknown,
    #[error("session expired")]
    SessionExpired,
    #[error("invalid session request: {0}")]
    InvalidSession(&'static str),
    #[error("{0} referenced chunks are not stored")]
    ChunksMissing(usize),
    #[error("invalid commit: {0}")]
    InvalidCommit(&'static str),
    #[error("a snapshot with this ID already exists")]
    SnapshotExists,
    #[error("not supported yet: {0}")]
    Unsupported(&'static str),
    #[error("invalid configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("the operating system's random source failed")]
    Random,
}

macro_rules! from_redb {
    ($($t:ty),*) => {$(
        impl From<$t> for Error {
            fn from(e: $t) -> Self {
                Error::Db(e.into())
            }
        }
    )*};
}
from_redb!(
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError
);
