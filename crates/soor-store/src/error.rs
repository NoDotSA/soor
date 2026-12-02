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
}
