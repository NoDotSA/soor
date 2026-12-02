use std::path::PathBuf;

/// Errors from running a DR node.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("{0}: {1}")]
    Io(PathBuf, #[source] std::io::Error),
    #[error("{0}: {1}")]
    Config(PathBuf, String),
    #[error("{0} is not a valid node key file")]
    BadKeyFile(PathBuf),
    #[error("{0} is already initialized")]
    AlreadyInitialized(PathBuf),
    #[error("{0} is not initialized; run `soor-dr init` first")]
    NotInitialized(PathBuf),
    #[error(
        "refusing to listen on {0}: without certificates the DR only serves loopback; pass --insecure-dev to override"
    )]
    NotLoopback(std::net::SocketAddr),
    #[error(transparent)]
    Store(#[from] soor_store::Error),
    #[error("cluster: {0}")]
    Cluster(&'static str),
    #[error("tls: {0}")]
    Tls(String),
    #[error("admin: {0}")]
    Admin(String),
    #[error("peer {0}: {1}")]
    Peer(String, String),
    #[error("gRPC server: {0}")]
    Transport(#[from] tonic::transport::Error),
}
