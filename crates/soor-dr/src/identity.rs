//! The DR's node key, stored as `<data>/node.key`.

use std::path::{Path, PathBuf};

use crate::Error;

pub const KEY_FILE: &str = "node.key";

pub struct NodeKey(soor_core::NodeKey);

impl NodeKey {
    pub fn path(data: &Path) -> PathBuf {
        data.join(KEY_FILE)
    }

    /// Creates a new key file; fails if one already exists.
    pub fn generate(data: &Path) -> Result<Self, Error> {
        let path = Self::path(data);
        soor_core::NodeKey::create_file(&path)
            .map(Self)
            .map_err(|e| Error::Io(path, e))
    }

    pub fn load(data: &Path) -> Result<Self, Error> {
        let path = Self::path(data);
        soor_core::NodeKey::load_file(&path)
            .map(Self)
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::InvalidData => Error::BadKeyFile(path),
                _ => Error::Io(path, e),
            })
    }

    /// BLAKE3 of the Ed25519 public key.
    pub fn node_id(&self) -> [u8; 32] {
        self.0.node_id()
    }

    /// The key itself, for signing what the DR writes.
    pub fn into_inner(self) -> soor_core::NodeKey {
        self.0
    }
}
