//! The DR's node key: an Ed25519 key pair whose public half names the node.
//!
//! Stored as the 32-byte secret seed in `<data>/node.key`, readable only by
//! its owner. The node ID is BLAKE3 of the public key.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

use crate::Error;

pub const KEY_FILE: &str = "node.key";

pub struct NodeKey {
    signing: SigningKey,
}

impl NodeKey {
    pub fn path(data: &Path) -> PathBuf {
        data.join(KEY_FILE)
    }

    /// Creates a new key file; fails if one already exists.
    pub fn generate(data: &Path) -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut_slice()).map_err(|_| Error::Random)?;
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let path = Self::path(data);
        let mut f = opts.open(&path).map_err(|e| Error::Io(path.clone(), e))?;
        f.write_all(seed.as_slice())
            .and_then(|()| f.sync_all())
            .map_err(|e| Error::Io(path, e))?;
        Ok(Self {
            signing: SigningKey::from_bytes(&seed),
        })
    }

    pub fn load(data: &Path) -> Result<Self, Error> {
        let path = Self::path(data);
        let bytes = Zeroizing::new(fs::read(&path).map_err(|e| Error::Io(path.clone(), e))?);
        let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| Error::BadKeyFile(path))?,
        );
        Ok(Self {
            signing: SigningKey::from_bytes(&seed),
        })
    }

    /// BLAKE3 of the Ed25519 public key.
    pub fn node_id(&self) -> [u8; 32] {
        *blake3::hash(self.signing.verifying_key().as_bytes()).as_bytes()
    }
}
