//! Node keys: the Ed25519 key pair that names an agent or DR. The node ID is
//! BLAKE3 of the public key.

use std::io;
use std::path::Path;

use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

use crate::{Error, secret_file};

pub struct NodeKey {
    signing: SigningKey,
}

impl NodeKey {
    /// A new random key pair.
    pub fn generate() -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut_slice()).map_err(|_| Error::Random)?;
        Ok(Self::from_seed(&seed))
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(seed),
        }
    }

    /// Generates a key and stores its seed in a new file at `path`.
    pub fn create_file(path: &Path) -> io::Result<Self> {
        let key = Self::generate().map_err(io::Error::other)?;
        secret_file::create(path, key.signing.as_bytes())?;
        Ok(key)
    }

    pub fn load_file(path: &Path) -> io::Result<Self> {
        Ok(Self::from_seed(&*secret_file::read(path)?))
    }

    /// BLAKE3 of the Ed25519 public key.
    pub fn node_id(&self) -> [u8; 32] {
        *blake3::hash(self.signing.verifying_key().as_bytes()).as_bytes()
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// The private seed, for building a TLS certificate from this key.
    pub fn seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing.to_bytes())
    }

    pub(crate) fn signing_key(&self) -> &SigningKey {
        &self.signing
    }
}

impl std::fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NodeKey(<redacted>)")
    }
}
