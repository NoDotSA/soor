//! Master keys and the key ring.
//!
//! ```text
//! id_key    = derive_key("soor v1 chunk-id",  master_key_1)   // permanent dedup key
//! enc_key_n = derive_key("soor v1 chunk-enc", master_key_n)   // per key_id
//! cdc_seed  = u64 LE of derive_key("soor v1 cdc-seed", master_key_1)[0..8], 0 -> 1
//! chunk_id  = keyed_hash(id_key, plaintext)
//! chunk_key = keyed_hash(enc_key, "key"   || chunk_id)
//! nonce     = keyed_hash(enc_key, "nonce" || chunk_id)[0..24]
//! ```
//!
//! Context strings are part of the format and never change.

use std::collections::BTreeMap;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{ChunkId, Error};

pub(crate) const CTX_CHUNK_ID: &str = "soor v1 chunk-id";
pub(crate) const CTX_CHUNK_ENC: &str = "soor v1 chunk-enc";
pub(crate) const CTX_CDC_SEED: &str = "soor v1 cdc-seed";

/// The key_id of the first master key, which also defines dedup and chunking.
pub const FIRST_KEY_ID: u32 = 1;

/// 32 secret bytes. No `Clone` and no `PartialEq` (secrets are never copied
/// by accident or compared with `==`), redacted `Debug`, wiped on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct Secret32(pub(crate) [u8; 32]);

impl std::fmt::Debug for Secret32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret32(<redacted>)")
    }
}

/// The first 32 bytes of a hasher's output (equal to `finalize()`), written
/// straight into a wiped-on-drop buffer; the output reader is wiped too.
fn xof32(h: &blake3::Hasher) -> Secret32 {
    let mut out = Secret32([0; 32]);
    Zeroizing::new(h.finalize_xof()).fill(&mut out.0);
    out
}

/// A 32-byte master key. Cannot be cloned or compared, so no unwiped copy is
/// made by accident:
///
/// ```compile_fail
/// let k = soor_core::MasterKey::from_bytes([0; 32]);
/// let _copy = k.clone();
/// ```
///
/// ```compile_fail
/// let (a, b) = (soor_core::MasterKey::from_bytes([0; 32]), soor_core::MasterKey::from_bytes([0; 32]));
/// let _ = a == b;
/// ```
///
/// A key ring cannot be cloned either:
///
/// ```compile_fail
/// let r = soor_core::KeyRing::new(soor_core::MasterKey::from_bytes([0; 32]));
/// let _copy = r.clone();
/// ```
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKey(Secret32);

impl MasterKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Secret32(bytes))
    }

    /// A new random key from the operating system's CSPRNG. Keys are never
    /// typed by hand or derived from a password.
    pub fn generate() -> Result<Self, Error> {
        let mut key = Self(Secret32([0; 32]));
        getrandom::fill(&mut key.0.0).map_err(|_| Error::Random)?;
        Ok(key)
    }

    /// Generates a key and stores it in a new file at `path` (development
    /// key storage until the passphrase-protected key file exists).
    pub fn create_file(path: &std::path::Path) -> std::io::Result<Self> {
        let key = Self::generate().map_err(std::io::Error::other)?;
        crate::secret_file::create(path, &key.0.0)?;
        Ok(key)
    }

    pub fn load_file(path: &std::path::Path) -> std::io::Result<Self> {
        Ok(Self::from_bytes(*crate::secret_file::read(path)?))
    }

    /// `blake3::derive_key(context, key)`, with the hasher state wiped.
    pub(crate) fn derive(&self, context: &str) -> Secret32 {
        let mut h = Zeroizing::new(blake3::Hasher::new_derive_key(context));
        h.update(&self.0.0);
        xof32(&h)
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

/// Derived keys for every master key, plus the permanent dedup key and CDC
/// seed from key 1. New chunks are sealed with the highest key_id.
#[derive(Debug)]
pub struct KeyRing {
    id_key: Secret32,
    cdc_seed: u64,
    enc_keys: BTreeMap<u32, Secret32>,
}

impl KeyRing {
    /// Builds a ring from master key 1.
    pub fn new(key1: MasterKey) -> Self {
        let mut enc_keys = BTreeMap::new();
        enc_keys.insert(FIRST_KEY_ID, key1.derive(CTX_CHUNK_ENC));
        Self {
            id_key: key1.derive(CTX_CHUNK_ID),
            cdc_seed: crate::chunker::cdc_seed(&key1),
            enc_keys,
        }
    }

    /// Adds a rotated key. key_ids must be new and above 1.
    pub fn add_key(&mut self, key_id: u32, key: MasterKey) -> Result<(), Error> {
        if key_id <= FIRST_KEY_ID || self.enc_keys.contains_key(&key_id) {
            return Err(Error::InvalidKeyId(key_id));
        }
        self.enc_keys.insert(key_id, key.derive(CTX_CHUNK_ENC));
        Ok(())
    }

    /// key_id used for new chunks.
    pub fn current_key_id(&self) -> u32 {
        self.enc_keys
            .last_key_value()
            .map_or(FIRST_KEY_ID, |(id, _)| *id)
    }

    /// FastCDC gear seed for this repository (always from key 1).
    pub fn cdc_seed(&self) -> u64 {
        self.cdc_seed
    }

    pub fn chunk_id(&self, plaintext: &[u8]) -> ChunkId {
        // keyed with the dedup key: wipe the hasher state afterwards
        let mut h = Zeroizing::new(blake3::Hasher::new_keyed(&self.id_key.0));
        h.update(plaintext);
        ChunkId::from_bytes(*h.finalize().as_bytes())
    }

    /// Keyed hash of `parts` with the dedup key (for IDs that, like chunk
    /// IDs, must be stable for one key ring yet opaque to DRs).
    pub(crate) fn id_hash(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut h = Zeroizing::new(blake3::Hasher::new_keyed(&self.id_key.0));
        for p in parts {
            h.update(p);
        }
        *h.finalize().as_bytes()
    }

    /// Per-chunk AEAD key and 24-byte nonce for `key_id`.
    pub(crate) fn secrets(&self, key_id: u32, id: &ChunkId) -> Result<(Secret32, [u8; 24]), Error> {
        let enc = self
            .enc_keys
            .get(&key_id)
            .ok_or(Error::UnknownKeyId(key_id))?;
        let mut h = Zeroizing::new(blake3::Hasher::new_keyed(&enc.0));
        h.update(b"key").update(id.as_bytes());
        let key = xof32(&h);

        let mut h = Zeroizing::new(blake3::Hasher::new_keyed(&enc.0));
        h.update(b"nonce").update(id.as_bytes());
        let mut nonce = [0u8; 24];
        Zeroizing::new(h.finalize_xof()).fill(&mut nonce);
        Ok((key, nonce))
    }
}

/// Raw access to derived secrets, for generating and checking test vectors
/// only. Compiled in only with the `vectors` feature.
#[cfg(feature = "vectors")]
impl KeyRing {
    pub fn id_key_bytes(&self) -> [u8; 32] {
        self.id_key.0
    }
    pub fn enc_key_bytes(&self, key_id: u32) -> Option<[u8; 32]> {
        self.enc_keys.get(&key_id).map(|k| k.0)
    }
    pub fn chunk_secrets(&self, key_id: u32, id: &ChunkId) -> Result<([u8; 32], [u8; 24]), Error> {
        self.secrets(key_id, id).map(|(k, n)| (k.0, n))
    }
}
