//! Sealing (compress, encrypt, frame) and opening chunks.
//!
//! Encryption is convergent but keyed: the AEAD key and nonce both derive
//! from the chunk ID, so identical plaintext under the same key ring yields
//! identical ciphertext, which keeps dedup working. A (key, nonce) pair is
//! only ever used with one plaintext.

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use subtle::ConstantTimeEq;

use crate::compress::{self, should_store_compressed};
use crate::format::{self, FORMAT_VERSION, Header, MAX_PLAIN_LEN, PREFIX_LEN};
use crate::{ChunkId, Compression, Error, KeyRing, Kind};

/// The per-chunk key as the cipher's key type, wiped on drop. (The cipher
/// object wipes its own copy on drop too.)
fn cipher_key(key: &crate::keys::Secret32) -> zeroize::Zeroizing<chacha20poly1305::Key> {
    zeroize::Zeroizing::new(chacha20poly1305::Key::from(key.0))
}

/// Whether sealing may compress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompressionMode {
    /// Compress when it saves at least 3%.
    Auto,
    /// Never compress (e.g. folders of already-compressed media).
    Never,
}

/// A sealed chunk ready to upload.
#[derive(Clone, Debug)]
pub struct Sealed {
    pub chunk_id: ChunkId,
    pub compression: Compression,
    pub framed: Vec<u8>,
    pub storage_hash: [u8; 32],
}

impl Sealed {
    /// The pointer naming exactly this copy.
    pub fn ptr(&self) -> crate::ChunkPtr {
        crate::ChunkPtr {
            id: self.chunk_id,
            hash: self.storage_hash,
        }
    }
}

/// A verified, decrypted chunk.
#[derive(Clone, Debug)]
pub struct Opened {
    pub kind: Kind,
    pub chunk_id: ChunkId,
    pub plaintext: Vec<u8>,
}

impl KeyRing {
    /// Seals `plaintext` with the current key.
    pub fn seal(
        &self,
        kind: Kind,
        plaintext: &[u8],
        mode: CompressionMode,
    ) -> Result<Sealed, Error> {
        if plaintext.len() > MAX_PLAIN_LEN {
            return Err(Error::PlainTooLarge(plaintext.len() as u64));
        }
        let chunk_id = self.chunk_id(plaintext);

        let compressed = match mode {
            CompressionMode::Auto if !plaintext.is_empty() => {
                let c = compress::compress(plaintext)?;
                should_store_compressed(plaintext.len(), c.len()).then_some(c)
            }
            _ => None,
        };
        let (compression, body) = match &compressed {
            Some(c) => (Compression::Zstd, c.as_slice()),
            None => (Compression::None, plaintext),
        };

        let key_id = self.current_key_id();
        let mut header = Header {
            version: FORMAT_VERSION,
            key_id,
            kind,
            chunk_id,
            plain_len: plaintext.len() as u32, // bounded by MAX_PLAIN_LEN above
            compression,
            cipher_len: 0,
        };
        let aad = header.aad();

        let (key, nonce) = self.secrets(key_id, &chunk_id)?;
        let cipher = XChaCha20Poly1305::new(&cipher_key(&key))
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: body,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Decrypt)?;
        header.cipher_len = u32::try_from(cipher.len()).map_err(|_| Error::LengthMismatch)?;

        let mut framed = Vec::with_capacity(PREFIX_LEN + cipher.len());
        framed.extend_from_slice(&aad);
        framed.extend_from_slice(&header.cipher_len.to_le_bytes());
        framed.extend_from_slice(&cipher);
        let storage_hash = crate::storage_hash(&framed);

        Ok(Sealed {
            chunk_id,
            compression,
            framed,
            storage_hash,
        })
    }

    /// Verifies and decrypts one framed chunk, then checks that the
    /// plaintext reproduces the chunk ID in its header.
    pub fn open(&self, framed: &[u8]) -> Result<Opened, Error> {
        let header = format::parse_framed(framed)?;
        let (key, nonce) = self.secrets(header.key_id, &header.chunk_id)?;
        let aad = framed.get(..format::HEADER_LEN).ok_or(Error::Truncated)?;
        let cipher = framed.get(PREFIX_LEN..).ok_or(Error::Truncated)?;

        let body = XChaCha20Poly1305::new(&cipher_key(&key))
            .decrypt(&XNonce::from(nonce), Payload { msg: cipher, aad })
            .map_err(|_| Error::Decrypt)?;
        let plaintext = match header.compression {
            Compression::None => body,
            Compression::Zstd => compress::decompress(&body, header.plain_len as usize)?,
        };

        let id = self.chunk_id(&plaintext);
        if !bool::from(id.as_bytes().ct_eq(header.chunk_id.as_bytes())) {
            return Err(Error::ChunkIdMismatch);
        }
        Ok(Opened {
            kind: header.kind,
            chunk_id: id,
            plaintext,
        })
    }
}
