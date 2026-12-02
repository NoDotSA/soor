//! Signed, unencrypted chunks written by DRs (index snapshots, log
//! chunks): kind 2 or 3, `key_id = 0`.
//!
//! ```text
//! header (48 bytes, as every chunk) | cipher_len u32 = payload_len + 96
//!   | payload | signer Ed25519 public key (32) | signature (64)
//! chunk_id  = derive_key("soor v1 dr-chunk-id", public key || payload)
//! signature = Ed25519 over "soor v1 dr-chunk\0" || header || payload
//! plain_len = payload length; compression = 0
//! ```
//!
//! Anyone can verify one; only the DR holding the key can write one. The
//! signer's node ID is BLAKE3 of the public key.

use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};

use crate::format::{
    self, ChunkId, Compression, FORMAT_VERSION, HEADER_LEN, Kind, MAGIC, PREFIX_LEN,
};
use crate::node::NodeKey;
use crate::seal::Sealed;
use crate::{Error, storage_hash};

const ID_CTX: &str = "soor v1 dr-chunk-id";
const SIG_CTX: &[u8] = b"soor v1 dr-chunk\0";
/// Key ID marking a signed, unencrypted chunk.
pub const SIGNED_KEY_ID: u32 = 0;
/// Public key and signature after the payload.
pub const SIGNED_EXTRA: usize = 32 + 64;
/// Largest payload of one signed chunk.
pub const MAX_PAYLOAD: usize = format::MAX_PLAIN_LEN;

/// A verified signed chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub kind: Kind,
    pub chunk_id: ChunkId,
    pub payload: Vec<u8>,
    /// BLAKE3 of the signer's public key.
    pub signer: [u8; 32],
}

fn signed_id(public: &[u8; 32], payload: &[u8]) -> ChunkId {
    let mut h = blake3::Hasher::new_derive_key(ID_CTX);
    h.update(public);
    h.update(payload);
    ChunkId::from_bytes(*h.finalize().as_bytes())
}

fn check_kind(kind: Kind) -> Result<(), Error> {
    match kind {
        Kind::IndexSnapshot | Kind::Log => Ok(()),
        found => Err(Error::WrongKind {
            expected: Kind::IndexSnapshot,
            found,
        }),
    }
}

fn signed_message(header: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SIG_CTX.len() + header.len() + payload.len());
    msg.extend_from_slice(SIG_CTX);
    msg.extend_from_slice(header);
    msg.extend_from_slice(payload);
    msg
}

impl NodeKey {
    /// Writes a signed chunk of `kind` (index snapshot or log).
    pub fn seal_signed(&self, kind: Kind, payload: &[u8]) -> Result<Sealed, Error> {
        check_kind(kind)?;
        if payload.len() > MAX_PAYLOAD {
            return Err(Error::PlainTooLarge(payload.len() as u64));
        }
        let public = self.public_key();
        let chunk_id = signed_id(&public, payload);
        let plain_len = u32::try_from(payload.len()).map_err(|_| Error::LengthMismatch)?;
        let cipher_len =
            u32::try_from(payload.len() + SIGNED_EXTRA).map_err(|_| Error::LengthMismatch)?;
        let mut framed = Vec::with_capacity(PREFIX_LEN + payload.len() + SIGNED_EXTRA);
        framed.extend_from_slice(&MAGIC);
        framed.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        framed.extend_from_slice(&SIGNED_KEY_ID.to_le_bytes());
        framed.push(kind as u8);
        framed.extend_from_slice(chunk_id.as_bytes());
        framed.extend_from_slice(&plain_len.to_le_bytes());
        framed.push(Compression::None as u8);
        let sig = self.signing_key().sign(&signed_message(&framed, payload));
        framed.extend_from_slice(&cipher_len.to_le_bytes());
        framed.extend_from_slice(payload);
        framed.extend_from_slice(&public);
        framed.extend_from_slice(&sig.to_bytes());
        Ok(Sealed {
            chunk_id,
            compression: Compression::None,
            storage_hash: storage_hash(&framed),
            framed,
        })
    }
}

/// Verifies a signed chunk: its frame, ID and signature. Who may sign
/// (the DR itself, or a cluster member) is the caller's check.
pub fn open_signed(framed: &[u8]) -> Result<Verified, Error> {
    let h = format::parse_framed(framed)?;
    if h.key_id != SIGNED_KEY_ID {
        return Err(Error::NotSigned);
    }
    check_kind(h.kind)?;
    let header = framed.get(..HEADER_LEN).ok_or(Error::Truncated)?;
    let body = framed.get(PREFIX_LEN..).ok_or(Error::Truncated)?;
    let split = body
        .len()
        .checked_sub(SIGNED_EXTRA)
        .ok_or(Error::LengthMismatch)?;
    let (payload, rest) = body.split_at(split);
    let (public, sig) = rest.split_at(32);
    let public: [u8; 32] = public.try_into().map_err(|_| Error::LengthMismatch)?;
    let sig: [u8; 64] = sig.try_into().map_err(|_| Error::LengthMismatch)?;
    if signed_id(&public, payload) != h.chunk_id {
        return Err(Error::ChunkIdMismatch);
    }
    let key = VerifyingKey::from_bytes(&public).map_err(|_| Error::BadSignature)?;
    key.verify(
        &signed_message(header, payload),
        &Signature::from_bytes(&sig),
    )
    .map_err(|_| Error::BadSignature)?;
    Ok(Verified {
        kind: h.kind,
        chunk_id: h.chunk_id,
        payload: payload.to_vec(),
        signer: *blake3::hash(&public).as_bytes(),
    })
}
