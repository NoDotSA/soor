//! Admin key files: an Ed25519 admin key locked by a passphrase.
//!
//! ```text
//! magic "SOORADM1" | salt 16 | m_cost u32 LE | t_cost u32 LE | p u32 LE
//!   | nonce 24 | wrapped 48 | admin_id 32
//! wrap_key = argon2id(passphrase NFC-normalised, salt, params)
//! wrapped  = XChaCha20-Poly1305(wrap_key, nonce, aad = "soor admin key v1", seed)
//! admin_id = BLAKE3(public key)
//! ```
//!
//! The cluster root CA key file has the same layout with magic "SOORCA01"
//! and AAD "soor root ca key v1", and the vendor's licence signing key
//! magic "SOORVND1" and AAD "soor vendor key v1", and the release signing
//! key magic "SOORREL1" and AAD "soor release key v1"; the trailing ID is BLAKE3
//! of the public key. A distinct magic and AAD keep them from being
//! mistaken for each other.

use std::path::Path;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::SigningKey;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::Error;
use crate::action::admin_id;

/// Which kind of key file.
#[derive(Clone, Copy)]
struct Format {
    magic: &'static [u8; 8],
    aad: &'static [u8],
    what: &'static str,
}
const ADMIN: Format = Format {
    magic: b"SOORADM1",
    aad: b"soor admin key v1",
    what: "admin key file",
};
const ROOT: Format = Format {
    magic: b"SOORCA01",
    aad: b"soor root ca key v1",
    what: "root CA key file",
};
const VENDOR: Format = Format {
    magic: b"SOORVND1",
    aad: b"soor vendor key v1",
    what: "vendor key file",
};
const RELEASE: Format = Format {
    magic: b"SOORREL1",
    aad: b"soor release key v1",
    what: "release key file",
};
const LEN: usize = 8 + 16 + 12 + 24 + 48 + 32;
const MIN_PASSPHRASE: usize = 12;
const MAX_PASSPHRASE: usize = 1024;

/// Argon2id cost of the passphrase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cost {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p: u32,
}

impl Default for Cost {
    /// 256 MiB, 3 passes, 1 lane.
    fn default() -> Self {
        Self {
            m_cost_kib: 262_144,
            t_cost: 3,
            p: 1,
        }
    }
}

pub(crate) fn wrap_key(
    passphrase: &str,
    salt: &[u8; 16],
    cost: Cost,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let chars = passphrase.chars().count();
    if !(MIN_PASSPHRASE..=MAX_PASSPHRASE).contains(&chars) {
        return Err(Error::Passphrase);
    }
    let normal: Zeroizing<String> = Zeroizing::new(passphrase.nfc().collect());
    let params = argon2::Params::new(cost.m_cost_kib, cost.t_cost, cost.p, Some(32))
        .map_err(|_| Error::Malformed("argon2 parameters"))?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(normal.as_bytes(), salt, out.as_mut_slice())
        .map_err(|_| Error::Malformed("argon2 parameters"))?;
    Ok(out)
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| Error::Random)?;
    Ok(b)
}

/// Encodes `key` as an admin key file locked by `passphrase`.
pub fn lock(key: &SigningKey, passphrase: &str, cost: Cost) -> Result<Vec<u8>, Error> {
    lock_as(ADMIN, key, passphrase, cost)
}

/// Encodes the cluster root CA key as a root key file.
pub fn lock_root(key: &SigningKey, passphrase: &str, cost: Cost) -> Result<Vec<u8>, Error> {
    lock_as(ROOT, key, passphrase, cost)
}

/// Encodes the vendor's licence signing key as a vendor key file.
pub fn lock_vendor(key: &SigningKey, passphrase: &str, cost: Cost) -> Result<Vec<u8>, Error> {
    lock_as(VENDOR, key, passphrase, cost)
}

/// Encodes the release signing key as a release key file.
pub fn lock_release(key: &SigningKey, passphrase: &str, cost: Cost) -> Result<Vec<u8>, Error> {
    lock_as(RELEASE, key, passphrase, cost)
}

/// Unlocks a release key file.
pub fn unlock_release(file: &[u8], passphrase: &str) -> Result<SigningKey, Error> {
    unlock_as(RELEASE, file, passphrase)
}

/// Unlocks a vendor key file.
pub fn unlock_vendor(file: &[u8], passphrase: &str) -> Result<SigningKey, Error> {
    unlock_as(VENDOR, file, passphrase)
}

fn lock_as(f: Format, key: &SigningKey, passphrase: &str, cost: Cost) -> Result<Vec<u8>, Error> {
    let salt: [u8; 16] = random()?;
    let nonce: [u8; 24] = random()?;
    let wk = wrap_key(passphrase, &salt, cost)?;
    let cipher = XChaCha20Poly1305::new_from_slice(wk.as_slice()).map_err(|_| Error::Random)?;
    let seed = Zeroizing::new(key.to_bytes());
    let wrapped = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: seed.as_slice(),
                aad: f.aad,
            },
        )
        .map_err(|_| Error::Random)?;
    let mut out = Vec::with_capacity(LEN);
    out.extend_from_slice(f.magic);
    out.extend_from_slice(&salt);
    for v in [cost.m_cost_kib, cost.t_cost, cost.p] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&wrapped);
    out.extend_from_slice(&admin_id(&key.verifying_key().to_bytes()));
    Ok(out)
}

fn take<const N: usize>(b: &[u8], at: usize) -> Result<[u8; N], Error> {
    b.get(at..at + N)
        .and_then(|s| s.try_into().ok())
        .ok_or(Error::Malformed("key file"))
}

fn id_of(f: Format, file: &[u8]) -> Result<[u8; 32], Error> {
    if file.len() != LEN || file.get(..8) != Some(f.magic.as_slice()) {
        return Err(Error::Malformed(if f.magic == ADMIN.magic {
            "not an admin key file"
        } else if f.magic == VENDOR.magic {
            "not a vendor key file"
        } else if f.magic == RELEASE.magic {
            "not a release key file"
        } else {
            "not a root CA key file"
        }));
    }
    take::<32>(file, LEN - 32)
}

/// The admin ID a key file holds, without unlocking it.
pub fn admin_of(file: &[u8]) -> Result<[u8; 32], Error> {
    id_of(ADMIN, file)
}

/// BLAKE3 of the root public key a root key file holds.
pub fn root_of(file: &[u8]) -> Result<[u8; 32], Error> {
    id_of(ROOT, file)
}

/// Unlocks an admin key file.
pub fn unlock(file: &[u8], passphrase: &str) -> Result<SigningKey, Error> {
    unlock_as(ADMIN, file, passphrase)
}

/// Unlocks a root CA key file.
pub fn unlock_root(file: &[u8], passphrase: &str) -> Result<SigningKey, Error> {
    unlock_as(ROOT, file, passphrase)
}

fn unlock_as(f: Format, file: &[u8], passphrase: &str) -> Result<SigningKey, Error> {
    let id = id_of(f, file)?;
    let salt: [u8; 16] = take(file, 8)?;
    let u32_at = |at| take::<4>(file, at).map(u32::from_le_bytes);
    let cost = Cost {
        m_cost_kib: u32_at(24)?,
        t_cost: u32_at(28)?,
        p: u32_at(32)?,
    };
    let nonce: [u8; 24] = take(file, 36)?;
    let wrapped = file.get(60..108).ok_or(Error::Malformed(f.what))?;
    let wk = wrap_key(passphrase, &salt, cost)?;
    let cipher = XChaCha20Poly1305::new_from_slice(wk.as_slice()).map_err(|_| Error::Random)?;
    let seed = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: wrapped,
                    aad: f.aad,
                },
            )
            .map_err(|_| Error::WrongPassphrase)?,
    );
    let seed: [u8; 32] = seed
        .as_slice()
        .try_into()
        .map_err(|_| Error::Malformed(f.what))?;
    let key = SigningKey::from_bytes(&seed);
    if admin_id(&key.verifying_key().to_bytes()) != id {
        return Err(Error::Malformed("key file does not match its ID"));
    }
    Ok(key)
}

/// Writes a new admin key file, owner-only; fails if it exists.
pub fn create(path: &Path, file: &[u8]) -> Result<(), Error> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path).map_err(Error::Io)?;
    f.write_all(file).map_err(Error::Io)?;
    f.sync_all().map_err(Error::Io)
}
