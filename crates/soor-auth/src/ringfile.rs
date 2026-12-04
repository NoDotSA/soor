//! The key file: the repository's key ring, locked by a passphrase and by a
//! printed recovery code.
//!
//! ```text
//! magic "SOORKEY1" | version u16 LE (1) | entry count u8
//! entries: { type u8 (1 passphrase, 2 recovery) | salt 16
//!            | m_cost KiB u32 | t_cost u32 | p u32 (LE; zero for recovery)
//!            | nonce 24 | wrapped 48 }
//! ring_nonce 24 | ring_len u32 LE | ring ciphertext (ring_len)
//! master_key_id 32
//!
//! wrapped = XChaCha20-Poly1305(wrap_key, nonce, aad = "soor keyfile v1" || type, file_key)
//! ring    = XChaCha20-Poly1305(file_key, ring_nonce, aad = "soor keyfile v1 ring",
//!             repeated { key_id u32 LE | reason u8 | key 32 })
//! passphrase: wrap_key = argon2id(passphrase NFC-normalised, salt, params)
//! recovery:   wrap_key = blake3::derive_key("soor v1 recovery", recovery bytes)
//! master_key_id = BLAKE3("soor key id" || key 1)
//! ```
//!
//! Every entry wraps the same random file key, which encrypts the ring
//! once: adding a key re-encrypts only the ring, so neither the passphrase
//! nor the recovery code is needed again. Unlocking succeeds only if key 1
//! reproduces `master_key_id`.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::Error;
use crate::keyfile::{Cost, random, wrap_key};

const MAGIC: &[u8; 8] = b"SOORKEY1";
const VERSION: u16 = 1;
const PASSPHRASE: u8 = 1;
const RECOVERY: u8 = 2;
const ENTRY_LEN: usize = 1 + 16 + 12 + 24 + 48;
const ENTRY_AAD: &[u8] = b"soor keyfile v1";
const RING_AAD: &[u8] = b"soor keyfile v1 ring";
const RECOVERY_CONTEXT: &str = "soor v1 recovery";
/// Checksum context of the printed code (distinct from admin recovery codes).
const CODE_CONTEXT: &[u8] = b"soor v1 key file recovery code";
const RING_ENTRY: usize = 4 + 1 + 32;
/// More keys than any rotation schedule produces; bounds parsing.
const MAX_KEYS: usize = 65_536;

/// Why a key was added.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// Key 1, created with the repository.
    Initial,
    Routine,
    /// After a suspected leak: chunks under older keys no longer count as
    /// matches for dedup.
    Compromise,
}

impl Reason {
    pub fn wire(self) -> u8 {
        match self {
            Self::Initial => 0,
            Self::Routine => 1,
            Self::Compromise => 2,
        }
    }
    pub fn from_wire(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Initial),
            1 => Some(Self::Routine),
            2 => Some(Self::Compromise),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::Routine => "routine",
            Self::Compromise => "compromise",
        }
    }
}

/// Every master key with its key ID; key 1 first.
pub struct Ring {
    keys: Vec<(u32, Reason, Zeroizing<[u8; 32]>)>,
}

impl std::fmt::Debug for Ring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ids: Vec<u32> = self.keys.iter().map(|k| k.0).collect();
        write!(f, "Ring(keys {ids:?})")
    }
}

fn master_key_id(key1: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"soor key id");
    h.update(key1);
    *h.finalize().as_bytes()
}

impl Ring {
    /// A new ring with a random key 1.
    pub fn generate() -> Result<Self, Error> {
        Ok(Self::from_key1(Zeroizing::new(random()?)))
    }

    /// A ring around an existing key 1 (a key kept before key files).
    pub fn from_key1(key: Zeroizing<[u8; 32]>) -> Self {
        Self {
            keys: vec![(1, Reason::Initial, key)],
        }
    }

    /// Adds a new random key with the next key ID and returns that ID.
    pub fn rotate(&mut self, reason: Reason) -> Result<u32, Error> {
        if reason == Reason::Initial {
            return Err(Error::Malformed("rotation reason"));
        }
        let id = self.current_key_id() + 1;
        self.keys.push((id, reason, Zeroizing::new(random()?)));
        Ok(id)
    }

    /// Adds a key received from a rotation; the same key again is a no-op.
    pub fn add(
        &mut self,
        key_id: u32,
        reason: Reason,
        key: Zeroizing<[u8; 32]>,
    ) -> Result<(), Error> {
        match self.keys.iter().find(|k| k.0 == key_id) {
            Some(k) if *k.2 == *key => Ok(()),
            Some(_) => Err(Error::Malformed("a different key with the same key ID")),
            None if key_id <= 1 || reason == Reason::Initial => Err(Error::Malformed("key ID")),
            None => {
                self.keys.push((key_id, reason, key));
                self.keys.sort_by_key(|k| k.0);
                Ok(())
            }
        }
    }

    pub fn current_key_id(&self) -> u32 {
        self.keys.iter().map(|k| k.0).max().unwrap_or(1)
    }

    /// Key IDs and why each was added.
    pub fn keys(&self) -> Vec<(u32, Reason)> {
        self.keys.iter().map(|k| (k.0, k.1)).collect()
    }

    /// One key, for handing it on in a rotation.
    pub fn key(&self, key_id: u32) -> Option<(Reason, Zeroizing<[u8; 32]>)> {
        self.keys
            .iter()
            .find(|k| k.0 == key_id)
            .map(|k| (k.1, k.2.clone()))
    }

    /// Identifies the repository: BLAKE3 of key 1 (the dedup key).
    pub fn master_key_id(&self) -> [u8; 32] {
        self.keys
            .iter()
            .find(|k| k.0 == 1)
            .map_or([0; 32], |k| master_key_id(&k.2))
    }

    /// The derived keys chunks are sealed and opened with.
    pub fn key_ring(&self) -> soor_core::KeyRing {
        let mut ring = soor_core::KeyRing::new(soor_core::MasterKey::from_bytes(
            self.keys
                .iter()
                .find(|k| k.0 == 1)
                .map_or([0; 32], |k| *k.2),
        ));
        for (id, _, key) in self.keys.iter().filter(|k| k.0 > 1) {
            // IDs are unique and above 1 by construction.
            let _ = ring.add_key(*id, soor_core::MasterKey::from_bytes(**key));
        }
        ring
    }

    /// The plain ring: `repeated { key_id u32 LE | reason u8 | key 32 }`.
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(self.keys.len() * RING_ENTRY));
        for (id, reason, key) in &self.keys {
            out.extend_from_slice(&id.to_le_bytes());
            out.push(reason.wire());
            out.extend_from_slice(key.as_slice());
        }
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        if b.is_empty() || !b.len().is_multiple_of(RING_ENTRY) || b.len() / RING_ENTRY > MAX_KEYS {
            return Err(Error::Malformed("key ring"));
        }
        let mut keys: Vec<(u32, Reason, Zeroizing<[u8; 32]>)> = Vec::new();
        for e in b.as_chunks::<RING_ENTRY>().0 {
            let (id, rest) = e.as_slice().split_at(4);
            let (reason, key) = rest.split_at(1);
            let id = u32::from_le_bytes(id.try_into().map_err(|_| Error::Malformed("key ring"))?);
            let reason = reason
                .first()
                .copied()
                .and_then(Reason::from_wire)
                .ok_or(Error::Malformed("key ring reason"))?;
            let mut k = Zeroizing::new([0u8; 32]);
            k.copy_from_slice(key);
            if id == 0 || keys.iter().any(|x| x.0 == id) || (id == 1) != (reason == Reason::Initial)
            {
                return Err(Error::Malformed("key ring IDs"));
            }
            keys.push((id, reason, k));
        }
        if !keys.iter().any(|k| k.0 == 1) {
            return Err(Error::Malformed("key ring without key 1"));
        }
        keys.sort_by_key(|k| k.0);
        Ok(Self { keys })
    }
}

/// How a key file is opened.
#[derive(Clone, Copy)]
pub enum Unlock<'a> {
    Passphrase(&'a str),
    /// The printed recovery code.
    Recovery(&'a str),
}

/// An opened key file: the ring and the file key that re-encrypts it.
pub struct Opened {
    pub ring: Ring,
    file_key: Zeroizing<[u8; 32]>,
}

struct Parsed<'a> {
    entries: Vec<&'a [u8]>,
    ring_nonce: [u8; 24],
    ring: &'a [u8],
    id: [u8; 32],
}

fn parse(file: &[u8]) -> Result<Parsed<'_>, Error> {
    let bad = Error::Malformed("key file");
    if file.get(..8) != Some(MAGIC.as_slice()) {
        return Err(Error::Malformed("not a key file"));
    }
    let version = file
        .get(8..10)
        .and_then(|v| v.try_into().ok())
        .map(u16::from_le_bytes);
    if version != Some(VERSION) {
        return Err(Error::Malformed(
            "key file version (a newer SOOR wrote it?)",
        ));
    }
    let count = usize::from(*file.get(10).ok_or(Error::Malformed("key file"))?);
    let mut at = 11;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        entries.push(
            file.get(at..at + ENTRY_LEN)
                .ok_or(Error::Malformed("key file"))?,
        );
        at += ENTRY_LEN;
    }
    let ring_nonce: [u8; 24] = file
        .get(at..at + 24)
        .and_then(|n| n.try_into().ok())
        .ok_or(Error::Malformed("key file"))?;
    at += 24;
    let len = file
        .get(at..at + 4)
        .and_then(|n| n.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or(Error::Malformed("key file"))?;
    at += 4;
    let len = usize::try_from(len).map_err(|_| Error::Malformed("key file"))?;
    let ring = file.get(at..at + len).ok_or(Error::Malformed("key file"))?;
    at += len;
    let id: [u8; 32] = file
        .get(at..at + 32)
        .and_then(|n| n.try_into().ok())
        .ok_or(bad)?;
    if file.len() != at + 32 {
        return Err(Error::Malformed("key file length"));
    }
    Ok(Parsed {
        entries,
        ring_nonce,
        ring,
        id,
    })
}

fn cipher(key: &[u8; 32]) -> Result<XChaCha20Poly1305, Error> {
    XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Random)
}

fn entry_aad(kind: u8) -> Vec<u8> {
    let mut aad = ENTRY_AAD.to_vec();
    aad.push(kind);
    aad
}

fn recovery_wrap_key(secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut h = Zeroizing::new(blake3::Hasher::new_derive_key(RECOVERY_CONTEXT));
    h.update(secret);
    Zeroizing::new(*h.finalize().as_bytes())
}

fn entry(
    kind: u8,
    wrap: &[u8; 32],
    salt: [u8; 16],
    cost: [u32; 3],
    file_key: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    let nonce: [u8; 24] = random()?;
    let wrapped = cipher(wrap)?
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: file_key,
                aad: &entry_aad(kind),
            },
        )
        .map_err(|_| Error::Random)?;
    let mut out = Vec::with_capacity(ENTRY_LEN);
    out.push(kind);
    out.extend_from_slice(&salt);
    for v in cost {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&wrapped);
    Ok(out)
}

fn passphrase_entry(passphrase: &str, cost: Cost, file_key: &[u8; 32]) -> Result<Vec<u8>, Error> {
    let salt: [u8; 16] = random()?;
    let wrap = wrap_key(passphrase, &salt, cost)?;
    entry(
        PASSPHRASE,
        &wrap,
        salt,
        [cost.m_cost_kib, cost.t_cost, cost.p],
        file_key,
    )
}

fn assemble(entries: &[Vec<u8>], file_key: &[u8; 32], ring: &Ring) -> Result<Vec<u8>, Error> {
    let count =
        u8::try_from(entries.len()).map_err(|_| Error::Malformed("too many key file entries"))?;
    let ring_nonce: [u8; 24] = random()?;
    let plain = ring.encode();
    let sealed = cipher(file_key)?
        .encrypt(
            &XNonce::from(ring_nonce),
            Payload {
                msg: plain.as_slice(),
                aad: RING_AAD,
            },
        )
        .map_err(|_| Error::Random)?;
    let len = u32::try_from(sealed.len()).map_err(|_| Error::Malformed("key ring too large"))?;
    let mut out = Vec::with_capacity(11 + entries.len() * ENTRY_LEN + 28 + sealed.len() + 32);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.push(count);
    for e in entries {
        out.extend_from_slice(e);
    }
    out.extend_from_slice(&ring_nonce);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&sealed);
    out.extend_from_slice(&ring.master_key_id());
    Ok(out)
}

/// Creates a key file for `ring`, locked by `passphrase` and by a new
/// recovery code, which is returned for printing (shown once, never stored).
pub fn create(
    ring: &Ring,
    passphrase: &str,
    cost: Cost,
) -> Result<(Vec<u8>, Zeroizing<String>), Error> {
    let file_key = Zeroizing::new(random::<32>()?);
    let recovery = Zeroizing::new(random::<32>()?);
    let entries = [
        passphrase_entry(passphrase, cost, &file_key)?,
        entry(
            RECOVERY,
            &recovery_wrap_key(&recovery),
            random()?,
            [0; 3],
            &file_key,
        )?,
    ];
    let file = assemble(&entries, &file_key, ring)?;
    Ok((
        file,
        crate::recovery::encode_secret(&recovery, CODE_CONTEXT),
    ))
}

/// The repository a key file belongs to, without unlocking it.
pub fn master_key_id_of(file: &[u8]) -> Result<[u8; 32], Error> {
    parse(file).map(|p| p.id)
}

/// Opens a key file.
pub fn open(file: &[u8], how: Unlock<'_>) -> Result<Opened, Error> {
    let p = parse(file)?;
    let (kind, recovery) = match how {
        Unlock::Passphrase(_) => (PASSPHRASE, None),
        Unlock::Recovery(code) => (
            RECOVERY,
            Some(recovery_wrap_key(&*crate::recovery::decode_secret(
                code,
                CODE_CONTEXT,
            )?)),
        ),
    };
    let wrap = |e: &[u8]| -> Result<Zeroizing<[u8; 32]>, Error> {
        if let Some(wk) = &recovery {
            return Ok(wk.clone());
        }
        let Unlock::Passphrase(pass) = how else {
            return Err(Error::Malformed("key file"));
        };
        let salt: [u8; 16] = e
            .get(1..17)
            .and_then(|s| s.try_into().ok())
            .ok_or(Error::Malformed("key file"))?;
        let u = |at: usize| {
            e.get(at..at + 4)
                .and_then(|s| s.try_into().ok())
                .map(u32::from_le_bytes)
                .ok_or(Error::Malformed("key file"))
        };
        let cost = Cost {
            m_cost_kib: u(17)?,
            t_cost: u(21)?,
            p: u(25)?,
        };
        wrap_key(pass, &salt, cost)
    };
    let mut wrong = false;
    for e in p.entries.iter().filter(|e| e.first() == Some(&kind)) {
        let wk = wrap(e)?;
        let nonce: [u8; 24] = e
            .get(29..53)
            .and_then(|n| n.try_into().ok())
            .ok_or(Error::Malformed("key file"))?;
        let wrapped = e.get(53..).ok_or(Error::Malformed("key file"))?;
        let Ok(fk) = cipher(&wk)?.decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: wrapped,
                aad: &entry_aad(kind),
            },
        ) else {
            wrong = true;
            continue;
        };
        let fk = Zeroizing::new(fk);
        let file_key: Zeroizing<[u8; 32]> = Zeroizing::new(
            fk.as_slice()
                .try_into()
                .map_err(|_| Error::Malformed("key file"))?,
        );
        let plain = Zeroizing::new(
            cipher(&file_key)?
                .decrypt(
                    &XNonce::from(p.ring_nonce),
                    Payload {
                        msg: p.ring,
                        aad: RING_AAD,
                    },
                )
                .map_err(|_| Error::Malformed("key file ring"))?,
        );
        let ring = Ring::decode(&plain)?;
        if ring.master_key_id() != p.id {
            return Err(Error::Malformed("key file does not match its ID"));
        }
        return Ok(Opened { ring, file_key });
    }
    Err(if wrong || kind == RECOVERY {
        Error::WrongPassphrase
    } else {
        Error::Malformed("key file has no passphrase entry")
    })
}

impl Opened {
    /// The key file with this ring (after a rotation): entries unchanged,
    /// the ring re-encrypted with the same file key.
    pub fn rewrite(&self, file: &[u8]) -> Result<Vec<u8>, Error> {
        let p = parse(file)?;
        if p.id != self.ring.master_key_id() {
            return Err(Error::Malformed("key file of another repository"));
        }
        let entries: Vec<Vec<u8>> = p.entries.iter().map(|e| e.to_vec()).collect();
        assemble(&entries, &self.file_key, &self.ring)
    }

    /// The key file with its passphrase replaced (the recovery code stays).
    pub fn with_passphrase(
        &self,
        file: &[u8],
        passphrase: &str,
        cost: Cost,
    ) -> Result<Vec<u8>, Error> {
        let p = parse(file)?;
        let mut entries: Vec<Vec<u8>> = p
            .entries
            .iter()
            .filter(|e| e.first() != Some(&PASSPHRASE))
            .map(|e| e.to_vec())
            .collect();
        entries.insert(0, passphrase_entry(passphrase, cost, &self.file_key)?);
        assemble(&entries, &self.file_key, &self.ring)
    }
}
