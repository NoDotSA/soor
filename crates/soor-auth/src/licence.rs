//! Licence files: signed by the vendor, bound to one cluster, verified
//! offline.
//!
//! The signature covers the exact payload bytes; they are verified before
//! being parsed and never re-encoded. A licence is refused when its
//! format is newer than this build knows, when it carries a critical
//! feature this build does not know (so a restriction is never silently
//! ignored), or when it names another cluster.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use prost::Message;

use crate::Error;
use crate::pb::{Licence, LicenceFile};

const CONTEXT: &[u8] = b"soor v1 licence\0";
/// Licence format this build reads.
pub const FORMAT_VERSION: u32 = 1;
/// Features this build understands.
pub const KNOWN_FEATURES: [&str; 3] = ["quorum_mode", "max_workstations", "support_tier"];
/// Days a licence keeps working, with warnings, after it expires.
pub const GRACE_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// Seed of the test vendor key, trusted only by debug builds (tests).
pub const TEST_VENDOR_SEED: [u8; 32] = [0x7e; 32];
/// Its key ID.
pub const TEST_VENDOR_KEY_ID: u32 = 9_999;

/// The vendor public keys this build trusts, by key ID. Release builds
/// trust none until the vendor's keys exist.
pub fn vendor_keys() -> Vec<(u32, [u8; 32])> {
    if cfg!(debug_assertions) {
        let k = ed25519_dalek::SigningKey::from_bytes(&TEST_VENDOR_SEED);
        vec![(TEST_VENDOR_KEY_ID, k.verifying_key().to_bytes())]
    } else {
        Vec::new()
    }
}

/// Where a licence stands at a given time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    Valid,
    /// Expired, within the 30-day grace period.
    Grace,
    Expired,
}

/// Verifies a licence file for `cluster_id` against `keys`.
pub fn verify(
    file: &[u8],
    keys: &[(u32, [u8; 32])],
    cluster_id: &[u8; 16],
) -> Result<Licence, Error> {
    let f = LicenceFile::decode(file).map_err(|_| Error::Malformed("licence file"))?;
    let (_, pk) = keys
        .iter()
        .find(|(id, _)| *id == f.vendor_key_id)
        .ok_or(Error::Licence(
            "signed with a vendor key this build does not trust",
        ))?;
    let sig: [u8; 64] = f
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| Error::Malformed("licence signature"))?;
    let mut msg = CONTEXT.to_vec();
    msg.extend_from_slice(&f.payload);
    VerifyingKey::from_bytes(pk)
        .map_err(|_| Error::BadSignature)?
        .verify(&msg, &Signature::from_bytes(&sig))
        .map_err(|_| Error::BadSignature)?;
    let l = Licence::decode(f.payload.as_slice()).map_err(|_| Error::Malformed("licence"))?;
    if l.format_version == 0 || l.format_version > FORMAT_VERSION {
        return Err(Error::Licence("a newer licence format: upgrade the DR"));
    }
    if l.features
        .iter()
        .any(|x| x.critical && !KNOWN_FEATURES.contains(&x.name.as_str()))
    {
        return Err(Error::Licence(
            "the licence has a restriction this DR does not know: upgrade the DR",
        ));
    }
    if l.cluster_id != cluster_id {
        return Err(Error::Licence("the licence is for another cluster"));
    }
    if l.licence_id.len() != 16 {
        return Err(Error::Malformed("licence ID"));
    }
    Ok(l)
}

/// Whether `l` is valid, in grace, or expired at `now_ms`.
pub fn standing(l: &Licence, now_ms: u64) -> Standing {
    let now = i64::try_from(now_ms).unwrap_or(i64::MAX);
    if now < l.expires_ms {
        Standing::Valid
    } else if now < l.expires_ms.saturating_add(GRACE_MS) {
        Standing::Grace
    } else {
        Standing::Expired
    }
}

/// Signs a licence (the vendor's side; used with the test key in tests).
pub fn sign(key: &ed25519_dalek::SigningKey, key_id: u32, l: &Licence) -> Vec<u8> {
    use ed25519_dalek::Signer;
    let payload = l.encode_to_vec();
    let mut msg = CONTEXT.to_vec();
    msg.extend_from_slice(&payload);
    LicenceFile {
        signature: key.sign(&msg).to_bytes().to_vec(),
        payload,
        vendor_key_id: key_id,
    }
    .encode_to_vec()
}
