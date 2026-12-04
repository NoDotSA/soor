//! The recovery admin key as a printable code.
//!
//! ```text
//! 32-byte Ed25519 seed || first 3 bytes of BLAKE3("soor v1 recovery code" || seed)
//!   = 35 bytes = 56 Crockford base32 characters, printed in 8 groups of 7
//! ```
//!
//! Reading accepts lower case, dashes and spaces, and the Crockford
//! look-alikes (I and L for 1, O for 0).

use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

use crate::Error;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CONTEXT: &[u8] = b"soor v1 recovery code";

fn checksum(context: &[u8], seed: &[u8; 32]) -> [u8; 3] {
    let mut h = blake3::Hasher::new();
    h.update(context);
    h.update(seed);
    let mut c = [0u8; 3];
    c.copy_from_slice(&h.finalize().as_bytes()[..3]);
    c
}

/// The printable code of a recovery key.
pub fn encode(key: &SigningKey) -> Zeroizing<String> {
    encode_secret(&Zeroizing::new(key.to_bytes()), CONTEXT)
}

/// The printable code of any 32-byte secret; `context` keeps codes of
/// different kinds from being mistaken for each other.
pub(crate) fn encode_secret(seed: &[u8; 32], context: &[u8]) -> Zeroizing<String> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(35));
    bytes.extend_from_slice(seed.as_slice());
    bytes.extend_from_slice(&checksum(context, seed));
    // 35 bytes = 280 bits = 56 five-bit symbols exactly.
    let mut out = Zeroizing::new(String::with_capacity(63));
    let (mut acc, mut bits) = (0u32, 0u32);
    let mut n = 0usize;
    for b in bytes.iter() {
        acc = (acc << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((acc >> bits) & 31) as usize;
            if n > 0 && n.is_multiple_of(7) {
                out.push('-');
            }
            out.push(char::from(ALPHABET.get(idx).copied().unwrap_or(b'0')));
            n += 1;
        }
    }
    out
}

fn symbol(c: char) -> Option<u32> {
    let c = match c.to_ascii_uppercase() {
        'I' | 'L' => '1',
        'O' => '0',
        other => other,
    };
    ALPHABET
        .iter()
        .position(|a| char::from(*a) == c)
        .and_then(|p| u32::try_from(p).ok())
}

/// Reads a printed code back into the recovery key.
pub fn decode(code: &str) -> Result<SigningKey, Error> {
    decode_secret(code, CONTEXT).map(|seed| SigningKey::from_bytes(&seed))
}

/// Reads a code made by [`encode_secret`] with the same context.
pub(crate) fn decode_secret(code: &str, context: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(35));
    let (mut acc, mut bits, mut n) = (0u32, 0u32, 0usize);
    for c in code.chars().filter(|c| !c.is_whitespace() && *c != '-') {
        let v = symbol(c).ok_or(Error::Malformed("recovery code character"))?;
        acc = ((acc << 5) | v) & 0x0fff;
        bits += 5;
        n += 1;
        if bits >= 8 {
            bits -= 8;
            bytes.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if n != 56 || bytes.len() != 35 {
        return Err(Error::Malformed("a recovery code has 56 characters"));
    }
    let seed: [u8; 32] = bytes
        .get(..32)
        .and_then(|s| s.try_into().ok())
        .ok_or(Error::Malformed("recovery code"))?;
    let seed = Zeroizing::new(seed);
    if bytes.get(32..) != Some(checksum(context, &seed).as_slice()) {
        return Err(Error::Malformed("recovery code checksum (typo?)"));
    }
    Ok(seed)
}
