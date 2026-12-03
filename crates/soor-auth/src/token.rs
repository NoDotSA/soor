//! Enrollment tokens: an Ed25519 key pair an admin creates for mass
//! installs. The log holds the token's public key; installers get the
//! token string (its ID and private seed). An enrolling agent signs its
//! own public key with the token key; DRs log that signature and each
//! verifies it, so no DR ever sees the token's secret.

use data_encoding::BASE32_NOPAD;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use zeroize::Zeroizing;

use crate::Error;

const PREFIX: &str = "soortk1-";
const CONTEXT: &[u8] = b"soor v1 enrollment token\0";

/// A token as an installer holds it.
pub struct Token {
    pub id: [u8; 16],
    pub key: SigningKey,
}

impl Token {
    /// A new random token.
    pub fn generate() -> Result<Self, Error> {
        let mut id = [0u8; 16];
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut id).map_err(|_| Error::Random)?;
        getrandom::fill(seed.as_mut_slice()).map_err(|_| Error::Random)?;
        Ok(Self {
            id,
            key: SigningKey::from_bytes(&seed),
        })
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// `soortk1-` + base32 (no padding) of ID || seed.
    pub fn encode(&self) -> Zeroizing<String> {
        let mut b = Zeroizing::new(Vec::with_capacity(48));
        b.extend_from_slice(&self.id);
        b.extend_from_slice(&self.key.to_bytes());
        Zeroizing::new(format!("{PREFIX}{}", BASE32_NOPAD.encode(&b)))
    }

    /// Parses a token string (case-insensitive base32).
    pub fn decode(s: &str) -> Result<Self, Error> {
        let s = s.trim();
        let body = s
            .get(..PREFIX.len())
            .filter(|p| p.eq_ignore_ascii_case(PREFIX))
            .and_then(|_| s.get(PREFIX.len()..))
            .ok_or(Error::Malformed("enrollment token"))?;
        let b = Zeroizing::new(
            BASE32_NOPAD
                .decode(body.to_ascii_uppercase().as_bytes())
                .map_err(|_| Error::Malformed("enrollment token"))?,
        );
        let (id, seed): ([u8; 16], [u8; 32]) = match (b.get(..16), b.get(16..)) {
            (Some(i), Some(k)) if b.len() == 48 => (
                i.try_into()
                    .map_err(|_| Error::Malformed("enrollment token"))?,
                k.try_into()
                    .map_err(|_| Error::Malformed("enrollment token"))?,
            ),
            _ => return Err(Error::Malformed("enrollment token")),
        };
        let seed = Zeroizing::new(seed);
        Ok(Self {
            id,
            key: SigningKey::from_bytes(&seed),
        })
    }

    /// The token's signature over an enrolling agent's public key.
    pub fn sign(&self, agent_public_key: &[u8; 32]) -> [u8; 64] {
        self.key
            .sign(&message(&self.id, agent_public_key))
            .to_bytes()
    }
}

fn message(id: &[u8; 16], agent_public_key: &[u8; 32]) -> Vec<u8> {
    let mut m = CONTEXT.to_vec();
    m.extend_from_slice(id);
    m.extend_from_slice(agent_public_key);
    m
}

/// Checks a token signature over an agent's public key.
pub fn verify(
    token_public_key: &[u8; 32],
    token_id: &[u8; 16],
    agent_public_key: &[u8; 32],
    signature: &[u8],
) -> Result<(), Error> {
    let sig: [u8; 64] = signature
        .try_into()
        .map_err(|_| Error::Malformed("token signature"))?;
    VerifyingKey::from_bytes(token_public_key)
        .map_err(|_| Error::BadSignature)?
        .verify(
            &message(token_id, agent_public_key),
            &Signature::from_bytes(&sig),
        )
        .map_err(|_| Error::BadSignature)
}
