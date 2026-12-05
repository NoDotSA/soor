//! Passkey registration and dashboard sign-in.
//!
//! Registration: the browser's `navigator.credentials.create` result
//! (attestation object, "none" attestation) becomes a `WebAuthnCredential`
//! (credential ID, COSE algorithm, public key, RP ID, origin) that an admin
//! then puts in the log (`AdminAdded`, `UserAdded`). The admin's signature
//! on that entry is what makes the passkey trusted, not the attestation.
//!
//! Sign-in: the management asks for an assertion over
//!
//! ```text
//! challenge = BLAKE3("soor v1 dashboard sign-in" || management node ID 32
//!                    || not_after_ms u64 LE || nonce 16)
//! ```
//!
//! and keeps it as the session's proof; a DR re-checks the same proof (with
//! the management's node ID from its TLS identity) before it writes a read
//! event naming the person.

use base64::Engine;
use sha2::{Digest, Sha256};

use crate::Error;
use crate::pb::{WebAuthnAssertion, WebAuthnCredential};

/// Longest a sign-in lasts.
pub const SESSION_MS: u64 = 12 * 3_600_000;

/// The sign-in challenge.
pub fn sign_in_challenge(management: &[u8; 32], not_after_ms: u64, nonce: &[u8; 16]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"soor v1 dashboard sign-in");
    h.update(management);
    h.update(&not_after_ms.to_le_bytes());
    h.update(nonce);
    *h.finalize().as_bytes()
}

/// Checks a sign-in proof against one of `creds` at `now_ms`; returns the
/// credential that signed.
pub fn verify_sign_in<'a>(
    creds: &'a [WebAuthnCredential],
    a: &WebAuthnAssertion,
    management: &[u8; 32],
    not_after_ms: u64,
    nonce: &[u8; 16],
    now_ms: u64,
) -> Result<&'a WebAuthnCredential, Error> {
    if now_ms >= not_after_ms {
        return Err(Error::Expired);
    }
    if not_after_ms > now_ms.saturating_add(SESSION_MS) {
        return Err(Error::TooLong);
    }
    let cred = creds
        .iter()
        .find(|c| c.credential_id == a.credential_id)
        .ok_or(Error::UnknownCredential)?;
    crate::webauthn::verify(cred, a, &sign_in_challenge(management, not_after_ms, nonce))?;
    Ok(cred)
}

/// A CBOR value (the subset attestation objects use).
#[derive(Debug, Clone, PartialEq)]
enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Other,
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8, Error> {
        let v = *self.b.get(self.at).ok_or(Error::Malformed("CBOR"))?;
        self.at += 1;
        Ok(v)
    }

    fn take(&mut self, n: usize) -> Result<&[u8], Error> {
        let end = self.at.checked_add(n).ok_or(Error::Malformed("CBOR"))?;
        let s = self.b.get(self.at..end).ok_or(Error::Malformed("CBOR"))?;
        self.at = end;
        Ok(s)
    }

    fn arg(&mut self, info: u8) -> Result<u64, Error> {
        Ok(match info {
            0..=23 => u64::from(info),
            24 => u64::from(self.byte()?),
            25 => u64::from(u16::from_be_bytes(
                self.take(2)?
                    .try_into()
                    .map_err(|_| Error::Malformed("CBOR"))?,
            )),
            26 => u64::from(u32::from_be_bytes(
                self.take(4)?
                    .try_into()
                    .map_err(|_| Error::Malformed("CBOR"))?,
            )),
            27 => u64::from_be_bytes(
                self.take(8)?
                    .try_into()
                    .map_err(|_| Error::Malformed("CBOR"))?,
            ),
            _ => return Err(Error::Malformed("CBOR length")),
        })
    }

    fn value(&mut self, depth: u32) -> Result<Cbor, Error> {
        if depth > 16 {
            return Err(Error::Malformed("CBOR nesting"));
        }
        let first = self.byte()?;
        let (major, info) = (first >> 5, first & 0x1f);
        let n = self.arg(info)?;
        let len = usize::try_from(n).map_err(|_| Error::Malformed("CBOR length"))?;
        Ok(match major {
            0 => Cbor::Int(i64::try_from(n).map_err(|_| Error::Malformed("CBOR int"))?),
            1 => Cbor::Int(-1 - i64::try_from(n).map_err(|_| Error::Malformed("CBOR int"))?),
            2 => Cbor::Bytes(self.take(len)?.to_vec()),
            3 => Cbor::Text(String::from_utf8_lossy(self.take(len)?).into_owned()),
            4 => {
                if len > 1024 {
                    return Err(Error::Malformed("CBOR array"));
                }
                let mut v = Vec::with_capacity(len);
                for _ in 0..len {
                    v.push(self.value(depth + 1)?);
                }
                Cbor::Array(v)
            }
            5 => {
                if len > 1024 {
                    return Err(Error::Malformed("CBOR map"));
                }
                let mut v = Vec::with_capacity(len);
                for _ in 0..len {
                    let k = self.value(depth + 1)?;
                    v.push((k, self.value(depth + 1)?));
                }
                Cbor::Map(v)
            }
            _ => Cbor::Other,
        })
    }
}

fn get<'a>(m: &'a [(Cbor, Cbor)], key: &Cbor) -> Option<&'a Cbor> {
    m.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// The credential a registration created: from the attestation object
/// and client data the browser returned, for `rp_id` and `origin`.
pub fn from_registration(
    attestation_object: &[u8],
    client_data_json: &[u8],
    rp_id: &str,
    origin: &str,
) -> Result<WebAuthnCredential, Error> {
    let client: serde_json::Value = serde_json::from_slice(client_data_json)
        .map_err(|_| Error::Malformed("WebAuthn client data"))?;
    if client.get("type").and_then(|v| v.as_str()) != Some("webauthn.create") {
        return Err(Error::WebAuthn("not a registration"));
    }
    if client.get("origin").and_then(|v| v.as_str()) != Some(origin) {
        return Err(Error::WebAuthn("wrong origin"));
    }
    let Cbor::Map(att) = (Reader {
        b: attestation_object,
        at: 0,
    })
    .value(0)?
    else {
        return Err(Error::Malformed("attestation object"));
    };
    let Some(Cbor::Bytes(auth)) = get(&att, &Cbor::Text("authData".into())) else {
        return Err(Error::Malformed("attestation authData"));
    };
    if auth.get(..32) != Some(Sha256::digest(rp_id.as_bytes()).as_slice()) {
        return Err(Error::WebAuthn("wrong relying party"));
    }
    let flags = *auth.get(32).ok_or(Error::Malformed("authData"))?;
    if flags & 0x40 == 0 {
        return Err(Error::Malformed("authData has no credential"));
    }
    if flags & 0x05 != 0x05 {
        return Err(Error::WebAuthn("user presence and verification required"));
    }
    // rpIdHash 32 | flags 1 | counter 4 | aaguid 16 | id length 2 | id | COSE key
    let id_len = usize::from(u16::from_be_bytes(
        auth.get(53..55)
            .and_then(|b| b.try_into().ok())
            .ok_or(Error::Malformed("authData"))?,
    ));
    let credential_id = auth
        .get(55..55 + id_len)
        .ok_or(Error::Malformed("authData credential ID"))?
        .to_vec();
    let mut r = Reader {
        b: auth
            .get(55 + id_len..)
            .ok_or(Error::Malformed("authData key"))?,
        at: 0,
    };
    let Cbor::Map(key) = r.value(0)? else {
        return Err(Error::Malformed("COSE key"));
    };
    let alg = match get(&key, &Cbor::Int(3)) {
        Some(Cbor::Int(a)) => i32::try_from(*a).map_err(|_| Error::Malformed("COSE alg"))?,
        _ => return Err(Error::Malformed("COSE alg")),
    };
    let x = match get(&key, &Cbor::Int(-2)) {
        Some(Cbor::Bytes(x)) => x.clone(),
        _ => return Err(Error::Malformed("COSE key x")),
    };
    let public_key = match alg {
        crate::webauthn::EDDSA if x.len() == 32 => x,
        crate::webauthn::ES256 => {
            let y = match get(&key, &Cbor::Int(-3)) {
                Some(Cbor::Bytes(y)) if y.len() == 32 && x.len() == 32 => y.clone(),
                _ => return Err(Error::Malformed("COSE key y")),
            };
            let mut k = vec![4u8];
            k.extend_from_slice(&x);
            k.extend_from_slice(&y);
            k
        }
        _ => return Err(Error::WebAuthn("only ES256 and EdDSA passkeys")),
    };
    Ok(WebAuthnCredential {
        credential_id,
        alg,
        public_key,
        rp_id: rp_id.to_owned(),
        origin: origin.to_owned(),
    })
}

/// A credential as one line of text (base64 of its protobuf), for the CLI.
pub fn encode_credential(c: &WebAuthnCredential) -> String {
    base64::engine::general_purpose::STANDARD.encode(prost::Message::encode_to_vec(c))
}

pub fn decode_credential(s: &str) -> Result<WebAuthnCredential, Error> {
    let b = base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|_| Error::Malformed("passkey (base64)"))?;
    <WebAuthnCredential as prost::Message>::decode(b.as_slice())
        .map_err(|_| Error::Malformed("passkey"))
}
