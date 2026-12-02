//! Signed admin actions.
//!
//! An action names what it authorises (`action_type`, `target`) and binds
//! to the exact log entry it authorises (`params` = BLAKE3 of the entry's
//! payload). It is signed over its canonical encoding:
//!
//! - admin key (Ed25519): signature over `"soor v1 AdminAction\0" || action`;
//! - passkey: WebAuthn assertion over
//!   `challenge = BLAKE3("soor v1 admin-action" || action)`.
//!
//! Freshness and nonces are checked by the DR admitting an action, not
//! when a log is replayed (see the cluster rules).

use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use prost::Message;

use crate::pb::{self, AdminAssertion, admin_assertion};
use crate::{Error, webauthn};

const SIG_CONTEXT: &[u8] = b"soor v1 AdminAction\0";
const CHALLENGE_CONTEXT: &[u8] = b"soor v1 admin-action";
/// Furthest ahead an action's `not_after_ms` may be when admitted.
pub const MAX_LIFETIME_MS: u64 = 10 * 60 * 1000;

/// An admin's ID: BLAKE3 of its Ed25519 public key.
pub fn admin_id(public_key: &[u8; 32]) -> [u8; 32] {
    *blake3::hash(public_key).as_bytes()
}

/// What an admin authorises.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Action {
    pub action_type: String,
    pub target: Vec<u8>,
    /// BLAKE3 of the authorised entry's payload.
    pub params: [u8; 32],
    pub requester: [u8; 32],
    pub nonce: [u8; 16],
    pub not_after_ms: u64,
}

impl Action {
    /// A new action with a random nonce, valid for `lifetime_ms`.
    pub fn new(
        action_type: &str,
        target: Vec<u8>,
        payload: &[u8],
        requester: [u8; 32],
        now_ms: u64,
        lifetime_ms: u64,
    ) -> Result<Self, Error> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| Error::Random)?;
        Ok(Self {
            action_type: action_type.to_owned(),
            target,
            params: *blake3::hash(payload).as_bytes(),
            requester,
            nonce,
            not_after_ms: now_ms.saturating_add(lifetime_ms.min(MAX_LIFETIME_MS)),
        })
    }

    fn to_pb(&self) -> pb::AdminAction {
        pb::AdminAction {
            action_type: self.action_type.clone(),
            target: self.target.clone(),
            params: self.params.to_vec(),
            requester: self.requester.to_vec(),
            nonce: self.nonce.to_vec(),
            not_after_ms: self.not_after_ms,
        }
    }

    /// The canonical encoding (deterministic protobuf, tag order).
    pub fn encode(&self) -> Vec<u8> {
        self.to_pb().encode_to_vec()
    }

    /// Decodes an action, refusing anything but its canonical encoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let p = pb::AdminAction::decode(bytes).map_err(|_| Error::Malformed("admin action"))?;
        let a = Self {
            action_type: p.action_type,
            target: p.target,
            params: p
                .params
                .as_slice()
                .try_into()
                .map_err(|_| Error::Malformed("admin action params"))?,
            requester: p
                .requester
                .as_slice()
                .try_into()
                .map_err(|_| Error::Malformed("admin action requester"))?,
            nonce: p
                .nonce
                .as_slice()
                .try_into()
                .map_err(|_| Error::Malformed("admin action nonce"))?,
            not_after_ms: p.not_after_ms,
        };
        if a.encode() != bytes {
            return Err(Error::Malformed("admin action is not canonical"));
        }
        Ok(a)
    }

    /// Identifies the action: duplicates of one action apply once.
    pub fn hash(&self) -> [u8; 32] {
        *blake3::hash(&self.encode()).as_bytes()
    }

    /// The WebAuthn challenge for this action.
    pub fn challenge(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(CHALLENGE_CONTEXT);
        h.update(&self.encode());
        *h.finalize().as_bytes()
    }

    /// Whether `payload` is the entry this action authorises.
    pub fn authorises(&self, action_type: &str, payload: &[u8]) -> bool {
        self.action_type == action_type && self.params == *blake3::hash(payload).as_bytes()
    }

    /// Admission check: not expired, and not valid for longer than allowed.
    pub fn check_fresh(&self, now_ms: u64) -> Result<(), Error> {
        if self.not_after_ms <= now_ms {
            return Err(Error::Expired);
        }
        if self.not_after_ms - now_ms > MAX_LIFETIME_MS + 1000 {
            return Err(Error::TooLong);
        }
        Ok(())
    }
}

/// Who signed a verified action, and how.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signer {
    /// An Ed25519 admin key (key file or recovery key).
    Key { public_key: [u8; 32] },
    /// A registered passkey.
    Passkey {
        credential_id: Vec<u8>,
        sign_count: u32,
    },
}

/// A verified admin assertion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub action: Action,
    pub signer: Signer,
}

/// Signs an action with an admin key.
pub fn sign(key: &SigningKey, action: &Action) -> AdminAssertion {
    let bytes = action.encode();
    let mut msg = SIG_CONTEXT.to_vec();
    msg.extend_from_slice(&bytes);
    AdminAssertion {
        action: bytes,
        signer: Some(admin_assertion::Signer::Ed25519(pb::Ed25519Signature {
            public_key: key.verifying_key().to_bytes().to_vec(),
            signature: key.sign(&msg).to_bytes().to_vec(),
        })),
    }
}

/// Verifies an assertion's signature. `passkey` looks up a registered
/// credential by ID. Who may sign what is the caller's check.
pub fn verify(
    a: &AdminAssertion,
    passkey: impl Fn(&[u8]) -> Option<pb::WebAuthnCredential>,
) -> Result<Verified, Error> {
    let action = Action::decode(&a.action)?;
    match &a.signer {
        Some(admin_assertion::Signer::Ed25519(s)) => {
            let pk: [u8; 32] = s
                .public_key
                .as_slice()
                .try_into()
                .map_err(|_| Error::Malformed("admin public key"))?;
            let sig: [u8; 64] = s
                .signature
                .as_slice()
                .try_into()
                .map_err(|_| Error::Malformed("admin signature"))?;
            let key = VerifyingKey::from_bytes(&pk).map_err(|_| Error::BadSignature)?;
            let mut msg = SIG_CONTEXT.to_vec();
            msg.extend_from_slice(&a.action);
            key.verify(&msg, &Signature::from_bytes(&sig))
                .map_err(|_| Error::BadSignature)?;
            if admin_id(&pk) != action.requester {
                return Err(Error::WrongSigner);
            }
            Ok(Verified {
                action,
                signer: Signer::Key { public_key: pk },
            })
        }
        Some(admin_assertion::Signer::Webauthn(w)) => {
            let cred = passkey(&w.credential_id).ok_or(Error::UnknownCredential)?;
            let sign_count = webauthn::verify(&cred, w, &action.challenge())?;
            Ok(Verified {
                action,
                signer: Signer::Passkey {
                    credential_id: w.credential_id.clone(),
                    sign_count,
                },
            })
        }
        None => Err(Error::Malformed("admin assertion without a signature")),
    }
}
