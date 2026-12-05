//! SOOR identities, admin signatures, admin key files and the recovery
//! admin key.

pub mod action;
pub mod ca;
pub mod delivery;
pub mod keyfile;
#[cfg(target_os = "linux")]
pub mod ktls;
pub mod licence;
pub mod passkey;
pub mod recovery;
pub mod release;
pub mod ringfile;
pub mod tls;
pub mod token;
pub mod webauthn;
pub mod webhook;

/// Admin action records (`proto/soor/v1/auth.proto`).
#[allow(
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::restriction,
    missing_docs
)]
pub mod pb {
    include!(concat!(env!("OUT_DIR"), "/soor.v1.rs"));
}

/// Errors from admin signatures and key files.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("malformed {0}")]
    Malformed(&'static str),
    #[error("the signature does not verify")]
    BadSignature,
    #[error("the action is not signed by its requester")]
    WrongSigner,
    #[error("the passkey is not registered")]
    UnknownCredential,
    #[error("passkey assertion refused: {0}")]
    WebAuthn(&'static str),
    #[error("the signed action has expired")]
    Expired,
    #[error("the signed action is valid for longer than 10 minutes")]
    TooLong,
    #[error("a passphrase has 12 to 1,024 characters")]
    Passphrase,
    #[error("wrong passphrase")]
    WrongPassphrase,
    #[error("certificate: {0}")]
    Certificate(String),
    #[error("licence refused: {0}")]
    Licence(&'static str),
    #[error("the operating system's random source failed")]
    Random,
    #[error(transparent)]
    Io(std::io::Error),
}
