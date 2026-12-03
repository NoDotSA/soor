//! TLS on the DR's node key (see `soor_auth::tls`).

use ed25519_dalek::SigningKey;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
pub use soor_auth::tls::{CertSlot, TlsError, node_of, public_key_of};

/// The node key as a signing key.
pub fn signing_key(key: &soor_core::NodeKey) -> SigningKey {
    SigningKey::from_bytes(&key.seed())
}

/// The DR's self-signed certificate and private key.
pub fn identity(
    key: &soor_core::NodeKey,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), TlsError> {
    soor_auth::tls::self_signed(&signing_key(key))
}

/// Server side for peers: TLS 1.3 only, client certificate required.
pub fn server_config(key: &soor_core::NodeKey) -> Result<rustls::ServerConfig, TlsError> {
    soor_auth::tls::server_config(&signing_key(key))
}

/// Client side to a peer: TLS 1.3 only, the server must be `expected`.
pub fn client_config(
    key: &soor_core::NodeKey,
    expected: [u8; 32],
) -> Result<rustls::ClientConfig, TlsError> {
    soor_auth::tls::client_config(&signing_key(key), expected)
}
