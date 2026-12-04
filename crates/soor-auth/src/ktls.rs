//! Kernel TLS (Linux): after rustls finishes a TLS 1.3 handshake, its
//! traffic keys are handed to the kernel so the socket itself encrypts and
//! decrypts application data (on the network card when it supports TLS
//! offload). This module is the crate's only `unsafe` code.
//!
//! The caller must not let rustls read past the handshake: data the peer
//! sent after it would be lost. The data lane ensures this by having the
//! server speak first (`READY`) only once its own socket is switched over.
#![allow(unsafe_code)]

use std::io;
use std::os::fd::RawFd;

use rustls::{ConnectionTrafficSecrets, ExtractedSecrets};

const TLS_1_3_VERSION: u16 = 0x0304;
const TLS_TX: libc::c_int = 1;
const TLS_RX: libc::c_int = 2;
const CIPHER_AES_GCM_128: u16 = 51;
const CIPHER_AES_GCM_256: u16 = 52;
const CIPHER_CHACHA20_POLY1305: u16 = 54;

/// The kernel's `tls12_crypto_info_*` for one direction: version, cipher,
/// then the cipher's IV, key, salt and record sequence number (bytes only,
/// so no padding).
fn crypto_info(seq: u64, s: &ConnectionTrafficSecrets) -> io::Result<Vec<u8>> {
    let mut v = Vec::with_capacity(64);
    v.extend_from_slice(&TLS_1_3_VERSION.to_ne_bytes());
    let (cipher, key, iv) = match s {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
            (CIPHER_AES_GCM_128, key.as_ref(), iv.as_ref())
        }
        ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
            (CIPHER_AES_GCM_256, key.as_ref(), iv.as_ref())
        }
        ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
            (CIPHER_CHACHA20_POLY1305, key.as_ref(), iv.as_ref())
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "cipher not supported by kernel TLS",
            ));
        }
    };
    v.extend_from_slice(&cipher.to_ne_bytes());
    if iv.len() != 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected IV length",
        ));
    }
    if cipher == CIPHER_CHACHA20_POLY1305 {
        // iv[12], key[32], rec_seq[8]
        v.extend_from_slice(iv);
        v.extend_from_slice(key);
    } else {
        // iv[8] (the explicit part), key, salt[4] (the implicit part), rec_seq[8]
        v.extend_from_slice(iv.get(4..12).unwrap_or(&[]));
        v.extend_from_slice(key);
        v.extend_from_slice(iv.get(..4).unwrap_or(&[]));
    }
    v.extend_from_slice(&seq.to_be_bytes());
    Ok(v)
}

fn setsockopt(fd: RawFd, level: libc::c_int, name: libc::c_int, value: &[u8]) -> io::Result<()> {
    let len = libc::socklen_t::try_from(value.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "option too long"))?;
    // SAFETY: `value` is a live buffer of `len` bytes for the call; `fd` is
    // a socket the caller owns.
    let r = unsafe { libc::setsockopt(fd, level, name, value.as_ptr().cast(), len) };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Switches a connected TCP socket to kernel TLS with these secrets. On
/// failure the socket is unusable for TLS (the caller closes it).
pub fn enable(fd: RawFd, secrets: &ExtractedSecrets) -> io::Result<()> {
    setsockopt(fd, libc::SOL_TCP, libc::TCP_ULP, b"tls")?;
    let tx = crypto_info(secrets.tx.0, &secrets.tx.1)?;
    let rx = crypto_info(secrets.rx.0, &secrets.rx.1)?;
    setsockopt(fd, libc::SOL_TLS, TLS_TX, &tx)?;
    setsockopt(fd, libc::SOL_TLS, TLS_RX, &rx)?;
    Ok(())
}

/// Whether the kernel has the TLS module (the `tls` upper layer protocol).
pub fn available() -> bool {
    std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_ulp")
        .is_ok_and(|s| s.split_whitespace().any(|u| u == "tls"))
        || std::path::Path::new("/proc/net/tls_stat").exists()
}

/// Kernel TLS connections currently offloaded to a network card (transmit,
/// receive), from `/proc/net/tls_stat`.
pub fn offloaded() -> (u64, u64) {
    let s = std::fs::read_to_string("/proc/net/tls_stat").unwrap_or_default();
    let get = |k: &str| {
        s.lines()
            .find_map(|l| l.strip_prefix(k))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    };
    (get("TlsCurrTxDevice"), get("TlsCurrRxDevice"))
}
