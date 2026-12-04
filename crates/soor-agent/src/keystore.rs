//! The key ring on this machine: the portable key file (locked by a
//! passphrase and a recovery code, safe to copy) plus a copy of the ring
//! sealed to this machine, so the service starts unattended.
//!
//! Sealed copy, by what the system offers:
//! - Windows: DPAPI, machine scope (`ring.dpapi`);
//! - Linux with systemd 250+, set up as root: a systemd encrypted
//!   credential (`ring.cred`; TPM2 when present, else the host key), handed
//!   to the service at start through `LoadCredentialEncrypted=`;
//! - otherwise: an owner-only file (`ring.key`), which `soor doctor` flags.
//!
//! All hold `"SOORRNG1" || ring` (see `soor_auth::ringfile::Ring::encode`).

use std::path::{Path, PathBuf};

use soor_auth::ringfile::{self, Ring, Unlock};
use zeroize::Zeroizing;

use crate::Error;

/// The portable key file.
pub const KEY_FILE: &str = "keyfile.soor";
pub const SEALED_DPAPI: &str = "ring.dpapi";
pub const SEALED_CRED: &str = "ring.cred";
pub const SEALED_FILE: &str = "ring.key";
/// Credential name in the service's credentials directory.
pub const CREDENTIAL: &str = "soor-ring";
/// Keys added by rotations since the ring was sealed, each still sealed to
/// this machine's node key as the DR delivered it: `len u32 LE | sealed`*.
pub const UPDATES: &str = "ring.updates";
/// The key file before key rings (raw 32 bytes); read only to migrate it.
pub const LEGACY: &str = "master.key";
const MAGIC: &[u8; 8] = b"SOORRNG1";

/// How the ring is sealed on this machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sealing {
    Dpapi,
    SystemdCredential,
    /// Owner-only file: as safe as the account that owns it.
    File,
}

impl Sealing {
    pub fn describe(self) -> &'static str {
        match self {
            Self::Dpapi => "sealed with Windows DPAPI (machine)",
            Self::SystemdCredential => "sealed as a systemd encrypted credential",
            Self::File => "in an owner-only file (no sealing available here)",
        }
    }
}

/// Which sealed copy exists in `state`.
pub fn sealing(state: &Path) -> Option<Sealing> {
    [
        (SEALED_DPAPI, Sealing::Dpapi),
        (SEALED_CRED, Sealing::SystemdCredential),
        (SEALED_FILE, Sealing::File),
    ]
    .into_iter()
    .find(|(n, _)| state.join(n).exists())
    .map(|(_, s)| s)
}

fn io(p: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |e| Error::Io(p.to_path_buf(), e)
}

/// Writes `bytes` to `path` via a temporary file, owner-only on Unix.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp).map_err(io(&tmp))?;
    f.write_all(bytes).map_err(io(&tmp))?;
    f.sync_all().map_err(io(&tmp))?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(io(path))
}

fn plain(ring: &Ring) -> Zeroizing<Vec<u8>> {
    let enc = ring.encode();
    let mut out = Zeroizing::new(Vec::with_capacity(MAGIC.len() + enc.len()));
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&enc);
    out
}

fn from_plain(b: &[u8]) -> Result<Ring, Error> {
    let body = b
        .strip_prefix(MAGIC.as_slice())
        .ok_or_else(|| Error::Key("the sealed key ring is damaged".into()))?;
    Ring::decode(body).map_err(|e| Error::Key(format!("the sealed key ring: {e}")))
}

/// Stores the key file and seals `ring` on this machine, replacing any
/// earlier sealed copy. Returns how it was sealed.
pub fn store(state: &Path, key_file: &[u8], ring: &Ring) -> Result<Sealing, Error> {
    write_private(&state.join(KEY_FILE), key_file)?;
    let p = plain(ring);
    let sealing = seal(state, &p)?;
    for (name, s) in [
        (SEALED_DPAPI, Sealing::Dpapi),
        (SEALED_CRED, Sealing::SystemdCredential),
        (SEALED_FILE, Sealing::File),
        (LEGACY, Sealing::File),
        (UPDATES, Sealing::File),
    ] {
        if s != sealing || name == LEGACY || name == UPDATES {
            let _ = std::fs::remove_file(state.join(name));
        }
    }
    Ok(sealing)
}

#[cfg(windows)]
fn seal(state: &Path, p: &[u8]) -> Result<Sealing, Error> {
    let blob = dpapi::protect(p).map_err(|e| Error::Key(format!("DPAPI: {e}")))?;
    write_private(&state.join(SEALED_DPAPI), &blob)?;
    Ok(Sealing::Dpapi)
}

#[cfg(target_os = "linux")]
fn seal(state: &Path, p: &[u8]) -> Result<Sealing, Error> {
    let cred = state.join(SEALED_CRED);
    if nix::unistd::geteuid().is_root() && systemd_creds_version().is_some_and(|v| v >= 250) {
        let tmp = cred.with_extension("tmp");
        let _ = std::fs::remove_file(&tmp);
        let ok = pipe(
            "systemd-creds",
            &[
                "encrypt",
                &format!("--name={CREDENTIAL}"),
                "-",
                &tmp.to_string_lossy(),
            ],
            p,
        )
        .is_ok_and(|o| o.is_some());
        if ok {
            std::fs::rename(&tmp, &cred).map_err(io(&cred))?;
            return Ok(Sealing::SystemdCredential);
        }
        let _ = std::fs::remove_file(&tmp);
        tracing::warn!("systemd-creds encrypt failed; keeping the key ring in an owner-only file");
    }
    write_private(&state.join(SEALED_FILE), p)?;
    Ok(Sealing::File)
}

#[cfg(not(any(windows, target_os = "linux")))]
fn seal(state: &Path, p: &[u8]) -> Result<Sealing, Error> {
    write_private(&state.join(SEALED_FILE), p)?;
    Ok(Sealing::File)
}

/// Runs `program` with `input` on stdin; its stdout when it succeeds.
#[cfg(target_os = "linux")]
fn pipe(program: &str, args: &[&str], input: &[u8]) -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut i) = child.stdin.take() {
        i.write_all(input)?;
    }
    let out = child.wait_with_output()?;
    Ok(out.status.success().then(|| Zeroizing::new(out.stdout)))
}

/// `systemd-creds --version` major number.
#[cfg(target_os = "linux")]
fn systemd_creds_version() -> Option<u32> {
    let out = std::process::Command::new("systemd-creds")
        .arg("--version")
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.split_whitespace()
        .skip_while(|w| *w != "systemd")
        .nth(1)
        .and_then(|v| v.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok())
}

/// Loads the key ring sealed on this machine, with the keys rotations
/// delivered since.
pub fn load(state: &Path) -> Result<Ring, Error> {
    let mut ring = load_sealed(state)?;
    let p = state.join(UPDATES);
    if p.exists() {
        let blobs = std::fs::read(&p).map_err(io(&p))?;
        let node =
            soor_core::NodeKey::load_file(&state.join(crate::state::NODE_KEY)).map_err(io(&p))?;
        for b in split(&blobs)? {
            apply(&mut ring, &node, b)?;
        }
    }
    Ok(ring)
}

fn split(b: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let bad = || Error::Key("the key ring updates file is damaged".into());
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < b.len() {
        let len = b
            .get(at..at + 4)
            .and_then(|l| l.try_into().ok())
            .map(u32::from_le_bytes)
            .ok_or_else(bad)?;
        let len = usize::try_from(len).map_err(|_| bad())?;
        out.push(b.get(at + 4..at + 4 + len).ok_or_else(bad)?);
        at += 4 + len;
    }
    Ok(out)
}

/// Opens one delivered key (sealed to `node`) and adds it to `ring`;
/// returns its key ID.
pub fn apply(ring: &mut Ring, node: &soor_core::NodeKey, sealed: &[u8]) -> Result<u32, Error> {
    let plain = soor_auth::delivery::open_with(&node.seed(), &node.node_id(), sealed)
        .map_err(|e| Error::Key(e.to_string()))?;
    let bad = || Error::Key("a delivered key is malformed".into());
    if plain.len() != 37 {
        return Err(bad());
    }
    let id = u32::from_le_bytes(
        plain
            .get(..4)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(bad)?,
    );
    let reason = plain
        .get(4)
        .copied()
        .and_then(soor_auth::ringfile::Reason::from_wire)
        .ok_or_else(bad)?;
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(plain.get(5..).ok_or_else(bad)?);
    ring.add(id, reason, key)
        .map_err(|e| Error::Key(e.to_string()))?;
    Ok(id)
}

/// Keeps delivered keys (still sealed to the node key) for later loads.
pub fn keep_updates(state: &Path, sealed: &[Vec<u8>]) -> Result<(), Error> {
    let p = state.join(UPDATES);
    let mut all = if p.exists() {
        std::fs::read(&p).map_err(io(&p))?
    } else {
        Vec::new()
    };
    for s in sealed {
        let len =
            u32::try_from(s.len()).map_err(|_| Error::Key("delivered key too large".into()))?;
        all.extend_from_slice(&len.to_le_bytes());
        all.extend_from_slice(s);
    }
    write_private(&p, &all)
}

/// Replaces the local copy of the key file (locked; not secret).
pub fn save_key_file(state: &Path, key_file: &[u8]) -> Result<(), Error> {
    write_private(&state.join(KEY_FILE), key_file)
}

fn load_sealed(state: &Path) -> Result<Ring, Error> {
    // Started by systemd with the credential: already decrypted, in memory.
    if let Some(dir) = std::env::var_os("CREDENTIALS_DIRECTORY") {
        let p = PathBuf::from(dir).join(CREDENTIAL);
        if p.exists() {
            let b = Zeroizing::new(std::fs::read(&p).map_err(io(&p))?);
            return from_plain(&b);
        }
    }
    match sealing(state) {
        #[cfg(windows)]
        Some(Sealing::Dpapi) => {
            let p = state.join(SEALED_DPAPI);
            let blob = std::fs::read(&p).map_err(io(&p))?;
            let b = dpapi::unprotect(&blob).map_err(|e| Error::Key(format!("DPAPI: {e}")))?;
            from_plain(&b)
        }
        #[cfg(target_os = "linux")]
        Some(Sealing::SystemdCredential) => {
            let p = state.join(SEALED_CRED);
            let out = pipe(
                "systemd-creds",
                &[
                    "decrypt",
                    &format!("--name={CREDENTIAL}"),
                    &p.to_string_lossy(),
                    "-",
                ],
                &[],
            )
            .map_err(io(&p))?
            .ok_or_else(|| {
                Error::Key(
                    "the key ring is sealed with systemd credentials: run this as root, or through the soor service".into(),
                )
            })?;
            from_plain(&out)
        }
        Some(Sealing::File) => {
            let p = state.join(SEALED_FILE);
            let b = Zeroizing::new(std::fs::read(&p).map_err(io(&p))?);
            from_plain(&b)
        }
        #[allow(unreachable_patterns)]
        Some(s) => Err(Error::Key(format!(
            "the key ring is {} on another system",
            s.describe()
        ))),
        None => Err(Error::NoMasterKey(state.join(KEY_FILE))),
    }
}

/// Opens a key file (a copy from another machine, or this one's).
pub fn open(file: &[u8], how: Unlock<'_>) -> Result<ringfile::Opened, Error> {
    ringfile::open(file, how).map_err(|e| Error::Key(e.to_string()))
}

#[cfg(windows)]
mod dpapi {
    #![allow(unsafe_code)]
    //! CryptProtectData / CryptUnprotectData, machine scope, no UI.

    use windows_sys::Win32::Foundation::{HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
        CryptProtectData, CryptUnprotectData,
    };
    use zeroize::Zeroizing;

    const ENTROPY: &[u8] = b"soor key ring";

    fn blob(b: &[u8]) -> Result<CRYPT_INTEGER_BLOB, String> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(b.len()).map_err(|_| "too large".to_owned())?,
            pbData: b.as_ptr().cast_mut(),
        })
    }

    /// Copies and frees a blob DPAPI allocated.
    fn take(out: &CRYPT_INTEGER_BLOB) -> Zeroizing<Vec<u8>> {
        let len = usize::try_from(out.cbData).unwrap_or(0);
        // SAFETY: on success DPAPI returns `cbData` bytes at `pbData`,
        // allocated with LocalAlloc; we copy them, wipe, then free them once.
        unsafe {
            let v = Zeroizing::new(std::slice::from_raw_parts(out.pbData, len).to_vec());
            std::ptr::write_bytes(out.pbData, 0, len);
            LocalFree(out.pbData.cast::<core::ffi::c_void>() as HLOCAL);
            v
        }
    }

    pub fn protect(plain: &[u8]) -> Result<Vec<u8>, String> {
        let input = blob(plain)?;
        let entropy = blob(ENTROPY)?;
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: input and entropy point at live slices for the call; no
        // description, prompt or reserved pointer; `out` receives a LocalAlloc
        // buffer that `take` frees.
        let ok = unsafe {
            CryptProtectData(
                &input,
                std::ptr::null(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(take(&out).to_vec())
    }

    pub fn unprotect(sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let input = blob(sealed)?;
        let entropy = blob(ENTROPY)?;
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: as in `protect`.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(take(&out))
    }
}
