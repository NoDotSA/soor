//! Release signatures: minisign-compatible Ed25519 signatures by the SOOR
//! release key, whose public half is built into every binary.
//!
//! A `.minisig` file:
//!
//! ```text
//! untrusted comment: <anything>
//! base64("ED" | key_id 8 | Ed25519(BLAKE2b-512(file)) 64)      ("Ed": over the file itself)
//! trusted comment: <text>
//! base64(Ed25519(signature 64 || trusted comment text) 64)
//! ```
//!
//! For updates the trusted comment names what was signed:
//! `soor-update component=<c> version=<v> platform=<os>-<arch> blake3=<hex>`,
//! so a signature cannot be moved to another version, platform or file.

use base64::Engine;
use blake2::{Blake2b512, Digest};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::Error;

/// A release public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub key_id: [u8; 8],
    pub key: [u8; 32],
}

/// Seed and key ID of the test release key, trusted only by debug builds.
pub const TEST_RELEASE_SEED: [u8; 32] = [0x5e; 32];
pub const TEST_RELEASE_KEY_ID: [u8; 8] = [0x50; 8];

/// The release public key file (`minisign -G` output), built in. Release
/// builds trust only the keys in it; it holds none until the release key
/// is created.
const RELEASE_KEY_FILE: &str = include_str!("../release-key.pub");

/// The keys updates must be signed with.
pub fn release_keys() -> Vec<PublicKey> {
    let mut keys: Vec<PublicKey> = RELEASE_KEY_FILE
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("untrusted comment:") && !l.starts_with('#'))
        .filter_map(|l| parse_public_key(l).ok())
        .collect();
    if cfg!(debug_assertions) {
        keys.push(test_key());
    }
    keys
}

fn test_key() -> PublicKey {
    PublicKey {
        key_id: TEST_RELEASE_KEY_ID,
        key: SigningKey::from_bytes(&TEST_RELEASE_SEED)
            .verifying_key()
            .to_bytes(),
    }
}

fn b64(s: &str) -> Result<Vec<u8>, Error> {
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|_| Error::Malformed("base64"))
}

/// The key ID of a release key: the first eight bytes of BLAKE3 of its
/// public key.
pub fn key_id(public_key: &[u8; 32]) -> [u8; 8] {
    let h = blake3::hash(public_key);
    let mut id = [0u8; 8];
    for (d, s) in id.iter_mut().zip(h.as_bytes()) {
        *d = *s;
    }
    id
}

/// A public key file as `minisign -G` writes it (what `minisign -V -p`
/// reads, and what release-key.pub holds).
pub fn public_key_file(k: &PublicKey) -> String {
    let mut b = b"Ed".to_vec();
    b.extend_from_slice(&k.key_id);
    b.extend_from_slice(&k.key);
    let mut id = k.key_id;
    id.reverse();
    format!(
        "untrusted comment: minisign public key {}\n{}\n",
        hex_of(&id).to_uppercase(),
        base64::engine::general_purpose::STANDARD.encode(b)
    )
}

/// A public key line: base64 of `"Ed" | key_id 8 | key 32`.
pub fn parse_public_key(line: &str) -> Result<PublicKey, Error> {
    let b = b64(line)?;
    if b.len() != 42 || b.get(..2) != Some(b"Ed".as_slice()) {
        return Err(Error::Malformed("minisign public key"));
    }
    let mut key_id = [0u8; 8];
    let mut key = [0u8; 32];
    key_id.copy_from_slice(
        b.get(2..10)
            .ok_or(Error::Malformed("minisign public key"))?,
    );
    key.copy_from_slice(b.get(10..).ok_or(Error::Malformed("minisign public key"))?);
    Ok(PublicKey { key_id, key })
}

/// A checked signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    pub key_id: [u8; 8],
    pub trusted_comment: String,
}

struct Parsed {
    prehashed: bool,
    key_id: [u8; 8],
    signature: [u8; 64],
    trusted: String,
    global: [u8; 64],
}

fn parse(minisig: &str) -> Result<Parsed, Error> {
    let bad = || Error::Malformed("minisign signature");
    let mut lines = minisig.lines().map(|l| l.trim_end_matches('\r'));
    let untrusted = lines.next().ok_or_else(bad)?;
    if !untrusted.starts_with("untrusted comment:") {
        return Err(bad());
    }
    let sig = b64(lines.next().ok_or_else(bad)?)?;
    let trusted = lines
        .next()
        .and_then(|l| l.strip_prefix("trusted comment: "))
        .ok_or_else(bad)?
        .to_owned();
    let global = b64(lines.next().ok_or_else(bad)?)?;
    if sig.len() != 74 || global.len() != 64 {
        return Err(bad());
    }
    let prehashed = match sig.get(..2) {
        Some(b"ED") => true,
        Some(b"Ed") => false,
        _ => return Err(bad()),
    };
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(sig.get(2..10).ok_or_else(bad)?);
    let mut signature = [0u8; 64];
    signature.copy_from_slice(sig.get(10..).ok_or_else(bad)?);
    let mut g = [0u8; 64];
    g.copy_from_slice(&global);
    Ok(Parsed {
        prehashed,
        key_id,
        signature,
        trusted,
        global: g,
    })
}

fn key_for(p: &Parsed, keys: &[PublicKey]) -> Result<VerifyingKey, Error> {
    let k = keys
        .iter()
        .find(|k| k.key_id == p.key_id)
        .ok_or(Error::Malformed(
            "signed by a key this build does not trust",
        ))?;
    VerifyingKey::from_bytes(&k.key).map_err(|_| Error::Malformed("release key"))
}

/// Checks only the trusted comment's signature (who vouched for the
/// comment), without the file: enough to trust what the comment names
/// when the file is checked against it later.
pub fn verify_comment(minisig: &str, keys: &[PublicKey]) -> Result<Signed, Error> {
    let p = parse(minisig)?;
    let vk = key_for(&p, keys)?;
    let mut msg = p.signature.to_vec();
    msg.extend_from_slice(p.trusted.as_bytes());
    vk.verify(&msg, &Signature::from_bytes(&p.global))
        .map_err(|_| Error::BadSignature)?;
    Ok(Signed {
        key_id: p.key_id,
        trusted_comment: p.trusted,
    })
}

/// Checks a file against its `.minisig` and one of `keys`.
pub fn verify(file: &[u8], minisig: &str, keys: &[PublicKey]) -> Result<Signed, Error> {
    let p = parse(minisig)?;
    let vk = key_for(&p, keys)?;
    let sig = Signature::from_bytes(&p.signature);
    if p.prehashed {
        vk.verify(&Blake2b512::digest(file), &sig)
    } else {
        vk.verify(file, &sig)
    }
    .map_err(|_| Error::BadSignature)?;
    verify_comment(minisig, keys)
}

/// Signs `file` as `minisign -S` does (prehashed), with `trusted_comment`.
/// For tests and nightly builds; releases are signed offline.
pub fn sign(key: &SigningKey, key_id: [u8; 8], file: &[u8], trusted_comment: &str) -> String {
    let signature = key.sign(&Blake2b512::digest(file)).to_bytes();
    let mut sig = b"ED".to_vec();
    sig.extend_from_slice(&key_id);
    sig.extend_from_slice(&signature);
    let mut msg = signature.to_vec();
    msg.extend_from_slice(trusted_comment.as_bytes());
    let global = key.sign(&msg).to_bytes();
    let e = base64::engine::general_purpose::STANDARD;
    format!(
        "untrusted comment: signature from soor\n{}\ntrusted comment: {trusted_comment}\n{}\n",
        e.encode(sig),
        e.encode(global)
    )
}

/// The trusted comment of an update.
pub fn update_comment(component: &str, version: &str, platform: &str, blake3: &[u8; 32]) -> String {
    format!(
        "soor-update component={component} version={version} platform={platform} blake3={}",
        hex_of(blake3)
    )
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// This build's platform, `<os>-<arch>`.
pub fn platform() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// The file in an updates directory holding the `cluster.formats` setting
/// as last seen.
const FORMATS_SEEN: &str = "formats.seen";

/// Keeps `value` as the `cluster.formats` setting last seen, in `dir` (the
/// directory staged updates wait in).
pub fn note_formats(dir: &std::path::Path, value: &str) -> Result<(), String> {
    if seen_formats(dir) == value {
        return Ok(());
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let p = dir.join(FORMATS_SEEN);
    let tmp = dir.join("formats.seen.tmp");
    std::fs::write(&tmp, value).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &p).map_err(|e| format!("{}: {e}", p.display()))
}

/// The `cluster.formats` setting last seen (empty: never set, or unknown).
pub fn seen_formats(dir: &std::path::Path) -> String {
    std::fs::read_to_string(dir.join(FORMATS_SEEN)).unwrap_or_default()
}

/// Installs `bytes` as the executable at `exe`: the running one is kept as
/// `<exe>.prev` (for rollback) and the new one takes its place. `formats`
/// is the `cluster.formats` setting now: rollback is refused once it
/// changes, since the previous release may not read the new formats.
pub fn install(exe: &std::path::Path, bytes: &[u8], formats: &str) -> Result<(), String> {
    let new = with_suffix(exe, "new");
    let prev = with_suffix(exe, "prev");
    std::fs::write(&new, bytes).map_err(|e| format!("{}: {e}", new.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("{}: {e}", new.display()))?;
    }
    let _ = std::fs::remove_file(&prev);
    std::fs::rename(exe, &prev).map_err(|e| format!("{}: {e}", exe.display()))?;
    if let Err(e) = std::fs::rename(&new, exe) {
        let _ = std::fs::rename(&prev, exe);
        return Err(format!("{}: {e}", exe.display()));
    }
    let record = with_suffix(&prev, "formats");
    std::fs::write(&record, formats).map_err(|e| format!("{}: {e}", record.display()))?;
    Ok(())
}

/// Whether `<exe>.prev` may be put back with the `cluster.formats` setting
/// at `formats_now`: only while it is what it was when `exe` was installed.
pub fn may_roll_back(exe: &std::path::Path, formats_now: &str) -> Result<(), String> {
    let prev = with_suffix(exe, "prev");
    if !prev.exists() {
        return Err(format!("no previous binary at {}", prev.display()));
    }
    // No record: installed some other way, before any formats were known.
    let then = std::fs::read_to_string(with_suffix(&prev, "formats")).unwrap_or_default();
    if then != formats_now {
        return Err(format!(
            "new formats were switched on since this release was installed (cluster.formats was \"{then}\", now \"{formats_now}\"); the previous release may not read what is written now, so it is not put back"
        ));
    }
    Ok(())
}

/// Puts `<exe>.prev` back, if [`may_roll_back`] allows it.
pub fn rollback(exe: &std::path::Path, formats_now: &str) -> Result<(), String> {
    may_roll_back(exe, formats_now)?;
    let prev = with_suffix(exe, "prev");
    let _ = std::fs::remove_file(with_suffix(&prev, "formats"));
    let failed = with_suffix(exe, "failed");
    let _ = std::fs::remove_file(&failed);
    std::fs::rename(exe, &failed).map_err(|e| format!("{}: {e}", exe.display()))?;
    std::fs::rename(&prev, exe).map_err(|e| format!("{}: {e}", exe.display()))?;
    let _ = std::fs::remove_file(&failed);
    Ok(())
}

fn with_suffix(p: &std::path::Path, s: &str) -> std::path::PathBuf {
    let mut n = p.as_os_str().to_owned();
    n.push(".");
    n.push(s);
    std::path::PathBuf::from(n)
}

/// Whether `a` is a newer `x.y.z` release than `b` (anything else: no).
pub fn newer(a: &str, b: &str) -> bool {
    let parse = |v: &str| -> Option<Vec<u64>> {
        let parts: Option<Vec<u64>> = v.split('.').map(|p| p.parse().ok()).collect();
        parts.filter(|p| p.len() == 3)
    };
    matches!((parse(a), parse(b)), (Some(x), Some(y)) if x > y)
}

/// Whether the directory of `exe` lets this process replace it.
pub fn can_replace(exe: &std::path::Path) -> bool {
    let probe = with_suffix(exe, "probe");
    let ok = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

/// Leaves a checked update in `dir` for a privileged step to install at
/// the next start (a service that may not write its own binary).
pub fn stage(
    dir: &std::path::Path,
    component: &str,
    bytes: &[u8],
    minisig: &str,
) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let bin = dir.join(component);
    let sig = dir.join(format!("{component}.minisig"));
    let tmp = dir.join(format!("{component}.tmp"));
    std::fs::write(&tmp, bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::write(&sig, minisig).map_err(|e| format!("{}: {e}", sig.display()))?;
    std::fs::rename(&tmp, &bin).map_err(|e| format!("{}: {e}", bin.display()))
}

/// Installs a staged update of `component` over `exe` (run privileged, at
/// start). It is checked again here: signed by a release key this binary
/// trusts, for this component and platform, and newer than `running` (so
/// a staged old release is never installed). Returns the version
/// installed; `None` when nothing is staged.
pub fn install_staged(
    dir: &std::path::Path,
    component: &str,
    exe: &std::path::Path,
    running: &str,
) -> Result<Option<String>, String> {
    let bin = dir.join(component);
    let sig = dir.join(format!("{component}.minisig"));
    if !bin.exists() {
        return Ok(None);
    }
    let result = (|| {
        let bytes = std::fs::read(&bin).map_err(|e| format!("{}: {e}", bin.display()))?;
        let minisig =
            std::fs::read_to_string(&sig).map_err(|e| format!("{}: {e}", sig.display()))?;
        let s = verify(&bytes, &minisig, &release_keys()).map_err(|e| e.to_string())?;
        let version = s
            .trusted_comment
            .split_whitespace()
            .find_map(|w| w.strip_prefix("version="))
            .ok_or("the signature names no version")?
            .to_owned();
        let hash = blake3::hash(&bytes);
        if s.trusted_comment != update_comment(component, &version, &platform(), hash.as_bytes()) {
            return Err("the signature names another component, platform or file".to_owned());
        }
        if !newer(&version, running) {
            return Err(format!("{version} is not newer than the running {running}"));
        }
        install(exe, &bytes, &seen_formats(dir))?;
        Ok(Some(version))
    })();
    let _ = std::fs::remove_file(&bin);
    let _ = std::fs::remove_file(&sig);
    result
}
