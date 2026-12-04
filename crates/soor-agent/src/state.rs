//! The agent's local state directory: node key, key ring, state database.
//!
//! The directory is restricted to its owner (Unix mode 0700; on Windows the
//! ACL grants only SYSTEM, Administrators and the current user).

use std::path::{Path, PathBuf};

use soor_core::{KeyRing, NodeKey};

use crate::Error;

pub const NODE_KEY: &str = "node.key";
/// The agent's certificate (DER), once enrolled.
pub const CERTIFICATE: &str = "node.crt";
/// The intermediate of the DR that issued it (DER).
pub const INTERMEDIATE: &str = "issuer.crt";
/// DRs the cluster removed (node IDs, one hex per line): never trusted.
pub const REMOVED_DRS: &str = "removed-drs";
/// The first agent of this machine's line, when it succeeded another
/// (64 hex characters).
pub const LINEAGE: &str = "lineage";

pub struct StateDir {
    path: PathBuf,
}

impl StateDir {
    /// Opens an existing state directory without changing it.
    pub fn open(path: &Path) -> Result<Self, Error> {
        if !path.is_dir() {
            return Err(Error::NotInitialized(path.to_path_buf()));
        }
        Ok(Self {
            path: path.to_path_buf(),
        })
    }

    /// Creates the directory if needed and restricts it to its owner.
    pub fn prepare(path: &Path) -> Result<Self, Error> {
        std::fs::create_dir_all(path).map_err(|e| Error::Io(path.to_path_buf(), e))?;
        restrict(path)?;
        Ok(Self {
            path: path.to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn node_key_path(&self) -> PathBuf {
        self.path.join(NODE_KEY)
    }

    /// Loads the node key, creating it first if absent. Returns the key and
    /// whether it was created.
    pub fn ensure_node_key(&self) -> Result<(NodeKey, bool), Error> {
        let p = self.node_key_path();
        if p.exists() {
            return Ok((self.node_key()?, false));
        }
        let k = NodeKey::create_file(&p).map_err(|e| Error::Io(p, e))?;
        Ok((k, true))
    }

    pub fn node_key(&self) -> Result<NodeKey, Error> {
        let p = self.node_key_path();
        if !p.exists() {
            return Err(Error::NotInitialized(p));
        }
        NodeKey::load_file(&p).map_err(|e| Error::Io(p, e))
    }

    /// Whether this machine holds the key ring.
    pub fn has_key_ring(&self) -> bool {
        crate::keystore::sealing(&self.path).is_some()
    }

    /// The portable key file (locked; safe to copy to other machines).
    pub fn key_file_path(&self) -> PathBuf {
        self.path.join(crate::keystore::KEY_FILE)
    }

    /// The agent's certificate and its issuer's intermediate; empty before
    /// enrolling.
    pub fn certificate(&self) -> Result<Vec<Vec<u8>>, Error> {
        let (c, i) = (self.path.join(CERTIFICATE), self.path.join(INTERMEDIATE));
        if !c.exists() || !i.exists() {
            return Ok(Vec::new());
        }
        let read = |p: &Path| std::fs::read(p).map_err(|e| Error::Io(p.to_path_buf(), e));
        Ok(vec![read(&c)?, read(&i)?])
    }

    /// Stores a new certificate and intermediate (each replaced whole).
    pub fn save_certificate(&self, certificate: &[u8], intermediate: &[u8]) -> Result<(), Error> {
        for (name, bytes) in [(INTERMEDIATE, intermediate), (CERTIFICATE, certificate)] {
            let p = self.path.join(name);
            let tmp = self.path.join(format!("{name}.tmp"));
            std::fs::write(&tmp, bytes).map_err(|e| Error::Io(tmp.clone(), e))?;
            std::fs::rename(&tmp, &p).map_err(|e| Error::Io(p, e))?;
        }
        Ok(())
    }

    /// The lineage this agent's series belong to, if it succeeded another.
    pub fn lineage(&self) -> Result<Option<[u8; 32]>, Error> {
        let p = self.path.join(LINEAGE);
        if !p.exists() {
            return Ok(None);
        }
        let text = std::fs::read_to_string(&p).map_err(|e| Error::Io(p.clone(), e))?;
        let mut id = [0u8; 32];
        hex::decode_to_slice(text.trim(), &mut id)
            .map_err(|_| Error::Io(p, std::io::Error::other("malformed lineage file")))?;
        Ok(Some(id))
    }

    /// Records the lineage (as the DR reported it at enrollment).
    pub fn set_lineage(&self, lineage: &[u8; 32]) -> Result<(), Error> {
        let p = self.path.join(LINEAGE);
        let tmp = self.path.join(format!("{LINEAGE}.tmp"));
        std::fs::write(&tmp, hex::encode(lineage)).map_err(|e| Error::Io(tmp.clone(), e))?;
        std::fs::rename(&tmp, &p).map_err(|e| Error::Io(p, e))
    }

    /// DRs this agent learned were removed.
    pub fn removed_drs(&self) -> Result<Vec<[u8; 32]>, Error> {
        let p = self.path.join(REMOVED_DRS);
        if !p.exists() {
            return Ok(Vec::new());
        }
        let text = std::fs::read_to_string(&p).map_err(|e| Error::Io(p.clone(), e))?;
        let mut out = Vec::new();
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let mut id = [0u8; 32];
            if hex::decode_to_slice(line, &mut id).is_ok() && !out.contains(&id) {
                out.push(id);
            }
        }
        Ok(out)
    }

    /// Adds removed DRs to the list (never drops one). Returns how many
    /// were new.
    pub fn add_removed_drs(&self, ids: &[[u8; 32]]) -> Result<usize, Error> {
        let mut all = self.removed_drs()?;
        let before = all.len();
        for id in ids {
            if !all.contains(id) {
                all.push(*id);
            }
        }
        let added = all.len() - before;
        if added > 0 {
            let p = self.path.join(REMOVED_DRS);
            let tmp = self.path.join(format!("{REMOVED_DRS}.tmp"));
            let text: String = all
                .iter()
                .map(|id| format!("{}\n", hex::encode(id)))
                .collect();
            std::fs::write(&tmp, text).map_err(|e| Error::Io(tmp.clone(), e))?;
            std::fs::rename(&tmp, &p).map_err(|e| Error::Io(p, e))?;
        }
        Ok(added)
    }

    /// The key ring sealed on this machine.
    pub fn key_ring(&self) -> Result<KeyRing, Error> {
        Ok(crate::keystore::load(&self.path)?.key_ring())
    }
}

#[cfg(unix)]
fn restrict(path: &Path) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| Error::Io(path.to_path_buf(), e))
}

#[cfg(windows)]
fn restrict(path: &Path) -> Result<(), Error> {
    // SYSTEM and Administrators by SID, so the command works in any language.
    let mut cmd = std::process::Command::new("icacls");
    cmd.arg(path)
        .arg("/inheritance:r")
        .args(["/grant:r", "*S-1-5-18:(OI)(CI)F"])
        .args(["/grant:r", "*S-1-5-32-544:(OI)(CI)F"]);
    if let (Ok(domain), Ok(user)) = (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) {
        cmd.args(["/grant:r", &format!("{domain}\\{user}:(OI)(CI)F")]);
    }
    let out = cmd
        .output()
        .map_err(|e| Error::Permissions(path.to_path_buf(), e.to_string()))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(Error::Permissions(
            path.to_path_buf(),
            String::from_utf8_lossy(&out.stdout).trim().to_owned(),
        ))
    }
}

#[cfg(not(any(unix, windows)))]
fn restrict(_path: &Path) -> Result<(), Error> {
    Ok(())
}
