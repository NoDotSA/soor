//! What the helpers may touch: the folders of the agent's configuration.
//!
//! Only the few keys the helpers need are read (`snapshot`, and each
//! `[[folder]]`'s `path` and `snapshot`); the agent validates the rest. A
//! path the two read differently is simply refused, never widened.

use std::path::{Component, Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Folder {
    pub path: PathBuf,
    /// Snapshots allowed (`snapshot` is not `off`).
    pub snapshot: bool,
    /// `hooks = { pre, post, timeout }`.
    pub pre: Option<String>,
    pub post: Option<String>,
    pub timeout_ms: u64,
}

/// Hook timeout when none is set.
pub const DEFAULT_HOOK_TIMEOUT_MS: u64 = 600_000;

/// `30s`, `10m`, `2h` in milliseconds (as the agent reads them).
pub fn duration_ms(s: &str) -> Option<u64> {
    let s = s.trim();
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit())?);
    let n: u64 = n.parse().ok()?;
    let mul = match unit.trim() {
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        _ => return None,
    };
    n.checked_mul(mul).filter(|&v| v > 0)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    pub folders: Vec<Folder>,
    /// `remote_restore_targets`: directories restores may write into.
    pub restore_targets: Vec<PathBuf>,
    /// `allow_remote_original`: restores may write into configured
    /// folders (their original location).
    pub allow_remote_original: bool,
}

/// A path from the root without `..`, with `.` parts and trailing separators
/// dropped (as the agent normalises folder paths).
pub fn normalize(p: &Path) -> Option<PathBuf> {
    if !p.has_root() || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    Some(p.components().collect())
}

fn snapshot_mode(v: Option<&toml::Value>, default: bool) -> Result<bool, String> {
    match v {
        None => Ok(default),
        Some(toml::Value::String(s)) => match s.as_str() {
            "off" => Ok(false),
            "auto" | "required" => Ok(true),
            other => Err(format!("unknown snapshot setting `{other}`")),
        },
        Some(_) => Err("`snapshot` must be a string".into()),
    }
}

/// The scope in an agent configuration.
pub fn parse(src: &str) -> Result<Scope, String> {
    let t: toml::Table = src
        .parse()
        .map_err(|e: toml::de::Error| format!("agent configuration: {}", e.message()))?;
    let default = snapshot_mode(t.get("snapshot"), true)?;
    let mut folders = Vec::new();
    if let Some(list) = t.get("folder") {
        let list = list.as_array().ok_or("`folder` must be a list of tables")?;
        for f in list {
            let f = f.as_table().ok_or("`folder` must be a list of tables")?;
            let raw = f
                .get("path")
                .and_then(toml::Value::as_str)
                .ok_or("every folder needs a `path`")?;
            let path = normalize(Path::new(raw))
                .ok_or_else(|| format!("folder `{raw}` is not an absolute path"))?;
            let (mut pre, mut post, mut timeout_ms) = (None, None, DEFAULT_HOOK_TIMEOUT_MS);
            if let Some(h) = f.get("hooks") {
                let h = h.as_table().ok_or("`hooks` must be a table")?;
                let text = |k: &str| -> Result<Option<String>, String> {
                    match h.get(k) {
                        None => Ok(None),
                        Some(v) => v
                            .as_str()
                            .filter(|c| !c.trim().is_empty())
                            .map(|c| Some(c.to_owned()))
                            .ok_or_else(|| format!("hook `{k}` must be a command")),
                    }
                };
                pre = text("pre")?;
                post = text("post")?;
                if let Some(t) = h.get("timeout") {
                    timeout_ms = t
                        .as_str()
                        .and_then(duration_ms)
                        .ok_or("hook timeout must look like 30s, 10m or 2h")?;
                }
            }
            folders.push(Folder {
                path,
                snapshot: snapshot_mode(f.get("snapshot"), default)?,
                pre,
                post,
                timeout_ms,
            });
        }
    }
    let mut restore_targets = Vec::new();
    if let Some(list) = t.get("remote_restore_targets") {
        let list = list
            .as_array()
            .ok_or("`remote_restore_targets` must be a list of paths")?;
        for v in list {
            let raw = v
                .as_str()
                .ok_or("`remote_restore_targets` must be a list of paths")?;
            restore_targets.push(
                normalize(Path::new(raw))
                    .filter(|p| p.parent().is_some())
                    .ok_or_else(|| {
                        format!("restore target `{raw}` must be an absolute path below /")
                    })?,
            );
        }
    }
    let allow_remote_original = match t.get("allow_remote_original") {
        None => false,
        Some(v) => v
            .as_bool()
            .ok_or("`allow_remote_original` must be true or false")?,
    };
    Ok(Scope {
        folders,
        restore_targets,
        allow_remote_original,
    })
}

/// Reads the scope from the agent's configuration file, refusing a file
/// that someone other than root could change.
pub fn load(path: &Path) -> Result<Scope, String> {
    #[cfg(unix)]
    trusted(path)?;
    let src = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse(&src)
}

/// The file and every directory above it belong to root and are not
/// writable by anyone else (a sticky directory may be: others cannot
/// replace a root-owned entry in it).
#[cfg(unix)]
pub fn trusted(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let real = std::fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
    for (i, p) in real.ancestors().enumerate() {
        let m = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
        let sticky = m.is_dir() && m.mode() & 0o1000 != 0;
        if m.uid() != 0 {
            return Err(format!(
                "{} must belong to root: the helpers only trust a configuration the agent cannot change",
                p.display()
            ));
        }
        if m.mode() & 0o022 != 0 && (i == 0 || !sticky) {
            return Err(format!(
                "{} must not be writable by group or others",
                p.display()
            ));
        }
    }
    Ok(())
}

impl Scope {
    /// The configured folder at exactly this path.
    pub fn folder(&self, p: &Path) -> Option<&Folder> {
        let p = normalize(p)?;
        self.folders.iter().find(|f| f.path == p)
    }

    /// Whether a path is inside a configured folder.
    pub fn covers(&self, p: &Path) -> bool {
        self.folders.iter().any(|f| p.starts_with(&f.path))
    }
}
