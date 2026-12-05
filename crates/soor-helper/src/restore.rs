//! Restores run for the agent, as root, under a target the configuration
//! allows.
//!
//! The agent service cannot set owners or write where it has no rights.
//! For a restore it asks this helper to create directories and files,
//! rename, link, and set owners, modes, attributes and times. File data
//! does not pass through the helper: `open` hands the agent an open file.
//!
//! A target is accepted only inside one of the configuration's
//! `remote_restore_targets`, or, with `allow_remote_original`, inside a
//! configured folder (the original location). Every path after `begin` is
//! relative to the target and resolved beneath it without following
//! symbolic links. Under a restore target, setuid and setgid bits and file
//! capabilities are never set: they would turn the agent's user into
//! root.
//!
//! - `begin <target>` -> `ok`, or `no <reason>`.
//! - `mkdir <path>` (with its parents), `remove <path>`, `rename <from> <to>`,
//!   `symlink <link text> <path>`, `link <existing> <new>`,
//!   `own <path> <uid> <gid>`, `mode <path> <octal>`,
//!   `xattr <path> <name> <value>`, `mtime <path> <ns>` -> `ok` or
//!   `err <reason>`.
//! - `open <path>` -> `ok` with the open file (read and write, created
//!   with mode 0600 when missing), or `err <reason>`.
//! - Windows: `sd <path> <descriptor>` (self-relative security
//!   descriptor), `attrs <path> <attributes>` -> `ok` or `err <reason>`;
//!   `stream <path> <name>` -> `ok` with the named data stream opened like
//!   `open`.
//! - `end` -> `ok`.

use std::io::BufRead;
use std::path::{Component, Path, PathBuf};

use crate::proto;
use crate::scope::{Scope, normalize};

/// File operations beneath one target directory. `Linux` on Linux; tests
/// use a plain directory.
pub trait Tree {
    fn mkdir(&mut self, rel: &Path) -> std::io::Result<()>;
    fn open(&mut self, rel: &Path) -> std::io::Result<std::fs::File>;
    fn remove(&mut self, rel: &Path) -> std::io::Result<()>;
    fn rename(&mut self, from: &Path, to: &Path) -> std::io::Result<()>;
    fn symlink(&mut self, text: &[u8], rel: &Path) -> std::io::Result<()>;
    fn link(&mut self, existing: &Path, new: &Path) -> std::io::Result<()>;
    fn own(&mut self, rel: &Path, uid: u32, gid: u32) -> std::io::Result<()>;
    fn mode(&mut self, rel: &Path, mode: u32) -> std::io::Result<()>;
    fn xattr(&mut self, rel: &Path, name: &[u8], value: &[u8]) -> std::io::Result<()>;
    fn mtime(&mut self, rel: &Path, ns: i64) -> std::io::Result<()>;
    /// A security descriptor (Windows).
    fn sd(&mut self, rel: &Path, sd: &[u8]) -> std::io::Result<()> {
        let _ = (rel, sd);
        Err(unsupported())
    }
    /// File attributes (Windows).
    fn attrs(&mut self, rel: &Path, attrs: u32) -> std::io::Result<()> {
        let _ = (rel, attrs);
        Err(unsupported())
    }
    /// A named data stream of a file, opened like [`Tree::open`]
    /// (Windows).
    fn stream(&mut self, rel: &Path, name: &str) -> std::io::Result<std::fs::File> {
        let _ = (rel, name);
        Err(unsupported())
    }
}

fn unsupported() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::Unsupported, "not on this system")
}

/// Opens a target: `base` is the allowed directory it is inside, `rel`
/// the target below it (created when missing).
pub trait Opener {
    fn open_target(&mut self, base: &Path, rel: &Path) -> std::io::Result<Box<dyn Tree>>;
}

/// Where replies go: lines, and lines that carry an open file.
pub trait Reply {
    fn line(&mut self, text: &str) -> Result<(), String>;
    fn with_file(&mut self, text: &str, file: std::fs::File) -> Result<(), String>;
}

/// Where a target may go: the allowed directory it is inside, and whether
/// setuid bits and file capabilities may be restored there.
pub fn allowed(scope: &Scope, target: &Path) -> Result<(PathBuf, bool), String> {
    let t = normalize(target).ok_or("the target must be an absolute path without `..`")?;
    if let Some(base) = scope.restore_targets.iter().find(|b| t.starts_with(b)) {
        return Ok((base.clone(), false));
    }
    if scope.allow_remote_original
        && let Some(f) = scope.folders.iter().find(|f| t.starts_with(&f.path))
    {
        return Ok((f.path.clone(), true));
    }
    Err(format!(
        "{} is not inside a restore target this machine allows (`remote_restore_targets`)",
        t.display()
    ))
}

/// A relative path made only of names (`.` is the target itself).
pub fn relative(p: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(n) => out.push(n),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(out)
}

/// The capability attribute (setting it is what `CAP_SETFCAP` is for).
const CAPABILITY: &[u8] = b"security.capability";

/// Serves one restore connection.
pub fn session(
    opener: &mut dyn Opener,
    scope: &Scope,
    input: &mut dyn BufRead,
    out: &mut dyn Reply,
) -> Result<(), String> {
    let mut tree: Option<(Box<dyn Tree>, bool)> = None;
    while let Some(line) = proto::read_line(input).map_err(|e| e.to_string())? {
        let words: Vec<&str> = line.split(' ').collect();
        let Some((cmd, args)) = words.split_first() else {
            continue;
        };
        if *cmd == "end" {
            return out.line("ok");
        }
        if *cmd == "begin" {
            let r = match (&tree, args) {
                (Some(_), _) => Err("a target is already open".to_owned()),
                (None, [t]) => proto::hex_path(t)
                    .ok_or_else(|| "bad path".to_owned())
                    .and_then(|t| {
                        let (base, setid) = allowed(scope, &t)?;
                        let t = normalize(&t).unwrap_or_default();
                        let rel = t.strip_prefix(&base).map_err(|e| e.to_string())?;
                        let opened = opener
                            .open_target(&base, rel)
                            .map_err(|e| format!("{}: {e}", t.display()))?;
                        Ok((opened, setid))
                    }),
                _ => Err("usage: begin <target>".to_owned()),
            };
            match r {
                Ok(t) => {
                    tree = Some(t);
                    out.line("ok")?;
                }
                Err(e) => out.line(&format!("no {}", proto::one_line(&e)))?,
            }
            continue;
        }
        let Some((t, setid)) = tree.as_mut() else {
            out.line("err no target: begin first")?;
            continue;
        };
        match op(t.as_mut(), *setid, cmd, args) {
            Ok(Some(file)) => out.with_file("ok", file)?,
            Ok(None) => out.line("ok")?,
            Err(e) => out.line(&format!("err {}", proto::one_line(&e)))?,
        }
    }
    Ok(())
}

fn rel(w: &str) -> Result<PathBuf, String> {
    proto::hex_path(w)
        .as_deref()
        .and_then(relative)
        .ok_or_else(|| "paths must be relative to the target, without `..`".to_owned())
}

fn num<T: std::str::FromStr>(w: &str) -> Result<T, String> {
    w.parse().map_err(|_| format!("bad number {w}"))
}

/// One operation; `Some` when it opened a file.
fn op(
    t: &mut dyn Tree,
    setid: bool,
    cmd: &str,
    args: &[&str],
) -> Result<Option<std::fs::File>, String> {
    let io = |e: std::io::Error| e.to_string();
    match (cmd, args) {
        ("mkdir", [p]) => t.mkdir(&rel(p)?).map_err(io)?,
        ("open", [p]) => return t.open(&rel(p)?).map(Some).map_err(io),
        ("remove", [p]) => t.remove(&rel(p)?).map_err(io)?,
        ("rename", [a, b]) => t.rename(&rel(a)?, &rel(b)?).map_err(io)?,
        ("symlink", [text, p]) => {
            let text = hex::decode(text).map_err(|_| "bad link text".to_owned())?;
            t.symlink(&text, &rel(p)?).map_err(io)?;
        }
        ("link", [a, b]) => t.link(&rel(a)?, &rel(b)?).map_err(io)?,
        ("own", [p, u, g]) => t.own(&rel(p)?, num(u)?, num(g)?).map_err(io)?,
        ("mode", [p, m]) => {
            let mut m = u32::from_str_radix(m, 8).map_err(|_| format!("bad mode {m}"))? & 0o7777;
            if !setid {
                m &= !0o6000;
            }
            t.mode(&rel(p)?, m).map_err(io)?;
        }
        ("xattr", [p, n, v]) => {
            let n = hex::decode(n).map_err(|_| "bad name".to_owned())?;
            let v = hex::decode(v).map_err(|_| "bad value".to_owned())?;
            if !setid && n == CAPABILITY {
                return Err("file capabilities are not restored under a restore target".into());
            }
            t.xattr(&rel(p)?, &n, &v).map_err(io)?;
        }
        ("mtime", [p, ns]) => t.mtime(&rel(p)?, num(ns)?).map_err(io)?,
        ("sd", [p, sd]) => {
            let sd = hex::decode(sd).map_err(|_| "bad descriptor".to_owned())?;
            t.sd(&rel(p)?, &sd).map_err(io)?;
        }
        ("attrs", [p, a]) => t.attrs(&rel(p)?, num(a)?).map_err(io)?,
        ("stream", [p, n]) => {
            let n = String::from_utf8(hex::decode(n).map_err(|_| "bad name".to_owned())?)
                .map_err(|_| "bad name".to_owned())?;
            if n.is_empty() || n.contains(['\\', '/', ':', '\0']) {
                return Err("bad stream name".into());
            }
            return t.stream(&rel(p)?, &n).map(Some).map_err(io);
        }
        _ => return Err(format!("unknown request {cmd}")),
    }
    Ok(None)
}
