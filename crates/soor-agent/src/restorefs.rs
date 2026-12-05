//! Where a restore changes files: directly, or through the restore helper
//! (Linux) when the agent runs without the rights to write the target and
//! set owners.

use std::fs::File;
use std::io;
use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;

use soor_core::catalogue::pb::Xattr;

/// The file changes a restore makes. Paths are absolute.
pub trait Fs: Sync {
    fn create_dir_all(&self, p: &Path) -> io::Result<()>;
    /// Opened for reading and writing, created when missing (mode 0600),
    /// never truncated.
    fn open_rw(&self, p: &Path) -> io::Result<File>;
    fn remove_file(&self, p: &Path) -> io::Result<()>;
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;
    fn symlink(&self, target: &Path, at: &Path) -> io::Result<()>;
    fn hard_link(&self, existing: &Path, new: &Path) -> io::Result<()>;
    fn set_mtime(&self, p: &Path, ns: i64) -> io::Result<()>;
    fn chown(&self, p: &Path, uid: u32, gid: u32) -> io::Result<()>;
    fn chmod(&self, p: &Path, mode: u32) -> io::Result<()>;
    /// Names of the attributes that could not be set.
    fn set_xattrs(&self, p: &Path, attrs: &[Xattr]) -> Vec<String>;
    /// Whether owners can be set (root here, or the helper).
    fn may_chown(&self) -> bool {
        #[cfg(unix)]
        {
            nix::unistd::geteuid().is_root()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
    /// A whole small file (the kept-aside permissions).
    fn write(&self, p: &Path, bytes: &[u8]) -> io::Result<()> {
        use std::io::Write;
        let mut f = self.open_rw(p)?;
        f.set_len(0)?;
        f.write_all(bytes)
    }
}

/// This process changes the files itself.
pub struct Direct;

pub static DIRECT: Direct = Direct;

impl Fs for Direct {
    fn create_dir_all(&self, p: &Path) -> io::Result<()> {
        std::fs::create_dir_all(p)
    }

    fn open_rw(&self, p: &Path) -> io::Result<File> {
        let mut o = std::fs::OpenOptions::new();
        o.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        o.open(p)
    }

    fn remove_file(&self, p: &Path) -> io::Result<()> {
        std::fs::remove_file(p)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        std::fs::rename(from, to)
    }

    fn symlink(&self, target: &Path, at: &Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, at)
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(target, at)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (target, at);
            Err(io::Error::other("symbolic links are not supported here"))
        }
    }

    fn hard_link(&self, existing: &Path, new: &Path) -> io::Result<()> {
        std::fs::hard_link(existing, new)
    }

    fn set_mtime(&self, p: &Path, ns: i64) -> io::Result<()> {
        if cfg!(windows) && p.is_dir() {
            // Directory handles need backup semantics on Windows; skipped.
            return Ok(());
        }
        let f = File::options().write(!p.is_dir()).read(true).open(p)?;
        f.set_modified(crate::restore::time_of(ns))
    }

    fn chown(&self, p: &Path, uid: u32, gid: u32) -> io::Result<()> {
        #[cfg(unix)]
        {
            std::os::unix::fs::lchown(p, Some(uid), Some(gid))
        }
        #[cfg(not(unix))]
        {
            let _ = (p, uid, gid);
            Ok(())
        }
    }

    fn chmod(&self, p: &Path, mode: u32) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
        }
        #[cfg(not(unix))]
        {
            let _ = (p, mode);
            Ok(())
        }
    }

    fn set_xattrs(&self, p: &Path, attrs: &[Xattr]) -> Vec<String> {
        crate::secattr::set_xattrs(p, attrs)
    }
}

/// The restore helper: one connection per target directory, each opened
/// on first use.
#[cfg(target_os = "linux")]
pub struct Helper {
    socket: PathBuf,
    /// Target directories, longest first.
    roots: Vec<PathBuf>,
    conns: std::sync::Mutex<std::collections::HashMap<PathBuf, Conn>>,
}

#[cfg(target_os = "linux")]
struct Conn {
    w: std::os::unix::net::UnixStream,
}

#[cfg(target_os = "linux")]
fn hexp(p: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    hex::encode(p.as_os_str().as_bytes())
}

#[cfg(target_os = "linux")]
impl Helper {
    /// A helper at `socket` restoring into `roots` (each a target the
    /// helper must accept).
    pub fn new(socket: PathBuf, mut roots: Vec<PathBuf>) -> Self {
        roots.sort_by_key(|r| std::cmp::Reverse(r.as_os_str().len()));
        Self {
            socket,
            roots,
            conns: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Asks the helper for `words` on the target holding `p` (named in the
    /// request at `{}`), with a file when it hands one over.
    fn ask(&self, p: &Path, req: impl FnOnce(&str) -> String) -> io::Result<Option<File>> {
        use std::io::Write;
        let root = self
            .roots
            .iter()
            .find(|r| p.starts_with(r))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} is outside the restore target", p.display()),
                )
            })?;
        let rel = p.strip_prefix(root).unwrap_or(Path::new(""));
        let rel = if rel.as_os_str().is_empty() {
            Path::new(".")
        } else {
            rel
        };
        let mut conns = self
            .conns
            .lock()
            .map_err(|_| io::Error::other("helper connection lock poisoned"))?;
        if !conns.contains_key(root) {
            let w = std::os::unix::net::UnixStream::connect(&self.socket).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "restore helper at {}: {e} (`soor install` sets it up)",
                        self.socket.display()
                    ),
                )
            })?;
            let mut c = Conn { w };
            writeln!(c.w, "begin {}", hexp(root))?;
            let (line, _) = recv(&mut c)?;
            if let Some(why) = line.strip_prefix("no ") {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    why.to_owned(),
                ));
            }
            conns.insert(root.clone(), c);
        }
        let c = conns
            .get_mut(root)
            .ok_or_else(|| io::Error::other("no helper connection"))?;
        writeln!(c.w, "{}", req(&hexp(rel)))?;
        let (line, file) = recv(c)?;
        match line.strip_prefix("err ") {
            Some(why) => Err(io::Error::other(why.to_owned())),
            None if line == "ok" => Ok(file),
            None => Err(io::Error::other(format!("restore helper: {line}"))),
        }
    }
}

/// One reply line, and the file sent with it. One request is answered at
/// a time, so nothing follows the line.
#[cfg(target_os = "linux")]
fn recv(c: &mut Conn) -> io::Result<(String, Option<File>)> {
    use std::os::fd::AsRawFd;
    let (line, fd) = crate::fdpass::recv_line(c.w.as_raw_fd())?;
    Ok((line, fd.map(File::from)))
}

#[cfg(target_os = "linux")]
impl Fs for Helper {
    fn may_chown(&self) -> bool {
        true
    }

    fn create_dir_all(&self, p: &Path) -> io::Result<()> {
        self.ask(p, |r| format!("mkdir {r}")).map(drop)
    }

    fn open_rw(&self, p: &Path) -> io::Result<File> {
        self.ask(p, |r| format!("open {r}"))?
            .ok_or_else(|| io::Error::other("the restore helper sent no file"))
    }

    fn remove_file(&self, p: &Path) -> io::Result<()> {
        self.ask(p, |r| format!("remove {r}")).map(drop)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        let to_root = self.roots.iter().find(|r| to.starts_with(r));
        let from_root = self.roots.iter().find(|r| from.starts_with(r));
        if to_root != from_root {
            return Err(io::Error::other("rename across restore targets"));
        }
        let to_rel = to
            .strip_prefix(to_root.map_or(Path::new("/"), PathBuf::as_path))
            .unwrap_or(to);
        let t = hexp(to_rel);
        self.ask(from, |r| format!("rename {r} {t}")).map(drop)
    }

    fn symlink(&self, target: &Path, at: &Path) -> io::Result<()> {
        let t = hexp(target);
        self.ask(at, |r| format!("symlink {t} {r}")).map(drop)
    }

    fn hard_link(&self, existing: &Path, new: &Path) -> io::Result<()> {
        let root = self.roots.iter().find(|r| new.starts_with(r));
        let e = existing
            .strip_prefix(root.map_or(Path::new("/"), PathBuf::as_path))
            .map_err(|_| io::Error::other("a link across restore targets"))?;
        let e = hexp(e);
        self.ask(new, |r| format!("link {e} {r}")).map(drop)
    }

    fn set_mtime(&self, p: &Path, ns: i64) -> io::Result<()> {
        self.ask(p, |r| format!("mtime {r} {ns}")).map(drop)
    }

    fn chown(&self, p: &Path, uid: u32, gid: u32) -> io::Result<()> {
        self.ask(p, |r| format!("own {r} {uid} {gid}")).map(drop)
    }

    fn chmod(&self, p: &Path, mode: u32) -> io::Result<()> {
        self.ask(p, |r| format!("mode {r} {mode:o}")).map(drop)
    }

    fn set_xattrs(&self, p: &Path, attrs: &[Xattr]) -> Vec<String> {
        attrs
            .iter()
            .filter(|a| {
                let (n, v) = (hex::encode(&a.name), hex::encode(&a.value));
                self.ask(p, |r| format!("xattr {r} {n} {v}")).is_err()
            })
            .map(|a| String::from_utf8_lossy(&a.name).into_owned())
            .collect()
    }
}
