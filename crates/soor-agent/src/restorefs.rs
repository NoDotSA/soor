//! Where a restore changes files: directly, or through the restore helper
//! when the agent runs without the rights to write the target and set
//! owners (Linux: a Unix socket, files passed with `SCM_RIGHTS`; Windows: a
//! named pipe, files passed with `DuplicateHandle`).

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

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
    /// Read-only or not (Windows).
    fn set_readonly(&self, p: &Path, readonly: bool) -> io::Result<()> {
        let mut perm = std::fs::metadata(p)?.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perm.set_readonly(readonly);
        std::fs::set_permissions(p, perm)
    }
    /// A security descriptor (Windows); false when it could not be set.
    fn set_sd(&self, p: &Path, sd: &[u8]) -> bool {
        crate::secattr::set_security_descriptor(p, sd)
    }
    /// A named data stream of a file (Windows).
    fn write_stream(&self, p: &Path, name: &std::ffi::OsStr, bytes: &[u8]) -> io::Result<()> {
        std::fs::write(crate::ads::stream_path(p, name), bytes)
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

/// A connection to the restore helper: request lines out, reply lines in
/// (with the file a reply hands over).
trait Link: Send {
    fn send(&mut self, line: &str) -> io::Result<()>;
    /// `file`: the request was one that hands a file over.
    fn recv(&mut self, file: bool) -> io::Result<(String, Option<File>)>;
}

/// The restore helper: one connection per target directory, each opened
/// on first use.
pub struct Helper {
    /// Socket (Linux) or pipe name (Windows).
    at: PathBuf,
    /// Target directories, longest first.
    roots: Vec<PathBuf>,
    conns: std::sync::Mutex<std::collections::HashMap<PathBuf, Box<dyn Link>>>,
}

fn hexp(p: &Path) -> String {
    soor_helper::proto::path_hex(p)
}

impl Helper {
    /// A helper at `at` (its socket, or on Windows its pipe) restoring into
    /// `roots` (each a target the helper must accept).
    pub fn new(at: PathBuf, mut roots: Vec<PathBuf>) -> Self {
        roots.sort_by_key(|r| std::cmp::Reverse(r.as_os_str().len()));
        Self {
            at,
            roots,
            conns: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn root_of(&self, p: &Path) -> io::Result<&PathBuf> {
        self.roots.iter().find(|r| p.starts_with(r)).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is outside the restore target", p.display()),
            )
        })
    }

    /// Asks the helper, on the target holding `p` (its relative path is
    /// given to `req`); the file when the request hands one over.
    fn ask(
        &self,
        p: &Path,
        file: bool,
        req: impl FnOnce(&str) -> String,
    ) -> io::Result<Option<File>> {
        let root = self.root_of(p)?;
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
            let mut c = connect(&self.at)?;
            c.send(&format!("begin {}", hexp(root)))?;
            let (line, _) = c.recv(false)?;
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
        c.send(&req(&hexp(rel)))?;
        let (line, got) = c.recv(file)?;
        if let Some(why) = line.strip_prefix("err ") {
            return Err(io::Error::other(why.to_owned()));
        }
        if line != "ok" {
            return Err(io::Error::other(format!("restore helper: {line}")));
        }
        if file && got.is_none() {
            return Err(io::Error::other("the restore helper sent no file"));
        }
        Ok(got)
    }

    fn rel_in_root_of(&self, p: &Path, of: &Path) -> io::Result<String> {
        let root = self.root_of(of)?;
        p.strip_prefix(root)
            .map(hexp)
            .map_err(|_| io::Error::other("a rename or link across restore targets"))
    }
}

impl Fs for Helper {
    fn may_chown(&self) -> bool {
        true
    }

    fn create_dir_all(&self, p: &Path) -> io::Result<()> {
        self.ask(p, false, |r| format!("mkdir {r}")).map(drop)
    }

    fn open_rw(&self, p: &Path) -> io::Result<File> {
        self.ask(p, true, |r| format!("open {r}"))?
            .ok_or_else(|| io::Error::other("the restore helper sent no file"))
    }

    fn remove_file(&self, p: &Path) -> io::Result<()> {
        self.ask(p, false, |r| format!("remove {r}")).map(drop)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        let t = self.rel_in_root_of(to, from)?;
        self.ask(from, false, |r| format!("rename {r} {t}"))
            .map(drop)
    }

    fn symlink(&self, target: &Path, at: &Path) -> io::Result<()> {
        let t = hexp(target);
        self.ask(at, false, |r| format!("symlink {t} {r}"))
            .map(drop)
    }

    fn hard_link(&self, existing: &Path, new: &Path) -> io::Result<()> {
        let e = self.rel_in_root_of(existing, new)?;
        self.ask(new, false, |r| format!("link {e} {r}")).map(drop)
    }

    fn set_mtime(&self, p: &Path, ns: i64) -> io::Result<()> {
        self.ask(p, false, |r| format!("mtime {r} {ns}")).map(drop)
    }

    fn chown(&self, p: &Path, uid: u32, gid: u32) -> io::Result<()> {
        self.ask(p, false, |r| format!("own {r} {uid} {gid}"))
            .map(drop)
    }

    fn chmod(&self, p: &Path, mode: u32) -> io::Result<()> {
        self.ask(p, false, |r| format!("mode {r} {mode:o}"))
            .map(drop)
    }

    fn set_xattrs(&self, p: &Path, attrs: &[Xattr]) -> Vec<String> {
        attrs
            .iter()
            .filter(|a| {
                let (n, v) = (hex::encode(&a.name), hex::encode(&a.value));
                self.ask(p, false, |r| format!("xattr {r} {n} {v}"))
                    .is_err()
            })
            .map(|a| String::from_utf8_lossy(&a.name).into_owned())
            .collect()
    }

    fn set_readonly(&self, p: &Path, readonly: bool) -> io::Result<()> {
        // FILE_ATTRIBUTE_READONLY, or FILE_ATTRIBUTE_NORMAL.
        let a = if readonly { 0x1 } else { 0x80 };
        self.ask(p, false, |r| format!("attrs {r} {a}")).map(drop)
    }

    fn set_sd(&self, p: &Path, sd: &[u8]) -> bool {
        let sd = hex::encode(sd);
        self.ask(p, false, |r| format!("sd {r} {sd}")).is_ok()
    }

    fn write_stream(&self, p: &Path, name: &std::ffi::OsStr, bytes: &[u8]) -> io::Result<()> {
        use std::io::Write;
        let n = hex::encode(name.to_string_lossy().as_bytes());
        let mut f = self
            .ask(p, true, |r| format!("stream {r} {n}"))?
            .ok_or_else(|| io::Error::other("the restore helper sent no file"))?;
        f.set_len(0)?;
        f.write_all(bytes)
    }
}

/// A Unix socket; files arrive with `SCM_RIGHTS`.
#[cfg(target_os = "linux")]
struct Socket(std::os::unix::net::UnixStream);

#[cfg(target_os = "linux")]
impl Link for Socket {
    fn send(&mut self, line: &str) -> io::Result<()> {
        use std::io::Write;
        writeln!(self.0, "{line}")
    }

    fn recv(&mut self, _file: bool) -> io::Result<(String, Option<File>)> {
        use std::os::fd::AsRawFd;
        // One request is answered at a time: nothing follows the line.
        let (line, fd) = crate::fdpass::recv_line(self.0.as_raw_fd())?;
        Ok((line, fd.map(File::from)))
    }
}

#[cfg(target_os = "linux")]
fn connect(at: &Path) -> io::Result<Box<dyn Link>> {
    let s = std::os::unix::net::UnixStream::connect(at).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "restore helper at {}: {e} (`soor install` sets it up)",
                at.display()
            ),
        )
    })?;
    Ok(Box::new(Socket(s)))
}

/// A named pipe; a reply that hands a file over is `ok <handle>`, the
/// handle already duplicated into this process.
#[cfg(windows)]
struct Pipe(File);

#[cfg(windows)]
impl Link for Pipe {
    fn send(&mut self, line: &str) -> io::Result<()> {
        use std::io::Write;
        self.0.write_all(format!("{line}\n").as_bytes())
    }

    fn recv(&mut self, file: bool) -> io::Result<(String, Option<File>)> {
        use std::io::Read;
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        loop {
            if self.0.read(&mut b)? == 0 {
                return Err(io::Error::other("the restore helper closed the connection"));
            }
            if b[0] == b'\n' {
                break;
            }
            line.push(b[0]);
            if line.len() > soor_helper::proto::MAX_LINE {
                return Err(io::Error::other("the restore helper's reply is too long"));
            }
        }
        let line = String::from_utf8(line)
            .map_err(|_| io::Error::other("the restore helper's reply is not UTF-8"))?;
        if file && let Some(h) = line.strip_prefix("ok ") {
            let h: usize = h
                .parse()
                .map_err(|_| io::Error::other("the restore helper sent a bad handle"))?;
            return Ok(("ok".into(), Some(crate::winrestore::adopt(h))));
        }
        Ok((line, None))
    }
}

#[cfg(windows)]
fn connect(at: &Path) -> io::Result<Box<dyn Link>> {
    Ok(Box::new(Pipe(crate::winrestore::connect(at)?)))
}

#[cfg(not(any(target_os = "linux", windows)))]
fn connect(_at: &Path) -> io::Result<Box<dyn Link>> {
    Err(io::Error::other("no restore helper on this system"))
}
