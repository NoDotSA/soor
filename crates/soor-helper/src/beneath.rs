//! The restore helper's file operations on Linux: every path is resolved
//! beneath the target's directory, never through a symbolic link, and the
//! last name is acted on without following one.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Component, Path};

use crate::restore::{Opener, Tree};
use crate::sys;

/// Replies on a connection's socket, handing files over with
/// `SCM_RIGHTS`.
pub struct SocketReply(pub std::os::fd::RawFd);

impl crate::restore::Reply for SocketReply {
    fn line(&mut self, text: &str) -> Result<(), String> {
        sys::write_all(self.0, format!("{text}\n").as_bytes())
            .map_err(|e| format!("writing to the agent: {e}"))
    }

    fn with_file(&mut self, text: &str, file: File) -> Result<(), String> {
        sys::send_with_fd(self.0, format!("{text}\n").as_bytes(), file.as_raw_fd())
            .map_err(|e| format!("handing a file to the agent: {e}"))
    }
}

/// A target directory, held open.
pub struct Beneath {
    root: OwnedFd,
}

/// Opens targets as root.
pub struct System;

impl Opener for System {
    fn open_target(&mut self, base: &Path, rel: &Path) -> io::Result<Box<dyn Tree>> {
        let base = Beneath {
            root: sys::open_dir(base)?,
        };
        base.mkdir_all(rel)?;
        let root = base.at(rel, libc::O_PATH | libc::O_DIRECTORY, 0)?;
        Ok(Box::new(Beneath { root }))
    }
}

fn split(rel: &Path) -> io::Result<(&Path, &OsStr)> {
    let name = rel
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no name"))?;
    Ok((rel.parent().unwrap_or(Path::new("")), name))
}

impl Beneath {
    fn at(&self, rel: &Path, flags: i32, mode: u32) -> io::Result<OwnedFd> {
        sys::open_beneath(self.root.as_raw_fd(), rel, flags, mode)
    }

    /// The directory holding `rel`, and its last name.
    fn parent<'a>(&self, rel: &'a Path) -> io::Result<(OwnedFd, &'a OsStr)> {
        let (dir, name) = split(rel)?;
        Ok((self.at(dir, libc::O_PATH | libc::O_DIRECTORY, 0)?, name))
    }

    /// `rel` opened without following a last symbolic link, to change its
    /// mode or attributes (not for symbolic links themselves).
    fn handle(&self, rel: &Path) -> io::Result<OwnedFd> {
        self.at(
            rel,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY,
            0,
        )
    }

    fn mkdir_all(&self, rel: &Path) -> io::Result<()> {
        let mut at = std::path::PathBuf::new();
        for c in rel.components() {
            let Component::Normal(name) = c else {
                continue;
            };
            let dir = self.at(&at, libc::O_PATH | libc::O_DIRECTORY, 0)?;
            sys::mkdir_at(dir.as_raw_fd(), name, 0o700)?;
            at.push(name);
        }
        Ok(())
    }
}

impl Tree for Beneath {
    fn mkdir(&mut self, rel: &Path) -> io::Result<()> {
        self.mkdir_all(rel)
    }

    fn open(&mut self, rel: &Path) -> io::Result<File> {
        let fd = self.at(rel, libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW, 0o600)?;
        Ok(File::from(fd))
    }

    fn remove(&mut self, rel: &Path) -> io::Result<()> {
        let (dir, name) = self.parent(rel)?;
        sys::unlink_at(dir.as_raw_fd(), name)
    }

    fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        let (a, an) = self.parent(from)?;
        let (b, bn) = self.parent(to)?;
        sys::rename_at(a.as_raw_fd(), an, b.as_raw_fd(), bn)
    }

    fn symlink(&mut self, text: &[u8], rel: &Path) -> io::Result<()> {
        let (dir, name) = self.parent(rel)?;
        sys::symlink_at(text, dir.as_raw_fd(), name)
    }

    fn link(&mut self, existing: &Path, new: &Path) -> io::Result<()> {
        let src = self.at(existing, libc::O_PATH | libc::O_NOFOLLOW, 0)?;
        let (dir, name) = self.parent(new)?;
        sys::link_fd(src.as_raw_fd(), dir.as_raw_fd(), name)
    }

    fn own(&mut self, rel: &Path, uid: u32, gid: u32) -> io::Result<()> {
        let (dir, name) = self.parent(rel)?;
        sys::chown_at(dir.as_raw_fd(), name, uid, gid)
    }

    fn mode(&mut self, rel: &Path, mode: u32) -> io::Result<()> {
        sys::fchmod(self.handle(rel)?.as_raw_fd(), mode)
    }

    fn xattr(&mut self, rel: &Path, name: &[u8], value: &[u8]) -> io::Result<()> {
        sys::fsetxattr(self.handle(rel)?.as_raw_fd(), name, value)
    }

    fn mtime(&mut self, rel: &Path, ns: i64) -> io::Result<()> {
        let (dir, name) = self.parent(rel)?;
        sys::mtime_at(dir.as_raw_fd(), name, ns)
    }
}
