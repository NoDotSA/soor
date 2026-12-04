//! Linux system calls the helpers need. This module is the crate's only
//! `unsafe` code; each call says why it is sound.
#![allow(unsafe_code)]

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

fn cpath(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))
}

fn check(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

/// A notification group reporting directory handles (`FAN_REPORT_DIR_FID`),
/// non-blocking.
pub fn fanotify_init() -> io::Result<File> {
    let flags =
        libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK | libc::FAN_REPORT_DIR_FID;
    let ev = (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_LARGEFILE) as libc::c_uint;
    // SAFETY: plain system call with integer arguments.
    let fd = check(unsafe { libc::fanotify_init(flags, ev) })?;
    // SAFETY: `fd` is a new descriptor owned by nobody else.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// Changes reported: entries created, deleted or moved, contents written,
/// metadata changed; for directories as well.
pub const MASK: u64 = libc::FAN_CREATE
    | libc::FAN_DELETE
    | libc::FAN_MOVED_FROM
    | libc::FAN_MOVED_TO
    | libc::FAN_MODIFY
    | libc::FAN_ATTRIB
    | libc::FAN_ONDIR;

/// Watches the whole filesystem holding `path` (needs `CAP_SYS_ADMIN`).
pub fn fanotify_mark_filesystem(group: &File, path: &Path) -> io::Result<()> {
    let c = cpath(path)?;
    // SAFETY: `c` is NUL-terminated and outlives the call; the group
    // descriptor is open.
    check(unsafe {
        libc::fanotify_mark(
            group.as_raw_fd(),
            libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM,
            MASK,
            libc::AT_FDCWD,
            c.as_ptr(),
        )
    })?;
    Ok(())
}

/// The filesystem ID of a path, as fanotify reports it.
pub fn fsid(path: &Path) -> io::Result<[u8; 8]> {
    let c = cpath(path)?;
    let mut st = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `st` is writable and sized for `statfs`.
    check(unsafe { libc::statfs(c.as_ptr(), st.as_mut_ptr()) })?;
    // SAFETY: initialised by the successful call (and zeroed before).
    let st = unsafe { st.assume_init() };
    // SAFETY: `fsid_t` is two C ints (8 bytes) with private fields.
    Ok(unsafe { std::mem::transmute::<libc::fsid_t, [u8; 8]>(st.f_fsid) })
}

/// The current path of a directory by its handle (`handle_type` LE ||
/// handle bytes), opened relative to a descriptor on its filesystem (needs
/// `CAP_DAC_READ_SEARCH`).
pub fn path_of_handle(mount: &File, typ_and_handle: &[u8]) -> io::Result<PathBuf> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "malformed handle");
    let typ = i32::from_le_bytes(
        typ_and_handle
            .get(..4)
            .ok_or_else(bad)?
            .try_into()
            .map_err(|_| bad())?,
    );
    let handle = typ_and_handle.get(4..).ok_or_else(bad)?;
    if handle.len() > 128 {
        return Err(bad());
    }
    // `struct file_handle` (u32 length, i32 type, bytes) in a buffer of
    // u32 so it is aligned for its header.
    let mut buf = vec![0u32; 2 + handle.len().div_ceil(4)];
    let n = u32::try_from(handle.len()).map_err(|_| bad())?;
    if let Some(h) = buf.get_mut(0) {
        *h = n;
    }
    if let Some(t) = buf.get_mut(1) {
        *t = u32::from_ne_bytes(typ.to_ne_bytes());
    }
    // SAFETY: the buffer holds 8 + len(handle) bytes or more; the copy
    // writes exactly the handle after the 8-byte header.
    unsafe {
        std::ptr::copy_nonoverlapping(
            handle.as_ptr(),
            buf.as_mut_ptr().cast::<u8>().add(8),
            handle.len(),
        );
    }
    // SAFETY: `buf` is a valid, aligned `file_handle` with `handle_bytes`
    // bytes after its header; the mount descriptor is open.
    let fd = check(unsafe {
        libc::open_by_handle_at(
            mount.as_raw_fd(),
            buf.as_mut_ptr().cast::<libc::file_handle>(),
            libc::O_PATH | libc::O_CLOEXEC,
        )
    })?;
    // SAFETY: a new descriptor we own; closed when dropped.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

/// The user ID of the process at the other end of a Unix socket.
pub fn peer_uid(fd: RawFd) -> io::Result<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = libc::socklen_t::try_from(size_of::<libc::ucred>()).unwrap_or(0);
    // SAFETY: `cred` and `len` are writable and describe the buffer.
    check(unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    })?;
    Ok(cred.uid)
}

/// Waits until one of the descriptors is readable; their readiness.
pub fn poll_read(fds: &[RawFd]) -> io::Result<Vec<bool>> {
    let mut p: Vec<libc::pollfd> = fds
        .iter()
        .map(|fd| libc::pollfd {
            fd: *fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    loop {
        // SAFETY: `p` is a writable array of `p.len()` pollfd.
        let r = unsafe { libc::poll(p.as_mut_ptr(), p.len() as libc::nfds_t, -1) };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        return Ok(p.iter().map(|x| x.revents != 0).collect());
    }
}

/// Exclusive lock on an open file: taken (true) or held by someone else.
pub fn try_lock(f: &File) -> io::Result<bool> {
    // SAFETY: plain system call on an open descriptor.
    let r = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if r == 0 {
        return Ok(true);
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
        Ok(false)
    } else {
        Err(e)
    }
}

/// The listening socket passed by systemd (`LISTEN_FDS`, descriptor 3).
pub fn systemd_listener() -> Option<UnixListener> {
    let pid: u32 = std::env::var("LISTEN_PID").ok()?.parse().ok()?;
    let n: u32 = std::env::var("LISTEN_FDS").ok()?.parse().ok()?;
    if pid != std::process::id() || n < 1 {
        return None;
    }
    // SAFETY: systemd hands this process descriptor 3 as its listening
    // socket; nothing else in the process owns it.
    Some(unsafe { UnixListener::from_raw_fd(3) })
}

pub fn euid() -> u32 {
    // SAFETY: no arguments; cannot fail.
    unsafe { libc::geteuid() }
}
