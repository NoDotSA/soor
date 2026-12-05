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

/// Opens `rel` beneath the directory `dir`: never above it, never through
/// a symbolic link (`openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`,
/// Linux 5.6+). An empty `rel` is `dir` itself.
pub fn open_beneath(dir: RawFd, rel: &Path, flags: i32, mode: u32) -> io::Result<OwnedFd> {
    let rel = if rel.as_os_str().is_empty() {
        Path::new(".")
    } else {
        rel
    };
    let c = cpath(rel)?;
    // The kernel's `struct open_how` (libc's cannot be built: it is
    // non-exhaustive).
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    let how = OpenHow {
        flags: u64::try_from(flags | libc::O_CLOEXEC).unwrap_or(0),
        mode: u64::from(mode),
        resolve: libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS,
    };
    // SAFETY: `c` is NUL-terminated and `how` is a valid `open_how` whose
    // size is passed with it.
    let r = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir,
            c.as_ptr(),
            &raw const how,
            size_of::<OpenHow>(),
        )
    };
    if r < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENOSYS) {
            return Err(io::Error::other(
                "restores through the helper need Linux 5.6 or later",
            ));
        }
        return Err(e);
    }
    let fd = RawFd::try_from(r).map_err(|_| io::Error::other("bad descriptor"))?;
    // SAFETY: a new descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Opens a directory by path (following links: the configured base).
pub fn open_dir(path: &Path) -> io::Result<OwnedFd> {
    let c = cpath(path)?;
    // SAFETY: `c` is NUL-terminated.
    let fd = check(unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    })?;
    // SAFETY: a new descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn cname(name: &std::ffi::OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))
}

/// `mkdirat`; an existing directory is fine.
pub fn mkdir_at(dir: RawFd, name: &std::ffi::OsStr, mode: u32) -> io::Result<()> {
    let c = cname(name)?;
    // SAFETY: `c` is NUL-terminated.
    let r = unsafe { libc::mkdirat(dir, c.as_ptr(), mode) };
    if r < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EEXIST) {
            return Err(e);
        }
    }
    Ok(())
}

pub fn unlink_at(dir: RawFd, name: &std::ffi::OsStr) -> io::Result<()> {
    let c = cname(name)?;
    // SAFETY: `c` is NUL-terminated.
    check(unsafe { libc::unlinkat(dir, c.as_ptr(), 0) }).map(drop)
}

pub fn rename_at(
    from_dir: RawFd,
    from: &std::ffi::OsStr,
    to_dir: RawFd,
    to: &std::ffi::OsStr,
) -> io::Result<()> {
    let (a, b) = (cname(from)?, cname(to)?);
    // SAFETY: both names are NUL-terminated.
    check(unsafe { libc::renameat(from_dir, a.as_ptr(), to_dir, b.as_ptr()) }).map(drop)
}

pub fn symlink_at(text: &[u8], dir: RawFd, name: &std::ffi::OsStr) -> io::Result<()> {
    let t = CString::new(text)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "link text contains NUL"))?;
    let c = cname(name)?;
    // SAFETY: both strings are NUL-terminated.
    check(unsafe { libc::symlinkat(t.as_ptr(), dir, c.as_ptr()) }).map(drop)
}

/// A new name for the open file `fd` (`linkat` with `AT_EMPTY_PATH`).
pub fn link_fd(fd: RawFd, dir: RawFd, name: &std::ffi::OsStr) -> io::Result<()> {
    let c = cname(name)?;
    // SAFETY: the empty path is NUL-terminated; `c` too.
    check(unsafe { libc::linkat(fd, c"".as_ptr(), dir, c.as_ptr(), libc::AT_EMPTY_PATH) }).map(drop)
}

/// Owner of `name` in `dir`, not following a symbolic link.
pub fn chown_at(dir: RawFd, name: &std::ffi::OsStr, uid: u32, gid: u32) -> io::Result<()> {
    let c = cname(name)?;
    // SAFETY: `c` is NUL-terminated.
    check(unsafe { libc::fchownat(dir, c.as_ptr(), uid, gid, libc::AT_SYMLINK_NOFOLLOW) }).map(drop)
}

pub fn fchmod(fd: RawFd, mode: u32) -> io::Result<()> {
    // SAFETY: plain call on an open descriptor.
    check(unsafe { libc::fchmod(fd, mode) }).map(drop)
}

pub fn fsetxattr(fd: RawFd, name: &[u8], value: &[u8]) -> io::Result<()> {
    let n = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))?;
    // SAFETY: `n` is NUL-terminated; `value` is a readable buffer of its
    // length.
    check(unsafe { libc::fsetxattr(fd, n.as_ptr(), value.as_ptr().cast(), value.len(), 0) })
        .map(drop)
}

/// Access and modification time of `name` in `dir`, not following a
/// symbolic link.
pub fn mtime_at(dir: RawFd, name: &std::ffi::OsStr, ns: i64) -> io::Result<()> {
    let c = cname(name)?;
    let t = libc::timespec {
        tv_sec: ns.div_euclid(1_000_000_000),
        tv_nsec: ns.rem_euclid(1_000_000_000),
    };
    let times = [t, t];
    // SAFETY: `c` is NUL-terminated; `times` holds two timespecs.
    check(unsafe { libc::utimensat(dir, c.as_ptr(), times.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) })
        .map(drop)
}

/// Sends `text` with the descriptor `fd` attached (`SCM_RIGHTS`).
pub fn send_with_fd(sock: RawFd, text: &[u8], fd: RawFd) -> io::Result<()> {
    let mut iov = libc::iovec {
        iov_base: text.as_ptr().cast_mut().cast(),
        iov_len: text.len(),
    };
    let fd_len = u32::try_from(size_of::<RawFd>()).unwrap_or(4);
    // SAFETY: computes the control buffer size for one descriptor.
    let space = unsafe { libc::CMSG_SPACE(fd_len) } as usize;
    let mut cbuf = vec![0u8; space];
    // SAFETY: zeroed msghdr is valid; the fields are set below.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = space as _;
    // SAFETY: `msg` points at `cbuf`, large enough for one header with
    // one descriptor; the header and data are written inside it.
    unsafe {
        let c = libc::CMSG_FIRSTHDR(&raw const msg);
        if c.is_null() {
            return Err(io::Error::other("no room for the descriptor"));
        }
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(fd_len) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<RawFd>(), fd);
    }
    // SAFETY: `msg` describes valid buffers for the call.
    let n = unsafe { libc::sendmsg(sock, &raw const msg, libc::MSG_NOSIGNAL) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if usize::try_from(n).unwrap_or(0) != text.len() {
        return Err(io::Error::other("short write"));
    }
    Ok(())
}

/// Writes all of `bytes` to a descriptor this process does not own.
pub fn write_all(fd: RawFd, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        // SAFETY: `bytes` is a readable buffer of its length.
        let n = unsafe { libc::send(fd, bytes.as_ptr().cast(), bytes.len(), libc::MSG_NOSIGNAL) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        bytes = bytes
            .get(usize::try_from(n).unwrap_or(0)..)
            .unwrap_or_default();
    }
    Ok(())
}
