//! Receiving a reply line with an open file attached (`SCM_RIGHTS`), from
//! the restore helper. This module's `unsafe` is the system calls.
#![allow(unsafe_code)]

use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

/// Longest reply line.
const MAX_LINE: usize = 1 << 20;

/// Reads one line (without its newline) and the descriptor sent with it.
/// Only one reply may be outstanding: bytes after the newline are an
/// error.
pub fn recv_line(sock: RawFd) -> io::Result<(String, Option<OwnedFd>)> {
    let mut line = Vec::new();
    let mut fd = None;
    loop {
        let mut buf = [0u8; 4096];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let fd_len = u32::try_from(size_of::<RawFd>()).unwrap_or(4);
        // SAFETY: computes the control buffer size for one descriptor.
        let space = unsafe { libc::CMSG_SPACE(fd_len) } as usize;
        let mut cbuf = vec![0u8; space];
        // SAFETY: a zeroed msghdr is valid; the fields are set below.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: `msg` describes writable buffers.
        let n = unsafe { libc::recvmsg(sock, &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        // SAFETY: walks the control headers the kernel wrote into `cbuf`.
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&raw const msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                    let got = std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<RawFd>());
                    // Owned from here: closed when dropped.
                    let owned = OwnedFd::from_raw_fd(got);
                    if fd.is_none() {
                        fd = Some(owned);
                    }
                }
                c = libc::CMSG_NXTHDR(&raw const msg, c);
            }
        }
        let n = usize::try_from(n).unwrap_or(0);
        if n == 0 {
            return Err(io::Error::other("the restore helper closed the connection"));
        }
        line.extend_from_slice(buf.get(..n).unwrap_or_default());
        if let Some(end) = line.iter().position(|b| *b == b'\n') {
            if end + 1 != line.len() {
                return Err(io::Error::other(
                    "the restore helper sent more than one reply",
                ));
            }
            line.truncate(end);
            let s = String::from_utf8(line)
                .map_err(|_| io::Error::other("the restore helper's reply is not UTF-8"))?;
            return Ok((s, fd));
        }
        if line.len() > MAX_LINE {
            return Err(io::Error::other("the restore helper's reply is too long"));
        }
    }
}
