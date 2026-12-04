//! The line protocol between the agent and its helpers, over local Unix
//! sockets. One request or reply per line, words separated by one space,
//! paths as lowercase hex of their bytes (any byte is allowed in a path).
//!
//! Change journal:
//! - `position <path>...` -> `ok <instance> <seq>` when every given folder
//!   is watched, else `no <reason>`.
//! - `changed <instance> <seq>` -> `gone` when that position cannot be
//!   answered (helper restarted, events lost), else `dir <path>` lines and
//!   `end`.
//!
//! Snapshot:
//! - `snapshot <path>...` -> `exclude <path>` and `map <original> <frozen>`
//!   lines then `ready`, or `no <reason>`.
//! - `check` -> `ok`, or `invalid <reason>` when a snapshot broke (for
//!   example an LVM snapshot that ran out of space).
//! - `done` -> `removed`; closing the connection removes them as well.
//!
//! Any request may be answered `err <reason>`.

use std::io::{BufRead, Read};
use std::path::{Path, PathBuf};

/// Longest accepted line, newline included.
pub const MAX_LINE: usize = 1 << 20;

/// A path as protocol text.
pub fn path_hex(p: &Path) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        hex::encode(p.as_os_str().as_bytes())
    }
    #[cfg(not(unix))]
    {
        hex::encode(p.to_string_lossy().as_bytes())
    }
}

/// A path from protocol text.
pub fn hex_path(s: &str) -> Option<PathBuf> {
    let b = hex::decode(s).ok()?;
    if b.is_empty() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Some(PathBuf::from(std::ffi::OsString::from_vec(b)))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(b).ok().map(PathBuf::from)
    }
}

/// Reads one line without its newline; `None` at end of input. Longer
/// lines, and lines that are not UTF-8, are errors.
pub fn read_line<R: BufRead + ?Sized>(r: &mut R) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    let n = r
        .take(u64::try_from(MAX_LINE).unwrap_or(u64::MAX))
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.last() != Some(&b'\n') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            if n >= MAX_LINE {
                "line too long"
            } else {
                "truncated line"
            },
        ));
    }
    buf.pop();
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "line is not UTF-8"))
}

/// Paths given as the words after a request's first word.
pub fn paths(words: &[&str]) -> Option<Vec<PathBuf>> {
    words.iter().map(|w| hex_path(w)).collect()
}

/// A reason as one line (newlines would split the reply).
pub fn one_line(s: &str) -> String {
    s.replace(['\n', '\r'], " ")
}
