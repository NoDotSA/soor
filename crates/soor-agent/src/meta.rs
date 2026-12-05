//! File metadata as catalogue entries, per platform.
//!
//! Names are stored as raw bytes on Unix and UTF-16LE on Windows, never
//! normalised. Times are nanoseconds since the Unix epoch.

use std::ffi::OsStr;
use std::fs::Metadata;
use std::path::Path;

use soor_core::catalogue::pb::{Entry, entry::Type};

/// Encodes a file name (or path) the way the catalogue stores it.
pub fn name_bytes(name: &OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        name.as_bytes().to_vec()
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        name.encode_wide().flat_map(u16::to_le_bytes).collect()
    }
    #[cfg(not(any(unix, windows)))]
    {
        name.to_string_lossy().as_bytes().to_vec()
    }
}

/// Decodes a stored name back into an OS string.
pub fn name_from_bytes(b: &[u8]) -> Option<std::ffi::OsString> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Some(std::ffi::OsString::from_vec(b.to_vec()))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        if !b.len().is_multiple_of(2) {
            return None;
        }
        let wide: Vec<u16> = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        Some(std::ffi::OsString::from_wide(&wide))
    }
    #[cfg(not(any(unix, windows)))]
    {
        String::from_utf8(b.to_vec()).ok().map(Into::into)
    }
}

/// The system a catalogue was written on, which decides how its entry
/// names are encoded: raw bytes (Unix) or UTF-16LE (Windows).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceOs {
    Unix,
    Windows,
}

impl SourceOs {
    pub fn local() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else {
            Self::Unix
        }
    }

    /// `SnapshotRecord.os`.
    pub fn wire(self) -> u32 {
        match self {
            Self::Unix => 1,
            Self::Windows => 2,
        }
    }

    /// From a snapshot record; for records that do not say, guessed from
    /// its folders (a drive letter means Windows).
    pub fn of_record(os: u32, folders: &[String]) -> Self {
        match os {
            1 => Self::Unix,
            2 => Self::Windows,
            _ => {
                let drive = |f: &String| {
                    let b = f.as_bytes();
                    b.len() >= 2
                        && b.first().is_some_and(u8::is_ascii_alphabetic)
                        && b.get(1) == Some(&b':')
                };
                if folders.iter().any(drive) {
                    Self::Windows
                } else {
                    Self::Unix
                }
            }
        }
    }
}

/// A catalogue name written on `os`, for this system. Names from the other
/// system are converted (lossily where they cannot be represented); on
/// Windows, characters it forbids in names become `_`.
pub fn name_from(b: &[u8], os: SourceOs) -> Option<std::ffi::OsString> {
    if os == SourceOs::local() {
        return name_from_bytes(b);
    }
    let s = match os {
        SourceOs::Windows => {
            if !b.len().is_multiple_of(2) {
                return None;
            }
            let wide: Vec<u16> = b
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            String::from_utf16_lossy(&wide)
        }
        SourceOs::Unix => String::from_utf8_lossy(b).into_owned(),
    };
    Some(s.into())
}

/// A name from another system made safe as one path component here.
pub fn safe_component(name: &std::ffi::OsStr, os: SourceOs) -> std::ffi::OsString {
    if os == SourceOs::local() {
        return name.to_os_string();
    }
    let forbidden = |c: char| {
        if cfg!(windows) {
            matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || u32::from(c) < 32
        } else {
            c == '/' || c == '\0'
        }
    };
    name.to_string_lossy()
        .chars()
        .map(|c| if forbidden(c) { '_' } else { c })
        .collect::<String>()
        .into()
}

/// What a cached file is compared on to decide it is unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub size: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub inode: u64,
}

pub fn stamp(m: &Metadata) -> Stamp {
    let (ctime_ns, inode) = ctime_inode(m);
    Stamp {
        size: m.len(),
        mtime_ns: mtime_ns(m),
        ctime_ns,
        inode,
    }
}

/// Hard-link identity (device, inode) for files with more than one link.
pub fn link_id(m: &Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (m.is_file() && m.nlink() > 1).then_some((m.dev(), m.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = m;
        None
    }
}

/// Which directory is at a path, so a record is only reused for the same
/// directory: (device, inode, status-change time) on Unix (a recreated
/// directory that got the old inode back has a new ctime, as has one moved
/// in by a rename); the 128-bit file ID on Windows (NTFS IDs carry a
/// sequence number that changes when a record is reused). Empty when it
/// cannot be read.
pub fn dir_identity(source: &Path, m: &Metadata) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = source;
        let ctime = m.ctime().saturating_mul(1_000_000_000) + m.ctime_nsec();
        [
            m.dev().to_le_bytes(),
            m.ino().to_le_bytes(),
            ctime.to_le_bytes(),
        ]
        .concat()
    }
    #[cfg(windows)]
    {
        let _ = m;
        crate::usn::file_id(source).map_or_else(Vec::new, |id| id.to_le_bytes().to_vec())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (source, m);
        Vec::new()
    }
}

/// Device of a directory, to stay on one filesystem.
pub fn device(m: &Metadata) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(m.dev())
    }
    #[cfg(not(unix))]
    {
        let _ = m;
        None
    }
}

fn mtime_ns(m: &Metadata) -> i64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        m.mtime().saturating_mul(1_000_000_000) + m.mtime_nsec()
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        filetime_ns(m.last_write_time())
    }
    #[cfg(not(any(unix, windows)))]
    {
        system_ns(m.modified().ok())
    }
}

/// Status-change time and inode; on Windows the creation time stands in for
/// ctime and there is no inode.
fn ctime_inode(m: &Metadata) -> (i64, u64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (
            m.ctime().saturating_mul(1_000_000_000) + m.ctime_nsec(),
            m.ino(),
        )
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        (filetime_ns(m.creation_time()), 0)
    }
    #[cfg(not(any(unix, windows)))]
    {
        (0, 0)
    }
}

/// Windows FILETIME (100 ns since 1601) to ns since 1970.
#[cfg(windows)]
fn filetime_ns(ft: u64) -> i64 {
    const EPOCH_DIFF_100NS: i128 = 116_444_736_000_000_000;
    let ns = (i128::from(ft) - EPOCH_DIFF_100NS) * 100;
    i64::try_from(ns).unwrap_or(0)
}

fn system_ns(t: Option<std::time::SystemTime>) -> i64 {
    match t.map(|t| t.duration_since(std::time::UNIX_EPOCH)) {
        Some(Ok(d)) => i64::try_from(d.as_nanos()).unwrap_or(i64::MAX),
        Some(Err(e)) => i64::try_from(e.duration().as_nanos()).map_or(i64::MIN, |n| -n),
        None => 0,
    }
}

/// The entry type, or `None` for something that cannot be backed up.
pub fn entry_type(m: &Metadata) -> Option<Type> {
    let ft = m.file_type();
    if ft.is_symlink() {
        return Some(Type::Symlink);
    }
    if ft.is_dir() {
        return Some(Type::Dir);
    }
    if ft.is_file() {
        return Some(Type::File);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if ft.is_block_device() || ft.is_char_device() {
            return Some(Type::Device);
        }
        if ft.is_fifo() {
            return Some(Type::Fifo);
        }
        if ft.is_socket() {
            return Some(Type::Socket);
        }
    }
    None
}

/// Names for uid/gid, cached, for restore on hosts with other numeric IDs.
#[derive(Default)]
pub struct Names {
    #[cfg(unix)]
    users: std::collections::HashMap<u32, String>,
    #[cfg(unix)]
    groups: std::collections::HashMap<u32, String>,
}

impl Names {
    #[cfg(unix)]
    fn user(&mut self, uid: u32) -> String {
        self.users
            .entry(uid)
            .or_insert_with(|| {
                nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
                    .ok()
                    .flatten()
                    .map(|u| u.name)
                    .unwrap_or_default()
            })
            .clone()
    }
    #[cfg(unix)]
    fn group(&mut self, gid: u32) -> String {
        self.groups
            .entry(gid)
            .or_insert_with(|| {
                nix::unistd::Group::from_gid(nix::unistd::Gid::from_raw(gid))
                    .ok()
                    .flatten()
                    .map(|g| g.name)
                    .unwrap_or_default()
            })
            .clone()
    }
}

/// Builds an entry without content (chunks, subtree) from metadata.
pub fn entry(name: Vec<u8>, path: &Path, m: &Metadata, ty: Type, names: &mut Names) -> Entry {
    let (ctime_ns, _) = ctime_inode(m);
    let mut e = Entry {
        name,
        r#type: ty as i32,
        mtime_ns: mtime_ns(m),
        ctime_ns,
        btime_ns: m.created().map_or(0, |t| system_ns(Some(t))),
        size: if ty == Type::File { m.len() } else { 0 },
        ..Entry::default()
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        e.mode = m.mode() & 0o7777;
        e.uid = m.uid();
        e.gid = m.gid();
        e.user = names.user(m.uid());
        e.group = names.group(m.gid());
        if ty == Type::Device {
            e.rdev = m.rdev();
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let _ = names;
        e.windows_attrs = m.file_attributes();
    }
    if ty == Type::Symlink
        && let Ok(t) = std::fs::read_link(path)
    {
        e.link_target = name_bytes(t.as_os_str());
    }
    e.xattrs = crate::secattr::xattrs(path);
    if ty != Type::Symlink {
        e.windows_sd = crate::secattr::security_descriptor(path);
    }
    e
}
