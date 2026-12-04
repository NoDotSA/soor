//! `/proc/self/mountinfo`: which mount a path is on, its filesystem type
//! and source (an LVM device, a ZFS dataset).

use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    pub id: u32,
    pub parent: u32,
    /// Path inside the filesystem that is mounted here (`/` for a whole
    /// filesystem; a subvolume path on Btrfs; a directory for bind mounts).
    pub root: PathBuf,
    pub mountpoint: PathBuf,
    pub fstype: String,
    pub source: String,
}

/// `\040` style escapes (space, tab, newline, backslash).
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b.get(i).copied().unwrap_or(0);
        if c == b'\\'
            && let Some(oct) = b.get(i + 1..i + 4)
            && oct.iter().all(|d| (b'0'..=b'7').contains(d))
        {
            let v = oct
                .iter()
                .fold(0u32, |acc, d| acc * 8 + u32::from(d - b'0'));
            if let Ok(v) = u8::try_from(v) {
                out.push(v);
                i += 4;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec(out)
            .into_string()
            .unwrap_or_else(|s| s.to_string_lossy().into_owned())
    }
    #[cfg(not(unix))]
    {
        String::from_utf8_lossy(&out).into_owned()
    }
}

/// Parses mountinfo text; malformed lines are skipped.
pub fn parse(text: &str) -> Vec<Mount> {
    let mut out = Vec::new();
    for line in text.lines() {
        let w: Vec<&str> = line.split(' ').collect();
        let Some(dash) = w.iter().position(|x| *x == "-") else {
            continue;
        };
        let (Some(id), Some(parent), Some(root), Some(mp), Some(fstype), Some(source)) = (
            w.first().and_then(|s| s.parse().ok()),
            w.get(1).and_then(|s| s.parse().ok()),
            w.get(3),
            w.get(4),
            w.get(dash + 1),
            w.get(dash + 2),
        ) else {
            continue;
        };
        out.push(Mount {
            id,
            parent,
            root: PathBuf::from(unescape(root)),
            mountpoint: PathBuf::from(unescape(mp)),
            fstype: (*fstype).to_owned(),
            source: unescape(source),
        });
    }
    out
}

/// The mount a path is on: the deepest mount point above it, the latest
/// mounted when several share it.
pub fn containing<'a>(mounts: &'a [Mount], path: &Path) -> Option<&'a Mount> {
    let mut best: Option<&Mount> = None;
    for m in mounts {
        if path.starts_with(&m.mountpoint)
            && best.is_none_or(|b| {
                m.mountpoint.components().count() >= b.mountpoint.components().count()
            })
        {
            best = Some(m);
        }
    }
    best
}

/// The current process's mounts.
pub fn current() -> Result<Vec<Mount>, String> {
    std::fs::read_to_string("/proc/self/mountinfo")
        .map(|t| parse(&t))
        .map_err(|e| format!("/proc/self/mountinfo: {e}"))
}
