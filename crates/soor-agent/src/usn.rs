//! The NTFS change journal (USN): which directories changed since a run,
//! so unchanged ones are reused without being listed.
//!
//! A position is (journal ID, next USN) of a volume, named by its volume
//! GUID path (stable across drive-letter changes). Between two positions,
//! every record's parent directory is "dirty" (a file in it was created,
//! written, renamed, deleted or had its metadata changed); each dirty
//! directory is resolved to its path once (`OpenFileById`). A journal that
//! was recreated, or whose old records were already discarded, cannot
//! answer: the caller scans in full.
//!
//! Reading the journal needs a handle on the volume (administrators). The
//! agent's service account has none: it opens the volume's root folder and
//! reads with `FSCTL_READ_UNPRIVILEGED_USN_JOURNAL` (Windows 8 and later).
//! The OS calls are this module's only `unsafe` code.
#![allow(unsafe_code)]

use std::collections::HashSet;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAGS_AND_ATTRIBUTES, FILE_ID_DESCRIPTOR,
    FILE_ID_DESCRIPTOR_0, FILE_ID_INFO, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdInfo, FileIdType,
    GetFileInformationByHandleEx, GetFinalPathNameByHandleW, GetVolumeNameForVolumeMountPointW,
    OPEN_EXISTING, OpenFileById,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_UNPRIVILEGED_USN_JOURNAL, FSCTL_READ_USN_JOURNAL,
    READ_USN_JOURNAL_DATA_V0, USN_JOURNAL_DATA_V0,
};
use windows_core::PCWSTR;

/// A journal position of one volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Position {
    /// `\\?\Volume{...}\`
    pub volume: String,
    pub journal_id: u64,
    pub next_usn: i64,
}

struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: closing a handle this module opened and owns.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// The volume GUID path of a volume root (`C:\` -> `\\?\Volume{...}\`).
pub fn volume_name(root: &Path) -> Result<String, String> {
    let w = wide(root.as_os_str());
    let mut buf = vec![0u16; 64];
    // SAFETY: `w` is NUL-terminated; `buf` is writable for its length.
    unsafe { GetVolumeNameForVolumeMountPointW(PCWSTR(w.as_ptr()), &mut buf) }
        .map_err(|e| format!("volume of {}: {}", root.display(), e.message()))?;
    let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    Ok(String::from_utf16_lossy(buf.get(..end).unwrap_or(&[])))
}

/// A handle for reading the journal: the volume itself, or (without
/// administrator rights) its root folder, read with the unprivileged call.
fn open_volume(volume: &str) -> Result<(Handle, u32), String> {
    let open = |path: &str, flags: FILE_FLAGS_AND_ATTRIBUTES| {
        let w: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `w` is NUL-terminated and outlives the call.
        unsafe {
            CreateFileW(
                PCWSTR(w.as_ptr()),
                GENERIC_READ.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                flags,
                None,
            )
        }
        .map(Handle)
    };
    // The device, without the trailing backslash.
    let dev = volume.trim_end_matches('\\');
    match open(dev, FILE_FLAGS_AND_ATTRIBUTES(0)) {
        Ok(h) => Ok((h, FSCTL_READ_USN_JOURNAL)),
        Err(e) => {
            let root = format!("{dev}\\");
            open(&root, FILE_FLAG_BACKUP_SEMANTICS)
                .map(|h| (h, FSCTL_READ_UNPRIVILEGED_USN_JOURNAL))
                .map_err(|e2| {
                    format!(
                        "open {dev}: {}; its root folder: {}",
                        e.message(),
                        e2.message()
                    )
                })
        }
    }
}

fn query(h: &Handle) -> Result<USN_JOURNAL_DATA_V0, String> {
    let mut data = USN_JOURNAL_DATA_V0::default();
    let mut got = 0u32;
    // SAFETY: the output buffer is `data`, of the size given; no input.
    unsafe {
        DeviceIoControl(
            h.0,
            FSCTL_QUERY_USN_JOURNAL,
            None,
            0,
            Some((&raw mut data).cast()),
            u32::try_from(size_of::<USN_JOURNAL_DATA_V0>()).unwrap_or(0),
            Some(&mut got),
            None,
        )
    }
    .map_err(|e| format!("no change journal: {}", e.message()))?;
    Ok(data)
}

/// The journal's current position on the volume of `root`.
pub fn position(root: &Path) -> Result<Position, String> {
    let volume = volume_name(root)?;
    let (h, _) = open_volume(&volume)?;
    let d = query(&h)?;
    Ok(Position {
        volume,
        journal_id: d.UsnJournalID,
        next_usn: d.NextUsn,
    })
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Parent directory references of the records in one read buffer (after
/// its leading next-USN), V2 (64-bit) and V3 (128-bit) records alike.
pub fn parents(records: &[u8], out: &mut HashSet<u128>) -> Result<(), String> {
    let mut at = 0usize;
    while at < records.len() {
        let rec = records.get(at..).unwrap_or(&[]);
        let len = u32_at(rec, 0).ok_or("truncated USN record")? as usize;
        if len < 8 || len > rec.len() {
            return Err("malformed USN record".into());
        }
        let major = u16_at(rec, 4).ok_or("truncated USN record")?;
        let parent = match major {
            2 => u128::from(u64_at(rec, 16).ok_or("truncated USN record")?),
            3 => {
                let lo = u64_at(rec, 24).ok_or("truncated USN record")?;
                let hi = u64_at(rec, 32).ok_or("truncated USN record")?;
                (u128::from(hi) << 64) | u128::from(lo)
            }
            other => return Err(format!("unknown USN record version {other}")),
        };
        out.insert(parent);
        at += len;
    }
    Ok(())
}

/// The path of a directory by its file reference, if it still exists.
fn path_of(volume: &Handle, id: u128) -> Option<PathBuf> {
    let desc = FILE_ID_DESCRIPTOR {
        dwSize: u32::try_from(size_of::<FILE_ID_DESCRIPTOR>()).unwrap_or(0),
        Type: FileIdType,
        Anonymous: FILE_ID_DESCRIPTOR_0 {
            // 64-bit references (NTFS); 128-bit ones (ReFS) would need the
            // extended type and are not resolved here.
            FileId: i64::try_from(id).ok()?,
        },
    };
    // SAFETY: `desc` outlives the call; the handle is a volume handle.
    let h = unsafe {
        OpenFileById(
            volume.0,
            &desc,
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            FILE_FLAG_BACKUP_SEMANTICS,
        )
    }
    .ok()?;
    let h = Handle(h);
    let mut buf = vec![0u16; 32_768];
    // Normalized, with a drive letter (VOLUME_NAME_DOS is 0).
    // SAFETY: `buf` is writable for its length; the handle is open.
    let n = unsafe { GetFinalPathNameByHandleW(h.0, &mut buf, FILE_NAME_NORMALIZED) };
    let n = usize::try_from(n)
        .ok()
        .filter(|n| *n > 0 && *n < buf.len())?;
    let s = std::ffi::OsString::from_wide(buf.get(..n)?);
    let s = s.to_string_lossy();
    // `\\?\C:\dir` -> `C:\dir`
    Some(PathBuf::from(
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_owned(),
    ))
}

/// The 128-bit file ID of a file or directory (`FileIdInfo`).
pub fn file_id(path: &Path) -> Option<u128> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    let f = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES.0)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)
        .ok()?;
    let mut info = FILE_ID_INFO::default();
    // SAFETY: the handle is open for the call; `info` is writable for the
    // size given.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(f.as_raw_handle()),
            FileIdInfo,
            (&raw mut info).cast(),
            u32::try_from(size_of::<FILE_ID_INFO>()).ok()?,
        )
    }
    .ok()?;
    Some(u128::from_le_bytes(info.FileId.Identifier))
}

/// The directories of `root`'s volume that changed between `since` and
/// `until` (a later position of the same journal). `None` when the journal
/// cannot tell (recreated, or `since` is older than its oldest record).
pub fn changed_dirs(
    root: &Path,
    since: &Position,
    until: i64,
) -> Result<Option<Vec<PathBuf>>, String> {
    let (h, read) = open_volume(&since.volume)?;
    let d = query(&h)?;
    if d.UsnJournalID != since.journal_id || since.next_usn < d.FirstUsn {
        return Ok(None);
    }
    let mut ids = HashSet::new();
    let mut start = since.next_usn;
    let mut buf = vec![0u8; 1 << 16];
    while start < until {
        let req = READ_USN_JOURNAL_DATA_V0 {
            StartUsn: start,
            ReasonMask: u32::MAX,
            ReturnOnlyOnClose: 0,
            Timeout: 0,
            BytesToWaitFor: 0,
            UsnJournalID: since.journal_id,
        };
        let mut got = 0u32;
        // SAFETY: input is `req`, output is `buf`, both of the sizes given
        // and alive for the call.
        unsafe {
            DeviceIoControl(
                h.0,
                read,
                Some((&raw const req).cast()),
                u32::try_from(size_of::<READ_USN_JOURNAL_DATA_V0>()).unwrap_or(0),
                Some(buf.as_mut_ptr().cast()),
                u32::try_from(buf.len()).unwrap_or(0),
                Some(&mut got),
                None,
            )
        }
        .map_err(|e| format!("reading the change journal: {}", e.message()))?;
        let got = usize::try_from(got).unwrap_or(0).min(buf.len());
        let next = buf
            .get(..8)
            .and_then(|b| b.try_into().ok())
            .map(i64::from_le_bytes)
            .ok_or("short USN read")?;
        parents(buf.get(8..got).unwrap_or(&[]), &mut ids)?;
        if next <= start {
            break;
        }
        start = next;
    }
    let _ = root;
    Ok(Some(
        ids.into_iter().filter_map(|id| path_of(&h, id)).collect(),
    ))
}
