//! NTFS alternate data streams: a file's named data streams besides its
//! main one (e.g. `Zone.Identifier`). Names are kept without the leading
//! `:` and trailing `:$DATA`; a stream is opened as `<path>:<name>`.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// The path that opens stream `name` of `path`.
pub fn stream_path(path: &Path, name: &std::ffi::OsStr) -> PathBuf {
    let mut p = path.as_os_str().to_os_string();
    p.push(":");
    p.push(name);
    PathBuf::from(p)
}

/// The named data streams of `path`, sorted. Nothing on systems without
/// them, or on a volume that has none.
#[cfg(windows)]
pub fn names(path: &Path) -> std::io::Result<Vec<OsString>> {
    #![allow(unsafe_code)]
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Foundation::{
        ERROR_HANDLE_EOF, ERROR_INVALID_FUNCTION, GetLastError, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard,
        WIN32_FIND_STREAM_DATA,
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut d = WIN32_FIND_STREAM_DATA {
        StreamSize: 0,
        cStreamName: [0; 296],
    };
    // SAFETY: `wide` is NUL-terminated and `d` is the structure the
    // standard info level writes.
    let h = unsafe {
        FindFirstStreamW(
            wide.as_ptr(),
            FindStreamInfoStandard,
            (&raw mut d).cast(),
            0,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        // SAFETY: reads the calling thread's last error.
        let code = unsafe { GetLastError() };
        // No streams at all (a directory without any), or a file system
        // without streams.
        if code == ERROR_HANDLE_EOF || code == ERROR_INVALID_FUNCTION {
            return Ok(Vec::new());
        }
        return Err(std::io::Error::from_raw_os_error(code as i32));
    }
    let mut out = Vec::new();
    loop {
        let len = d
            .cStreamName
            .iter()
            .position(|c| *c == 0)
            .unwrap_or(d.cStreamName.len());
        let full = d.cStreamName.get(..len).unwrap_or_default();
        // ":name:$DATA"; the main stream is "::$DATA".
        let colon = u16::from(b':');
        if let Some(rest) = full.strip_prefix(&[colon])
            && let Some(end) = rest.iter().position(|c| *c == colon)
            && end > 0
            && rest.get(end..) == Some(&":$DATA".encode_utf16().collect::<Vec<_>>()[..])
        {
            out.push(OsString::from_wide(rest.get(..end).unwrap_or_default()));
        }
        // SAFETY: `h` is the open search handle; `d` as above.
        if unsafe { FindNextStreamW(h, (&raw mut d).cast()) } == 0 {
            break;
        }
    }
    // SAFETY: closes the search handle opened above.
    unsafe { FindClose(h) };
    out.sort();
    Ok(out)
}

#[cfg(not(windows))]
pub fn names(_path: &Path) -> std::io::Result<Vec<OsString>> {
    Ok(Vec::new())
}

#[cfg(all(test, windows))]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn named_streams_are_listed_without_the_main_one() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("a.txt");
        std::fs::write(&f, b"main").unwrap();
        assert!(names(&f).unwrap().is_empty());
        std::fs::write(
            stream_path(&f, "Zone.Identifier".as_ref()),
            b"[ZoneTransfer]",
        )
        .unwrap();
        std::fs::write(stream_path(&f, "b".as_ref()), b"").unwrap();
        assert_eq!(
            names(&f).unwrap(),
            vec![OsString::from("Zone.Identifier"), OsString::from("b")]
        );
        assert_eq!(std::fs::read(&f).unwrap(), b"main");
    }
}
