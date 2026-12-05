//! Security attributes kept with each entry: extended attributes on Linux
//! (POSIX ACLs and SELinux labels among them), the security descriptor
//! (owner, group, DACL) on Windows. Read at backup, applied at restore on
//! the same kind of system; what cannot be applied is kept aside.

use std::path::Path;

use soor_core::catalogue::pb::Xattr;

/// Most attribute bytes kept per entry (larger sets are skipped, warned).
pub const MAX_BYTES: usize = 1 << 20;

/// Extended attributes of `path` (not following a symlink).
#[cfg(target_os = "linux")]
pub fn xattrs(path: &Path) -> Vec<Xattr> {
    #![allow(unsafe_code)]
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
        return Vec::new();
    };
    // SAFETY: a null buffer of size 0 asks only for the size needed.
    let n = unsafe { libc::llistxattr(c.as_ptr(), std::ptr::null_mut(), 0) };
    let Ok(n) = usize::try_from(n) else {
        return Vec::new();
    };
    if n == 0 || n > MAX_BYTES {
        return Vec::new();
    }
    let mut names = vec![0u8; n];
    // SAFETY: `names` holds `n` writable bytes; the call writes at most n.
    let got = unsafe { libc::llistxattr(c.as_ptr(), names.as_mut_ptr().cast(), n) };
    let Ok(got) = usize::try_from(got) else {
        return Vec::new();
    };
    names.truncate(got);
    let mut out = Vec::new();
    let mut total = 0usize;
    for name in names.split(|b| *b == 0).filter(|n| !n.is_empty()) {
        let Ok(cn) = CString::new(name) else { continue };
        // SAFETY: size query, as above.
        let len = unsafe { libc::lgetxattr(c.as_ptr(), cn.as_ptr(), std::ptr::null_mut(), 0) };
        let Ok(len) = usize::try_from(len) else {
            continue;
        };
        total += name.len() + len;
        if total > MAX_BYTES {
            tracing::warn!(path = %path.display(), "extended attributes larger than 1 MiB: not kept");
            return Vec::new();
        }
        let mut value = vec![0u8; len];
        // SAFETY: `value` holds `len` writable bytes.
        let got =
            unsafe { libc::lgetxattr(c.as_ptr(), cn.as_ptr(), value.as_mut_ptr().cast(), len) };
        let Ok(got) = usize::try_from(got) else {
            continue;
        };
        value.truncate(got);
        out.push(Xattr {
            name: name.to_vec(),
            value,
        });
    }
    out
}

#[cfg(not(target_os = "linux"))]
pub fn xattrs(_path: &Path) -> Vec<Xattr> {
    Vec::new()
}

/// Sets `attrs` on `path`; the names of those that could not be set.
#[cfg(target_os = "linux")]
pub fn set_xattrs(path: &Path, attrs: &[Xattr]) -> Vec<String> {
    #![allow(unsafe_code)]
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
        return attrs
            .iter()
            .map(|a| String::from_utf8_lossy(&a.name).into_owned())
            .collect();
    };
    let mut failed = Vec::new();
    for a in attrs {
        let name = String::from_utf8_lossy(&a.name).into_owned();
        let Ok(cn) = CString::new(a.name.clone()) else {
            failed.push(name);
            continue;
        };
        // SAFETY: valid C strings; `value` is a live slice of its length.
        let r = unsafe {
            libc::lsetxattr(
                c.as_ptr(),
                cn.as_ptr(),
                a.value.as_ptr().cast(),
                a.value.len(),
                0,
            )
        };
        if r != 0 {
            failed.push(name);
        }
    }
    failed
}

#[cfg(not(target_os = "linux"))]
pub fn set_xattrs(_path: &Path, attrs: &[Xattr]) -> Vec<String> {
    attrs
        .iter()
        .map(|a| String::from_utf8_lossy(&a.name).into_owned())
        .collect()
}

/// The security descriptor of `path` (owner, group, DACL; self-relative).
/// Read through a handle opened with backup semantics, so the backup right
/// reads it where the file's permissions would not let the agent.
#[cfg(windows)]
pub fn security_descriptor(path: &Path) -> Vec<u8> {
    #![allow(unsafe_code)]
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, GetKernelObjectSecurity,
        OWNER_SECURITY_INFORMATION,
    };
    const READ_CONTROL: u32 = 0x0002_0000;
    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let Ok(f) = std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL)
        .share_mode(7)
        .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
        .open(path)
    else {
        return Vec::new();
    };
    let h = f.as_raw_handle();
    let what = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut need = 0u32;
    // SAFETY: a null buffer of length 0 asks for the size needed.
    unsafe { GetKernelObjectSecurity(h, what, std::ptr::null_mut(), 0, &mut need) };
    if need == 0 || need as usize > MAX_BYTES {
        return Vec::new();
    }
    let mut buf = vec![0u8; need as usize];
    // SAFETY: `buf` holds `need` writable bytes; the handle is open.
    let ok = unsafe { GetKernelObjectSecurity(h, what, buf.as_mut_ptr().cast(), need, &mut need) };
    if ok == 0 {
        return Vec::new();
    }
    buf.truncate(need as usize);
    buf
}

#[cfg(not(windows))]
pub fn security_descriptor(_path: &Path) -> Vec<u8> {
    Vec::new()
}

/// Applies a security descriptor: owner, group and DACL when allowed (the
/// owner needs the restore privilege unless it is the caller), else the
/// DACL alone. Whether everything was applied.
#[cfg(windows)]
pub fn set_security_descriptor(path: &Path, sd: &[u8]) -> bool {
    #![allow(unsafe_code)]
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        SetFileSecurityW,
    };
    if sd.is_empty() {
        return true;
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let all = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    // SAFETY: `sd` is a self-relative descriptor read by GetFileSecurityW;
    // the call only reads it.
    let ok = unsafe { SetFileSecurityW(wide.as_ptr(), all, sd.as_ptr().cast_mut().cast()) };
    if ok != 0 {
        return true;
    }
    // SAFETY: as above.
    unsafe {
        SetFileSecurityW(
            wide.as_ptr(),
            DACL_SECURITY_INFORMATION,
            sd.as_ptr().cast_mut().cast(),
        )
    };
    false
}

#[cfg(not(windows))]
pub fn set_security_descriptor(_path: &Path, sd: &[u8]) -> bool {
    sd.is_empty()
}
