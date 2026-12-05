//! The Windows restore helper's file operations: every path is walked one
//! name at a time from the target's open directory (`NtCreateFile`
//! relative to the parent handle, reparse points opened as themselves and
//! refused), so nothing reaches outside the target, also when a junction
//! or link is planted on the way. Opens use backup intent: the helper
//! holds `SeBackupPrivilege` and `SeRestorePrivilege`. This module's
//! `unsafe` is the system calls.
#![allow(unsafe_code)]

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path};

use soor_helper::restore::{Opener, Tree};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_DIRECTORY_FILE, FILE_INFORMATION_CLASS, FILE_LINK_INFORMATION, FILE_NON_DIRECTORY_FILE,
    FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_IF, FILE_OPEN_REPARSE_POINT,
    FILE_SYNCHRONOUS_IO_NONALERT, FileLinkInformation, FileRenameInformation, NtCreateFile,
    NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{
    GENERIC_READ, GENERIC_WRITE, HANDLE, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError,
    UNICODE_STRING,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, GetSecurityDescriptorLength,
    IsValidSecurityDescriptor, OWNER_SECURITY_INFORMATION, SetKernelObjectSecurity,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO,
    FILE_DISPOSITION_INFO, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_WRITE_ATTRIBUTES, FileBasicInfo,
    FileDispositionInfo, GetFileInformationByHandle, READ_CONTROL, SYNCHRONIZE,
    SetFileInformationByHandle, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

fn nt_err(status: i32) -> io::Error {
    // SAFETY: a plain conversion of a status code.
    let code = unsafe { RtlNtStatusToDosError(status) };
    io::Error::from_raw_os_error(i32::try_from(code).unwrap_or(i32::MAX))
}

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().collect()
}

/// Opens `name` relative to the directory `dir` (or an absolute NT path
/// when `dir` is null), never following a reparse point; one that is
/// found is refused unless `allow_reparse`.
fn nt_open(
    dir: HANDLE,
    name: &[u16],
    access: u32,
    disposition: u32,
    options: u32,
    allow_reparse: bool,
) -> io::Result<OwnedHandle> {
    let bytes = u16::try_from(name.len() * 2)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name too long"))?;
    let us = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: name.as_ptr().cast_mut(),
    };
    let oa = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).unwrap_or(0),
        RootDirectory: dir,
        ObjectName: &raw const us,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    let mut h: HANDLE = std::ptr::null_mut();
    // SAFETY: an all-zero status block is valid.
    let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: every pointer is valid for the call; `us` names `name`,
    // which outlives it.
    let status = unsafe {
        NtCreateFile(
            &raw mut h,
            access | SYNCHRONIZE | FILE_READ_ATTRIBUTES,
            &raw const oa,
            &raw mut iosb,
            std::ptr::null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            disposition,
            options
                | FILE_OPEN_REPARSE_POINT
                | FILE_SYNCHRONOUS_IO_NONALERT
                | FILE_OPEN_FOR_BACKUP_INTENT,
            std::ptr::null(),
            0,
        )
    };
    if status < 0 {
        return Err(nt_err(status));
    }
    // SAFETY: a new handle this call owns.
    let h = unsafe { OwnedHandle::from_raw_handle(h) };
    if !allow_reparse && is_reparse(&h)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "a junction or link is in the way: refused",
        ));
    }
    Ok(h)
}

fn is_reparse(h: &OwnedHandle) -> io::Result<bool> {
    // SAFETY: zeroed is a valid value of this plain structure.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is writable; the handle is open.
    if unsafe { GetFileInformationByHandle(h.as_raw_handle(), &raw mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

const DIR_ACCESS: u32 = FILE_TRAVERSE | FILE_LIST_DIRECTORY;

/// A target directory, held open.
pub struct WinBeneath {
    root: OwnedHandle,
}

/// Opens targets.
pub struct System;

impl Opener for System {
    fn open_target(&mut self, base: &Path, rel: &Path) -> io::Result<Box<dyn Tree>> {
        // The configured base is trusted (the configuration names it).
        let nt = nt_path(base)?;
        let base = WinBeneath {
            root: nt_open(
                std::ptr::null_mut(),
                &nt,
                DIR_ACCESS,
                FILE_OPEN,
                FILE_DIRECTORY_FILE,
                true,
            )?,
        };
        let root = base.dir_all(rel, true)?;
        Ok(Box::new(WinBeneath { root }))
    }
}

/// `C:\x` as the NT path `\??\C:\x`.
fn nt_path(p: &Path) -> io::Result<Vec<u16>> {
    let abs = std::path::absolute(p)?;
    let s = abs.as_os_str().to_string_lossy();
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
    Ok(OsStr::new(&format!(r"\??\{s}")).encode_wide().collect())
}

fn names(rel: &Path) -> io::Result<Vec<&OsStr>> {
    rel.components()
        .filter(|c| !matches!(c, Component::CurDir))
        .map(|c| match c {
            Component::Normal(n) => Ok(n),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "paths must be names below the target",
            )),
        })
        .collect()
}

impl WinBeneath {
    /// The directory `rel` (created with its parents when `create`).
    fn dir_all(&self, rel: &Path, create: bool) -> io::Result<OwnedHandle> {
        let mut cur: Option<OwnedHandle> = None;
        for n in names(rel)? {
            let at = cur
                .as_ref()
                .map_or(self.root.as_raw_handle(), AsRawHandle::as_raw_handle);
            cur = Some(nt_open(
                at,
                &wide(n),
                DIR_ACCESS,
                if create { FILE_OPEN_IF } else { FILE_OPEN },
                FILE_DIRECTORY_FILE,
                false,
            )?);
        }
        match cur {
            Some(h) => Ok(h),
            // The target itself: a second handle to it.
            None => self.root.try_clone(),
        }
    }

    /// The directory holding `rel`, and its last name.
    fn parent<'a>(&self, rel: &'a Path) -> io::Result<(OwnedHandle, &'a OsStr)> {
        let name = rel
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no name"))?;
        Ok((
            self.dir_all(rel.parent().unwrap_or(Path::new("")), false)?,
            name,
        ))
    }

    /// `rel` itself (file or directory), not following a reparse point.
    fn entry(&self, rel: &Path, access: u32, allow_reparse: bool) -> io::Result<OwnedHandle> {
        if names(rel)?.is_empty() {
            return self.root.try_clone();
        }
        let (dir, name) = self.parent(rel)?;
        nt_open(
            dir.as_raw_handle(),
            &wide(name),
            access,
            FILE_OPEN,
            0,
            allow_reparse,
        )
    }

    /// Renames or links the open `h` to `to` (`FILE_RENAME_INFORMATION`
    /// and `FILE_LINK_INFORMATION` share their layout).
    fn place(&self, h: &OwnedHandle, to: &Path, class: FILE_INFORMATION_CLASS) -> io::Result<()> {
        let (dir, name) = self.parent(to)?;
        let name = wide(name);
        let off = std::mem::offset_of!(FILE_LINK_INFORMATION, FileName);
        let len = off + name.len() * 2;
        // u64 words keep the structure aligned.
        let mut buf = vec![0u64; len.div_ceil(8) + 1];
        let p = buf.as_mut_ptr().cast::<u8>();
        // SAFETY: `buf` holds at least `len` bytes, aligned for the
        // structure; the header fields and the name are written inside it.
        unsafe {
            let info = p.cast::<FILE_LINK_INFORMATION>();
            (*info).Anonymous.ReplaceIfExists = true;
            (*info).RootDirectory = dir.as_raw_handle();
            (*info).FileNameLength = u32::try_from(name.len() * 2).unwrap_or(0);
            std::ptr::copy_nonoverlapping(name.as_ptr().cast::<u8>(), p.add(off), name.len() * 2);
        }
        // SAFETY: an all-zero status block is valid.
        let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
        // SAFETY: `buf` describes a valid information block of `len` bytes.
        let status = unsafe {
            NtSetInformationFile(
                h.as_raw_handle(),
                &raw mut iosb,
                p.cast(),
                u32::try_from(len).unwrap_or(0),
                class,
            )
        };
        if status < 0 {
            return Err(nt_err(status));
        }
        Ok(())
    }

    fn open_file(&self, rel: &Path, stream: Option<&str>) -> io::Result<File> {
        let (dir, name) = self.parent(rel)?;
        let mut n = wide(name);
        if let Some(s) = stream {
            n.push(u16::from(b':'));
            n.extend(OsStr::new(s).encode_wide());
        }
        let h = nt_open(
            dir.as_raw_handle(),
            &n,
            GENERIC_READ | GENERIC_WRITE,
            FILE_OPEN_IF,
            FILE_NON_DIRECTORY_FILE,
            false,
        )?;
        Ok(File::from(h))
    }
}

fn set_info<T>(h: &OwnedHandle, class: i32, info: &T) -> io::Result<()> {
    // SAFETY: `info` is a valid structure of the class's type and size.
    let ok = unsafe {
        SetFileInformationByHandle(
            h.as_raw_handle(),
            class,
            std::ptr::from_ref(info).cast(),
            u32::try_from(size_of::<T>()).unwrap_or(0),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn unsupported(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("{what} is not restored through the helper on Windows"),
    )
}

impl Tree for WinBeneath {
    fn mkdir(&mut self, rel: &Path) -> io::Result<()> {
        self.dir_all(rel, true).map(drop)
    }

    fn open(&mut self, rel: &Path) -> io::Result<File> {
        self.open_file(rel, None)
    }

    fn stream(&mut self, rel: &Path, name: &str) -> io::Result<File> {
        self.open_file(rel, Some(name))
    }

    fn remove(&mut self, rel: &Path) -> io::Result<()> {
        let h = self.entry(rel, DELETE, true)?;
        set_info(
            &h,
            FileDispositionInfo,
            &FILE_DISPOSITION_INFO { DeleteFile: true },
        )
    }

    fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        let h = self.entry(from, DELETE, true)?;
        self.place(&h, to, FileRenameInformation)
    }

    fn symlink(&mut self, _text: &[u8], _rel: &Path) -> io::Result<()> {
        Err(unsupported("a symbolic link"))
    }

    fn link(&mut self, existing: &Path, new: &Path) -> io::Result<()> {
        let h = self.entry(existing, 0, false)?;
        self.place(&h, new, FileLinkInformation)
    }

    fn own(&mut self, _rel: &Path, _uid: u32, _gid: u32) -> io::Result<()> {
        Err(unsupported("a POSIX owner"))
    }

    fn mode(&mut self, _rel: &Path, _mode: u32) -> io::Result<()> {
        Err(unsupported("a POSIX mode"))
    }

    fn xattr(&mut self, _rel: &Path, _name: &[u8], _value: &[u8]) -> io::Result<()> {
        Err(unsupported("an extended attribute"))
    }

    fn mtime(&mut self, rel: &Path, ns: i64) -> io::Result<()> {
        let h = self.entry(rel, FILE_WRITE_ATTRIBUTES, false)?;
        let ft = crate::restore::filetime_of(ns);
        let info = FILE_BASIC_INFO {
            CreationTime: 0,
            LastAccessTime: ft,
            LastWriteTime: ft,
            ChangeTime: 0,
            FileAttributes: 0,
        };
        set_info(&h, FileBasicInfo, &info)
    }

    fn attrs(&mut self, rel: &Path, attrs: u32) -> io::Result<()> {
        let h = self.entry(rel, FILE_WRITE_ATTRIBUTES, false)?;
        let info = FILE_BASIC_INFO {
            CreationTime: 0,
            LastAccessTime: 0,
            LastWriteTime: 0,
            ChangeTime: 0,
            // 0 means "unchanged": a plain file is FILE_ATTRIBUTE_NORMAL.
            FileAttributes: if attrs == 0 { 0x80 } else { attrs },
        };
        set_info(&h, FileBasicInfo, &info)
    }

    fn sd(&mut self, rel: &Path, sd: &[u8]) -> io::Result<()> {
        // SAFETY: both calls only read the buffer; the length is checked
        // against what the descriptor says before it is used.
        let valid = !sd.is_empty()
            && unsafe { IsValidSecurityDescriptor(sd.as_ptr().cast_mut().cast()) } != 0
            && unsafe { GetSecurityDescriptorLength(sd.as_ptr().cast_mut().cast()) } as usize
                <= sd.len();
        if !valid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a valid security descriptor",
            ));
        }
        let h = self.entry(rel, WRITE_DAC | WRITE_OWNER | READ_CONTROL, false)?;
        let what =
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        // SAFETY: `sd` is a self-relative descriptor the caller sent; the
        // call only reads it.
        if unsafe {
            SetKernelObjectSecurity(h.as_raw_handle(), what, sd.as_ptr().cast_mut().cast())
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
