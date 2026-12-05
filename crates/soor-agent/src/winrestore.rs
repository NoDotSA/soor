//! The restore helper on Windows: the `soor-restore` service (started on
//! demand, LocalSystem with `SeRestorePrivilege`) serving restores over the
//! named pipe `\\.\pipe\soor-restore`, which only the agent's account
//! `NT SERVICE\soor` (and SYSTEM, Administrators) may open. The protocol
//! and scope are the Linux helper's (`soor_helper::restore`); a file is
//! handed over by duplicating its handle into the agent's process and
//! sending the handle's value (`ok <handle>`). The service stops once it
//! has been idle for a minute. This module's `unsafe` is the system calls.
#![allow(unsafe_code)]

use std::fs::File;
use std::io::{self, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY,
    ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LUID_AND_ATTRIBUTES, LookupAccountNameW,
    LookupPrivilegeValueW, PSECURITY_DESCRIPTOR, SE_PRIVILEGE_ENABLED, SECURITY_ATTRIBUTES,
    SID_NAME_USE, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_DUP_HANDLE,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Where the helper service writes what goes wrong (it has no console):
/// `restore-helper.log` next to the configuration.
static LOG: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

fn log(msg: &str) {
    match LOG.get() {
        Some(p) => {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
            {
                let _ = writeln!(f, "{t} {msg}");
            }
        }
        None => eprintln!("{msg}"),
    }
}

/// The helper's pipe.
pub const PIPE: &str = r"\\.\pipe\soor-restore";
/// The helper's service.
pub const SERVICE: &str = crate::winsvc::SERVICE_RESTORE;
/// The agent service's account.
pub use crate::winsvc::ACCOUNT;
/// Idle time after which the service stops.
pub const IDLE: Duration = Duration::from_secs(60);

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain([0]).collect()
}

fn last() -> io::Error {
    io::Error::last_os_error()
}

/// A SID as its string form (`S-1-5-...`).
fn sid_string(sid: *mut core::ffi::c_void) -> io::Result<String> {
    let mut s: *mut u16 = std::ptr::null_mut();
    // SAFETY: `sid` points at a valid SID; `s` receives a LocalAlloc'd
    // string freed below.
    if unsafe { ConvertSidToStringSidW(sid, &raw mut s) } == 0 {
        return Err(last());
    }
    // SAFETY: a NUL-terminated wide string from the call above.
    let len = (0..).take_while(|i| unsafe { *s.add(*i) } != 0).count();
    // SAFETY: `len` characters were just counted.
    let out = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(s, len) });
    // SAFETY: allocated by ConvertSidToStringSidW.
    unsafe { LocalFree(s.cast()) };
    Ok(out)
}

/// The account name of a SID string (`S-1-5-32-551`: Backup Operators,
/// in the system's language).
pub fn account_of(sid: &str) -> io::Result<String> {
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::Win32::Security::LookupAccountSidW;
    let w = wide(sid);
    let mut psid: *mut core::ffi::c_void = std::ptr::null_mut();
    // SAFETY: a NUL-terminated SID string; `psid` is freed below.
    if unsafe { ConvertStringSidToSidW(w.as_ptr(), &raw mut psid) } == 0 {
        return Err(last());
    }
    let mut name = vec![0u16; 256];
    let mut name_len = 256u32;
    let mut domain = vec![0u16; 256];
    let mut domain_len = 256u32;
    let mut use_: SID_NAME_USE = 0;
    // SAFETY: the buffers and their lengths are valid; `psid` is a SID.
    let ok = unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            psid,
            name.as_mut_ptr(),
            &raw mut name_len,
            domain.as_mut_ptr(),
            &raw mut domain_len,
            &raw mut use_,
        )
    };
    // SAFETY: allocated by ConvertStringSidToSidW.
    unsafe { LocalFree(psid.cast()) };
    if ok == 0 {
        return Err(last());
    }
    Ok(String::from_utf16_lossy(
        name.get(..name_len as usize).unwrap_or_default(),
    ))
}

/// The SID of an account name (`NT SERVICE\soor`).
pub fn sid_of(account: &str) -> io::Result<String> {
    let name = wide(account);
    let mut sid = vec![0u8; 256];
    let mut sid_len = 256u32;
    let mut domain = vec![0u16; 256];
    let mut domain_len = 256u32;
    let mut use_: SID_NAME_USE = 0;
    // SAFETY: the buffers and their lengths are valid.
    let ok = unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &raw mut sid_len,
            domain.as_mut_ptr(),
            &raw mut domain_len,
            &raw mut use_,
        )
    };
    if ok == 0 {
        return Err(last());
    }
    sid_string(sid.as_mut_ptr().cast())
}

/// The user of a process's token, as a SID string.
fn process_user(process: HANDLE) -> io::Result<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `token` receives a new handle owned below.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut token) } == 0 {
        return Err(last());
    }
    // SAFETY: a new handle this function owns.
    token_user(&unsafe { OwnedHandle::from_raw_handle(token) })
}

/// The user of a token, as a SID string.
fn token_user(token: &OwnedHandle) -> io::Result<String> {
    let mut buf = vec![0u64; 64];
    let mut len = 0u32;
    // SAFETY: `buf` is writable for its size in bytes.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            u32::try_from(buf.len() * 8).unwrap_or(0),
            &raw mut len,
        )
    };
    if ok == 0 {
        return Err(last());
    }
    // SAFETY: the call wrote a TOKEN_USER at the start of `buf`.
    let user = unsafe { &*buf.as_ptr().cast::<TOKEN_USER>() };
    sid_string(user.User.Sid)
}

/// The user at the other end of a pipe, as a SID string: the helper
/// impersonates the client for a moment (it cannot open the token of a
/// service account's process).
fn pipe_client_user(pipe: &File) -> io::Result<String> {
    use windows_sys::Win32::Security::RevertToSelf;
    use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
    // SAFETY: an open, connected pipe; reverted below on every path.
    if unsafe { ImpersonateNamedPipeClient(pipe.as_raw_handle()) } == 0 {
        return Err(last());
    }
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: this thread's impersonation token, opened as the helper
    // itself; `token` receives a new handle owned below.
    let ok = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &raw mut token) };
    let err = last();
    // SAFETY: ends the impersonation started above.
    unsafe { RevertToSelf() };
    if ok == 0 {
        return Err(err);
    }
    // SAFETY: a new handle this function owns.
    token_user(&unsafe { OwnedHandle::from_raw_handle(token) })
}

/// Lets SYSTEM duplicate handles into this process and query it, so the
/// restore helper can hand files over (a service account's process does
/// not allow it by default; SYSTEM gains nothing it could not take).
fn allow_helper_handles() -> io::Result<()> {
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSidToSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo,
        NO_MULTIPLE_TRUSTEE, SE_KERNEL_OBJECT, SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID,
        TRUSTEE_IS_USER, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE};
    let mut old: *mut ACL = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: this process's pseudo handle; `old` points into `sd`, freed
    // below.
    let r = unsafe {
        GetSecurityInfo(
            GetCurrentProcess(),
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut old,
            std::ptr::null_mut(),
            &raw mut sd,
        )
    };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(i32::try_from(r).unwrap_or(0)));
    }
    let system = wide("S-1-5-18");
    let mut sid: *mut core::ffi::c_void = std::ptr::null_mut();
    // SAFETY: a NUL-terminated SID string; `sid` is freed below.
    if unsafe { ConvertStringSidToSidW(system.as_ptr(), &raw mut sid) } == 0 {
        // SAFETY: allocated by GetSecurityInfo.
        unsafe { LocalFree(sd.cast()) };
        return Err(last());
    }
    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: sid.cast(),
        },
    };
    let mut new: *mut ACL = std::ptr::null_mut();
    // SAFETY: one entry naming a valid SID; `old` is the current DACL.
    let mut r = unsafe { SetEntriesInAclW(1, &raw const ea, old, &raw mut new) };
    if r == 0 {
        // SAFETY: this process's pseudo handle and a valid new DACL.
        r = unsafe {
            SetSecurityInfo(
                GetCurrentProcess(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                new,
                std::ptr::null(),
            )
        };
        // SAFETY: allocated by SetEntriesInAclW.
        unsafe { LocalFree(new.cast()) };
    }
    // SAFETY: allocated by ConvertStringSidToSidW and GetSecurityInfo.
    unsafe {
        LocalFree(sid);
        LocalFree(sd.cast());
    }
    if r != 0 {
        return Err(io::Error::from_raw_os_error(i32::try_from(r).unwrap_or(0)));
    }
    Ok(())
}

/// This process's user, as a SID string.
pub fn my_sid() -> io::Result<String> {
    // SAFETY: the pseudo handle of this process.
    process_user(unsafe { GetCurrentProcess() })
}

/// Whether this process runs as the agent service's account.
pub fn is_service_account() -> bool {
    matches!((sid_of(ACCOUNT), my_sid()), (Ok(a), Ok(me)) if a == me)
}

/// A handle the helper duplicated into this process.
pub fn adopt(h: usize) -> File {
    // SAFETY: the helper duplicated this handle into this process for us;
    // nothing else owns it.
    unsafe { File::from_raw_handle(h as _) }
}

fn start_service(name: &str) {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT, SERVICE_START,
        StartServiceW,
    };
    // SAFETY: null machine and database: the local service manager.
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return;
    }
    let n = wide(name);
    // SAFETY: an open manager and a NUL-terminated name.
    let svc = unsafe { OpenServiceW(scm, n.as_ptr(), SERVICE_START) };
    if !svc.is_null() {
        // SAFETY: no arguments. A service already running fails harmlessly.
        unsafe { StartServiceW(svc, 0, std::ptr::null()) };
        // SAFETY: opened above.
        unsafe { CloseServiceHandle(svc) };
    }
    // SAFETY: opened above.
    unsafe { CloseServiceHandle(scm) };
}

/// Connects to the helper's pipe, starting its service when the pipe is
/// not there yet. The server must be the helper's service process (or
/// this process, in tests).
pub fn connect(at: &Path) -> io::Result<File> {
    static ALLOWED: std::sync::Once = std::sync::Once::new();
    ALLOWED.call_once(|| {
        if let Err(e) = allow_helper_handles() {
            tracing::warn!(error = %e, "the restore helper may not be able to hand files over");
        }
    });
    let name: Vec<u16> = at.as_os_str().encode_wide().chain([0]).collect();
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut started = false;
    loop {
        // SAFETY: a NUL-terminated name; no security attributes or template.
        let h = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if h != INVALID_HANDLE_VALUE {
            // SAFETY: a new handle this function owns.
            let f = unsafe { File::from_raw_handle(h) };
            check_server(&f)?;
            return Ok(f);
        }
        let e = last();
        if Instant::now() > deadline {
            return Err(io::Error::new(
                e.kind(),
                format!(
                    "restore helper at {}: {e} (`soor install` sets it up)",
                    at.display()
                ),
            ));
        }
        match e.raw_os_error().and_then(|c| u32::try_from(c).ok()) {
            Some(ERROR_FILE_NOT_FOUND) => {
                if !started {
                    start_service(SERVICE);
                    started = true;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Some(ERROR_PIPE_BUSY) => {
                // SAFETY: a NUL-terminated name.
                unsafe { WaitNamedPipeW(name.as_ptr(), 2_000) };
            }
            _ => return Err(e),
        }
    }
}

fn check_server(f: &File) -> io::Result<()> {
    let mut pid = 0u32;
    // SAFETY: an open pipe handle; `pid` is writable.
    if unsafe { GetNamedPipeServerProcessId(f.as_raw_handle(), &raw mut pid) } == 0 {
        return Err(last());
    }
    // The helper's service process (an unprivileged agent cannot read a
    // SYSTEM process's token, but may ask the service manager), or this
    // process itself (tests).
    if pid == std::process::id() || service_pid(SERVICE) == Some(pid) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the restore pipe is not served by the restore helper",
        ))
    }
}

/// The process ID of a running service.
fn service_pid(name: &str) -> Option<u32> {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
        SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS,
    };
    // SAFETY: null machine and database: the local service manager.
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return None;
    }
    let n = wide(name);
    // SAFETY: an open manager and a NUL-terminated name.
    let svc = unsafe { OpenServiceW(scm, n.as_ptr(), SERVICE_QUERY_STATUS) };
    let mut pid = None;
    if !svc.is_null() {
        // SAFETY: zeroed is a valid value of this plain structure.
        let mut st: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
        let mut need = 0u32;
        // SAFETY: `st` is writable for the size given.
        if unsafe {
            QueryServiceStatusEx(
                svc,
                SC_STATUS_PROCESS_INFO,
                (&raw mut st).cast(),
                u32::try_from(size_of::<SERVICE_STATUS_PROCESS>()).unwrap_or(0),
                &raw mut need,
            )
        } != 0
            && st.dwProcessId != 0
        {
            pid = Some(st.dwProcessId);
        }
        // SAFETY: opened above.
        unsafe { CloseServiceHandle(svc) };
    }
    // SAFETY: opened above.
    unsafe { CloseServiceHandle(scm) };
    pid
}

fn open_process(pid: u32, access: u32) -> io::Result<OwnedHandle> {
    // SAFETY: plain call; the handle is owned below.
    let h = unsafe { OpenProcess(access, 0, pid) };
    if h.is_null() {
        return Err(last());
    }
    // SAFETY: a new handle this function owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(h) })
}

/// Enables privileges this process holds (the helper's restore and backup
/// rights); missing ones are skipped.
pub(crate) fn enable_privileges(names: &[&str]) {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `token` receives a new handle owned below.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &raw mut token,
        )
    } == 0
    {
        return;
    }
    // SAFETY: a new handle this function owns.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    for n in names {
        let w = wide(n);
        let mut tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: windows_sys::Win32::Foundation::LUID {
                    LowPart: 0,
                    HighPart: 0,
                },
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        // SAFETY: a NUL-terminated name; the LUID is writable.
        if unsafe {
            LookupPrivilegeValueW(std::ptr::null(), w.as_ptr(), &raw mut tp.Privileges[0].Luid)
        } == 0
        {
            continue;
        }
        // SAFETY: a valid TOKEN_PRIVILEGES; no previous state wanted.
        unsafe {
            AdjustTokenPrivileges(
                token.as_raw_handle(),
                0,
                &raw const tp,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
    }
}

/// Replies on a pipe; files are duplicated into the client's process.
struct PipeReply {
    pipe: File,
    client: OwnedHandle,
}

impl soor_helper::restore::Reply for PipeReply {
    fn line(&mut self, text: &str) -> Result<(), String> {
        self.pipe
            .write_all(format!("{text}\n").as_bytes())
            .map_err(|e| format!("writing to the agent: {e}"))
    }

    fn with_file(&mut self, text: &str, file: File) -> Result<(), String> {
        let mut target: HANDLE = std::ptr::null_mut();
        // SAFETY: valid process handles (this one and the client's, opened
        // with PROCESS_DUP_HANDLE) and an open file handle.
        let ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                file.as_raw_handle(),
                self.client.as_raw_handle(),
                &raw mut target,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if ok == 0 {
            return self.line(&format!("err handing the file over: {}", last()));
        }
        self.line(&format!("{text} {}", target as usize))
    }
}

/// Activity, for stopping when idle.
#[derive(Default)]
struct Activity {
    active: usize,
    last: Option<Instant>,
}

/// Serves restores on `pipe` for clients running as `allow` (a SID
/// string), within the scope of the configuration at `config`. Calls
/// `on_idle` once no connection was open for `idle`.
pub fn serve(
    config: &Path,
    pipe: &str,
    allow: &str,
    idle: Duration,
    on_idle: impl Fn() + Send + 'static,
) -> Result<(), String> {
    let src = std::fs::read_to_string(config).map_err(|e| format!("{}: {e}", config.display()))?;
    let scope = Arc::new(soor_helper::scope::parse(&src)?);
    enable_privileges(&["SeRestorePrivilege", "SeBackupPrivilege"]);
    let sddl = wide(&format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{allow})"));
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: a NUL-terminated SDDL string; `sd` receives a LocalAlloc'd
    // descriptor that lives as long as the process.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut sd,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(format!("pipe security: {}", last()));
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let activity = Arc::new(Mutex::new(Activity {
        active: 0,
        last: Some(Instant::now()),
    }));
    {
        let activity = Arc::clone(&activity);
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(500));
                let idle_now = activity
                    .lock()
                    .is_ok_and(|a| a.active == 0 && a.last.is_some_and(|t| t.elapsed() > idle));
                if idle_now {
                    on_idle();
                    return;
                }
            }
        });
    }
    let name = wide(pipe);
    let allow = allow.to_owned();
    let mut first = true;
    loop {
        // SAFETY: a NUL-terminated name and valid security attributes.
        let h = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX
                    | if first {
                        FILE_FLAG_FIRST_PIPE_INSTANCE
                    } else {
                        0
                    },
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                65_536,
                65_536,
                0,
                &raw const sa,
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(format!("{pipe}: {}", last()));
        }
        first = false;
        // SAFETY: a new handle this loop owns.
        let pipe_file = unsafe { File::from_raw_handle(h) };
        // SAFETY: an open pipe; no overlapped I/O.
        let connected =
            unsafe { ConnectNamedPipe(pipe_file.as_raw_handle(), std::ptr::null_mut()) } != 0
                || last().raw_os_error() == i32::try_from(ERROR_PIPE_CONNECTED).ok();
        if !connected {
            continue;
        }
        if let Ok(mut a) = activity.lock() {
            a.active += 1;
        }
        let (scope, allow, activity) = (Arc::clone(&scope), allow.clone(), Arc::clone(&activity));
        std::thread::spawn(move || {
            match connection(pipe_file, &scope, &allow) {
                Ok(()) => log("a restore connection ended"),
                Err(e) => log(&format!("restore helper: {e}")),
            }
            if let Ok(mut a) = activity.lock() {
                a.active -= 1;
                a.last = Some(Instant::now());
            }
        });
    }
}

fn connection(pipe: File, scope: &soor_helper::scope::Scope, allow: &str) -> Result<(), String> {
    let mut pid = 0u32;
    // SAFETY: an open pipe handle; `pid` is writable.
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &raw mut pid) } == 0 {
        return Err(format!("client process: {}", last()));
    }
    let client = open_process(pid, PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION)
        .map_err(|e| format!("client process: {e}"))?;
    let mut reply = PipeReply {
        pipe: pipe.try_clone().map_err(|e| e.to_string())?,
        client,
    };
    let check = pipe.try_clone().map_err(|e| e.to_string())?;
    let mut input = io::BufReader::new(pipe);
    // Impersonation needs data read from the pipe first: the client's
    // first request, kept in the buffer for the session.
    io::BufRead::fill_buf(&mut input).map_err(|e| format!("first request: {e}"))?;
    let user = pipe_client_user(&check).map_err(|e| format!("client user: {e}"))?;
    if user != allow {
        use soor_helper::restore::Reply;
        let _ = reply.line("no only the agent's service account may restore through the helper");
        return Err(format!("refused a client running as {user}"));
    }
    soor_helper::restore::session(
        &mut crate::winbeneath::System,
        scope,
        &mut input,
        &mut reply,
    )
}

/// `soor restore-helper`: as the `soor-restore` service, or with `pipe`
/// in a console (tests). Returns the process exit code.
pub fn run(config: &Path, pipe: Option<&str>, allow: Option<&str>) -> i32 {
    let allow = match allow.map(str::to_owned).map_or_else(|| sid_of(ACCOUNT), Ok) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("soor: the agent's account {ACCOUNT}: {e} (`soor install` creates it)");
            return 2;
        }
    };
    match pipe {
        Some(p) => match serve(config, p, &allow, Duration::MAX, || {}) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("soor: {e}");
                1
            }
        },
        None => {
            let _ = LOG.set(config.with_file_name("restore-helper.log"));
            std::panic::set_hook(Box::new(|info| log(&format!("panic: {info}"))));
            log("starting");
            service::run(config.to_path_buf(), allow)
        }
    }
}

mod service {
    use std::path::PathBuf;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use windows_sys::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, NO_ERROR};
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN,
        SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE,
        SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
        SetServiceStatus, StartServiceCtrlDispatcherW,
    };

    static ARGS: OnceLock<(PathBuf, String)> = OnceLock::new();
    static STATUS: AtomicUsize = AtomicUsize::new(0);

    fn report(state: SERVICE_STATUS_CURRENT_STATE) {
        let h = STATUS.load(Ordering::SeqCst) as SERVICE_STATUS_HANDLE;
        if h.is_null() {
            return;
        }
        let s = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING {
                windows_sys::Win32::System::Services::SERVICE_ACCEPT_STOP
            } else {
                0
            },
            dwWin32ExitCode: NO_ERROR,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 0,
        };
        // SAFETY: the handle the service manager gave this service.
        unsafe { SetServiceStatus(h, &s) };
    }

    /// Reports the service stopped and ends the process (a restore in
    /// progress is ended too; the agent reports it failed).
    fn stop_now() -> ! {
        super::log("stopping");
        report(SERVICE_STOPPED);
        std::process::exit(0);
    }

    unsafe extern "system" fn handler(
        control: u32,
        _event: u32,
        _data: *mut core::ffi::c_void,
        _context: *mut core::ffi::c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => stop_now(),
            SERVICE_CONTROL_INTERROGATE => NO_ERROR,
            _ => ERROR_CALL_NOT_IMPLEMENTED,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
        let name = super::wide(super::SERVICE);
        // SAFETY: a static handler; no context.
        let h = unsafe {
            RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(handler), std::ptr::null())
        };
        if h.is_null() {
            return;
        }
        STATUS.store(h as usize, Ordering::SeqCst);
        report(SERVICE_RUNNING);
        if let Some((config, allow)) = ARGS.get()
            && let Err(e) = super::serve(config, super::PIPE, allow, super::IDLE, || stop_now())
        {
            super::log(&format!("soor restore helper: {e}"));
        }
        stop_now();
    }

    pub fn run(config: PathBuf, allow: String) -> i32 {
        let _ = ARGS.set((config, allow));
        let mut name = super::wide(super::SERVICE);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: name.as_mut_ptr(),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW::default(),
        ];
        // SAFETY: a table ending in a null entry; blocks until the service
        // stops.
        if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
            eprintln!(
                "soor: `soor restore-helper` is started by the Windows service manager; for a test use --pipe"
            );
            return 2;
        }
        0
    }
}
