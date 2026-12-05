//! The agent as a Windows service: `soor install` registers it to start
//! with the system and to be restarted whenever it stops with an error.
//! That is also how it comes back after installing a pushed update: it
//! stops with the service-specific code 75 and the service manager starts
//! the new binary. With no console, it logs to `<state>/logs/soor.log`.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The service's name.
pub const NAME: &str = "soor";
pub const DISPLAY: &str = "SOOR backup agent";
pub const DESCRIPTION: &str = "Backs this machine up to its SOOR cluster.";
/// Restart delays after a failure (ms): two quick restarts, then a minute.
pub const RESTART_DELAYS_MS: [u32; 3] = [5_000, 5_000, 60_000];
/// Failures are forgotten after a day without one.
pub const RESET_SECS: u32 = 86_400;
/// The agent service's account (a virtual account; Backup Operators).
pub const ACCOUNT: &str = r"NT SERVICE\soor";
/// All the agent service's process may hold: reading every file, not
/// writing them.
pub const AGENT_PRIVILEGES: [&str; 2] = ["SeBackupPrivilege", "SeChangeNotifyPrivilege"];
/// The restore helper's service.
pub const SERVICE_RESTORE: &str = "soor-restore";
pub const RESTORE_DISPLAY: &str = "SOOR restore helper";
pub const RESTORE_PRIVILEGES: [&str; 3] = [
    "SeRestorePrivilege",
    "SeBackupPrivilege",
    "SeChangeNotifyPrivilege",
];

/// The restore helper's command line.
pub fn restore_command_line(exe: &Path, config: &Path) -> String {
    format!(
        "\"{}\" restore-helper --config \"{}\"",
        exe.display(),
        config.display()
    )
}

/// Who may do what with the restore helper's service: SYSTEM and
/// administrators as usual, interactive and service users may look, and
/// the agent's account `sid` may also start it.
pub fn restore_service_sddl(sid: &str) -> String {
    format!(
        "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;CCLCSWRPLOCRRC;;;{sid})"
    )
}

/// `ERROR_SERVICE_SPECIFIC_ERROR`: the service-specific code says why.
const SERVICE_SPECIFIC: u32 = 1066;

/// The command line the service runs.
pub fn command_line(exe: &Path, config: &Path) -> String {
    format!(
        "\"{}\" service --config \"{}\"",
        exe.display(),
        config.display()
    )
}

/// The same registration as `sc.exe` commands (`soor install --print`).
pub fn sc_commands(exe: &Path, config: &Path, dirs: &[PathBuf]) -> String {
    let bin = command_line(exe, config).replace('"', "\\\"");
    let restore = restore_command_line(exe, config).replace('"', "\\\"");
    let grants: String = dirs
        .iter()
        .map(|d| {
            format!(
                "icacls \"{}\" /grant \"{ACCOUNT}:(OI)(CI)M\" /T\n",
                d.display()
            )
        })
        .collect();
    let actions: Vec<String> = RESTART_DELAYS_MS
        .iter()
        .map(|d| format!("restart/{d}"))
        .collect();
    format!(
        "sc.exe create {NAME} binPath= \"{bin}\" start= auto obj= \"{ACCOUNT}\" DisplayName= \"{DISPLAY}\"\n\
         sc.exe description {NAME} \"{DESCRIPTION}\"\n\
         sc.exe failure {NAME} reset= {RESET_SECS} actions= {}\n\
         sc.exe failureflag {NAME} 1\n\
         sc.exe privs {NAME} {}\n\
         rem add {ACCOUNT} to the local Backup Operators group (S-1-5-32-551)\n\
         net localgroup \"Backup Operators\" \"{ACCOUNT}\" /add\n\
         rem grant {ACCOUNT} \"Log on as a service\" (SeServiceLogonRight) in secpol.msc where the system does not\n\
         {grants}\
         icacls \"{}\" /inheritance:r /grant:r *S-1-5-18:F *S-1-5-32-544:F \"{ACCOUNT}:R\"\n\
         sc.exe create {restore_name} binPath= \"{restore}\" start= demand DisplayName= \"{RESTORE_DISPLAY}\"\n\
         sc.exe privs {restore_name} {}\n\
         rem SID: the line `sc.exe showsid {NAME}` prints\n\
         sc.exe sdset {restore_name} \"{}\"\n\
         sc.exe start {NAME}\n",
        actions.join("/"),
        AGENT_PRIVILEGES.join("/"),
        config.display(),
        RESTORE_PRIVILEGES.join("/"),
        restore_service_sddl(r"<SID of NT SERVICE\soor>"),
        restore_name = SERVICE_RESTORE,
    )
}

/// The service's exit codes for how the agent ended: (Win32 code,
/// service-specific code). Anything but a requested stop is a failure, so
/// the service manager starts it again (after an update: the new binary).
pub fn exit_codes(r: &Result<(), crate::Error>) -> (u32, u32) {
    match r {
        Ok(()) => (0, 0),
        Err(crate::Error::Updated(_)) => {
            (SERVICE_SPECIFIC, crate::update::RESTART_EXIT.unsigned_abs())
        }
        Err(_) => (SERVICE_SPECIFIC, 1),
    }
}

/// Largest log file before it is moved to `<name>.1` (replacing the last).
pub const LOG_MAX: u64 = 10 * 1024 * 1024;

/// An append-only log file kept to two files of at most [`LOG_MAX`].
pub struct LogFile {
    path: PathBuf,
    max: u64,
    file: Mutex<Option<(File, u64)>>,
}

impl LogFile {
    pub fn new(path: PathBuf, max: u64) -> Self {
        Self {
            path,
            max,
            file: Mutex::new(None),
        }
    }

    fn open(&self) -> std::io::Result<(File, u64)> {
        if let Some(d) = self.path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        let len = f.metadata()?.len();
        Ok((f, len))
    }

    fn append(&self, b: &[u8]) -> std::io::Result<()> {
        let mut g = self
            .file
            .lock()
            .map_err(|_| std::io::Error::other("log lock poisoned"))?;
        if g.is_none() {
            *g = Some(self.open()?);
        }
        if let Some((_, len)) = g.as_ref()
            && *len > 0
            && len + b.len() as u64 > self.max
        {
            *g = None;
            let mut old = self.path.as_os_str().to_owned();
            old.push(".1");
            let _ = std::fs::remove_file(&old);
            std::fs::rename(&self.path, &old)?;
            *g = Some(self.open()?);
        }
        if let Some((f, len)) = g.as_mut() {
            f.write_all(b)?;
            *len += b.len() as u64;
        }
        Ok(())
    }
}

/// One write to a [`LogFile`].
pub struct LogWriter<'a>(&'a LogFile);

impl Write for LogWriter<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.append(b)?;
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogFile {
    type Writer = LogWriter<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(self)
    }
}

#[cfg(windows)]
pub use imp::{install, run_service};

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};

    use windows_sys::Win32::Foundation::{
        ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_EXISTS,
        GetLastError, LocalFree, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::NetManagement::{
        LOCALGROUP_MEMBERS_INFO_0, NetLocalGroupAddMembers,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, CreateServiceW,
        OpenSCManagerW, OpenServiceW, RegisterServiceCtrlHandlerExW, SC_ACTION, SC_ACTION_RESTART,
        SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SERVICE_ACCEPT_SHUTDOWN,
        SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION,
        SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
        SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, SERVICE_CONTROL_INTERROGATE,
        SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_DEMAND_START, SERVICE_DESCRIPTIONW,
        SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONS_FLAG, SERVICE_FAILURE_ACTIONSW,
        SERVICE_REQUIRED_PRIVILEGES_INFOW, SERVICE_RUNNING, SERVICE_STATUS,
        SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, SERVICE_STOPPED,
        SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceObjectSecurity,
        SetServiceStatus, StartServiceCtrlDispatcherW, StartServiceW,
    };

    use super::{DESCRIPTION, DISPLAY, NAME, RESET_SECS, RESTART_DELAYS_MS};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    /// Closes a service handle when dropped.
    struct Handle(SC_HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: a handle this module opened, closed once.
                unsafe { CloseServiceHandle(self.0) };
            }
        }
    }

    fn last_error() -> u32 {
        // SAFETY: reads the calling thread's last error.
        unsafe { GetLastError() }
    }

    /// Creates a service, or updates one that exists: its command line,
    /// start type and account (`None`: LocalSystem).
    fn register(
        scm: &Handle,
        name: &str,
        display: &str,
        cmd: &str,
        start: u32,
        account: Option<&str>,
    ) -> Result<Handle, String> {
        let (name_w, display_w, cmd_w) = (wide(name), wide(display), wide(cmd));
        let account_w = account.map(wide);
        let acc = account_w.as_ref().map_or(std::ptr::null(), |a| a.as_ptr());
        // SAFETY: valid NUL-terminated strings; nulls where optional (no
        // group, tag, dependencies; no password: virtual accounts and
        // LocalSystem have none).
        let svc = Handle(unsafe {
            CreateServiceW(
                scm.0,
                name_w.as_ptr(),
                display_w.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                start,
                SERVICE_ERROR_NORMAL,
                cmd_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                acc,
                std::ptr::null(),
            )
        });
        if !svc.0.is_null() {
            return Ok(svc);
        }
        let e = last_error();
        if e != ERROR_SERVICE_EXISTS {
            return Err(format!("cannot create the {name} service (error {e})"));
        }
        // SAFETY: as above.
        let svc = Handle(unsafe { OpenServiceW(scm.0, name_w.as_ptr(), SERVICE_ALL_ACCESS) });
        if svc.0.is_null() {
            return Err(format!(
                "cannot open the {name} service (error {})",
                last_error()
            ));
        }
        // An existing LocalSystem service moves to the account given.
        let local_system = wide("LocalSystem");
        let acc = account_w
            .as_ref()
            .map_or(local_system.as_ptr(), |a| a.as_ptr());
        // SAFETY: as above; nulls keep the other settings.
        let ok = unsafe {
            ChangeServiceConfigW(
                svc.0,
                SERVICE_WIN32_OWN_PROCESS,
                start,
                SERVICE_ERROR_NORMAL,
                cmd_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                acc,
                std::ptr::null(),
                display_w.as_ptr(),
            )
        };
        if ok == 0 {
            return Err(format!(
                "cannot update the {name} service (error {})",
                last_error()
            ));
        }
        Ok(svc)
    }

    /// The only privileges the service's process may hold.
    fn require_privileges(svc: &Handle, privileges: &[&str]) -> Result<(), String> {
        let mut multi: Vec<u16> = privileges
            .iter()
            .flat_map(|p| p.encode_utf16().chain([0]))
            .chain([0])
            .collect();
        let info = SERVICE_REQUIRED_PRIVILEGES_INFOW {
            pmszRequiredPrivileges: multi.as_mut_ptr(),
        };
        // SAFETY: a double-NUL-terminated list that outlives the call.
        if unsafe {
            ChangeServiceConfig2W(
                svc.0,
                SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
                (&raw const info).cast(),
            )
        } == 0
        {
            return Err(format!(
                "cannot limit the service's privileges (error {})",
                last_error()
            ));
        }
        Ok(())
    }

    /// Lets `sid` start (and query) the restore helper's service.
    fn allow_start(svc: &Handle, sid: &str) -> Result<(), String> {
        let sddl = wide(&super::restore_service_sddl(sid));
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: a NUL-terminated SDDL string; `sd` is freed below.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &raw mut sd,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(format!("service security (error {})", last_error()));
        }
        // SAFETY: a valid descriptor from the call above.
        let ok = unsafe { SetServiceObjectSecurity(svc.0, DACL_SECURITY_INFORMATION, sd) };
        // SAFETY: allocated by the conversion above.
        unsafe { LocalFree(sd.cast()) };
        if ok == 0 {
            return Err(format!(
                "cannot set who may start the restore helper (error {})",
                last_error()
            ));
        }
        Ok(())
    }

    /// Adds `sid` to the local Backup Operators group (S-1-5-32-551; its
    /// name depends on the system language).
    fn add_to_backup_operators(sid: &str) -> Result<(), String> {
        let group = crate::winrestore::account_of("S-1-5-32-551")
            .map_err(|e| format!("Backup Operators: {e}"))?;
        let sid_w = wide(sid);
        let mut psid: PSID = std::ptr::null_mut();
        // SAFETY: a NUL-terminated SID string; `psid` is freed below.
        if unsafe { ConvertStringSidToSidW(sid_w.as_ptr(), &raw mut psid) } == 0 {
            return Err(format!("bad SID {sid}"));
        }
        let member = LOCALGROUP_MEMBERS_INFO_0 { lgrmi0_sid: psid };
        let group_w = wide(&group);
        // SAFETY: one member entry pointing at a valid SID.
        let r = unsafe {
            NetLocalGroupAddMembers(
                std::ptr::null(),
                group_w.as_ptr(),
                0,
                (&raw const member).cast(),
                1,
            )
        };
        // SAFETY: allocated by ConvertStringSidToSidW.
        unsafe { LocalFree(psid.cast()) };
        // ERROR_MEMBER_IN_ALIAS: already a member.
        if r != 0 && r != 1378 {
            return Err(format!(
                "cannot add the service account to {group} (error {r})"
            ));
        }
        Ok(())
    }

    /// Grants "Log on as a service" to `sid`. Windows normally gives it
    /// to every virtual service account (through `NT SERVICE\ALL
    /// SERVICES`), but not every system does.
    fn grant_service_logon(sid: &str) -> Result<(), String> {
        use windows_sys::Win32::Security::Authentication::Identity::{
            LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING, LsaAddAccountRights, LsaClose,
            LsaNtStatusToWinError, LsaOpenPolicy, POLICY_CREATE_ACCOUNT, POLICY_LOOKUP_NAMES,
        };
        let sid_w = wide(sid);
        let mut psid: PSID = std::ptr::null_mut();
        // SAFETY: a NUL-terminated SID string; `psid` is freed below.
        if unsafe { ConvertStringSidToSidW(sid_w.as_ptr(), &raw mut psid) } == 0 {
            return Err(format!("bad SID {sid}"));
        }
        // SAFETY: an all-zero LSA_OBJECT_ATTRIBUTES is what the call wants.
        let oa: LSA_OBJECT_ATTRIBUTES = unsafe { std::mem::zeroed() };
        let mut policy: isize = 0;
        // SAFETY: local system (null name); `policy` receives a handle
        // closed below.
        let st = unsafe {
            LsaOpenPolicy(
                std::ptr::null(),
                &raw const oa,
                u32::try_from(POLICY_CREATE_ACCOUNT | POLICY_LOOKUP_NAMES).unwrap_or(0),
                &raw mut policy,
            )
        };
        let r = if st < 0 {
            // SAFETY: a plain conversion of a status code.
            Err(format!(
                "cannot open the security policy (error {})",
                unsafe { LsaNtStatusToWinError(st) }
            ))
        } else {
            let mut right: Vec<u16> = "SeServiceLogonRight".encode_utf16().collect();
            let bytes = u16::try_from(right.len() * 2).unwrap_or(0);
            let us = LSA_UNICODE_STRING {
                Length: bytes,
                MaximumLength: bytes,
                Buffer: right.as_mut_ptr(),
            };
            // SAFETY: an open policy, a valid SID and one right.
            let st = unsafe { LsaAddAccountRights(policy, psid, &raw const us, 1) };
            // SAFETY: opened above.
            unsafe { LsaClose(policy) };
            if st < 0 {
                // SAFETY: a plain conversion of a status code.
                Err(format!(
                    "cannot grant \"Log on as a service\" (error {})",
                    unsafe { LsaNtStatusToWinError(st) }
                ))
            } else {
                Ok(())
            }
        };
        // SAFETY: allocated by ConvertStringSidToSidW.
        unsafe { LocalFree(psid.cast()) };
        r
    }

    fn icacls(args: &[&std::ffi::OsStr]) -> Result<(), String> {
        let st = std::process::Command::new("icacls")
            .args(args)
            .output()
            .map_err(|e| format!("icacls: {e}"))?;
        if !st.status.success() {
            return Err(format!(
                "icacls {}: {}",
                args.iter()
                    .map(|a| a.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join(" "),
                String::from_utf8_lossy(&st.stdout).trim()
            ));
        }
        Ok(())
    }

    /// Registers (or updates) the agent service, running as
    /// `NT SERVICE\soor` in Backup Operators without the restore privilege,
    /// and the restore helper's service (started on demand); gives the
    /// account its directories and a read-only configuration; starts the
    /// agent. Needs an administrator.
    pub fn install(exe: &Path, config: &Path, dirs: &[PathBuf]) -> Result<(), String> {
        // SAFETY: null machine and database: the local service manager.
        let scm = Handle(unsafe {
            OpenSCManagerW(
                std::ptr::null(),
                std::ptr::null(),
                SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
            )
        });
        if scm.0.is_null() {
            return Err(format!(
                "cannot open the service manager (error {}): run this as an administrator",
                last_error()
            ));
        }
        let svc = register(
            &scm,
            NAME,
            DISPLAY,
            &super::command_line(exe, config),
            SERVICE_AUTO_START,
            Some(super::ACCOUNT),
        )?;
        require_privileges(&svc, &super::AGENT_PRIVILEGES)?;
        let sid = crate::winrestore::sid_of(super::ACCOUNT)
            .map_err(|e| format!("{}: {e}", super::ACCOUNT))?;
        add_to_backup_operators(&sid)?;
        grant_service_logon(&sid)?;
        let grant = format!("{}:(OI)(CI)M", super::ACCOUNT);
        for d in dirs {
            std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
            icacls(&[
                d.as_os_str(),
                "/grant".as_ref(),
                grant.as_ref(),
                "/T".as_ref(),
                "/Q".as_ref(),
            ])?;
        }
        // The account reads its configuration and cannot change it (the
        // restore helper trusts what it says).
        let read = format!("{}:R", super::ACCOUNT);
        icacls(&[
            config.as_os_str(),
            "/inheritance:r".as_ref(),
            "/grant:r".as_ref(),
            "*S-1-5-18:F".as_ref(),
            "*S-1-5-32-544:F".as_ref(),
            read.as_ref(),
        ])?;
        let helper = register(
            &scm,
            crate::winrestore::SERVICE,
            super::RESTORE_DISPLAY,
            &super::restore_command_line(exe, config),
            SERVICE_DEMAND_START,
            None,
        )?;
        require_privileges(&helper, &super::RESTORE_PRIVILEGES)?;
        allow_start(&helper, &sid)?;
        let mut text = wide(DESCRIPTION);
        let d = SERVICE_DESCRIPTIONW {
            lpDescription: text.as_mut_ptr(),
        };
        let mut actions: Vec<SC_ACTION> = RESTART_DELAYS_MS
            .iter()
            .map(|&ms| SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: ms,
            })
            .collect();
        let fa = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: RESET_SECS,
            lpRebootMsg: std::ptr::null_mut(),
            lpCommand: std::ptr::null_mut(),
            cActions: u32::try_from(actions.len()).unwrap_or(0),
            lpsaActions: actions.as_mut_ptr(),
        };
        // Stopping with an error code counts as a failure, not only crashes.
        let flag = SERVICE_FAILURE_ACTIONS_FLAG {
            fFailureActionsOnNonCrashFailures: 1,
        };
        // SAFETY: each structure lives across its call and matches its
        // information level.
        let set = unsafe {
            ChangeServiceConfig2W(svc.0, SERVICE_CONFIG_DESCRIPTION, (&raw const d).cast()) != 0
                && ChangeServiceConfig2W(
                    svc.0,
                    SERVICE_CONFIG_FAILURE_ACTIONS,
                    (&raw const fa).cast(),
                ) != 0
                && ChangeServiceConfig2W(
                    svc.0,
                    SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
                    (&raw const flag).cast(),
                ) != 0
        };
        if !set {
            return Err(format!(
                "cannot set the service's restart actions (error {})",
                last_error()
            ));
        }
        // SAFETY: no arguments.
        if unsafe { StartServiceW(svc.0, 0, std::ptr::null()) } == 0 {
            let e = last_error();
            if e != ERROR_SERVICE_ALREADY_RUNNING {
                return Err(format!("installed, but it did not start (error {e})"));
            }
        }
        Ok(())
    }

    static CONFIG: OnceLock<PathBuf> = OnceLock::new();
    static STOP: OnceLock<Arc<tokio::sync::Notify>> = OnceLock::new();
    static STATUS: AtomicUsize = AtomicUsize::new(0);

    fn stop() -> Arc<tokio::sync::Notify> {
        Arc::clone(STOP.get_or_init(|| Arc::new(tokio::sync::Notify::new())))
    }

    fn report(state: SERVICE_STATUS_CURRENT_STATE, win32: u32, specific: u32) {
        let h = STATUS.load(Ordering::SeqCst) as SERVICE_STATUS_HANDLE;
        if h.is_null() {
            return;
        }
        let s = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: if state == SERVICE_RUNNING {
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
            } else {
                0
            },
            dwWin32ExitCode: win32,
            dwServiceSpecificExitCode: specific,
            dwCheckPoint: 0,
            dwWaitHint: if state == SERVICE_STOP_PENDING {
                60_000
            } else {
                0
            },
        };
        // SAFETY: the handle the service manager gave this service.
        unsafe { SetServiceStatus(h, &s) };
    }

    unsafe extern "system" fn handler(
        control: u32,
        _event: u32,
        _data: *mut core::ffi::c_void,
        _context: *mut core::ffi::c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                report(SERVICE_STOP_PENDING, 0, 0);
                stop().notify_one();
                NO_ERROR
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR,
            _ => ERROR_CALL_NOT_IMPLEMENTED,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
        let name = wide(NAME);
        // SAFETY: a static handler; no context.
        let h = unsafe {
            RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(handler), std::ptr::null())
        };
        if h.is_null() {
            return;
        }
        STATUS.store(h as usize, Ordering::SeqCst);
        report(SERVICE_RUNNING, 0, 0);
        let s = stop();
        let r =
            crate::cli::run_daemon_until(CONFIG.get().map(PathBuf::as_path), true, async move {
                s.notified().await;
                tracing::info!("stopping");
            });
        match &r {
            Ok(()) => {}
            Err(crate::Error::Updated(v)) => {
                tracing::warn!(version = %v, "updated; the service manager starts the new binary");
            }
            Err(e) => tracing::error!(error = %e, "alert: the agent stopped"),
        }
        let (win32, specific) = super::exit_codes(&r);
        report(SERVICE_STOPPED, win32, specific);
    }

    /// Runs as the service (`soor service`, started by the service
    /// manager only). Returns the process exit code.
    pub fn run_service(config: PathBuf) -> i32 {
        let _ = CONFIG.set(config);
        let mut name = wide(NAME);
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
                "soor: `soor service` is started by the Windows service manager (error {}); in a console use `soor run`",
                last_error()
            );
            return 2;
        }
        0
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn an_update_or_an_error_is_a_failure_the_service_manager_restarts() {
        assert_eq!(exit_codes(&Ok(())), (0, 0));
        assert_eq!(
            exit_codes(&Err(crate::Error::Updated("1.2.3".into()))),
            (1066, 75)
        );
        assert_eq!(exit_codes(&Err(crate::Error::Usage("x".into()))), (1066, 1));
    }

    #[test]
    fn the_printed_registration_restarts_after_failures() {
        let s = sc_commands(
            Path::new(r"C:\Program Files\SOOR\soor.exe"),
            Path::new(r"C:\ProgramData\SOOR\soor.toml"),
            &[PathBuf::from(r"C:\ProgramData\SOOR\state")],
        );
        assert!(
            s.contains(r#"binPath= "\"C:\Program Files\SOOR\soor.exe\" service --config \"C:\ProgramData\SOOR\soor.toml\"""#),
            "{s}"
        );
        assert!(
            s.contains("actions= restart/5000/restart/5000/restart/60000"),
            "{s}"
        );
        assert!(s.contains("failureflag soor 1"), "{s}");
        // A virtual account that reads everything and writes nothing more;
        // restores through the on-demand helper.
        assert!(s.contains(r#"obj= "NT SERVICE\soor""#), "{s}");
        assert!(
            s.contains("sc.exe privs soor SeBackupPrivilege/SeChangeNotifyPrivilege"),
            "{s}"
        );
        assert!(
            s.contains(
                r#"icacls "C:\ProgramData\SOOR\state" /grant "NT SERVICE\soor:(OI)(CI)M" /T"#
            ),
            "{s}"
        );
        assert!(
            s.contains(r#"sc.exe create soor-restore binPath= "\"C:\Program Files\SOOR\soor.exe\" restore-helper --config \"C:\ProgramData\SOOR\soor.toml\"" start= demand"#),
            "{s}"
        );
        assert!(
            s.contains("sc.exe privs soor-restore SeRestorePrivilege/SeBackupPrivilege/SeChangeNotifyPrivilege"),
            "{s}"
        );
    }

    #[test]
    fn the_log_file_rolls_over_to_one_older_file() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("logs").join("soor.log");
        let log = LogFile::new(p.clone(), 10);
        let mut w = tracing_subscriber::fmt::MakeWriter::make_writer(&log);
        w.write_all(b"aaaaaa").unwrap();
        w.write_all(b"bbbb").unwrap();
        w.write_all(b"cccccc").unwrap();
        w.write_all(b"dd").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"ccccccdd");
        assert_eq!(
            std::fs::read(d.path().join("logs").join("soor.log.1")).unwrap(),
            b"aaaaaabbbb"
        );
    }
}
