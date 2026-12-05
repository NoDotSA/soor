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
pub fn sc_commands(exe: &Path, config: &Path) -> String {
    let bin = command_line(exe, config).replace('"', "\\\"");
    let actions: Vec<String> = RESTART_DELAYS_MS
        .iter()
        .map(|d| format!("restart/{d}"))
        .collect();
    format!(
        "sc.exe create {NAME} binPath= \"{bin}\" start= auto DisplayName= \"{DISPLAY}\"\n\
         sc.exe description {NAME} \"{DESCRIPTION}\"\n\
         sc.exe failure {NAME} reset= {RESET_SECS} actions= {}\n\
         sc.exe failureflag {NAME} 1\n\
         sc.exe start {NAME}\n",
        actions.join("/")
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
        GetLastError, NO_ERROR,
    };
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, CreateServiceW,
        OpenSCManagerW, OpenServiceW, RegisterServiceCtrlHandlerExW, SC_ACTION, SC_ACTION_RESTART,
        SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SERVICE_ACCEPT_SHUTDOWN,
        SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION,
        SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
        SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONS_FLAG,
        SERVICE_FAILURE_ACTIONSW, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE,
        SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW,
        SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW, StartServiceW,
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

    /// Registers (or updates) the service, sets it to restart after
    /// failures, and starts it. Needs an administrator.
    pub fn install(exe: &Path, config: &Path) -> Result<(), String> {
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
        let name = wide(NAME);
        let display = wide(DISPLAY);
        let cmd = wide(&super::command_line(exe, config));
        // SAFETY: valid NUL-terminated strings; nulls where optional (no
        // group, tag, dependencies; LocalSystem, no password).
        let mut svc = Handle(unsafe {
            CreateServiceW(
                scm.0,
                name.as_ptr(),
                display.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                cmd.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            )
        });
        if svc.0.is_null() {
            let e = last_error();
            if e != ERROR_SERVICE_EXISTS {
                return Err(format!("cannot create the service (error {e})"));
            }
            // SAFETY: as above.
            svc = Handle(unsafe { OpenServiceW(scm.0, name.as_ptr(), SERVICE_ALL_ACCESS) });
            if svc.0.is_null() {
                return Err(format!("cannot open the service (error {})", last_error()));
            }
            // SAFETY: as above; nulls keep the other settings.
            let ok = unsafe {
                ChangeServiceConfigW(
                    svc.0,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    cmd.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    display.as_ptr(),
                )
            };
            if ok == 0 {
                return Err(format!(
                    "cannot update the service (error {})",
                    last_error()
                ));
            }
        }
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
