//! Resource limits of the agent: CPU and memory caps, idle I/O priority,
//! an upload bandwidth cap and pausing while the host is busy.
//!
//! - Windows: the process joins a Job Object with a hard CPU-rate cap and
//!   a memory cap, and runs in background mode (low CPU and I/O priority).
//! - Linux: the systemd unit `soor install` writes carries `CPUQuota=`,
//!   `MemoryMax=` and the I/O class (cgroups v2); started by hand, the
//!   agent lowers its own CPU (nice 10) and I/O (idle class) priority.
//! - Everywhere: uploads are paced to the bandwidth cap and pause while
//!   the host's CPU use is above `backoff_cpu_percent`.
//!
//! The OS calls are the only `unsafe` code of the agent; each says why it
//! is sound.
#![allow(unsafe_code)]

use std::time::{Duration, Instant};

use crate::config::Limits;

/// Longest a batch waits for a busy host before going on anyway.
pub const MAX_BACKOFF: Duration = Duration::from_secs(30);
const SAMPLE: Duration = Duration::from_secs(1);

/// Paces uploads to a byte rate.
pub struct Throttle {
    rate: Option<u64>,
    window_start: Instant,
    sent: u64,
}

impl Throttle {
    pub fn new(rate_bytes_per_s: Option<u64>) -> Self {
        Self {
            rate: rate_bytes_per_s,
            window_start: Instant::now(),
            sent: 0,
        }
    }

    /// Sleeps so that `bytes` more keep the average at the rate.
    pub fn wait(&mut self, bytes: u64) {
        let Some(rate) = self.rate.filter(|r| *r > 0) else {
            return;
        };
        // A fresh window after an idle spell, so a pause is not "saved up"
        // into a burst.
        if self.window_start.elapsed() > Duration::from_secs(10) {
            self.window_start = Instant::now();
            self.sent = 0;
        }
        self.sent = self.sent.saturating_add(bytes);
        let due = Duration::from_millis(self.sent.saturating_mul(1000) / rate);
        let elapsed = self.window_start.elapsed();
        if due > elapsed {
            std::thread::sleep(due - elapsed);
        }
    }
}

/// Busy and total CPU time of the host so far, in arbitrary units.
#[cfg(windows)]
fn cpu_times() -> Option<(u64, u64)> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::GetSystemTimes;
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut idle, mut kernel, mut user) = (zero, zero, zero);
    // SAFETY: GetSystemTimes only writes the three FILETIME structs it is
    // given, which live on this stack frame for the whole call.
    let ok = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) };
    if ok == 0 {
        return None;
    }
    let v = |f: FILETIME| (u64::from(f.dwHighDateTime) << 32) | u64::from(f.dwLowDateTime);
    // Kernel time includes idle time.
    let total = v(kernel).saturating_add(v(user));
    Some((total.saturating_sub(v(idle)), total))
}

#[cfg(target_os = "linux")]
fn cpu_times() -> Option<(u64, u64)> {
    let stat = std::fs::read_to_string("/proc/stat").ok()?;
    let line = stat.lines().find(|l| l.starts_with("cpu "))?;
    let v: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse().ok())
        .collect();
    let total: u64 = v.iter().sum();
    // idle + iowait
    let idle = v.get(3).copied().unwrap_or(0) + v.get(4).copied().unwrap_or(0);
    Some((total.saturating_sub(idle), total))
}

#[cfg(not(any(windows, target_os = "linux")))]
fn cpu_times() -> Option<(u64, u64)> {
    None
}

/// The host's CPU use over `over`, in percent.
pub fn host_cpu_percent(over: Duration) -> Option<u8> {
    let (b0, t0) = cpu_times()?;
    std::thread::sleep(over);
    let (b1, t1) = cpu_times()?;
    let total = t1.saturating_sub(t0);
    if total == 0 {
        return Some(0);
    }
    let pct = b1.saturating_sub(b0).saturating_mul(100) / total;
    Some(u8::try_from(pct.min(100)).unwrap_or(100))
}

/// Pauses while the host is busier than the threshold.
pub struct Backoff {
    threshold: Option<u8>,
}

impl Backoff {
    pub fn new(threshold: Option<u8>) -> Self {
        Self { threshold }
    }

    /// Waits (up to [`MAX_BACKOFF`]) while the host's CPU use is above the
    /// threshold. Returns how long it waited.
    pub fn pause_while_busy(&self) -> Duration {
        let Some(t) = self.threshold else {
            return Duration::ZERO;
        };
        let start = Instant::now();
        while start.elapsed() < MAX_BACKOFF {
            match host_cpu_percent(SAMPLE) {
                Some(p) if p > t => {}
                _ => break,
            }
        }
        let waited = start.elapsed();
        if waited > SAMPLE * 2 {
            tracing::info!(waited_s = waited.as_secs(), "host busy; uploads paused");
        }
        waited
    }
}

/// Applies the OS-level limits to this process. Returns what was applied,
/// for the log.
pub fn apply_process(l: &Limits) -> Vec<String> {
    let mut done = Vec::new();
    os::apply(l, &mut done);
    done
}

#[cfg(windows)]
mod os {
    use std::ptr::null;

    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
        JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT_JOB_MEMORY,
        JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectCpuRateControlInformation, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, PROCESS_MODE_BACKGROUND_BEGIN, SetPriorityClass,
    };

    use crate::config::Limits;

    pub fn apply(l: &Limits, done: &mut Vec<String>) {
        if l.io_idle {
            // SAFETY: the pseudo-handle of the current process is always
            // valid; the call only changes this process's priority.
            let ok =
                unsafe { SetPriorityClass(GetCurrentProcess(), PROCESS_MODE_BACKGROUND_BEGIN) };
            if ok != 0 {
                done.push("background CPU and I/O priority".into());
            } else {
                tracing::warn!("could not lower the agent's I/O priority");
            }
        }
        if l.cpu_millicores.is_none() && l.memory_mb.is_none() {
            return;
        }
        // SAFETY: no security attributes and no name: an anonymous job.
        let job = unsafe { CreateJobObjectW(null(), null()) };
        if job.is_null() {
            tracing::warn!("could not create a job object; CPU and memory caps not applied");
            return;
        }
        if let Some(mc) = l.cpu_millicores {
            let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
            let cores_milli = u64::try_from(cores).unwrap_or(1).saturating_mul(1000);
            // In 1/100 of a percent of all processors, 1 to 10,000.
            let rate = (u64::from(mc).saturating_mul(10_000) / cores_milli).clamp(1, 10_000);
            let mut info: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION =
                // SAFETY: a plain C struct; all-zero is a valid value.
                unsafe { std::mem::zeroed() };
            info.ControlFlags =
                JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
            info.Anonymous.CpuRate = u32::try_from(rate).unwrap_or(10_000);
            // SAFETY: `info` is the struct this information class expects
            // and outlives the call; `job` is the handle created above.
            let ok = unsafe {
                SetInformationJobObject(
                    job,
                    JobObjectCpuRateControlInformation,
                    (&raw const info).cast(),
                    u32::try_from(size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>()).unwrap_or(0),
                )
            };
            if ok != 0 {
                done.push(format!("CPU capped at {:.1} cores", f64::from(mc) / 1000.0));
            } else {
                tracing::warn!("could not cap the agent's CPU");
            }
        }
        if let Some(mb) = l.memory_mb {
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION =
                // SAFETY: a plain C struct; all-zero is a valid value.
                unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_JOB_MEMORY;
            info.JobMemoryLimit =
                usize::try_from(mb.saturating_mul(1024 * 1024)).unwrap_or(usize::MAX);
            // SAFETY: as above, for the extended limit class.
            let ok = unsafe {
                SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    (&raw const info).cast(),
                    u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).unwrap_or(0),
                )
            };
            if ok != 0 {
                done.push(format!("memory capped at {mb} MB"));
            } else {
                tracing::warn!("could not cap the agent's memory");
            }
        }
        // SAFETY: both handles are valid: the job created above and the
        // current-process pseudo-handle.
        let ok = unsafe { AssignProcessToJobObject(job, GetCurrentProcess()) };
        if ok == 0 {
            tracing::warn!(
                "could not put the agent in its job object; CPU and memory caps not applied"
            );
            done.retain(|d| !d.contains("capped"));
            // SAFETY: closing the job handle we own.
            unsafe { CloseHandle(job) };
        }
        // On success the handle stays open for the life of the process:
        // closing it is harmless (the job lives while it has a process),
        // keeping it avoids relying on that.
    }
}

#[cfg(target_os = "linux")]
mod os {
    use crate::config::Limits;

    pub fn apply(l: &Limits, done: &mut Vec<String>) {
        // CPU and memory caps come from the systemd unit (cgroups v2).
        if l.io_idle {
            // SAFETY: setpriority on our own process (who = 0) with a nice
            // value; it touches no memory.
            let ok = unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 10) };
            if ok == 0 {
                done.push("nice 10".into());
            }
            // IOPRIO_CLASS_IDLE (3) << IOPRIO_CLASS_SHIFT (13), for this
            // process (IOPRIO_WHO_PROCESS = 1, who = 0).
            // SAFETY: ioprio_set takes three integers and touches no memory.
            let r = unsafe { libc::syscall(libc::SYS_ioprio_set, 1, 0, 3 << 13) };
            if r == 0 {
                done.push("idle I/O class".into());
            }
        }
        if l.cpu_millicores.is_some() || l.memory_mb.is_some() {
            done.push("CPU and memory caps from the systemd unit".into());
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod os {
    use crate::config::Limits;

    pub fn apply(_l: &Limits, _done: &mut Vec<String>) {}
}

/// The systemd lines for the limits (`CPUQuota=`, `MemoryMax=`, I/O class).
pub fn systemd_lines(l: &Limits) -> String {
    let mut s = String::new();
    if let Some(mc) = l.cpu_millicores {
        // Percent of one core.
        s.push_str(&format!("CPUQuota={}%\n", (u64::from(mc) / 10).max(1)));
    }
    if let Some(mb) = l.memory_mb {
        s.push_str(&format!("MemoryMax={mb}M\n"));
    }
    s.push_str("Nice=10\n");
    if l.io_idle {
        s.push_str("IOSchedulingClass=idle\n");
    }
    s
}
