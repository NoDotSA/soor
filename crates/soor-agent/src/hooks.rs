//! Application hooks around a group's backup, and the watchdog that makes
//! sure post hooks ("unfreeze") run even if the agent dies.
//!
//! Before the first pre hook of a group the agent:
//! 1. writes the group's post hooks to `hooks-pending` in its state
//!    directory, and
//! 2. starts a watchdog (`soor hook-watchdog`, the same binary) holding the
//!    read end of a pipe.
//!
//! When the group is done the agent runs the post hooks itself, tells the
//! watchdog "done" and removes the file. If the agent dies, the pipe closes
//! without "done" and the watchdog runs the post hooks. If both die (a
//! service manager killing the whole process group), the agent runs what
//! `hooks-pending` still lists when it next starts.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::Error;

/// Post hooks not yet run, in the state directory.
pub const PENDING: &str = "hooks-pending";
const DONE: &[u8] = b"done\n";

/// One hook to run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hook {
    pub command: String,
    pub timeout_ms: u64,
    /// Extra environment (`SOOR_HOOK`, `SOOR_FOLDER`, `SOOR_PRIORITY`).
    pub env: Vec<(String, String)>,
}

fn shell(command: &str) -> Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // cmd parses its own command line: pass the command as written.
        let mut c = Command::new("cmd");
        c.arg("/D")
            .arg("/S")
            .arg("/C")
            .raw_arg(format!("\"{command}\""));
        c
    }
    #[cfg(not(windows))]
    {
        let mut c = Command::new("sh");
        c.arg("-c").arg(command);
        c
    }
}

/// Runs a hook through the system shell, killing it after its timeout.
pub fn run(h: &Hook) -> Result<(), String> {
    let mut cmd = shell(&h.command);
    cmd.stdin(Stdio::null());
    for (k, v) in &h.env {
        cmd.env(k, v);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("`{}` did not start: {e}", h.command))?;
    let deadline = Instant::now() + Duration::from_millis(h.timeout_ms);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => return Err(format!("`{}` failed: {status}", h.command)),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "`{}` was stopped after {} s",
                    h.command,
                    h.timeout_ms / 1000
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(format!("`{}`: {e}", h.command)),
        }
    }
}

/// Runs post hooks in order; returns the failures.
pub fn run_all(hooks: &[Hook]) -> Vec<String> {
    hooks.iter().filter_map(|h| run(h).err()).collect()
}

fn pending_path(state: &Path) -> PathBuf {
    state.join(PENDING)
}

fn write_pending(state: &Path, hooks: &[Hook]) -> Result<(), Error> {
    let p = pending_path(state);
    let tmp = state.join(format!("{PENDING}.tmp"));
    let json =
        serde_json::to_vec(hooks).map_err(|e| Error::Io(p.clone(), std::io::Error::other(e)))?;
    std::fs::write(&tmp, json).map_err(|e| Error::Io(tmp.clone(), e))?;
    std::fs::rename(&tmp, &p).map_err(|e| Error::Io(p, e))
}

fn clear_pending(state: &Path) {
    let _ = std::fs::remove_file(pending_path(state));
}

/// Runs post hooks a previous run left behind (the agent and its watchdog
/// both died). Returns the failures.
pub fn recover(state: &Path) -> Vec<String> {
    // Claimed by renaming, so the watchdog and a restarted agent never
    // both run them.
    let p = pending_path(state);
    let claimed = state.join(format!("{PENDING}.{}", std::process::id()));
    if std::fs::rename(&p, &claimed).is_err() {
        return Vec::new();
    }
    let hooks: Vec<Hook> = std::fs::read(&claimed)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    tracing::warn!(
        count = hooks.len(),
        "running post hooks left by an interrupted backup"
    );
    let errs = run_all(&hooks);
    let _ = std::fs::remove_file(&claimed);
    errs
}

/// The `soor` binary to start the watchdog with: this one, or (when this
/// is another program embedding the agent, such as a test) a `soor` next
/// to it or one directory up.
pub fn agent_exe() -> Option<PathBuf> {
    let me = std::env::current_exe().ok()?;
    let name = if cfg!(windows) { "soor.exe" } else { "soor" };
    if me.file_name().is_some_and(|n| n == name) {
        return Some(me);
    }
    let dir = me.parent()?;
    [dir.join(name), dir.parent()?.join(name)]
        .into_iter()
        .find(|p| p.is_file())
}

/// Holds a group's post hooks while it is backed up.
pub struct Guard {
    state: PathBuf,
    posts: Vec<Hook>,
    watchdog: Option<Child>,
    finished: bool,
}

impl Guard {
    /// Records the post hooks and starts the watchdog. `exe` is the agent
    /// binary (the watchdog is its `hook-watchdog` command).
    pub fn start(state: &Path, posts: Vec<Hook>, exe: Option<&Path>) -> Result<Self, Error> {
        write_pending(state, &posts)?;
        let watchdog = match exe {
            _ if posts.is_empty() => None,
            None => {
                tracing::warn!(
                    "no agent binary for the hook watchdog; post hooks rely on the pending file"
                );
                None
            }
            Some(exe) => {
                let mut c = Command::new(exe);
                c.arg("hook-watchdog")
                    .arg("--state")
                    .arg(state)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null());
                Some(c.spawn().map_err(|e| Error::Io(exe.to_path_buf(), e))?)
            }
        };
        Ok(Self {
            state: state.to_path_buf(),
            posts,
            watchdog,
            finished: false,
        })
    }

    /// Runs the post hooks and stops the watchdog. Returns the failures.
    pub fn finish(mut self) -> Vec<String> {
        self.end()
    }

    fn end(&mut self) -> Vec<String> {
        if self.finished {
            return Vec::new();
        }
        self.finished = true;
        let errs = run_all(&self.posts);
        if let Some(mut w) = self.watchdog.take() {
            if let Some(mut stdin) = w.stdin.take() {
                let _ = stdin.write_all(DONE);
            }
            let _ = w.wait();
        }
        clear_pending(&self.state);
        errs
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        for e in self.end() {
            tracing::error!(error = %e, "alert: post hook failed");
        }
    }
}

/// `soor hook-watchdog --state DIR`: waits for its stdin to close. Without
/// "done" first, the agent died: runs the pending post hooks.
pub fn watchdog(state: &Path, mut input: impl Read) -> i32 {
    let mut got = Vec::new();
    let _ = input.read_to_end(&mut got);
    if got.starts_with(DONE) {
        return 0;
    }
    let errs = recover(state);
    for e in &errs {
        eprintln!("soor hook-watchdog: {e}");
    }
    i32::from(!errs.is_empty())
}
