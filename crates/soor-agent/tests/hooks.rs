//! Application hooks: order, failures, timeouts, and the watchdog that
//! runs post hooks when the agent dies.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use common::{TestDr, soor, write_config};
use soor_agent::hooks::{self, Guard, Hook};

/// A shell command appending `word` to `file` (same in sh and cmd).
fn append(word: &str, file: &Path) -> String {
    format!("echo {word}>> \"{}\"", file.display())
}

fn lines(file: &Path) -> Vec<String> {
    std::fs::read_to_string(file)
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim().to_owned())
        .collect()
}

fn hook(command: String) -> Hook {
    Hook {
        command,
        timeout_ms: 30_000,
        env: vec![],
    }
}

fn exe() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_soor"))
}

#[test]
fn post_hooks_run_once_when_the_agent_finishes() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("log");
    let g = Guard::start(dir.path(), vec![hook(append("post", &log))], Some(exe())).unwrap();
    assert!(dir.path().join(hooks::PENDING).exists());
    assert!(g.finish().is_empty());
    assert_eq!(lines(&log), ["post"]);
    assert!(!dir.path().join(hooks::PENDING).exists());
}

#[test]
fn the_watchdog_runs_post_hooks_when_the_agent_dies() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("log");
    // The agent recorded its post hooks, then died (nothing ran them).
    let g = Guard::start(dir.path(), vec![hook(append("post", &log))], None).unwrap();
    std::mem::forget(g);
    let mut w = Command::new(exe())
        .args(["hook-watchdog", "--state"])
        .arg(dir.path())
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    // The pipe closes without "done".
    drop(w.stdin.take());
    assert!(w.wait().unwrap().success());
    assert_eq!(lines(&log), ["post"]);
    assert!(!dir.path().join(hooks::PENDING).exists());
    // A restarted agent finds nothing left to run.
    assert!(hooks::recover(dir.path()).is_empty());
    assert_eq!(lines(&log), ["post"]);
}

#[test]
fn a_told_watchdog_runs_nothing_and_leftovers_run_at_restart() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("log");
    let g = Guard::start(dir.path(), vec![hook(append("post", &log))], None).unwrap();
    std::mem::forget(g);
    let mut w = Command::new(exe())
        .args(["hook-watchdog", "--state"])
        .arg(dir.path())
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    w.stdin.take().unwrap().write_all(b"done\n").unwrap();
    assert!(w.wait().unwrap().success());
    assert!(lines(&log).is_empty());
    // Both died: the next run of the agent runs them.
    assert!(hooks::recover(dir.path()).is_empty());
    assert_eq!(lines(&log), ["post"]);
}

#[test]
fn a_hook_is_stopped_at_its_timeout() {
    let slow = if cfg!(windows) {
        "ping -n 30 127.0.0.1 > NUL"
    } else {
        "sleep 30"
    };
    let started = std::time::Instant::now();
    let err = hooks::run(&Hook {
        command: slow.into(),
        timeout_ms: 300,
        env: vec![],
    })
    .unwrap_err();
    assert!(err.contains("stopped"), "{err}");
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    assert!(hooks::run(&hook("exit 3".into())).is_err());
}

#[test]
fn a_backup_runs_its_hooks_and_a_failing_pre_hook_stops_it() {
    let dr = TestDr::start(0);
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("a.txt"), b"hello hooks").unwrap();
    let log = dir.path().join("log");
    let toml_path = |p: &Path| p.display().to_string().replace('\\', "/");
    let folder = |pre: &str| {
        format!(
            "[[folder]]\npath = \"{}\"\nhooks = {{ pre = '{pre}', post = '{}', timeout = \"1m\" }}\n",
            toml_path(&data),
            append("post", &log)
        )
    };
    let cfg = write_config(
        dir.path(),
        &[dr.addr.as_str()],
        &folder(&append("pre", &log)),
    );
    let c = cfg.to_str().unwrap();
    let (code, out) = soor(&["init", "--config", c, "--silent"], "");
    assert_eq!(code, 0, "{out}");
    let (code, out) = soor(&["key", "init", "--config", c], "");
    assert_eq!(code, 0, "{out}");
    let (code, out) = soor(&["backup", "--config", c], "");
    assert_eq!(code, 0, "{out}");
    assert_eq!(lines(&log), ["pre", "post"]);
    // A failing pre hook: no snapshot, the post hook still runs.
    std::fs::write(&log, "").unwrap();
    let cfg = write_config(dir.path(), &[dr.addr.as_str()], &folder("exit 3"));
    let (code, _) = soor(&["backup", "--config", cfg.to_str().unwrap()], "");
    assert_ne!(code, 0);
    assert_eq!(lines(&log), ["post"]);
    let (_, out) = soor(&["snapshots", "--config", cfg.to_str().unwrap()], "");
    assert_eq!(out.lines().count(), 1, "{out}");
}
