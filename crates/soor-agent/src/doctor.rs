//! `soor doctor`: checks this machine's setup and prints a fix for each
//! problem. `soor diag bundle`: the same checks plus version, configuration
//! (secrets left out, paths redacted unless asked) and recent state, in one
//! file for support.

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::client::{self, Dr, Identity};
use crate::config::{self, Config, Options};
use crate::state::StateDir;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Warn,
    Fail,
}

/// One check's result.
#[derive(Clone, Debug, Serialize)]
pub struct Check {
    pub name: String,
    pub status: Status,
    pub detail: String,
    /// What to do about it (empty when nothing).
    pub fix: String,
}

fn check(name: &str, status: Status, detail: impl Into<String>, fix: impl Into<String>) -> Check {
    Check {
        name: name.to_owned(),
        status,
        detail: detail.into(),
        fix: fix.into(),
    }
}

const GIB: u64 = 1 << 30;

/// Space free where `p` is (the nearest existing ancestor).
fn free_space(p: &Path) -> Option<u64> {
    let mut at = Some(p);
    while let Some(q) = at {
        if q.exists() {
            return fs4::available_space(q).ok();
        }
        at = q.parent();
    }
    None
}

fn space_check(name: &str, p: &Path) -> Check {
    match free_space(p) {
        Some(n) if n < 100 << 20 => check(
            name,
            Status::Fail,
            format!("{} MiB free at {}", n >> 20, p.display()),
            "free space on that disk; backups and the state database need it",
        ),
        Some(n) if n < GIB => check(
            name,
            Status::Warn,
            format!("{} MiB free at {}", n >> 20, p.display()),
            "free space on that disk soon",
        ),
        Some(n) => check(name, Status::Ok, format!("{} GiB free", n / GIB), ""),
        None => check(
            name,
            Status::Warn,
            format!("cannot read free space at {}", p.display()),
            "",
        ),
    }
}

/// Whether this process may read every file (Linux: root or
/// CAP_DAC_READ_SEARCH in its effective set).
#[cfg(target_os = "linux")]
fn can_read_everything() -> Option<bool> {
    if nix::unistd::geteuid().is_root() {
        return Some(true);
    }
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let eff = status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))?
        .trim();
    let bits = u64::from_str_radix(eff, 16).ok()?;
    Some(bits & (1 << 2) != 0)
}

#[cfg(not(target_os = "linux"))]
fn can_read_everything() -> Option<bool> {
    None
}

/// NTP synchronisation as the system reports it, where it can.
fn ntp() -> Option<bool> {
    if cfg!(target_os = "linux") {
        let out = std::process::Command::new("timedatectl")
            .args(["show", "-p", "NTPSynchronized", "--value"])
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim() == "yes")
    } else if cfg!(windows) {
        let out = std::process::Command::new("w32tm")
            .args(["/query", "/status"])
            .output()
            .ok()?;
        Some(out.status.success())
    } else {
        None
    }
}

/// Runs every check for the configuration at `path`.
pub fn run(path: &Path) -> Vec<Check> {
    let mut out = Vec::new();
    let report = config::load(path, Options::default());
    let Some(cfg) = report.config.clone() else {
        let first = report
            .errors()
            .next()
            .map(|d| d.message.clone())
            .unwrap_or_else(|| "the configuration does not load".into());
        out.push(check(
            "config",
            Status::Fail,
            first,
            format!("run `soor config check --file {}`", path.display()),
        ));
        return out;
    };
    let warnings: Vec<&str> = report
        .diagnostics
        .iter()
        .filter(|d| d.severity == config::Severity::Warning)
        .map(|d| d.message.as_str())
        .collect();
    out.push(match warnings.first() {
        Some(first) => check(
            "config",
            Status::Warn,
            format!(
                "{first}{}",
                if warnings.len() > 1 {
                    format!(" (and {} more)", warnings.len() - 1)
                } else {
                    String::new()
                }
            ),
            "run `soor config check`",
        ),
        None => check("config", Status::Ok, path.display().to_string(), ""),
    });
    machine_checks(&cfg, &mut out);
    out
}

fn machine_checks(cfg: &Config, out: &mut Vec<Check>) {
    let state = match StateDir::open(&cfg.state_dir.value) {
        Ok(s) => s,
        Err(_) => {
            out.push(check(
                "state",
                Status::Fail,
                "no state directory",
                "run `soor init`",
            ));
            return;
        }
    };
    out.push(space_check("disk space (state)", state.path()));
    if cfg.offline.value == config::OfflineMode::Cache {
        out.push(space_check(
            "disk space (offline cache)",
            &cfg.cache_dir.value,
        ));
    }
    // Keys.
    match crate::keystore::sealing(state.path()) {
        None => out.push(check(
            "key ring",
            Status::Fail,
            "missing",
            "run `soor key import --from <key file>` (or `soor key fetch` after enrolling)",
        )),
        Some(crate::keystore::Sealing::File) => out.push(check(
            "key ring",
            Status::Warn,
            "kept in an owner-only file (no sealing on this system)",
            "with systemd 250 or later, run `soor key import` again as root, then `soor install`",
        )),
        Some(s) => out.push(check("key ring", Status::Ok, s.describe(), "")),
    }
    // Identity and certificate.
    let id = match Identity::load(cfg, &state) {
        Ok(id) => id,
        Err(e) => {
            out.push(check(
                "identity",
                Status::Fail,
                e.to_string(),
                "run `soor init`",
            ));
            return;
        }
    };
    if cfg.cluster_fingerprint.is_some() {
        match id.certificate_expiry_ms() {
            None => out.push(check(
                "certificate",
                Status::Fail,
                "not enrolled",
                "run `soor enroll`",
            )),
            Some(t) => {
                let days = t.saturating_sub(client::now_ms()) / 86_400_000;
                out.push(if days < 14 {
                    check("certificate", Status::Fail, format!("expires in {days} days"), "it renews at the next connection: check this machine is still approved and a DR is reachable")
                } else if days < 30 {
                    check("certificate", Status::Warn, format!("expires in {days} days"), "it renews at the next connection to a DR")
                } else {
                    check("certificate", Status::Ok, format!("valid for {days} more days"), "")
                });
            }
        }
    }
    // Permissions and helpers.
    match can_read_everything() {
        Some(false) => out.push(check(
            "permissions",
            Status::Warn,
            "cannot read every file",
            "run backups through the service (`soor install`), which has CAP_DAC_READ_SEARCH",
        )),
        Some(true) => out.push(check("permissions", Status::Ok, "can read every file", "")),
        None => {}
    }
    if cfg!(target_os = "linux") {
        for (name, p) in [
            ("change journal helper", &cfg.journal_socket.value),
            ("snapshot helper", &cfg.snapshot_socket.value),
        ] {
            out.push(if p.exists() {
                check(name, Status::Ok, p.display().to_string(), "")
            } else {
                check(name, Status::Warn, format!("{} missing", p.display()), "`soor install` sets up the helpers; without them every backup lists all files and reads live files")
            });
        }
    }
    match ntp() {
        Some(true) => out.push(check(
            "time sync",
            Status::Ok,
            "the system clock is synchronised",
            "",
        )),
        Some(false) => out.push(check(
            "time sync",
            Status::Warn,
            "the system clock is not synchronised",
            "enable NTP (timedatectl set-ntp true, or the Windows Time service)",
        )),
        None => {}
    }
    // DRs.
    let Ok(rt) = tokio::runtime::Runtime::new() else {
        return;
    };
    for addr in &cfg.drs {
        let started = std::time::Instant::now();
        let r = rt.block_on(async {
            let mut dr = Dr::connect(addr, &id).await?;
            let h = dr.handshake(client::now_ms()).await?;
            Ok::<_, crate::Error>((h, dr))
        });
        let ms = started.elapsed().as_millis();
        out.push(match r {
            Err(e) => check(&format!("DR {addr}"), Status::Fail, e.to_string(), "check the address, that the DR runs, and that port 7443 is open between here and there"),
            Ok((h, _)) => {
                let skew = h.skew_ms.unsigned_abs() / 1000;
                if skew > 300 {
                    check(&format!("DR {addr}"), Status::Fail, format!("clocks differ by {skew} s"), "fix the time on this machine or the DR (backups are refused beyond 300 s)")
                } else if skew > 5 {
                    check(&format!("DR {addr}"), Status::Warn, format!("reachable in {ms} ms; clocks differ by {skew} s"), "enable NTP on both sides")
                } else {
                    check(&format!("DR {addr}"), Status::Ok, format!("reachable in {ms} ms, release {}", h.software), "")
                }
            }
        });
    }
    // Alerts waiting, a staged update.
    let queued = crate::alerts::pending(state.path()).len();
    if queued > 0 {
        out.push(check(
            "alerts",
            Status::Warn,
            format!("{queued} alert(s) not yet sent"),
            "they go out once a DR (or the [alerts] webhook) answers",
        ));
    }
    if crate::update::staged_dir(state.path())
        .read_dir()
        .is_ok_and(|mut d| d.next().is_some())
    {
        out.push(check(
            "update",
            Status::Warn,
            "an update is staged",
            "restart the service to install it",
        ));
    }
}

/// Human-readable results.
pub fn render(checks: &[Check]) -> String {
    let mut s = String::new();
    for c in checks {
        let tag = match c.status {
            Status::Ok => "ok  ",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
        };
        s.push_str(&format!("{tag} {}: {}\n", c.name, c.detail));
        if !c.fix.is_empty() && c.status != Status::Ok {
            s.push_str(&format!("     fix: {}\n", c.fix));
        }
    }
    s
}

/// Replaces paths in a JSON value by placeholders (same path, same
/// placeholder), unless `keep`.
fn redact(v: &mut serde_json::Value, keep: bool, seen: &mut Vec<String>) {
    if keep {
        return;
    }
    match v {
        serde_json::Value::String(s)
            if s.starts_with('/') || s.get(1..3) == Some(":\\") || s.starts_with("\\\\") =>
        {
            let i = match seen.iter().position(|x| x == s) {
                Some(i) => i,
                None => {
                    seen.push(s.clone());
                    seen.len() - 1
                }
            };
            *s = format!("<path {i}>");
        }
        serde_json::Value::Array(a) => a.iter_mut().for_each(|x| redact(x, keep, seen)),
        serde_json::Value::Object(o) => o.values_mut().for_each(|x| redact(x, keep, seen)),
        _ => {}
    }
}

/// Writes a support bundle (one JSON file) into `dir`; returns its path.
pub fn bundle(path: &Path, dir: &Path, include_paths: bool) -> Result<PathBuf, crate::Error> {
    let checks = run(path);
    let report = config::load(path, Options::default());
    let mut cfg = serde_json::to_value(&report.config).unwrap_or_default();
    let state_dir = report.config.as_ref().map(|c| c.state_dir.value.clone());
    let mut state_files = Vec::new();
    let mut runs = serde_json::Value::Null;
    if let Some(sd) = &state_dir {
        if let Ok(d) = std::fs::read_dir(sd) {
            for e in d.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                // Never the keys themselves, only that they are there.
                let size = e.metadata().map(|m| m.len()).unwrap_or(0);
                state_files.push(serde_json::json!({ "name": name, "bytes": size }));
            }
        }
        if let Ok(db) = crate::db::StateDb::open(sd) {
            let mut v = serde_json::Map::new();
            for p in [
                config::Priority::High,
                config::Priority::Normal,
                config::Priority::Low,
            ] {
                if let Ok((last, skips)) = db.last_run(p) {
                    v.insert(
                        p.name().into(),
                        serde_json::json!({ "last_run_ms": last, "skipped": skips }),
                    );
                }
            }
            runs = serde_json::Value::Object(v);
        }
    }
    let alerts: Vec<serde_json::Value> = state_dir
        .as_deref()
        .map(crate::alerts::pending)
        .unwrap_or_default()
        .iter()
        .map(|q| serde_json::json!({ "type": q.kind, "severity": q.severity, "summary": q.summary, "time_ms": q.time_ms }))
        .collect();
    let mut seen = Vec::new();
    redact(&mut cfg, include_paths, &mut seen);
    let mut checks_v = serde_json::to_value(&checks).unwrap_or_default();
    redact(&mut checks_v, include_paths, &mut seen);
    let doc = serde_json::json!({
        "soor": env!("CARGO_PKG_VERSION"),
        "platform": soor_auth::release::platform(),
        "time_ms": client::now_ms(),
        "paths_included": include_paths,
        "checks": checks_v,
        "config": cfg,
        "state_files": state_files,
        "last_runs": runs,
        "queued_alerts": alerts,
    });
    std::fs::create_dir_all(dir).map_err(|e| crate::Error::Io(dir.to_path_buf(), e))?;
    let file = dir.join(format!("soor-diag-{}.json", client::now_ms()));
    let text =
        serde_json::to_string_pretty(&doc).map_err(|e| crate::Error::Usage(e.to_string()))?;
    std::fs::write(&file, text).map_err(|e| crate::Error::Io(file.clone(), e))?;
    Ok(file)
}
