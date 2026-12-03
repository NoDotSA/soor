//! Resource limits: config parsing, upload pacing, the systemd lines, and
//! the caps the real binary applies to itself.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::{Duration, Instant};

use soor_agent::config::{self, Limits, Options};
use soor_agent::limits::{Throttle, systemd_lines};

fn parse(limits: &str) -> config::Report {
    let src = format!("config_version = 1\n[[dr]]\naddress = \"a:7443\"\n[limits]\n{limits}\n");
    config::parse(
        std::path::Path::new("agent.toml"),
        &src,
        Options {
            allow_unknown: false,
            skip_fs_checks: true,
        },
    )
}

#[test]
fn limits_parse_and_refuse_nonsense() {
    let r = parse(
        "cpu_cores = 1.5\nmemory_mb = 512\nio_priority = \"normal\"\nbandwidth = \"80Mbit\"\nbackoff_cpu_percent = 80",
    );
    assert!(r.exit_code() < 2, "{:?}", r.diagnostics);
    let l = r.config.unwrap().limits;
    assert_eq!(
        l,
        Limits {
            cpu_millicores: Some(1500),
            memory_mb: Some(512),
            io_idle: false,
            bandwidth_bytes_per_s: Some(10_000_000),
            backoff_cpu_percent: Some(80),
        }
    );
    for bad in [
        "cpu_cores = 0",
        "cpu_cores = \"two\"",
        "memory_mb = 100",
        "io_priority = \"high\"",
        "bandwidth = \"fast\"",
        "backoff_cpu_percent = 0",
        "backoff_cpu_percent = 101",
    ] {
        assert_eq!(parse(bad).exit_code(), 2, "{bad}");
    }
    assert_eq!(config::parse_rate("unlimited"), Some(None));
    assert_eq!(config::parse_rate("50MB"), Some(Some(50_000_000)));
    assert_eq!(config::parse_rate("1Gbit"), Some(Some(125_000_000)));
}

#[test]
fn uploads_are_paced_to_the_cap() {
    let mut t = Throttle::new(Some(2_000_000));
    let start = Instant::now();
    for _ in 0..10 {
        t.wait(100_000);
    }
    // 1 MB at 2 MB/s: about half a second.
    let took = start.elapsed();
    assert!(took >= Duration::from_millis(450), "{took:?}");
    assert!(took < Duration::from_secs(5), "{took:?}");
    let mut free = Throttle::new(None);
    let start = Instant::now();
    free.wait(u64::MAX);
    assert!(start.elapsed() < Duration::from_millis(50));
}

#[test]
fn the_systemd_unit_carries_the_caps() {
    let l = Limits {
        cpu_millicores: Some(1500),
        memory_mb: Some(1024),
        ..Limits::default()
    };
    let s = systemd_lines(&l);
    assert!(s.contains("CPUQuota=150%"), "{s}");
    assert!(s.contains("MemoryMax=1024M"), "{s}");
    assert!(s.contains("IOSchedulingClass=idle"), "{s}");
    assert!(!systemd_lines(&Limits::default()).contains("CPUQuota"));
}

#[test]
fn the_agent_binary_limits_itself() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("agent.toml");
    std::fs::write(
        &cfg,
        "config_version = 1\ninsecure_dev = true\n[[dr]]\naddress = \"127.0.0.1:1\"\n[limits]\ncpu_cores = 1\nmemory_mb = 512\n",
    )
    .unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_soor"))
        .args(["limits", "--config"])
        .arg(&cfg)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{text} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    if cfg!(windows) {
        assert!(text.contains("CPU capped at 1.0 cores"), "{text}");
        assert!(text.contains("memory capped at 512 MB"), "{text}");
        assert!(text.contains("background"), "{text}");
    } else if cfg!(target_os = "linux") {
        assert!(text.contains("nice 10"), "{text}");
        assert!(text.contains("systemd unit"), "{text}");
    }
}
