//! Scheduling rules, and `soor run` against a real DR.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::{TestDr, lit, soor, write_config};
use jiff::tz::TimeZone;
use soor_agent::client::Dr;
use soor_agent::config::{self, Options, Priority, Schedule};
use soor_agent::daemon;
use soor_agent::db::StateDb;
use soor_agent::schedule::{backoff_ms, group_next, missed, next_after};
use soor_agent::state::StateDir;
use soor_proto::v1::ListSnapshotsReq;

const H: u64 = 3_600_000;
/// 2026-01-15 00:00:00 UTC.
const DAY: u64 = 1_768_435_200_000;

fn every(h: u64) -> Schedule {
    Schedule::Every { seconds: h * 3600 }
}

#[test]
fn next_run_times() {
    let utc = TimeZone::UTC;
    assert_eq!(next_after(&every(4), DAY, &utc), Some(DAY + 4 * H));

    let daily = Schedule::Daily { hour: 2, minute: 0 };
    assert_eq!(next_after(&daily, DAY + H, &utc), Some(DAY + 2 * H));
    assert_eq!(
        next_after(&daily, DAY + 2 * H, &utc),
        Some(DAY + 26 * H),
        "strictly after"
    );

    let cron = Schedule::Cron {
        expr: "0 */4 * * *".into(),
    };
    assert_eq!(
        next_after(&cron, DAY + 5 * H + 600_000, &utc),
        Some(DAY + 8 * H)
    );

    // Local time: Berlin is UTC+1 in January.
    let berlin = TimeZone::get("Europe/Berlin").unwrap();
    assert_eq!(next_after(&daily, DAY, &berlin), Some(DAY + H));
}

#[test]
fn a_group_runs_on_its_earliest_schedule() {
    let utc = TimeZone::UTC;
    let (a, b) = (
        every(6),
        Schedule::Daily {
            hour: 1,
            minute: 30,
        },
    );
    assert_eq!(
        group_next(&[&a, &b], None, DAY + 123, &utc),
        DAY + 123,
        "never ran"
    );
    assert_eq!(group_next(&[&a, &b], Some(DAY), DAY, &utc), DAY + H + H / 2);
    assert_eq!(group_next(&[&a], Some(DAY), DAY, &utc), DAY + 6 * H);
}

#[test]
fn overlapping_runs_count_as_skipped() {
    let utc = TimeZone::UTC;
    let s = every(1);
    assert_eq!(missed(&[&s], DAY, DAY + 30 * 60_000, &utc), 0);
    assert_eq!(missed(&[&s], DAY, DAY + 3 * H + 1, &utc), 3);
    assert_eq!(
        missed(&[&s], DAY, DAY + H, &utc),
        0,
        "due exactly at the end"
    );
}

#[test]
fn retry_backoff_doubles_to_fifteen_minutes() {
    let got: Vec<u64> = (1..=6).map(|n| backoff_ms(60_000, n)).collect();
    assert_eq!(got, [60_000, 120_000, 240_000, 480_000, 900_000, 900_000]);
    assert_eq!(backoff_ms(100, 1), 100);
    assert_eq!(backoff_ms(u64::MAX / 2, 40), 900_000);
}

/// An agent with one folder, set up against `dr`.
fn agent(dr: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("f.txt"), b"hello").unwrap();
    let cfg = write_config(
        dir.path(),
        &[dr],
        &format!("[[folder]]\npath = {}\n", lit(&data)),
    );
    let c = cfg.to_str().unwrap();
    assert_eq!(soor(&["init", "--config", c, "--silent"], "").0, 0);
    assert_eq!(soor(&["key", "init", "--config", c], "").0, 0);
    (dir, cfg)
}

async fn count(addr: &str, state: &Path) -> usize {
    let node = StateDir::open(state).unwrap().node_key().unwrap().node_id();
    let Ok(mut dr) = Dr::connect(addr, &soor_agent::client::Identity::insecure_dev(node)).await
    else {
        return 0;
    };
    dr.rpc
        .list_snapshots(ListSnapshotsReq { agent: None })
        .await
        .map_or(0, |r| r.into_inner().snapshots.len())
}

/// Runs the daemon until `want` snapshots exist or `limit` passes.
fn run_until(cfg: &Path, addr: &str, want: usize, limit: Duration, retry_base_ms: u64) -> usize {
    let c = config::load(cfg, Options::default()).config.unwrap();
    let state_path = c.state_dir.value.clone();
    let state = StateDir::open(&state_path).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let started = Instant::now();
        let a = addr.to_owned();
        let sp = state_path.clone();
        daemon::run(c, state, daemon::Options { retry_base_ms }, async move {
            while started.elapsed() < limit && count(&a, &sp).await < want {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap();
        count(addr, &state_path).await
    })
}

#[test]
fn the_agent_backs_up_at_start_then_waits_for_the_schedule() {
    let dr = TestDr::start(0);
    let (dir, cfg) = agent(&dr.addr);
    assert_eq!(
        run_until(&cfg, &dr.addr, 1, Duration::from_secs(20), 60_000),
        1
    );
    let db = StateDb::open(&dir.path().join("state")).unwrap();
    let (last, skips) = db.last_run(Priority::Normal).unwrap();
    assert!(last.is_some());
    assert_eq!(skips, 0);
    drop(db);

    // The default schedule is daily: a restart does not run again now.
    assert_eq!(
        run_until(&cfg, &dr.addr, 2, Duration::from_millis(1500), 60_000),
        1
    );
}

#[test]
fn an_unreachable_dr_is_retried_until_it_returns() {
    let dr = TestDr::start(0);
    let addr = dr.addr.clone();
    let (_dir, cfg) = agent(&addr);
    let data = dr.stop();

    // The DR comes back on the same port a little later.
    let back = std::thread::spawn({
        let addr = addr.clone();
        move || {
            // Longer than one refused connect (about 2 s on Windows), so the
            // first attempt fails and only a retry can succeed.
            std::thread::sleep(Duration::from_secs(5));
            TestDr::start_on(data, 0, &addr)
        }
    });
    let n = run_until(&cfg, &addr, 1, Duration::from_secs(30), 200);
    let _dr = back.join().unwrap();
    assert_eq!(n, 1);
}

#[test]
fn install_prints_a_systemd_unit() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = write_config(dir.path(), &["127.0.0.1:1"], "");
    let (code, out) = soor(
        &["install", "--print", "--config", cfg.to_str().unwrap()],
        "",
    );
    assert_eq!(code, 0, "{out}");
    let exe = std::env::current_exe().unwrap();
    let abs = std::path::absolute(&cfg).unwrap();
    if cfg!(windows) {
        // A Windows service that restarts after failures and updates.
        assert!(
            out.contains(&format!(
                "binPath= \"\\\"{}\\\" service --config \\\"{}\\\"\" start= auto",
                exe.display(),
                abs.display()
            )),
            "{out}"
        );
        assert!(out.contains("sc.exe failureflag soor 1"), "{out}");
        return;
    }
    assert!(
        out.contains(&format!(
            "ExecStart={} run --config {}\n",
            exe.display(),
            abs.display()
        )),
        "{out}"
    );
    assert!(out.contains("Restart=on-failure") && out.contains("WantedBy=multi-user.target"));
    // Unprivileged, with only the right to read every file.
    assert!(out.contains("User=soor\n"), "{out}");
    assert!(
        out.contains(
            "AmbientCapabilities=CAP_DAC_READ_SEARCH\nCapabilityBoundingSet=CAP_DAC_READ_SEARCH\n"
        ),
        "{out}"
    );
    // The helpers: the journal holds only what fanotify needs; snapshots and
    // hooks run per agent connection, on sockets only the agent's group opens.
    let helper = exe.with_file_name("soor-helper");
    for (unit, line) in [
        (
            "soor-journal.service",
            format!(
                "ExecStart={} journal --config {} --allow-user soor\nCapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_READ_SEARCH\n",
                helper.display(),
                abs.display()
            ),
        ),
        (
            "soor-journal.socket",
            "ListenStream=/run/soor/journal.sock\nSocketUser=root\nSocketGroup=soor\nSocketMode=0660\nAccept=no\n".into(),
        ),
        (
            "soor-snapshot.socket",
            "ListenStream=/run/soor/snapshot.sock\nSocketUser=root\nSocketGroup=soor\nSocketMode=0660\nAccept=yes\n".into(),
        ),
        (
            "soor-snapshot@.service",
            format!(
                "ExecStart={} snapshot --config {} --allow-user soor\nStandardInput=socket\n",
                helper.display(),
                abs.display()
            ),
        ),
        ("soor-hook.socket", "ListenStream=/run/soor/hook.sock\n".into()),
        (
            "soor-restore.socket",
            "ListenStream=/run/soor/restore.sock\nSocketUser=root\nSocketGroup=soor\nSocketMode=0660\nAccept=yes\n".into(),
        ),
        (
            "soor-restore@.service",
            format!(
                "ExecStart={} restore --config {} --allow-user soor\nStandardInput=socket\nStandardOutput=socket\nStandardError=journal\nCapabilityBoundingSet=CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_SETFCAP\nNoNewPrivileges=yes\n",
                helper.display(),
                abs.display()
            ),
        ),
        (
            "soor-hook@.service",
            format!(
                "ExecStart={} hook --config {} --allow-user soor\n",
                helper.display(),
                abs.display()
            ),
        ),
    ] {
        let at = out
            .find(&format!("# /etc/systemd/system/{unit}\n"))
            .unwrap_or_else(|| panic!("{unit} missing:\n{out}"));
        let body = &out[at..];
        let body = &body[..body[1..].find("\n# /etc/").map_or(body.len(), |i| i + 1)];
        assert!(body.contains(&line), "{unit}:\n{body}");
    }

    // An invalid config is refused before anything is installed.
    std::fs::write(&cfg, "config_version = 7\n").unwrap();
    assert_eq!(
        soor(
            &["install", "--print", "--config", cfg.to_str().unwrap()],
            ""
        )
        .0,
        1
    );
}
