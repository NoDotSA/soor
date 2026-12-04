//! Filesystem snapshots (VSS on Windows): the `snapshot` setting, and with
//! `SOOR_TEST_PRIVILEGED=1` (an elevated shell) a real frozen view.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::path::Path;

use common::{TestDr, soor};
use soor_agent::config::{self, Options, SnapshotMode};

#[cfg(windows)]
fn privileged() -> bool {
    let on = std::env::var_os("SOOR_TEST_PRIVILEGED").is_some_and(|v| v == "1");
    if !on {
        eprintln!(
            "skipped: set SOOR_TEST_PRIVILEGED=1 in an elevated shell to test real snapshots"
        );
    }
    on
}

fn toml_path(p: &Path) -> String {
    p.display().to_string().replace('\\', "/")
}

fn parse(src: &str) -> config::Report {
    let (x, y) = if cfg!(windows) {
        ("C:/x", "C:/y")
    } else {
        ("/x", "/y")
    };
    let src = src.replace("@X@", x).replace("@Y@", y);
    config::parse(
        Path::new("agent.toml"),
        &src,
        Options {
            allow_unknown: false,
            skip_fs_checks: true,
        },
    )
}

#[test]
fn the_snapshot_setting_has_a_default_and_overrides() {
    let base = "config_version = 1\n[[dr]]\naddress = \"a:7443\"\n";
    let r = parse(&format!("{base}[[folder]]\npath = \"@X@\"\n"));
    let f = &r.config.unwrap().folders[0];
    assert_eq!(f.snapshot.value, SnapshotMode::platform_default());
    if cfg!(windows) {
        assert_eq!(f.snapshot.value, SnapshotMode::Required);
    }
    let r = parse(&format!(
        "{}snapshot = \"off\"\n{}[[folder]]\npath = \"@X@\"\n[[folder]]\npath = \"@Y@\"\nsnapshot = \"auto\"\n",
        "config_version = 1\n", "[[dr]]\naddress = \"a:7443\"\n"
    ));
    let c = r.config.unwrap();
    assert_eq!(c.folders[0].snapshot.value, SnapshotMode::Off);
    assert_eq!(c.folders[1].snapshot.value, SnapshotMode::Auto);
    assert_eq!(
        parse(&format!(
            "{base}[[folder]]\npath = \"@X@\"\nsnapshot = \"maybe\"\n"
        ))
        .exit_code(),
        2
    );
}

fn agent(dr: &TestDr, dir: &Path, mode: &str) -> String {
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("a.txt"), b"frozen").unwrap();
    let cfg = dir.join("agent.toml");
    std::fs::write(
        &cfg,
        format!(
            "config_version = 1\nstate_dir = \"{}\"\ninsecure_dev = true\n[[dr]]\naddress = \"{}\"\n[[folder]]\npath = \"{}\"\nsnapshot = \"{mode}\"\n",
            toml_path(&dir.join("state")),
            dr.addr,
            toml_path(&data)
        ),
    )
    .unwrap();
    let c = cfg.to_str().unwrap().to_owned();
    assert_eq!(soor(&["init", "--config", &c, "--silent"], "").0, 0);
    assert_eq!(soor(&["key", "init", "--config", &c], "").0, 0);
    c
}

#[test]
fn auto_backs_up_with_or_without_a_snapshot() {
    let dr = TestDr::start(0);
    let dir = tempfile::tempdir().unwrap();
    let c = agent(&dr, dir.path(), "auto");
    let (code, out) = soor(&["backup", "--config", &c], "");
    assert_eq!(code, 0, "{out}");
}

#[cfg(windows)]
#[test]
fn a_vss_snapshot_is_a_frozen_view_and_goes_away() {
    if !privileged() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("a.txt");
    std::fs::write(&f, b"before").unwrap();
    let vol = soor_agent::vss::volume_of(dir.path()).unwrap();
    let rest: std::path::PathBuf = f.components().skip(vol.components().count()).collect();
    let dev = {
        let s = soor_agent::vss::Shadows::create(std::slice::from_ref(&vol)).unwrap();
        let dev = s.map[0].1.clone();
        std::fs::write(&f, b"after, changed").unwrap();
        assert_eq!(std::fs::read(dev.join(&rest)).unwrap(), b"before");
        dev
    };
    // Deleted with the set.
    assert!(std::fs::read(dev.join(&rest)).is_err());
}

#[cfg(windows)]
#[test]
fn required_backs_up_from_the_snapshot() {
    if !privileged() {
        return;
    }
    let dr = TestDr::start(0);
    let dir = tempfile::tempdir().unwrap();
    let c = agent(&dr, dir.path(), "required");
    let (code, out) = soor(&["backup", "--config", &c], "");
    assert_eq!(code, 0, "{out}");
}
