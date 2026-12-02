//! `soor init` and `soor key`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::path::Path;
use std::sync::atomic::Ordering;

use common::{TestDr, soor, write_config};
use soor_agent::state::StateDir;

fn cfg(dir: &Path, dr: &str) -> String {
    write_config(dir, &[dr], "").to_str().unwrap().to_owned()
}

fn node_line(out: &str) -> &str {
    out.lines().find(|l| l.starts_with("node id: ")).unwrap()
}

#[test]
fn init_creates_identity_once_and_checks_the_clock() {
    let dr = TestDr::start(150);
    let dir = tempfile::tempdir().unwrap();
    let c = cfg(dir.path(), &dr.addr);

    let (code, out) = soor(&["init", "--config", &c, "--silent"], "");
    assert_eq!(code, 0, "{out}");
    assert!(node_line(&out).ends_with("(new)"), "{out}");
    assert!(out.contains(&format!("home DR:     {}", dr.addr)), "{out}");
    assert!(out.contains("(ok)"), "{out}");
    assert!(out.contains("master key: missing"), "{out}");
    assert!(!out.contains("warning"), "{out}");

    let (code, again) = soor(&["init", "--config", &c, "--silent"], "");
    assert_eq!(code, 0);
    let id = |o: &str| node_line(o).split_whitespace().nth(2).unwrap().to_owned();
    assert_eq!(id(&out), id(&again));
    assert!(node_line(&again).ends_with("(existing)"));
}

#[test]
fn large_skew_warns_and_huge_skew_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let warn = TestDr::start(20_000);
    let (code, out) = soor(
        &["init", "--config", &cfg(dir.path(), &warn.addr), "--silent"],
        "",
    );
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("(large)"), "{out}");
    assert!(out.contains("warning: enable time sync"), "{out}");

    let refuse = TestDr::start(-400_000);
    let dir = tempfile::tempdir().unwrap();
    let c = cfg(dir.path(), &refuse.addr);
    let (code, out) = soor(&["init", "--config", &c, "--silent"], "");
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("(too large)"), "{out}");
    // The identity exists anyway; init can be re-run after fixing the time.
    assert!(dir.path().join("state").join("node.key").exists());
    refuse.offset.store(0, Ordering::SeqCst);
    assert_eq!(soor(&["init", "--config", &c, "--silent"], "").0, 0);
}

#[test]
fn interactive_init_needs_a_yes() {
    let dr = TestDr::start(0);
    for (answer, want) in [("y\n", 0), ("yes\n", 0), ("n\n", 1), ("\n", 1), ("", 1)] {
        let dir = tempfile::tempdir().unwrap();
        let (code, out) = soor(&["init", "--config", &cfg(dir.path(), &dr.addr)], answer);
        assert_eq!(code, want, "answer {answer:?}: {out}");
        assert!(out.contains("Are both times correct? [y/N]"));
    }
}

#[test]
fn unreachable_dr_fails_init_and_the_next_one_is_used() {
    let dir = tempfile::tempdir().unwrap();
    let dead = "127.0.0.1:1";
    assert_eq!(
        soor(
            &["init", "--config", &cfg(dir.path(), dead), "--silent"],
            ""
        )
        .0,
        1
    );

    let dr = TestDr::start(0);
    let c = write_config(dir.path(), &[dead, &dr.addr], "");
    let (code, out) = soor(&["init", "--config", c.to_str().unwrap(), "--silent"], "");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains(&format!("home DR:     {}", dr.addr)), "{out}");
}

#[test]
fn master_key_is_created_once_and_imported_elsewhere() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let ca = cfg(a.path(), "127.0.0.1:1");
    let cb = cfg(b.path(), "127.0.0.1:1");
    let (code, out) = soor(&["key", "init", "--config", &ca], "");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("copy this file"), "{out}");
    assert_eq!(soor(&["key", "init", "--config", &ca], "").0, 1);

    let key_a = a.path().join("state").join("master.key");
    let from = key_a.to_str().unwrap();
    assert_eq!(
        soor(&["key", "import", "--config", &cb, "--from", from], "").0,
        0
    );
    // Never over an existing key.
    assert_eq!(
        soor(&["key", "import", "--config", &cb, "--from", from], "").0,
        1
    );

    let ring = |d: &Path| {
        StateDir::open(&d.join("state"))
            .unwrap()
            .key_ring()
            .unwrap()
    };
    assert_eq!(
        ring(a.path()).chunk_id(b"same data"),
        ring(b.path()).chunk_id(b"same data")
    );
}

#[test]
fn missing_master_key_is_explained() {
    let dir = tempfile::tempdir().unwrap();
    let s = StateDir::prepare(&dir.path().join("state")).unwrap();
    let e = s.key_ring().unwrap_err().to_string();
    assert!(
        e.contains("soor key init") && e.contains("soor key import"),
        "{e}"
    );
}

#[cfg(unix)]
#[test]
fn state_directory_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("state");
    StateDir::prepare(&p).unwrap();
    assert_eq!(
        std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[cfg(windows)]
#[test]
fn state_directory_does_not_inherit_access() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("state");
    StateDir::prepare(&p).unwrap();
    let out = std::process::Command::new("icacls")
        .arg(&p)
        .output()
        .unwrap();
    let acl = String::from_utf8_lossy(&out.stdout).to_string();
    // Inherited entries are marked (I); none may remain, and the Users group
    // gets nothing.
    assert!(!acl.contains("(I)"), "{acl}");
    assert!(!acl.contains("BUILTIN\\Users"), "{acl}");
    // The current user can still use it.
    StateDir::open(&p).unwrap().create_master_key().unwrap();
}
