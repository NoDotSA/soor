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
    assert!(out.contains("key ring: missing"), "{out}");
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
    assert!(
        out.contains("RECOVERY CODE") && out.contains("copy it to the other machines"),
        "{out}"
    );
    assert_eq!(soor(&["key", "init", "--config", &ca], "").0, 1);
    // The ring is never kept as a raw key; the key file is locked.
    let state_a = a.path().join("state");
    assert!(!state_a.join("master.key").exists());
    let file = std::fs::read(state_a.join("keyfile.soor")).unwrap();
    assert!(file.starts_with(b"SOORKEY1"));

    let key_a = state_a.join("keyfile.soor");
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
    std::fs::write(p.join("probe"), b"x").unwrap();
}

fn recovery_code(out: &str) -> String {
    out.lines()
        .map(str::trim)
        .find(|l| l.len() == 63 && l.split('-').count() == 8)
        .unwrap()
        .to_owned()
}

#[test]
fn a_key_file_opens_with_the_recovery_code_and_takes_a_new_passphrase() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let ca = cfg(a.path(), "127.0.0.1:1");
    let cb = cfg(b.path(), "127.0.0.1:1");
    let (code, out) = soor(&["key", "init", "--config", &ca], "");
    assert_eq!(code, 0, "{out}");
    let recovery = recovery_code(&out);
    let from = a.path().join("state").join("keyfile.soor");
    let from = from.to_str().unwrap();

    // A wrong passphrase and a mistyped code are refused.
    let (code, out) = soor(
        &["key", "import", "--config", &cb, "--from", from],
        "not the passphrase
",
    );
    assert_eq!(code, 1, "{out}");
    let (code, _) = soor(
        &[
            "key",
            "import",
            "--config",
            &cb,
            "--from",
            from,
            "--recovery",
        ],
        "0000000-0000000-0000000-0000000-0000000-0000000-0000000-0000000
",
    );
    assert_eq!(code, 1);
    let (code, out) = soor(
        &[
            "key",
            "import",
            "--config",
            &cb,
            "--from",
            from,
            "--recovery",
        ],
        &format!(
            "{}
",
            recovery.to_lowercase()
        ),
    );
    assert_eq!(code, 0, "{out}");

    // New passphrase (asked twice; a mismatch is refused).
    let (code, _) = soor(
        &["key", "passphrase", "--config", &cb],
        "test key passphrase
another passphrase 1
another passphrase 2
",
    );
    assert_eq!(code, 1);
    let (code, out) = soor(
        &["key", "passphrase", "--config", &cb, "--recovery"],
        &format!(
            "{recovery}
another passphrase 1
another passphrase 1
"
        ),
    );
    assert_eq!(code, 0, "{out}");
    let file_b = std::fs::read(b.path().join("state").join("keyfile.soor")).unwrap();
    assert!(
        soor_auth::ringfile::open(
            &file_b,
            soor_auth::ringfile::Unlock::Passphrase("another passphrase 1")
        )
        .is_ok()
    );
    assert!(
        soor_auth::ringfile::open(&file_b, soor_auth::ringfile::Unlock::Recovery(&recovery))
            .is_ok()
    );

    let (code, out) = soor(&["key", "show", "--config", &cb, "--json"], "");
    assert_eq!(code, 0, "{out}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["current_key_id"], 1);
    assert_eq!(v["keys"][0]["reason"], "initial");
    assert!(v["stored"].as_str().unwrap().len() > 5);
    #[cfg(windows)]
    assert!(b.path().join("state").join("ring.dpapi").exists());
}

#[test]
fn a_raw_master_key_from_before_key_files_becomes_key_one() {
    let a = tempfile::tempdir().unwrap();
    let ca = cfg(a.path(), "127.0.0.1:1");
    let raw = a.path().join("old.key");
    std::fs::write(&raw, [7u8; 32]).unwrap();
    let (code, out) = soor(
        &[
            "key",
            "import",
            "--config",
            &ca,
            "--from",
            raw.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("RECOVERY CODE"), "{out}");
    let ring = StateDir::open(&a.path().join("state"))
        .unwrap()
        .key_ring()
        .unwrap();
    let old = soor_core::KeyRing::new(soor_core::MasterKey::from_bytes([7; 32]));
    assert_eq!(ring.chunk_id(b"x"), old.chunk_id(b"x"));
}
