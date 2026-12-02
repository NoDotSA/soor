//! `soor-dr admin keygen` and `show-key`, run as the real binary.
#![allow(clippy::unwrap_used)]

use std::process::Command;

fn soor_dr(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_soor-dr"))
        .args(args)
        .env("SOOR_ADMIN_PASSPHRASE", "a long enough passphrase")
        .env("SOOR_TEST_CHEAP_KDF", "1")
        .output()
        .unwrap()
}

#[test]
fn an_admin_key_file_is_created_and_read_back() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("admin.key");
    let k = key.to_str().unwrap();
    let out = soor_dr(&["admin", "keygen", "--out", k]);
    assert!(out.status.success(), "{out:?}");
    let shown = soor_dr(&["admin", "show-key", "--key", k]);
    assert!(shown.status.success());
    let text = String::from_utf8(shown.stdout).unwrap();
    // Not overwritten.
    assert!(!soor_dr(&["admin", "keygen", "--out", k]).status.success());
    let signing = soor_dr::admin_cli::load_key(&key, "a long enough passphrase").unwrap();
    let id = soor_auth::action::admin_id(&signing.verifying_key().to_bytes());
    assert!(text.contains(&hex::encode(id)), "{text}");
    assert!(soor_dr::admin_cli::load_key(&key, "the wrong passphrase!").is_err());
}
