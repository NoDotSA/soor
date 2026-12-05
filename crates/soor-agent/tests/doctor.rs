//! `soor doctor` and `soor diag bundle` against a real DR.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use common::{TestDr, lit, soor, write_config};

fn checks(out: &str) -> Vec<serde_json::Value> {
    serde_json::from_str::<serde_json::Value>(out)
        .unwrap()
        .as_array()
        .unwrap()
        .clone()
}

fn status<'a>(c: &'a [serde_json::Value], name: &str) -> &'a str {
    c.iter()
        .find(|x| x["name"] == name)
        .and_then(|x| x["status"].as_str())
        .unwrap_or("absent")
}

#[test]
fn doctor_finds_what_is_wrong_and_says_how_to_fix_it() {
    let dr = TestDr::start(0);
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let cfg = write_config(
        dir.path(),
        &[&dr.addr, "127.0.0.1:1"],
        &format!("[[folder]]\npath = {}\n", lit(&data)),
    );
    let c = cfg.to_str().unwrap();

    // Before `soor init`: no state.
    let (code, out) = soor(&["doctor", "--config", c, "--json"], "");
    assert_eq!(code, 1);
    assert_eq!(status(&checks(&out), "state"), "fail");

    assert_eq!(soor(&["init", "--config", c, "--silent"], "").0, 0);
    let (code, out) = soor(&["doctor", "--config", c], "");
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("FAIL key ring: missing") && out.contains("fix: run `soor key import"),
        "{out}"
    );
    assert_eq!(soor(&["key", "init", "--config", c], "").0, 0);

    let (code, out) = soor(&["doctor", "--config", c, "--json"], "");
    let v = checks(&out);
    assert_ne!(status(&v, "config"), "fail", "{out}");
    assert_ne!(status(&v, "key ring"), "fail", "{out}");
    assert_eq!(status(&v, "disk space (state)"), "ok", "{out}");
    assert_eq!(status(&v, &format!("DR {}", dr.addr)), "ok", "{out}");
    // The second DR address answers nothing.
    assert_eq!(status(&v, "DR 127.0.0.1:1"), "fail", "{out}");
    assert_eq!(code, 1);

    // A broken configuration is the first thing reported.
    let bad = dir.path().join("bad.toml");
    std::fs::write(&bad, "config_version = 99\n").unwrap();
    let (code, out) = soor(&["doctor", "--config", bad.to_str().unwrap()], "");
    assert_eq!(code, 1);
    assert!(out.starts_with("FAIL config"), "{out}");
}

#[test]
fn the_support_bundle_leaves_out_secrets_and_paths() {
    let dr = TestDr::start(0);
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("private-folder-name");
    std::fs::create_dir_all(&data).unwrap();
    let cfg = write_config(
        dir.path(),
        &[&dr.addr],
        &format!("[[folder]]\npath = {}\n", lit(&data)),
    );
    let c = cfg.to_str().unwrap();
    assert_eq!(soor(&["init", "--config", c, "--silent"], "").0, 0);
    assert_eq!(soor(&["key", "init", "--config", c], "").0, 0);
    let out_dir = tempfile::tempdir().unwrap();
    let (code, out) = soor(
        &[
            "diag",
            "bundle",
            "--config",
            c,
            "--out",
            out_dir.path().to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(code, 0, "{out}");
    let file = std::fs::read_dir(out_dir.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let text = std::fs::read_to_string(&file).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["soor"], env!("CARGO_PKG_VERSION"));
    assert!(v["checks"].as_array().unwrap().len() > 3);
    assert!(
        !text.contains("private-folder-name"),
        "paths are redacted: {text}"
    );
    assert!(text.contains("<path "), "{text}");
    // Key material never: the sealed ring is listed by name only.
    let ring = std::fs::read_dir(dir.path().join("state"))
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with("ring."))
        .unwrap();
    let bytes = std::fs::read(ring.path()).unwrap();
    assert!(!text.contains(&hex::encode(&bytes[..16])));

    let (code, _) = soor(
        &[
            "diag",
            "bundle",
            "--config",
            c,
            "--out",
            out_dir.path().to_str().unwrap(),
            "--include-paths",
        ],
        "",
    );
    assert_eq!(code, 0);
    let any = std::fs::read_dir(out_dir.path())
        .unwrap()
        .flatten()
        .any(|e| {
            std::fs::read_to_string(e.path())
                .unwrap()
                .contains("private-folder-name")
        });
    assert!(any, "--include-paths keeps them");
}
