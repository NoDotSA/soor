//! Backups with the Linux change-journal helper: unchanged directories are
//! reused, changed and swapped ones are listed. Needs root (fanotify) and
//! SOOR_TEST_PRIVILEGED=1.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::os::unix::net::UnixListener;
use std::path::Path;

use common::{TestDr, lit, soor, write_config};
use soor_agent::backup::{GroupReport, Run};
use soor_agent::config::{self, Options};
use soor_agent::db::StateDb;
use soor_agent::state::StateDir;

fn privileged() -> bool {
    let on = std::env::var_os("SOOR_TEST_PRIVILEGED").is_some_and(|v| v == "1");
    if !on {
        eprintln!("skipped: run as root with SOOR_TEST_PRIVILEGED=1");
    }
    on
}

fn backup(cfg: &Path, state: &Path) -> GroupReport {
    let cfg = config::load(cfg, Options::default()).config.unwrap();
    let state = StateDir::open(state).unwrap();
    let ring = state.key_ring().unwrap();
    let db = StateDb::open(state.path()).unwrap();
    let node = state.node_key().unwrap().node_id();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut r = rt
        .block_on(
            Run {
                cfg: &cfg,
                state: &state,
                db: &db,
                ring: &ring,
                node,
                only: vec![],
            }
            .run(),
        )
        .unwrap();
    r.remove(0)
}

#[test]
fn the_journal_lets_unchanged_directories_be_reused() {
    if !privileged() {
        return;
    }
    let dr = TestDr::start(0);
    // On the build directory's filesystem (/tmp may not support handles).
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let data = root.join("data");
    for (p, b) in [("a/x.txt", "x"), ("a/deep/y.txt", "y"), ("b/z.txt", "z")] {
        let p = data.join(p);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b).unwrap();
    }
    let folders = format!("[[folder]]\npath = {}\n", lit(&data));
    let cfg = write_config(&root, &[&dr.addr], &folders);
    let sock = root.join("journal.sock");
    let mut s = std::fs::read_to_string(&cfg).unwrap();
    s.push_str(&format!("[helpers]\njournal_socket = {}\n", lit(&sock)));
    std::fs::write(&cfg, s).unwrap();
    let c = cfg.to_str().unwrap();
    assert_eq!(soor(&["init", "--config", c, "--silent"], "").0, 0);
    assert_eq!(soor(&["key", "init", "--config", c], "").0, 0);

    // The helper, in this process.
    let scope = soor_helper::scope::parse(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
    let journal = soor_helper::journal::Journal::start(scope).unwrap();
    assert_eq!(journal.watched(), std::slice::from_ref(&data));
    let listener = UnixListener::bind(&sock).unwrap();
    std::thread::spawn(move || journal.serve(listener, None));

    let state = root.join("state");
    let first = backup(&cfg, &state);
    assert_eq!(first.stats.reused_dirs, 0, "first run lists everything");
    assert_eq!(first.stats.files, 3);

    std::fs::write(data.join("b/z.txt"), "z, changed").unwrap();
    let second = backup(&cfg, &state);
    assert_eq!(second.stats.reused_dirs, 1, "a is reused");
    assert_eq!(second.stats.files, 3);
    assert_eq!(second.uploaded_chunks, 1, "only the changed file");

    // Swapped by renames: the directory now at `a` is listed.
    std::fs::rename(data.join("a"), data.join("old")).unwrap();
    std::fs::rename(data.join("b"), data.join("a")).unwrap();
    let third = backup(&cfg, &state);
    assert_eq!(third.stats.files, 3);
    assert_eq!(third.stats.dirs, 4, "data, old, old/deep, a");

    // Nothing changed: the whole folder is reused.
    let fourth = backup(&cfg, &state);
    assert_eq!(fourth.stats.reused_dirs, 1);
    assert_eq!(fourth.stats.files, 3);
}
