//! The Windows restore helper end to end: its named pipe, the scope from
//! the configuration, files handed over by duplicated handles. The server
//! runs in this process as this user (the service runs as LocalSystem).
#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use soor_agent::restorefs::{Fs, Helper};

fn serve(dir: &Path, targets: &Path) -> PathBuf {
    let config = dir.join("agent.toml");
    std::fs::write(
        &config,
        format!("remote_restore_targets = ['{}']\n", targets.display()),
    )
    .unwrap();
    let pipe = format!(r"\\.\pipe\soor-restore-test-{}", std::process::id());
    let me = soor_agent::winrestore::my_sid().unwrap();
    let p = pipe.clone();
    std::thread::spawn(move || {
        soor_agent::winrestore::serve(&config, &p, &me, Duration::MAX, || {}).unwrap();
    });
    PathBuf::from(pipe)
}

#[test]
fn files_are_restored_through_the_pipe_under_allowed_targets_only() {
    let dir = tempfile::tempdir().unwrap();
    let targets = dir.path().join("targets");
    std::fs::create_dir_all(&targets).unwrap();
    let pipe = serve(dir.path(), &targets);
    let job = targets.join("job");
    let fs = Helper::new(pipe.clone(), vec![job.clone()]);

    fs.create_dir_all(&job.join("docs")).unwrap();
    let part = job.join("docs").join(".a.part");
    let mut f = fs.open_rw(&part).unwrap();
    f.write_all(b"restored bytes").unwrap();
    f.rewind().unwrap();
    let mut back = String::new();
    f.read_to_string(&mut back).unwrap();
    assert_eq!(back, "restored bytes");
    drop(f);
    let a = job.join("docs").join("a.txt");
    fs.rename(&part, &a).unwrap();
    fs.hard_link(&a, &job.join("docs").join("b.txt")).unwrap();
    fs.write_stream(&a, "Zone.Identifier".as_ref(), b"[ZoneTransfer]")
        .unwrap();
    fs.set_mtime(&a, 1_600_000_000_000_000_000).unwrap();
    fs.set_readonly(&job.join("docs").join("b.txt"), true)
        .unwrap();
    fs.write(&job.join("note.json"), b"{}").unwrap();

    assert_eq!(std::fs::read(&a).unwrap(), b"restored bytes");
    assert_eq!(
        std::fs::read(format!("{}:Zone.Identifier", a.display())).unwrap(),
        b"[ZoneTransfer]"
    );
    assert_eq!(std::fs::read(job.join("note.json")).unwrap(), b"{}");
    assert_eq!(
        std::fs::metadata(&a).unwrap().modified().unwrap(),
        std::time::UNIX_EPOCH + Duration::from_secs(1_600_000_000)
    );
    assert!(
        std::fs::metadata(job.join("docs").join("b.txt"))
            .unwrap()
            .permissions()
            .readonly()
    );
    fs.set_readonly(&job.join("docs").join("b.txt"), false)
        .unwrap();

    // Outside what this client was given: refused before asking.
    assert!(fs.open_rw(&dir.path().join("x")).is_err());
    // A target the configuration does not allow: refused by the helper.
    let other = Helper::new(pipe, vec![dir.path().join("elsewhere")]);
    let e = other
        .create_dir_all(&dir.path().join("elsewhere").join("x"))
        .unwrap_err();
    assert!(e.to_string().contains("remote_restore_targets"), "{e}");
    assert!(!dir.path().join("elsewhere").exists());
}

#[test]
fn accounts_are_found_by_sid_in_any_language() {
    use soor_agent::winrestore::{account_of, is_service_account, my_sid, sid_of};
    let group = account_of("S-1-5-32-551").unwrap();
    assert!(!group.is_empty());
    assert_eq!(sid_of(&group).unwrap(), "S-1-5-32-551");
    assert!(my_sid().unwrap().starts_with("S-1-5-"));
    // Tests do not run as the agent service's account.
    assert!(!is_service_account());
}
