//! Restores through the restore helper (Linux): the agent's side and the
//! helper's side over a real socket, with the kernel's beneath-only path
//! resolution. Runs unprivileged: owners are set to the test's own user.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::io::{Read, Seek, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::Path;

use soor_agent::restorefs::{Fs, Helper};
use soor_core::catalogue::pb::Xattr;
use soor_helper::scope;

/// A helper serving every connection on `socket`, allowing `targets`.
fn helper(socket: &Path, targets: &Path) {
    let listener = UnixListener::bind(socket).unwrap();
    let conf = format!("remote_restore_targets = [\"{}\"]\n", targets.display());
    let scope = scope::parse(&conf).unwrap();
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let s = s.unwrap();
            let scope = scope.clone();
            std::thread::spawn(move || {
                let mut input = std::io::BufReader::new(s.try_clone().unwrap());
                let _ = soor_helper::restore::session(
                    &mut soor_helper::beneath::System,
                    &scope,
                    &mut input,
                    &mut soor_helper::beneath::SocketReply(s.as_raw_fd()),
                );
            });
        }
    });
}

#[test]
fn files_are_written_through_the_helper_beneath_the_target_only() {
    let dir = tempfile::tempdir().unwrap();
    let targets = dir.path().join("targets");
    std::fs::create_dir_all(&targets).unwrap();
    let socket = dir.path().join("restore.sock");
    helper(&socket, &targets);
    let job = targets.join("job");
    let fs = Helper::new(socket.clone(), vec![job.clone()]);
    let me = (
        nix::unistd::getuid().as_raw(),
        nix::unistd::getgid().as_raw(),
    );

    fs.create_dir_all(&job.join("docs/deep")).unwrap();
    let part = job.join("docs/.a.part");
    let mut f = fs.open_rw(&part).unwrap();
    f.write_all(b"restored bytes").unwrap();
    f.rewind().unwrap();
    let mut back = String::new();
    f.read_to_string(&mut back).unwrap();
    assert_eq!(back, "restored bytes");
    drop(f);
    let a = job.join("docs/a.txt");
    fs.rename(&part, &a).unwrap();
    fs.hard_link(&a, &job.join("docs/b.txt")).unwrap();
    fs.symlink(Path::new("/etc"), &job.join("docs/etc"))
        .unwrap();
    fs.chmod(&a, 0o4640).unwrap();
    fs.chown(&a, me.0, me.1).unwrap();
    fs.set_mtime(&a, 1_700_000_000_123_456_789).unwrap();
    fs.write(&job.join("docs/note"), b"x").unwrap();
    let bad = fs.set_xattrs(
        &a,
        &[Xattr {
            name: b"security.capability".to_vec(),
            value: vec![1],
        }],
    );
    assert_eq!(bad, ["security.capability"]);

    assert_eq!(std::fs::read(&a).unwrap(), b"restored bytes");
    assert_eq!(
        std::fs::read(job.join("docs/b.txt")).unwrap(),
        b"restored bytes"
    );
    assert_eq!(std::fs::read(job.join("docs/note")).unwrap(), b"x");
    let m = std::fs::metadata(&a).unwrap();
    assert_eq!(m.permissions().mode() & 0o7777, 0o640, "setuid dropped");
    assert_eq!(m.mtime_nsec(), 123_456_789);
    assert_eq!(
        std::fs::read_link(job.join("docs/etc")).unwrap(),
        Path::new("/etc")
    );

    // Through the link: refused, nothing written outside the target.
    let escape = job.join("docs/etc/soor-escape");
    assert!(fs.open_rw(&escape).is_err());
    assert!(fs.create_dir_all(&job.join("docs/etc/x")).is_err());
    assert!(!Path::new("/etc/soor-escape").exists());
    // Outside the roots this client was given: refused before asking.
    assert!(fs.open_rw(&dir.path().join("other")).is_err());

    // A target outside the allowed directories: refused by the helper.
    let other = Helper::new(socket, vec![dir.path().join("elsewhere")]);
    let e = other
        .create_dir_all(&dir.path().join("elsewhere/x"))
        .unwrap_err();
    assert!(e.to_string().contains("remote_restore_targets"), "{e}");
    assert!(!dir.path().join("elsewhere").exists());
}
