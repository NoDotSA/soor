//! The Windows restore helper's file operations: everything stays beneath
//! the target, also when a junction is planted inside it. Runs without
//! privileges (backup intent is then simply not granted).
#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::io::{Read, Seek, Write};
use std::path::Path;

use soor_agent::winbeneath::System;
use soor_helper::restore::Opener;

fn junction(at: &Path, to: &Path) {
    let st = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(at)
        .arg(to)
        .output()
        .unwrap();
    assert!(st.status.success(), "{st:?}");
}

#[test]
fn files_are_changed_beneath_the_target_only() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("targets");
    std::fs::create_dir_all(&base).unwrap();
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    let mut t = System.open_target(&base, Path::new("job")).unwrap();
    let job = base.join("job");

    t.mkdir(Path::new("docs/deep")).unwrap();
    assert!(job.join("docs/deep").is_dir());
    let mut f = t.open(Path::new("docs/.a.part")).unwrap();
    f.write_all(b"restored bytes").unwrap();
    f.rewind().unwrap();
    let mut back = String::new();
    f.read_to_string(&mut back).unwrap();
    assert_eq!(back, "restored bytes");
    drop(f);
    t.rename(Path::new("docs/.a.part"), Path::new("docs/a.txt"))
        .unwrap();
    t.link(Path::new("docs/a.txt"), Path::new("docs/b.txt"))
        .unwrap();
    let mut s = t
        .stream(Path::new("docs/a.txt"), "Zone.Identifier")
        .unwrap();
    s.write_all(b"[ZoneTransfer]").unwrap();
    drop(s);
    t.mtime(Path::new("docs/a.txt"), 1_600_000_000_000_000_000)
        .unwrap();
    t.attrs(Path::new("docs/b.txt"), 0x1).unwrap(); // read-only
    t.open(Path::new("docs/gone")).unwrap();
    t.remove(Path::new("docs/gone")).unwrap();

    let a = job.join("docs/a.txt");
    assert_eq!(std::fs::read(&a).unwrap(), b"restored bytes");
    assert_eq!(
        std::fs::read(job.join("docs/b.txt")).unwrap(),
        b"restored bytes"
    );
    assert_eq!(
        std::fs::read(format!("{}:Zone.Identifier", a.display())).unwrap(),
        b"[ZoneTransfer]"
    );
    let m = std::fs::metadata(&a).unwrap();
    assert_eq!(
        m.modified().unwrap(),
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000)
    );
    assert!(
        std::fs::metadata(job.join("docs/b.txt"))
            .unwrap()
            .permissions()
            .readonly()
    );
    assert!(!job.join("docs/gone").exists());

    // A junction planted inside the target leads nowhere.
    junction(&job.join("docs").join("j"), &outside);
    assert!(t.open(Path::new("docs/j/x")).is_err());
    assert!(t.mkdir(Path::new("docs/j/y")).is_err());
    assert!(t.mtime(Path::new("docs/j"), 0).is_err());
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
    // Removing the junction itself is fine (not what it points to).
    t.remove(Path::new("docs/j")).unwrap();
    assert!(outside.exists());

    // A junction as the target's own parent: refused too.
    junction(&base.join("jt"), &outside);
    assert!(System.open_target(&base, Path::new("jt/job")).is_err());
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
    // Make the read-only file writable again so the directory can go.
    let mut p = std::fs::metadata(job.join("docs/b.txt"))
        .unwrap()
        .permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    p.set_readonly(false);
    std::fs::set_permissions(job.join("docs/b.txt"), p).unwrap();
}
