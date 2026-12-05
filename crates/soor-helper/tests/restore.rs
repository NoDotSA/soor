//! The restore helper's protocol and scope, with a plain directory as the
//! file system (the kernel's beneath-only resolution is tested on Linux in
//! `privileged.rs`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::io::Write;
use std::path::{Path, PathBuf};

use soor_helper::proto::path_hex;
use soor_helper::restore::{self, Opener, Reply, Tree};
use soor_helper::scope;

/// Absolute paths of the protocol mapped into a temporary directory.
struct Fake {
    dir: PathBuf,
    calls: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
}

struct FakeTree {
    root: PathBuf,
    calls: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
}

impl Opener for Fake {
    fn open_target(&mut self, base: &Path, rel: &Path) -> std::io::Result<Box<dyn Tree>> {
        let root = self
            .dir
            .join(base.strip_prefix("/").unwrap_or(base))
            .join(rel);
        std::fs::create_dir_all(&root)?;
        Ok(Box::new(FakeTree {
            root,
            calls: self.calls.clone(),
        }))
    }
}

impl FakeTree {
    fn log(&self, s: String) {
        // The same on every system.
        self.calls.borrow_mut().push(s.replace('\\', "/"));
    }
}

impl Tree for FakeTree {
    fn mkdir(&mut self, rel: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(self.root.join(rel))
    }
    fn open(&mut self, rel: &Path) -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.root.join(rel))
    }
    fn remove(&mut self, rel: &Path) -> std::io::Result<()> {
        std::fs::remove_file(self.root.join(rel))
    }
    fn rename(&mut self, from: &Path, to: &Path) -> std::io::Result<()> {
        std::fs::rename(self.root.join(from), self.root.join(to))
    }
    fn symlink(&mut self, text: &[u8], rel: &Path) -> std::io::Result<()> {
        self.log(format!("symlink {} {}", hex::encode(text), rel.display()));
        Ok(())
    }
    fn link(&mut self, existing: &Path, new: &Path) -> std::io::Result<()> {
        std::fs::hard_link(self.root.join(existing), self.root.join(new))
    }
    fn own(&mut self, rel: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
        self.log(format!("own {} {uid} {gid}", rel.display()));
        Ok(())
    }
    fn mode(&mut self, rel: &Path, mode: u32) -> std::io::Result<()> {
        self.log(format!("mode {} {mode:o}", rel.display()));
        Ok(())
    }
    fn xattr(&mut self, rel: &Path, name: &[u8], _value: &[u8]) -> std::io::Result<()> {
        self.log(format!(
            "xattr {} {}",
            rel.display(),
            String::from_utf8_lossy(name)
        ));
        Ok(())
    }
    fn mtime(&mut self, rel: &Path, ns: i64) -> std::io::Result<()> {
        self.log(format!("mtime {} {ns}", rel.display()));
        Ok(())
    }
}

/// Replies, with the files handed over.
#[derive(Default)]
struct Out {
    lines: Vec<String>,
    files: Vec<std::fs::File>,
}

impl Reply for Out {
    fn line(&mut self, text: &str) -> Result<(), String> {
        self.lines.push(text.to_owned());
        Ok(())
    }
    fn with_file(&mut self, text: &str, file: std::fs::File) -> Result<(), String> {
        self.lines.push(format!("{text} +file"));
        self.files.push(file);
        Ok(())
    }
}

fn conf(src: &str) -> scope::Scope {
    scope::parse(src).unwrap()
}

fn h(p: &str) -> String {
    path_hex(Path::new(p))
}

fn run(scope: &scope::Scope, lines: &[String]) -> (Out, Vec<String>, PathBuf, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let mut opener = Fake {
        dir: dir.path().to_path_buf(),
        calls: calls.clone(),
    };
    let input = lines.join("\n") + "\n";
    let mut out = Out::default();
    restore::session(&mut opener, scope, &mut input.as_bytes(), &mut out).unwrap();
    let c = calls.borrow().clone();
    let root = dir.path().to_path_buf();
    (out, c, root, dir)
}

const CONF: &str = r#"
remote_restore_targets = ["/srv/restore"]
[[folder]]
path = "/home"
"#;

#[test]
fn targets_must_be_inside_an_allowed_directory() {
    let s = conf(CONF);
    for (t, ok) in [
        ("/srv/restore", true),
        ("/srv/restore/job-1", true),
        ("/srv/restored", false),
        ("/etc", false),
        ("/home/ali", false),
        ("/srv/restore/../../etc", false),
    ] {
        let (out, ..) = run(&s, &[format!("begin {}", h(t))]);
        assert_eq!(out.lines[0] == "ok", ok, "{t}: {:?}", out.lines);
    }
    // The original location only when the machine allows it.
    let s = conf(&format!("allow_remote_original = true\n{CONF}"));
    let (out, ..) = run(&s, &[format!("begin {}", h("/home/ali"))]);
    assert_eq!(out.lines, ["ok"]);
    // Nothing without a target.
    let (out, ..) = run(&conf(CONF), &[format!("mkdir {}", h("a"))]);
    assert!(out.lines[0].starts_with("err"), "{:?}", out.lines);
    // No restore targets at all: nothing is allowed.
    let (out, ..) = run(
        &conf("[[folder]]\npath = \"/home\"\n"),
        &[format!("begin {}", h("/srv/restore"))],
    );
    assert!(out.lines[0].starts_with("no "), "{:?}", out.lines);
}

#[test]
fn a_restore_writes_through_the_handed_file_and_stays_beneath_its_target() {
    let s = conf(CONF);
    let (mut out, calls, root, _dir) = run(
        &s,
        &[
            format!("begin {}", h("/srv/restore/job")),
            format!("mkdir {}", h("docs/old")),
            format!("open {}", h("docs/.a.part")),
            format!("rename {} {}", h("docs/.a.part"), h("docs/a.txt")),
            format!("link {} {}", h("docs/a.txt"), h("docs/b.txt")),
            format!("symlink {} {}", hex::encode("../etc/passwd"), h("docs/l")),
            format!("own {} 1001 1002", h("docs/a.txt")),
            format!("mode {} 4755", h("docs/a.txt")),
            format!("xattr {} {} 00", h("docs/a.txt"), hex::encode("user.x")),
            format!(
                "xattr {} {} 00",
                h("docs/a.txt"),
                hex::encode("security.capability")
            ),
            format!("mtime {} 5", h("docs/a.txt")),
            format!("mkdir {}", h("../escape")),
            format!("open {}", h("/etc/shadow")),
            "end".into(),
        ],
    );
    assert_eq!(
        out.lines,
        [
            "ok",
            "ok",
            "ok +file",
            "ok",
            "ok",
            "ok",
            "ok",
            "ok",
            "ok",
            "err file capabilities are not restored under a restore target",
            "ok",
            "err paths must be relative to the target, without `..`",
            "err paths must be relative to the target, without `..`",
            "ok",
        ]
    );
    // The bytes written through the handed file are what got renamed.
    out.files[0].write_all(b"restored").unwrap();
    drop(out.files);
    let job = root.join("srv/restore/job/docs");
    assert_eq!(std::fs::read(job.join("a.txt")).unwrap(), b"restored");
    assert_eq!(std::fs::read(job.join("b.txt")).unwrap(), b"restored");
    // setuid is dropped under a restore target.
    assert!(calls.contains(&"mode docs/a.txt 755".into()), "{calls:?}");
    assert!(
        calls.contains(&"own docs/a.txt 1001 1002".into()),
        "{calls:?}"
    );
    assert!(!root.join("escape").exists());
}

#[test]
fn the_original_location_keeps_setuid_and_capabilities() {
    let s = conf(&format!("allow_remote_original = true\n{CONF}"));
    let (out, calls, ..) = run(
        &s,
        &[
            format!("begin {}", h("/home")),
            format!("open {}", h("bin")),
            format!("mode {} 4755", h("bin")),
            format!(
                "xattr {} {} 00",
                h("bin"),
                hex::encode("security.capability")
            ),
        ],
    );
    assert_eq!(out.lines, ["ok", "ok +file", "ok", "ok"]);
    assert!(calls.contains(&"mode bin 4755".into()), "{calls:?}");
    assert!(
        calls.contains(&"xattr bin security.capability".into()),
        "{calls:?}"
    );
}

#[test]
fn restore_targets_in_the_configuration_are_checked() {
    assert!(scope::parse("remote_restore_targets = [\"relative\"]").is_err());
    assert!(scope::parse("remote_restore_targets = [\"/\"]").is_err());
    assert!(scope::parse("remote_restore_targets = \"/srv\"").is_err());
    assert!(scope::parse("allow_remote_original = \"yes\"").is_err());
    let s = scope::parse("remote_restore_targets = [\"/srv/r/\"]").unwrap();
    assert_eq!(s.restore_targets, [PathBuf::from("/srv/r")]);
    assert!(!s.allow_remote_original);
}
