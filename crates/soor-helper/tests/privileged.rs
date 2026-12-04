//! The helper programs against the real kernel: fanotify, and Btrfs and
//! LVM snapshots on loop devices. Run as root with SOOR_TEST_PRIVILEGED=1;
//! a test whose tools are missing says so and passes.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use soor_helper::proto;

fn privileged() -> bool {
    let on = std::env::var_os("SOOR_TEST_PRIVILEGED").is_some_and(|v| v == "1")
        && soor_helper::sys::euid() == 0;
    if !on {
        eprintln!("skipped: run as root with SOOR_TEST_PRIVILEGED=1");
    }
    on
}

fn sh(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

fn have(tool: &str) -> bool {
    let found = sh("sh", &["-c", &format!("command -v {tool}")]).is_ok();
    if !found {
        eprintln!("skipped: {tool} is not installed");
    }
    found
}

/// A helper process, killed when dropped.
struct Helper(Child);

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(role: &str, config: &Path, socket: &Path, extra: &[&str]) -> Helper {
    let child = Command::new(env!("CARGO_BIN_EXE_soor-helper"))
        .arg(role)
        .arg("--config")
        .arg(config)
        .arg("--socket")
        .arg(socket)
        .args(extra)
        .spawn()
        .unwrap();
    let h = Helper(child);
    let t = Instant::now();
    while UnixStream::connect(socket).is_err() {
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "helper did not start"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    h
}

struct Conn {
    r: BufReader<UnixStream>,
    w: UnixStream,
}

impl Conn {
    fn new(socket: &Path) -> Self {
        let s = UnixStream::connect(socket).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        Self {
            w: s.try_clone().unwrap(),
            r: BufReader::new(s),
        }
    }
    fn send(&mut self, line: &str) {
        self.w.write_all(format!("{line}\n").as_bytes()).unwrap();
    }
    fn line(&mut self) -> String {
        let mut l = String::new();
        self.r.read_line(&mut l).unwrap();
        l.trim_end().to_owned()
    }
    /// Lines up to and including one starting with an end word.
    fn until(&mut self, ends: &[&str]) -> Vec<String> {
        let mut out = Vec::new();
        loop {
            let l = self.line();
            let end = l.is_empty() || ends.iter().any(|e| l.split(' ').next() == Some(*e));
            out.push(l);
            if end {
                return out;
            }
        }
    }
}

/// The agent configuration in a root-owned private directory (the helpers
/// trust nothing else).
fn config(dir: &Path, folders: &[&Path]) -> PathBuf {
    let mut s = String::from("config_version = 1\n");
    for f in folders {
        s.push_str(&format!("[[folder]]\npath = \"{}\"\n", f.display()));
    }
    let p = dir.join("agent.toml");
    std::fs::write(&p, s).unwrap();
    p
}

#[test]
fn the_journal_reports_changed_directories() {
    if !privileged() {
        return;
    }
    // /tmp may be tmpfs (no file handles on older kernels): data goes on
    // the build directory's filesystem.
    let data_dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let data = data_dir.path().join("data");
    std::fs::create_dir_all(data.join("sub/deeper")).unwrap();
    let private = tempfile::tempdir().unwrap();
    let cfg = config(private.path(), &[&data]);
    let sock = private.path().join("journal.sock");
    let _h = start("journal", &cfg, &sock, &[]);
    let mut c = Conn::new(&sock);

    c.send(&format!("position {}", proto::path_hex(&data)));
    let pos = c.line();
    let w: Vec<&str> = pos.split(' ').collect();
    assert_eq!(w[0], "ok", "{pos}");
    let (inst, seq) = (w[1].to_owned(), w[2].to_owned());

    std::fs::write(data.join("sub/new.txt"), b"hello").unwrap();
    std::fs::write(data.join("sub/deeper/x"), b"x").unwrap();
    std::fs::OpenOptions::new()
        .append(true)
        .open(data.join("sub/deeper/x"))
        .unwrap()
        .write_all(b"more")
        .unwrap();
    // Outside the configured folder: never reported.
    std::fs::write(data_dir.path().join("outside.txt"), b"x").unwrap();

    c.send(&format!("changed {inst} {seq}"));
    let got = c.until(&["end", "gone", "err"]);
    assert_eq!(got.last().unwrap(), "end", "{got:?}");
    let dirs: Vec<PathBuf> = got
        .iter()
        .filter_map(|l| l.strip_prefix("dir "))
        .map(|h| proto::hex_path(h).unwrap())
        .collect();
    let real = |p: PathBuf| std::fs::canonicalize(p).unwrap();
    assert!(dirs.contains(&real(data.join("sub"))), "{dirs:?}");
    assert!(dirs.contains(&real(data.join("sub/deeper"))), "{dirs:?}");
    assert!(
        !dirs.contains(&real(data_dir.path().to_path_buf())),
        "{dirs:?}"
    );

    // Nothing since now; another instance cannot be answered; a folder
    // that is not configured is refused.
    c.send("position");
    assert!(c.line().starts_with("err"));
    c.send(&format!("position {}", proto::path_hex(&data)));
    let now = c.line();
    let now: Vec<&str> = now.split(' ').collect();
    c.send(&format!("changed {} {}", now[1], now[2]));
    assert_eq!(c.until(&["end", "gone", "err"]), vec!["end"]);
    c.send(&format!(
        "changed {:016x} {seq}",
        u64::from_str_radix(&inst, 16).unwrap() ^ 1
    ));
    assert_eq!(c.line(), "gone");
    c.send(&format!("position {}", proto::path_hex(data_dir.path())));
    assert!(c.line().starts_with("no "));
}

/// A filesystem image on a loop device, mounted; undone when dropped.
struct Mounted {
    mnt: PathBuf,
    undo: Vec<(String, Vec<String>)>,
}

impl Drop for Mounted {
    fn drop(&mut self) {
        let _ = sh("umount", &["-l", self.mnt.to_str().unwrap()]);
        for (p, a) in self.undo.iter().rev() {
            let a: Vec<&str> = a.iter().map(String::as_str).collect();
            let _ = sh(p, &a);
        }
    }
}

fn snapshot_round_trip(folder: &Path, private: &Path, expect_exclude: bool) {
    std::fs::create_dir_all(folder).unwrap();
    std::fs::write(folder.join("a.txt"), b"before").unwrap();
    let cfg = config(private, &[folder]);
    let sock = private.join("snapshot.sock");
    let mount_dir = private.join("mnt");
    let _h = start(
        "snapshot",
        &cfg,
        &sock,
        &["--mount-dir", mount_dir.to_str().unwrap()],
    );
    let mut c = Conn::new(&sock);
    c.send(&format!("snapshot {}", proto::path_hex(folder)));
    let got = c.until(&["ready", "no", "err"]);
    assert_eq!(got.last().unwrap(), "ready", "{got:?}");
    let map: Vec<(PathBuf, PathBuf)> = got
        .iter()
        .filter_map(|l| l.strip_prefix("map "))
        .map(|l| {
            let (a, b) = l.split_once(' ').unwrap();
            (proto::hex_path(a).unwrap(), proto::hex_path(b).unwrap())
        })
        .collect();
    assert_eq!(map.len(), 1);
    assert_eq!(map[0].0, folder);
    assert_eq!(
        got.iter().any(|l| l.starts_with("exclude ")),
        expect_exclude
    );
    let frozen = map[0].1.join("a.txt");
    std::fs::write(folder.join("a.txt"), b"after, changed").unwrap();
    assert_eq!(std::fs::read(&frozen).unwrap(), b"before");
    c.send("check");
    assert_eq!(c.line(), "ok");
    c.send("done");
    assert_eq!(c.line(), "removed");
    assert!(std::fs::read(&frozen).is_err(), "removed with the session");

    // A session that dies leaves nothing behind: the next one cleans up.
    let mut c = Conn::new(&sock);
    c.send(&format!("snapshot {}", proto::path_hex(folder)));
    let got = c.until(&["ready", "no", "err"]);
    assert_eq!(got.last().unwrap(), "ready", "{got:?}");
    drop(c);
    let t = Instant::now();
    let frozen = got
        .iter()
        .find_map(|l| l.strip_prefix("map "))
        .map(|l| proto::hex_path(l.split_once(' ').unwrap().1).unwrap())
        .unwrap();
    while frozen.exists() {
        assert!(
            t.elapsed() < Duration::from_secs(30),
            "not removed after the agent left"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn btrfs_snapshots_are_frozen_and_removed() {
    if !privileged() || !have("mkfs.btrfs") || !have("btrfs") {
        return;
    }
    let private = tempfile::tempdir().unwrap();
    let img = private.path().join("btrfs.img");
    std::fs::File::create(&img)
        .unwrap()
        .set_len(400 << 20)
        .unwrap();
    sh("mkfs.btrfs", &["-q", img.to_str().unwrap()]).unwrap();
    let mnt = private.path().join("fs");
    std::fs::create_dir(&mnt).unwrap();
    sh(
        "mount",
        &["-o", "loop", img.to_str().unwrap(), mnt.to_str().unwrap()],
    )
    .unwrap();
    let _m = Mounted {
        mnt: mnt.clone(),
        undo: Vec::new(),
    };
    let vol = mnt.join("vol");
    sh("btrfs", &["subvolume", "create", vol.to_str().unwrap()]).unwrap();
    snapshot_round_trip(&vol.join("data"), private.path(), true);
}

#[test]
fn lvm_snapshots_are_frozen_and_removed() {
    if !privileged() || !have("lvcreate") || !have("losetup") || !have("mkfs.ext4") {
        return;
    }
    let private = tempfile::tempdir().unwrap();
    let img = private.path().join("lvm.img");
    std::fs::File::create(&img)
        .unwrap()
        .set_len(300 << 20)
        .unwrap();
    let dev = sh("losetup", &["--find", "--show", img.to_str().unwrap()])
        .unwrap()
        .trim()
        .to_owned();
    let vg = format!("soortest{}", std::process::id());
    let mnt = private.path().join("fs");
    std::fs::create_dir(&mnt).unwrap();
    let mut m = Mounted {
        mnt: mnt.clone(),
        undo: vec![("losetup".into(), vec!["-d".into(), dev.clone()])],
    };
    let setup = || -> Result<(), String> {
        sh("pvcreate", &["-q", &dev])?;
        sh("vgcreate", &["-q", &vg, &dev])?;
        sh("lvcreate", &["-q", "-y", "-L", "120M", "-n", "data", &vg])?;
        sh("mkfs.ext4", &["-q", &format!("/dev/{vg}/data")])?;
        sh(
            "mount",
            &[&format!("/dev/{vg}/data"), mnt.to_str().unwrap()],
        )?;
        Ok(())
    };
    m.undo.push((
        "pvremove".into(),
        vec!["-q".into(), "-y".into(), dev.clone()],
    ));
    m.undo.push((
        "vgremove".into(),
        vec!["-q".into(), "-f".into(), vg.clone()],
    ));
    if let Err(e) = setup() {
        eprintln!("skipped: could not set up an LVM volume on a loop device: {e}");
        return;
    }
    snapshot_round_trip(&mnt.join("data"), private.path(), false);
}

#[test]
fn post_hooks_run_when_the_agent_goes_away() {
    if !privileged() {
        return;
    }
    let private = tempfile::tempdir().unwrap();
    let mark = private.path().join("marks");
    let folder = private.path().join("data");
    std::fs::create_dir(&folder).unwrap();
    let cfg = private.path().join("agent.toml");
    std::fs::write(
        &cfg,
        format!(
            "config_version = 1\n[[folder]]\npath = \"{}\"\nhooks = {{ pre = \"echo pre-$SOOR_PRIORITY >> {m}\", post = \"echo post-$SOOR_HOOK >> {m}\", timeout = \"30s\" }}\n",
            folder.display(),
            m = mark.display()
        ),
    )
    .unwrap();
    let sock = private.path().join("hook.sock");
    let run_dir = private.path().join("run");
    let _h = start(
        "hook",
        &cfg,
        &sock,
        &["--run-dir", run_dir.to_str().unwrap()],
    );
    let mut c = Conn::new(&sock);
    c.send(&format!("begin high {}", proto::path_hex(&folder)));
    assert_eq!(c.line(), "ok");
    c.send(&format!("pre {}", proto::path_hex(&folder)));
    assert_eq!(c.line(), "ok");
    assert_eq!(std::fs::read_to_string(&mark).unwrap(), "pre-high\n");
    drop(c);
    let t = Instant::now();
    while std::fs::read_to_string(&mark).unwrap() != "pre-high\npost-post\n" {
        assert!(
            t.elapsed() < Duration::from_secs(30),
            "post hook did not run"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}
