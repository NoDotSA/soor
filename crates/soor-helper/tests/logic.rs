//! The helpers' logic, without privileges: protocol, scope, change
//! tracking, fanotify records, mount table and the snapshot commands (run
//! against a fake system).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::HashSet;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use soor_helper::changes::Changes;
use soor_helper::events::{self, Event};
use soor_helper::mountinfo::{self, Mount};
use soor_helper::proto;
use soor_helper::scope;
use soor_helper::snapshot::{self, Host, Snapshots};

#[test]
fn paths_and_lines() {
    let p = Path::new("/data/with space/\u{e9}");
    assert_eq!(proto::hex_path(&proto::path_hex(p)).unwrap(), p);
    assert!(proto::hex_path("zz").is_none());
    assert!(proto::hex_path("").is_none());
    let mut r = Cursor::new(b"one\ntwo\nthree".to_vec());
    assert_eq!(proto::read_line(&mut r).unwrap().unwrap(), "one");
    assert_eq!(proto::read_line(&mut r).unwrap().unwrap(), "two");
    assert!(proto::read_line(&mut r).is_err(), "no newline at the end");
    let mut long = vec![b'a'; proto::MAX_LINE + 10];
    long.push(b'\n');
    assert!(proto::read_line(&mut Cursor::new(long)).is_err());
    assert!(
        proto::read_line(&mut Cursor::new(Vec::new()))
            .unwrap()
            .is_none()
    );
}

#[test]
fn scope_comes_from_the_agent_configuration() {
    let s = scope::parse(
        r#"
config_version = 1
snapshot = "off"
[[dr]]
address = "a:7443"
[[folder]]
path = "/srv/db/"
snapshot = "required"
[[folder]]
path = "/home/./u"
"#,
    )
    .unwrap();
    assert_eq!(s.folders.len(), 2);
    assert!(s.folder(Path::new("/srv/db")).unwrap().snapshot);
    assert!(!s.folder(Path::new("/home/u")).unwrap().snapshot);
    assert!(s.folder(Path::new("/srv")).is_none());
    assert!(s.folder(Path::new("/srv/db/../etc")).is_none());
    assert!(s.covers(Path::new("/srv/db/x/y")));
    assert!(!s.covers(Path::new("/srv/dbx")));
    assert!(scope::parse("[[folder]]\npath = \"relative\"\n").is_err());
    assert!(scope::parse("[[folder]]\npath = \"/x\"\nsnapshot = \"maybe\"\n").is_err());
    // Defaults: snapshots allowed.
    let s = scope::parse("[[folder]]\npath = \"/x\"\n").unwrap();
    assert!(s.folders[0].snapshot);
}

#[cfg(target_os = "linux")]
#[test]
fn a_configuration_the_agent_could_change_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("agent.toml");
    std::fs::write(&f, "[[folder]]\npath = \"/x\"\n").unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(scope::load(&f).is_err(), "writable by others");
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
    // Only root's own files are trusted.
    let root = soor_helper::sys::euid() == 0;
    assert_eq!(scope::load(&f).is_ok(), root);
}

#[test]
fn positions_answer_changes_after_them() {
    let mut c = Changes::new(7, 3);
    let (i, start) = c.position();
    assert_eq!(i, 7);
    c.record(b"a".to_vec());
    let (_, mid) = c.position();
    c.record(b"b".to_vec());
    c.record(b"a".to_vec());
    let got: HashSet<&[u8]> = c.since(7, start).unwrap().into_iter().collect();
    assert_eq!(got, HashSet::from([&b"a"[..], &b"b"[..]]));
    // a changed again after `mid`, so it is still reported.
    let got: HashSet<&[u8]> = c.since(7, mid).unwrap().into_iter().collect();
    assert_eq!(got, HashSet::from([&b"a"[..], &b"b"[..]]));
    let (_, now) = c.position();
    assert!(c.since(7, now).unwrap().is_empty());
    // Another instance, or a position from the future.
    assert!(c.since(8, start).is_none());
    assert!(c.since(7, now + 1).is_none());
    // Lost events: older positions cannot be answered, later ones can.
    c.overflow();
    assert!(c.since(7, now).is_none());
    let (_, after) = c.position();
    c.record(b"c".to_vec());
    assert_eq!(c.since(7, after).unwrap(), vec![&b"c"[..]]);
    // Too many directories: the same.
    c.record(b"d".to_vec());
    c.record(b"e".to_vec());
    c.record(b"f".to_vec());
    assert!(c.since(7, after).is_none());
}

/// A fanotify event with one directory record.
fn event(mask: u64, info: Option<(u8, [u8; 8], i32, &[u8])>) -> Vec<u8> {
    let mut rec = Vec::new();
    if let Some((typ, fsid, htype, handle)) = info {
        let len = (20 + handle.len()).next_multiple_of(4);
        rec.push(typ);
        rec.push(0);
        rec.extend_from_slice(&u16::try_from(len).unwrap().to_le_bytes());
        rec.extend_from_slice(&fsid);
        rec.extend_from_slice(&u32::try_from(handle.len()).unwrap().to_le_bytes());
        rec.extend_from_slice(&htype.to_le_bytes());
        rec.extend_from_slice(handle);
        rec.resize(len, 0);
    }
    let len = 24 + rec.len();
    let mut e = Vec::new();
    e.extend_from_slice(&u32::try_from(len).unwrap().to_le_bytes());
    e.push(events::VERSION);
    e.push(0);
    e.extend_from_slice(&24u16.to_le_bytes());
    e.extend_from_slice(&mask.to_le_bytes());
    e.extend_from_slice(&(-1i32).to_le_bytes());
    e.extend_from_slice(&1234i32.to_le_bytes());
    e.extend(rec);
    e
}

#[test]
fn fanotify_records_name_directories() {
    let fsid = [1, 2, 3, 4, 5, 6, 7, 8];
    let mut buf = event(0x2, Some((3, fsid, 1, &[9, 9, 9, 9, 9, 9, 9, 9])));
    buf.extend(event(events::Q_OVERFLOW, None));
    buf.extend(event(0x100, Some((2, fsid, 0x4d, &[1, 2, 3]))));
    buf.extend(event(0x2, None));
    let ev = events::parse(&buf).unwrap();
    let mut key = fsid.to_vec();
    key.extend_from_slice(&1i32.to_le_bytes());
    key.extend_from_slice(&[9; 8]);
    assert_eq!(ev[0], Event::Dir(key.clone()));
    assert_eq!(events::fsid(&key), Some(fsid));
    assert_eq!(ev[1], Event::Overflow);
    let mut key2 = fsid.to_vec();
    key2.extend_from_slice(&0x4di32.to_le_bytes());
    key2.extend_from_slice(&[1, 2, 3]);
    assert_eq!(ev[2], Event::Dir(key2));
    // An event without a directory is treated as lost events.
    assert_eq!(ev[3], Event::Overflow);
    // Truncated or another version: errors.
    assert!(events::parse(&buf[..buf.len() - 3]).is_err());
    let mut bad = event(0x2, None);
    bad[4] = 2;
    assert!(events::parse(&bad).is_err());
}

const MOUNTINFO: &str = "\
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
30 22 253:0 / /srv rw,relatime shared:2 - xfs /dev/mapper/vg0-srv rw
31 22 0:40 / /tank rw shared:3 - zfs tank/data rw,xattr
32 22 0:41 /@home /home rw shared:4 - btrfs /dev/sdb1 rw,subvol=/@home
33 30 253:0 /exports /srv/my\\040share rw - xfs /dev/mapper/vg0-srv rw
";

#[test]
fn the_mount_of_a_path() {
    let m = mountinfo::parse(MOUNTINFO);
    assert_eq!(m.len(), 5);
    let at = |p: &str| mountinfo::containing(&m, Path::new(p)).unwrap().id;
    assert_eq!(at("/srv/db"), 30);
    assert_eq!(at("/srvx"), 22);
    assert_eq!(at("/tank/a/b"), 31);
    assert_eq!(at("/home/u"), 32);
    assert_eq!(at("/srv/my share/x"), 33);
    let share = m.iter().find(|x| x.id == 33).unwrap();
    assert_eq!(share.root, Path::new("/exports"));
}

/// Records what would run.
#[derive(Default)]
struct Fake {
    mounts: Vec<Mount>,
    ran: Vec<String>,
    fail: Vec<String>,
    lists: Vec<(PathBuf, Vec<String>)>,
    held: Vec<String>,
    thin: bool,
}

impl Host for Fake {
    fn run(&mut self, program: &str, args: &[String]) -> Result<String, String> {
        let line = format!("{program} {}", args.join(" ")).replace(std::path::MAIN_SEPARATOR, "/");
        self.ran.push(line.clone());
        if self.fail.iter().any(|f| line.starts_with(f)) {
            return Err(format!("{program} failed"));
        }
        if program == "lvs" && args.iter().any(|a| a == "vg_name,lv_name,lv_attr") {
            return Ok(format!(
                "  vg0|srv|{}\n",
                if self.thin {
                    "Vwi-aotz--"
                } else {
                    "-wi-ao----"
                }
            ));
        }
        if program == "lvs" && args.iter().any(|a| a == "lv_attr") {
            return Ok("  swi-a-s---\n".into());
        }
        if program == "lvs" && args.iter().any(|a| a == "lv_name") {
            return Ok("  srv\n  soor-00000000000000aa\n  soor-00000000000000bb\n".into());
        }
        if program == "zfs" && args.first().map(String::as_str) == Some("list") {
            return Ok("tank/data@daily\ntank/data@soor-00000000000000cc\n".into());
        }
        Ok(String::new())
    }
    fn mounts(&mut self) -> Result<Vec<Mount>, String> {
        Ok(self.mounts.clone())
    }
    fn subvolume_root(&mut self, _: &Path) -> Result<PathBuf, String> {
        Ok(PathBuf::from("/home"))
    }
    fn make_dir(&mut self, path: &Path) -> Result<(), String> {
        self.ran.push(format!("mkdir {}", unix(path)));
        Ok(())
    }
    fn remove_dir(&mut self, path: &Path) {
        self.ran.push(format!("rmdir {}", unix(path)));
    }
    fn list(&mut self, path: &Path) -> Vec<String> {
        self.lists
            .iter()
            .find(|(p, _)| unix(p) == unix(path))
            .map(|(_, l)| l.clone())
            .unwrap_or_default()
    }
    fn held(&mut self, id: &str) -> bool {
        self.held.iter().any(|h| h == id)
    }
}

/// A path with `/` separators (the fake runs on Windows too).
fn unix(p: &Path) -> String {
    p.to_string_lossy().replace(std::path::MAIN_SEPARATOR, "/")
}

fn pairs(v: &[(PathBuf, PathBuf)]) -> Vec<(String, String)> {
    v.iter().map(|(a, b)| (unix(a), unix(b))).collect()
}

const ID: &str = "0123456789abcdef";

fn conf() -> scope::Scope {
    scope::parse(
        r#"
[[folder]]
path = "/srv/db"
[[folder]]
path = "/srv/www"
[[folder]]
path = "/tank/a"
[[folder]]
path = "/home/u"
[[folder]]
path = "/var/off"
snapshot = "off"
[[folder]]
path = "/plain"
"#,
    )
    .unwrap()
}

fn fake() -> Fake {
    let mut m = mountinfo::parse(MOUNTINFO);
    m.push(mountinfo::parse("40 22 0:50 / /plain rw - ext4 /dev/sdc1 rw\n")[0].clone());
    Fake {
        mounts: m,
        ..Fake::default()
    }
}

#[test]
fn lvm_snapshots_are_mounted_read_only_and_removed() {
    let mut h = fake();
    let dir = Path::new("/run/soor/snapshots");
    let folders = [PathBuf::from("/srv/db"), PathBuf::from("/srv/www")];
    let mut s = Snapshots::take(&mut h, &conf(), dir, ID, &folders).unwrap();
    let ran = h.ran.join("\n");
    // One snapshot for the two folders on the same volume.
    assert_eq!(ran.matches("lvcreate").count(), 1, "{ran}");
    assert!(ran.contains("lvcreate --snapshot --name soor-0123456789abcdef --permission r --extents 20%ORIGIN vg0/srv"), "{ran}");
    assert!(ran.contains("mount -t xfs -o ro,nodev,nosuid,noexec,nouuid,norecovery /dev/vg0/soor-0123456789abcdef /run/soor/snapshots/0123456789abcdef-0"), "{ran}");
    assert_eq!(
        pairs(&s.map),
        [
            ("/srv/db", "/run/soor/snapshots/0123456789abcdef-0/db"),
            ("/srv/www", "/run/soor/snapshots/0123456789abcdef-0/www"),
        ]
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
    );
    assert!(s.exclude.is_empty());
    s.check(&mut h).unwrap();
    h.ran.clear();
    assert!(s.remove(&mut h).is_empty());
    assert_eq!(
        h.ran,
        vec![
            "umount /run/soor/snapshots/0123456789abcdef-0",
            "rmdir /run/soor/snapshots/0123456789abcdef-0",
            "lvremove --yes vg0/soor-0123456789abcdef",
        ]
    );
}

#[test]
fn lvm_falls_back_to_free_space_and_thin_volumes_take_no_size() {
    let mut h = fake();
    h.fail = vec![
        "lvcreate --snapshot --name soor-0123456789abcdef --permission r --extents 20%ORIGIN"
            .into(),
    ];
    let dir = Path::new("/run/soor/snapshots");
    let mut s = Snapshots::take(&mut h, &conf(), dir, ID, &[PathBuf::from("/srv/db")]).unwrap();
    assert!(
        h.ran
            .iter()
            .any(|l| l.ends_with("--extents 100%FREE vg0/srv"))
    );
    s.remove(&mut h);
    let mut h = fake();
    h.thin = true;
    let mut s = Snapshots::take(&mut h, &conf(), dir, ID, &[PathBuf::from("/srv/db")]).unwrap();
    assert!(h.ran.iter().any(|l| l == "lvcreate --snapshot --name soor-0123456789abcdef --permission r --setactivationskip n vg0/srv"), "{:?}", h.ran);
    s.remove(&mut h);
}

#[test]
fn zfs_and_btrfs_snapshots() {
    let mut h = fake();
    let dir = Path::new("/run/soor/snapshots");
    let mut s = Snapshots::take(
        &mut h,
        &conf(),
        dir,
        ID,
        &[PathBuf::from("/tank/a"), PathBuf::from("/home/u")],
    )
    .unwrap();
    assert!(
        h.ran
            .contains(&"zfs snapshot tank/data@soor-0123456789abcdef".to_owned())
    );
    assert!(h.ran.contains(
        &"btrfs subvolume snapshot -r /home /home/.soor-snapshots/soor-0123456789abcdef".to_owned()
    ));
    assert_eq!(
        pairs(&s.map),
        [
            ("/tank/a", "/tank/.zfs/snapshot/soor-0123456789abcdef/a"),
            ("/home/u", "/home/.soor-snapshots/soor-0123456789abcdef/u"),
        ]
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
    );
    assert_eq!(
        s.exclude.iter().map(|p| unix(p)).collect::<Vec<_>>(),
        ["/home/.soor-snapshots"]
    );
    h.ran.clear();
    s.remove(&mut h);
    assert_eq!(
        h.ran,
        vec![
            "btrfs subvolume delete /home/.soor-snapshots/soor-0123456789abcdef",
            "zfs destroy tank/data@soor-0123456789abcdef",
        ]
    );
}

#[test]
fn only_configured_folders_with_snapshots_on_supported_filesystems() {
    let dir = Path::new("/run/soor/snapshots");
    for (p, why) in [
        ("/srv", "not configured"),
        ("/srv/db/../../etc", "not configured"),
        ("/var/off", "snapshots off"),
        ("/plain", "no snapshot method"),
    ] {
        let mut h = fake();
        let r = Snapshots::take(
            &mut h,
            &conf(),
            dir,
            ID,
            &[PathBuf::from("/srv/db"), PathBuf::from(p)],
        );
        assert!(r.is_err(), "{p}: {why}");
        assert!(
            !h.ran.iter().any(|l| l.starts_with("lvcreate")),
            "{p}: nothing taken"
        );
    }
    // A failure after the first snapshot removes it again.
    let mut h = fake();
    h.fail = vec!["btrfs subvolume snapshot".into()];
    assert!(
        Snapshots::take(
            &mut h,
            &conf(),
            dir,
            ID,
            &[PathBuf::from("/tank/a"), PathBuf::from("/home/u")]
        )
        .is_err()
    );
    assert!(
        h.ran
            .contains(&"zfs destroy tank/data@soor-0123456789abcdef".to_owned()),
        "{:?}",
        h.ran
    );
}

#[test]
fn leftovers_of_dead_sessions_are_removed() {
    let mut h = fake();
    let dir = Path::new("/run/soor/snapshots");
    h.held = vec!["00000000000000bb".into()];
    h.lists = vec![
        (
            dir.to_path_buf(),
            vec![
                "00000000000000aa-0".into(),
                "00000000000000bb-0".into(),
                "00000000000000bb.lock".into(),
            ],
        ),
        (
            PathBuf::from("/home/.soor-snapshots"),
            vec!["soor-00000000000000dd".into(), "other".into()],
        ),
    ];
    h.mounts.push(mountinfo::parse("50 22 253:9 / /run/soor/snapshots/00000000000000aa-0 ro - xfs /dev/mapper/vg0-soor--00000000000000aa ro\n")[0].clone());
    let errs = snapshot::remove_leftovers(&mut h, &conf(), dir);
    assert!(errs.is_empty(), "{errs:?}");
    let ran = h.ran.join("\n");
    assert!(
        ran.contains("umount /run/soor/snapshots/00000000000000aa-0"),
        "{ran}"
    );
    assert!(
        ran.contains("rmdir /run/soor/snapshots/00000000000000aa-0"),
        "{ran}"
    );
    assert!(
        ran.contains("lvremove --yes vg0/soor-00000000000000aa"),
        "{ran}"
    );
    assert!(
        ran.contains("zfs destroy tank/data@soor-00000000000000cc"),
        "{ran}"
    );
    assert!(
        ran.contains("btrfs subvolume delete /home/.soor-snapshots/soor-00000000000000dd"),
        "{ran}"
    );
    // A live session's snapshot and foreign names stay.
    assert!(!ran.contains("00000000000000bb"), "{ran}");
    assert!(!ran.contains("daily") && !ran.contains("other"), "{ran}");
}

#[test]
fn a_session_removes_its_snapshots_however_it_ends() {
    let dir = Path::new("/run/soor/snapshots");
    let req = format!(
        "snapshot {} {}\ncheck\ndone\n",
        proto::path_hex(Path::new("/srv/db")),
        proto::path_hex(Path::new("/home/u"))
    );
    let mut h = fake();
    let mut out = Vec::new();
    snapshot::session(
        &mut h,
        &conf(),
        dir,
        ID,
        &mut Cursor::new(req.into_bytes()),
        &mut out,
    )
    .unwrap();
    let out = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = out.lines().collect();
    let excluded = proto::hex_path(lines[0].strip_prefix("exclude ").unwrap()).unwrap();
    assert_eq!(unix(&excluded), "/home/.soor-snapshots");
    assert!(lines[1].starts_with("map ") && lines[2].starts_with("map "));
    assert_eq!(&lines[3..], ["ready", "ok", "removed"]);
    assert!(h.ran.iter().any(|l| l.starts_with("lvremove")));

    // The agent goes away without `done`.
    let req = format!("snapshot {}\n", proto::path_hex(Path::new("/srv/db")));
    let mut h = fake();
    snapshot::session(
        &mut h,
        &conf(),
        dir,
        ID,
        &mut Cursor::new(req.into_bytes()),
        &mut Vec::new(),
    )
    .unwrap();
    assert!(h.ran.iter().any(|l| l.starts_with("lvremove")));

    // Refused requests take nothing.
    let req = format!(
        "snapshot {}\nsnapshot zz\nbogus\n",
        proto::path_hex(Path::new("/etc"))
    );
    let mut h = fake();
    let mut out = Vec::new();
    snapshot::session(
        &mut h,
        &conf(),
        dir,
        ID,
        &mut Cursor::new(req.into_bytes()),
        &mut out,
    )
    .unwrap();
    let out = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = out.lines().collect();
    assert!(lines[0].starts_with("no "), "{out}");
    assert_eq!(lines[1], "err malformed path");
    assert_eq!(lines[2], "err unknown request");
    assert!(!h.ran.iter().any(|l| l.starts_with("lvcreate")));
}

#[derive(Default)]
struct FakeExec {
    ran: Vec<String>,
    fail: Vec<String>,
    kept: Vec<Vec<String>>,
}

impl soor_helper::hooks::Exec for FakeExec {
    fn run(&mut self, h: &soor_helper::hooks::Hook) -> Result<(), String> {
        let phase = &h.env.iter().find(|(k, _)| k == "SOOR_HOOK").unwrap().1;
        let prio = &h.env.iter().find(|(k, _)| k == "SOOR_PRIORITY").unwrap().1;
        self.ran
            .push(format!("{phase} {prio} {} {}", h.command, h.timeout_ms));
        if self.fail.contains(&h.command) {
            Err(format!("{} failed", h.command))
        } else {
            Ok(())
        }
    }
    fn keep(&mut self, pending: &[soor_helper::hooks::Hook]) {
        self.kept
            .push(pending.iter().map(|h| h.command.clone()).collect());
    }
}

fn hook_conf() -> scope::Scope {
    scope::parse(
        r#"
[[folder]]
path = "/db"
hooks = { pre = "freeze db", post = "thaw db", timeout = "30s" }
[[folder]]
path = "/web"
hooks = { pre = "stop web", post = "start web" }
[[folder]]
path = "/plain"
"#,
    )
    .unwrap()
}

fn run_hooks(exec: &mut FakeExec, req: &str) -> Vec<String> {
    let mut out = Vec::new();
    soor_helper::hooks::session(
        exec,
        &hook_conf(),
        &mut Cursor::new(req.as_bytes().to_vec()),
        &mut out,
    )
    .unwrap();
    String::from_utf8(out)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
fn hooks_come_from_the_configuration_and_posts_always_run() {
    let h = |p: &str| proto::path_hex(Path::new(p));
    let mut e = FakeExec::default();
    let out = run_hooks(
        &mut e,
        &format!(
            "begin high {} {} {}\npre {}\npre {}\npre {}\nend\n",
            h("/db"),
            h("/web"),
            h("/plain"),
            h("/db"),
            h("/web"),
            h("/plain")
        ),
    );
    assert_eq!(out, ["ok", "ok", "ok", "ok", "ok"]);
    assert_eq!(
        e.ran,
        [
            "pre high freeze db 30000",
            "pre high stop web 600000",
            "post high start web 600000",
            "post high thaw db 30000",
        ]
    );
    // Pending posts kept from `begin`, dropped once run.
    assert_eq!(e.kept[0], ["start web", "thaw db"]);
    assert!(e.kept.last().unwrap().is_empty());

    // The agent dies after a pre hook: the posts still run.
    let mut e = FakeExec::default();
    let out = run_hooks(
        &mut e,
        &format!("begin normal {}\npre {}\n", h("/db"), h("/db")),
    );
    assert_eq!(out, ["ok", "ok"]);
    assert_eq!(
        e.ran,
        ["pre normal freeze db 30000", "post normal thaw db 30000"]
    );

    // A failing pre hook is reported; posts run at the end.
    let mut e = FakeExec {
        fail: vec!["freeze db".into()],
        ..FakeExec::default()
    };
    let out = run_hooks(
        &mut e,
        &format!("begin low {}\npre {}\nend\n", h("/db"), h("/db")),
    );
    assert_eq!(out[1], "failed freeze db failed");
    assert_eq!(out[2], "ok");
    assert_eq!(e.ran.last().unwrap(), "post low thaw db 30000");

    // Only configured folders; never commands; one group per session.
    let mut e = FakeExec::default();
    let out = run_hooks(
        &mut e,
        &format!(
            "pre {}\nbegin high {}\nbegin urgent {}\nbegin high {}\npre {}\nbegin high {}\nend\n",
            h("/db"),
            h("/etc"),
            h("/db"),
            h("/web"),
            h("/db"),
            h("/db")
        ),
    );
    assert_eq!(out[0], "err no group begun");
    assert!(out[1].starts_with("no "), "{out:?}");
    assert_eq!(out[2], "no unknown priority");
    assert_eq!(out[3], "ok");
    assert_eq!(out[4], "failed not a folder of this group");
    assert_eq!(out[5], "err unknown request");
    assert_eq!(e.ran, ["post high start web 600000"]);
}

#[test]
fn pending_hooks_round_trip() {
    use soor_helper::hooks::{Hook, decode, encode};
    let h = Hook {
        command: "pg_ctl -D '/var/lib/pg data' stop\n; echo é".into(),
        timeout_ms: 30_000,
        env: vec![
            ("SOOR_HOOK".into(), "post".into()),
            ("A".into(), String::new()),
        ],
    };
    assert_eq!(decode(&encode(&h)).unwrap(), h);
    assert!(decode("x 00").is_none());
    assert!(decode("5 zz").is_none());
    assert!(decode("5 61 62").is_none());
    assert_eq!(scope::duration_ms("10 m"), Some(600_000));
    assert_eq!(scope::duration_ms("0s"), None);
    assert_eq!(scope::duration_ms("5d"), None);
}
