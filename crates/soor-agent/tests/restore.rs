//! `soor snapshots` and `soor restore` against a real DR.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use common::{TestDr, soor, write_config};

fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

struct Agent {
    dir: tempfile::TempDir,
    cfg: String,
}

impl Agent {
    fn new(dr: &TestDr) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("data")).unwrap();
        let data = dir.path().join("data");
        let folder = format!("[[folder]]\npath = {}\n", common::lit(&data));
        let cfg = write_config(dir.path(), &[&dr.addr], &folder)
            .to_str()
            .unwrap()
            .to_owned();
        assert_eq!(soor(&["init", "--config", &cfg, "--silent"], "").0, 0);
        assert_eq!(soor(&["key", "init", "--config", &cfg], "").0, 0);
        Self { dir, cfg }
    }

    fn data(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let p = self.data().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    fn backup(&self) {
        let (code, out) = soor(&["backup", "--config", &self.cfg], "");
        assert_eq!(code, 0, "{out}");
    }

    fn soor(&self, args: &[&str], input: &str) -> (i32, String) {
        let mut v = args.to_vec();
        v.extend_from_slice(&["--config", &self.cfg]);
        soor(&v, input)
    }

    fn snapshot_ids(&self) -> Vec<String> {
        let (code, out) = self.soor(&["snapshots"], "");
        assert_eq!(code, 0, "{out}");
        out.lines()
            .map(|l| l.split_whitespace().next().unwrap().to_owned())
            .collect()
    }
}

/// Where `source` lands under a `--target` directory.
fn under(target: &Path, source: &Path) -> PathBuf {
    let rel: PathBuf = source
        .components()
        .filter_map(|c| match c {
            Component::Prefix(p) => Some(
                p.as_os_str()
                    .to_string_lossy()
                    .trim_end_matches(':')
                    .to_owned()
                    .into(),
            ),
            Component::Normal(n) => Some(n.to_os_string()),
            _ => None,
        })
        .collect();
    target.join(rel)
}

/// Every file under `root` with its bytes; directories as `None`.
fn tree(root: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let m = std::fs::symlink_metadata(&p).unwrap();
            if m.is_dir() {
                stack.push(p.clone());
                out.insert(rel, None);
            } else if m.is_file() {
                out.insert(rel, Some(std::fs::read(&p).unwrap()));
            }
        }
    }
    out
}

fn mtime(p: &Path) -> std::time::SystemTime {
    std::fs::metadata(p).unwrap().modified().unwrap()
}

fn fill(a: &Agent) {
    a.write("a.txt", b"alpha");
    a.write("empty", b"");
    a.write("deep/er/still/big.bin", &noise(3 * 1024 * 1024 + 5, 7));
    a.write("deep/z.txt", b"zed");
    std::fs::create_dir_all(a.data().join("hollow")).unwrap();
}

#[test]
fn whole_snapshot_restores_byte_for_byte() {
    let dr = TestDr::start(0);
    let a = Agent::new(&dr);
    fill(&a);
    let ro = a.data().join("readonly.txt");
    std::fs::write(&ro, b"do not touch").unwrap();
    let mut p = std::fs::metadata(&ro).unwrap().permissions();
    p.set_readonly(true);
    std::fs::set_permissions(&ro, p).unwrap();
    a.backup();

    let out_dir = tempfile::tempdir().unwrap();
    let t = out_dir.path().to_str().unwrap();
    let (code, out) = a.soor(&["restore", "--snapshot", "latest", "--target", t], "");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("restored 5 files (5 verified)"), "{out}");
    assert!(out.contains("0 failed"), "{out}");

    let restored = under(out_dir.path(), &a.data());
    assert_eq!(tree(&restored), tree(&a.data()));
    for rel in ["a.txt", "deep/er/still/big.bin", "readonly.txt"] {
        assert_eq!(
            mtime(&restored.join(rel)),
            mtime(&a.data().join(rel)),
            "{rel}"
        );
    }
    assert!(
        std::fs::metadata(restored.join("readonly.txt"))
            .unwrap()
            .permissions()
            .readonly()
    );
    // No temporary files are left behind.
    assert!(
        tree(out_dir.path())
            .keys()
            .all(|k| !k.contains(".soor-tmp-")),
        "{:?}",
        tree(out_dir.path()).keys()
    );
}

#[test]
fn restore_a_folder_or_a_single_file() {
    let dr = TestDr::start(0);
    let a = Agent::new(&dr);
    fill(&a);
    a.backup();

    let out_dir = tempfile::tempdir().unwrap();
    let t = out_dir.path().to_str().unwrap();
    let one = a.data().join("deep").join("z.txt");
    let (code, out) = a.soor(
        &[
            "restore",
            "--snapshot",
            "latest",
            "--target",
            t,
            "--path",
            one.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("restored 1 files"), "{out}");
    let got = tree(&under(out_dir.path(), &a.data()));
    assert_eq!(
        got.into_iter()
            .filter(|(_, v)| v.is_some())
            .collect::<Vec<_>>(),
        [("deep/z.txt".to_owned(), Some(b"zed".to_vec()))]
    );

    let sub = a.data().join("deep");
    let out_dir = tempfile::tempdir().unwrap();
    let t = out_dir.path().to_str().unwrap();
    let (code, out) = a.soor(
        &[
            "restore",
            "--snapshot",
            "latest",
            "--target",
            t,
            "--path",
            sub.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(code, 0, "{out}");
    let got = tree(&under(out_dir.path(), &sub));
    assert_eq!(got, tree(&sub));

    let nothing = a.data().join("no-such-file");
    let (code, _) = a.soor(
        &[
            "restore",
            "--snapshot",
            "latest",
            "--target",
            t,
            "--path",
            nothing.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(code, 1);
}

#[test]
fn existing_file_policies() {
    let dr = TestDr::start(0);
    let a = Agent::new(&dr);
    a.write("f.txt", b"backed up");
    a.backup();
    let out_dir = tempfile::tempdir().unwrap();
    let t = out_dir.path().to_str().unwrap();
    let dest = under(out_dir.path(), &a.data().join("f.txt"));
    let restore = |existing: &str| {
        a.soor(
            &[
                "restore",
                "--snapshot",
                "latest",
                "--target",
                t,
                "--existing",
                existing,
            ],
            "",
        )
    };

    assert_eq!(restore("skip").0, 0);
    std::fs::write(&dest, b"local edit").unwrap();

    let (code, out) = restore("skip");
    assert_eq!(code, 0);
    assert!(
        out.contains("1 skipped") && out.contains("skipped (exists)"),
        "{out}"
    );
    assert_eq!(std::fs::read(&dest).unwrap(), b"local edit");

    // The local edit is newer than the backup: left alone.
    let (code, out) = restore("overwrite-if-newer");
    assert_eq!(code, 0);
    assert!(out.contains("1 skipped"), "{out}");
    assert_eq!(std::fs::read(&dest).unwrap(), b"local edit");

    let (code, out) = restore("keep-both");
    assert_eq!(code, 0, "{out}");
    assert_eq!(std::fs::read(&dest).unwrap(), b"local edit");
    let siblings: Vec<String> = std::fs::read_dir(dest.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("f.txt.soor-restored-"))
        .collect();
    assert_eq!(siblings.len(), 1, "{siblings:?}");

    let (code, out) = restore("overwrite");
    assert_eq!(code, 0);
    assert!(out.contains("1 replaced"), "{out}");
    assert_eq!(std::fs::read(&dest).unwrap(), b"backed up");

    assert_eq!(restore("clobber").0, 1);
}

#[test]
fn original_location_overwrite_asks_first() {
    let dr = TestDr::start(0);
    let a = Agent::new(&dr);
    a.write("doc.txt", b"good");
    a.write("other.txt", b"fine");
    a.backup();
    a.write("doc.txt", b"ransomware");
    let doc = a.data().join("doc.txt");
    let args = [
        "restore",
        "--snapshot",
        "latest",
        "--original",
        "--existing",
        "overwrite",
    ];

    let (code, out) = a.soor(&[&args[..], &["--dry-run"]].concat(), "");
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("2 files would be restored, 2 of them replacing"),
        "{out}"
    );
    assert_eq!(std::fs::read(&doc).unwrap(), b"ransomware");

    let (code, out) = a.soor(&args, "n\n");
    assert_eq!(code, 1);
    assert!(
        out.contains("Replace 2 files? [y/N]") && out.contains("nothing restored"),
        "{out}"
    );
    assert_eq!(std::fs::read(&doc).unwrap(), b"ransomware");

    let (code, out) = a.soor(&args, "y\n");
    assert_eq!(code, 0, "{out}");
    assert_eq!(std::fs::read(&doc).unwrap(), b"good");

    a.write("doc.txt", b"again");
    let (code, out) = a.soor(&[&args[..], &["--yes"]].concat(), "");
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains("[y/N]"));
    assert_eq!(std::fs::read(&doc).unwrap(), b"good");
}

#[test]
fn older_snapshots_by_id_prefix() {
    let dr = TestDr::start(0);
    let a = Agent::new(&dr);
    a.write("v.txt", b"version 1");
    a.backup();
    a.write("v.txt", b"version 2, longer");
    a.backup();
    let ids = a.snapshot_ids();
    assert_eq!(ids.len(), 2);

    let out_dir = tempfile::tempdir().unwrap();
    let t = out_dir.path().to_str().unwrap();
    let (code, out) = a.soor(&["restore", "--snapshot", &ids[0][..8], "--target", t], "");
    assert_eq!(code, 0, "{out}");
    let dest = under(out_dir.path(), &a.data().join("v.txt"));
    assert_eq!(std::fs::read(&dest).unwrap(), b"version 1");

    let (code, _) = a.soor(
        &[
            "restore",
            "--snapshot",
            "latest",
            "--target",
            t,
            "--existing",
            "overwrite",
        ],
        "",
    );
    assert_eq!(code, 0);
    assert_eq!(std::fs::read(&dest).unwrap(), b"version 2, longer");

    assert_eq!(
        a.soor(&["restore", "--snapshot", "ffff", "--target", t], "")
            .0,
        1
    );
    assert_eq!(
        a.soor(
            &[
                "restore",
                "--snapshot",
                "latest",
                "--priority",
                "high",
                "--target",
                t
            ],
            ""
        )
        .0,
        1,
        "no high-priority snapshot"
    );
}

#[test]
fn another_key_cannot_read_the_backup() {
    let dr = TestDr::start(0);
    let a = Agent::new(&dr);
    a.write("secret.txt", b"secret");
    a.backup();
    let id = a.snapshot_ids().remove(0);
    // Replace the machine's key with a different one.
    let key = a.dir.path().join("state").join("master.key");
    std::fs::remove_file(&key).unwrap();
    assert_eq!(a.soor(&["key", "init"], "").0, 0);
    let out_dir = tempfile::tempdir().unwrap();
    let t = out_dir.path().to_str().unwrap();
    let (code, _) = a.soor(&["restore", "--snapshot", &id, "--target", t], "");
    assert_eq!(code, 1);
    assert!(tree(out_dir.path()).values().all(Option::is_none));
}

#[cfg(unix)]
#[test]
fn unix_links_and_modes_come_back() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dr = TestDr::start(0);
    let a = Agent::new(&dr);
    a.write("a", b"shared");
    std::fs::hard_link(a.data().join("a"), a.data().join("b")).unwrap();
    std::os::unix::fs::symlink("a", a.data().join("link")).unwrap();
    a.write("bin/tool", b"#!/bin/sh\n");
    std::fs::set_permissions(
        a.data().join("bin/tool"),
        std::fs::Permissions::from_mode(0o750),
    )
    .unwrap();
    std::fs::set_permissions(a.data().join("bin"), std::fs::Permissions::from_mode(0o555)).unwrap();
    a.backup();

    let out_dir = tempfile::tempdir().unwrap();
    let t = out_dir.path().to_str().unwrap();
    let (code, out) = a.soor(&["restore", "--snapshot", "latest", "--target", t], "");
    assert_eq!(code, 0, "{out}");
    let r = under(out_dir.path(), &a.data());
    assert_eq!(std::fs::read_link(r.join("link")).unwrap(), Path::new("a"));
    let (ma, mb) = (
        std::fs::metadata(r.join("a")).unwrap(),
        std::fs::metadata(r.join("b")).unwrap(),
    );
    assert_eq!(ma.ino(), mb.ino(), "hard link restored as a link");
    assert_eq!(
        std::fs::metadata(r.join("bin/tool")).unwrap().mode() & 0o777,
        0o750
    );
    assert_eq!(
        std::fs::metadata(r.join("bin")).unwrap().mode() & 0o777,
        0o555
    );
    // Let the temp dirs be cleaned up.
    for d in [a.data().join("bin"), r.join("bin")] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[test]
fn garbage_planted_under_real_chunk_ids_does_not_break_restores() {
    use soor_core::chunker::CdcStream;
    use soor_core::seal::CompressionMode;
    use soor_core::{Kind, MasterKey};

    let dr = TestDr::start(0);
    let a = Agent::new(&dr);
    let content = noise(9_000_000, 77);
    a.write("victim.bin", &content);

    // A hostile machine holding the cluster key knows (or guesses) the file,
    // computes its chunks, and uploads damaged copies under the real IDs
    // before the owner backs up.
    let key = std::fs::read(a.dir.path().join("state").join("master.key")).unwrap();
    let ring = soor_core::KeyRing::new(MasterKey::from_bytes(key.try_into().unwrap()));
    let mut planted = Vec::new();
    for c in CdcStream::new(content.as_slice(), ring.cdc_seed()) {
        let mut framed = ring
            .seal(Kind::Data, &c.unwrap().1, CompressionMode::Auto)
            .unwrap()
            .framed;
        let last = framed.len() - 1;
        framed[last] ^= 0x55;
        planted.push(framed);
    }
    assert!(planted.len() >= 2);
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let mut evil = soor_agent::client::Dr::connect(
            &dr.addr,
            &soor_agent::client::Identity::insecure_dev([0xee; 32]),
        )
        .await
        .unwrap();
        let sid = evil
            .rpc
            .open_session(soor_proto::v1::OpenSessionReq {
                priority: 1,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner()
            .session_id;
        let msgs: Vec<_> = planted
            .iter()
            .map(|f| soor_proto::v1::PutChunk {
                framed: f.clone(),
                priority: 0,
                session_id: sid.clone(),
            })
            .collect();
        let r = evil
            .rpc
            .put_chunks(tokio_stream::iter(msgs))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(r.accepted, planted.len() as u64);
    });

    // The owner backs up: its exact copies are missing, so it uploads them.
    a.backup();
    let out_dir = tempfile::tempdir().unwrap();
    let t = out_dir.path().to_str().unwrap();
    let (code, out) = a.soor(&["restore", "--snapshot", "latest", "--target", t], "");
    assert_eq!(code, 0, "{out}");
    let dest = under(out_dir.path(), &a.data().join("victim.bin"));
    assert!(
        std::fs::read(dest).unwrap() == content,
        "restore is byte-identical"
    );
}

#[test]
fn backups_and_restores_travel_on_the_data_lane_unless_grpc_is_asked() {
    let dr = TestDr::start(0);
    let a = Agent::new(&dr);
    fill(&a);
    a.backup();
    let (put, _) = dr.dr.lane_chunks();
    assert!(put > 0, "chunks went over the data lane");
    let out_dir = tempfile::tempdir().unwrap();
    let t = out_dir.path().to_str().unwrap();
    let (code, out) = a.soor(&["restore", "--snapshot", "latest", "--target", t], "");
    assert_eq!(code, 0, "{out}");
    assert_eq!(tree(&under(out_dir.path(), &a.data())), tree(&a.data()));
    assert!(dr.dr.lane_chunks().1 > 0, "and came back over it");

    // transport = "grpc": nothing more on the lane, and the result is the same.
    let mut cfg = std::fs::read_to_string(&a.cfg).unwrap();
    cfg = format!("transport = \"grpc\"\n{cfg}");
    std::fs::write(&a.cfg, cfg).unwrap();
    let before = dr.dr.lane_chunks();
    a.write("new.bin", &noise(3_000_000, 9));
    a.backup();
    let out2 = tempfile::tempdir().unwrap();
    let t2 = out2.path().to_str().unwrap();
    let (code, out) = a.soor(&["restore", "--snapshot", "latest", "--target", t2], "");
    assert_eq!(code, 0, "{out}");
    assert_eq!(tree(&under(out2.path(), &a.data())), tree(&a.data()));
    assert_eq!(dr.dr.lane_chunks(), before);
}
