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
    for f in ["keyfile.soor", "ring.dpapi", "ring.cred", "ring.key"] {
        let _ = std::fs::remove_file(a.dir.path().join("state").join(f));
    }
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
    use soor_core::Kind;
    use soor_core::chunker::CdcStream;
    use soor_core::seal::CompressionMode;

    let dr = TestDr::start(0);
    let a = Agent::new(&dr);
    let content = noise(9_000_000, 77);
    a.write("victim.bin", &content);

    // A hostile machine holding the cluster key knows (or guesses) the file,
    // computes its chunks, and uploads damaged copies under the real IDs
    // before the owner backs up.
    let ring = soor_agent::state::StateDir::open(&a.dir.path().join("state"))
        .unwrap()
        .key_ring()
        .unwrap();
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

/// A name in the other system's encoding.
fn foreign_name(s: &str) -> Vec<u8> {
    if cfg!(windows) {
        s.as_bytes().to_vec()
    } else {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }
}

/// Commits a snapshot as the other kind of system would have written it:
/// one folder holding `a.txt`, owned by a user that does not exist here.
fn commit_foreign(dr: &TestDr, a: &Agent) -> &'static str {
    use soor_core::catalogue::pb::{ChunkRef, Entry, NodeId, SnapshotRecord, entry::Type};
    use soor_core::seal::CompressionMode;
    use soor_proto::v1::{CommitReq, ManifestPart, OpenSessionReq, PutChunk};
    let folder = if cfg!(windows) {
        "/home/u/data"
    } else {
        "C:\u{5c}data"
    };
    let state = soor_agent::state::StateDir::open(&a.dir.path().join("state")).unwrap();
    let ring = state.key_ring().unwrap();
    let node = state.node_key().unwrap().node_id();
    let data = ring
        .seal(
            soor_core::Kind::Data,
            b"from another system",
            CompressionMode::Never,
        )
        .unwrap();
    let file = Entry {
        name: foreign_name("a.txt"),
        r#type: Type::File as i32,
        mode: 0o4755,
        uid: 54_321,
        gid: 54_321,
        user: "nobody-here-54321".into(),
        group: "nogroup-here-54321".into(),
        mtime_ns: 1_700_000_000_000_000_000,
        size: 19,
        windows_attrs: 0x1, // read-only on Windows
        content: vec![ChunkRef {
            id: Some(data.chunk_id.into()),
            plain_len: 19,
            offset: 0,
            hole: false,
            hash: data.storage_hash.to_vec(),
        }],
        // From Windows: a data stream with the same bytes.
        ads: if cfg!(unix) {
            vec![soor_core::catalogue::pb::AltStream {
                name: foreign_name("Zone.Identifier"),
                content: vec![ChunkRef {
                    id: Some(data.chunk_id.into()),
                    plain_len: 19,
                    offset: 0,
                    hole: false,
                    hash: data.storage_hash.to_vec(),
                }],
                content_lists: Vec::new(),
            }]
        } else {
            Vec::new()
        },
        ..Entry::default()
    };
    let inner = ring.seal_dir(vec![file]).unwrap();
    let dir = Entry {
        name: foreign_name(folder),
        r#type: Type::Dir as i32,
        mode: 0o755,
        subtree: Some(inner.root.into()),
        ..Entry::default()
    };
    let top = ring.seal_dir(vec![dir]).unwrap();
    let id = [0x0f; 16];
    let record = SnapshotRecord {
        snapshot_id: id.to_vec(),
        agent: Some(NodeId { id: node.to_vec() }),
        folders: vec![folder.into()],
        priority: 1,
        root: Some(top.root.into()),
        os: if cfg!(windows) { 1 } else { 2 },
        series_id: vec![0x5e; 16],
        ..SnapshotRecord::default()
    };
    let rec = ring.seal_snapshot_record(&record).unwrap();
    let mut frames = vec![data.framed.clone(), rec.framed.clone()];
    let mut all = vec![data.ptr(), rec.ptr()];
    for c in inner.chunks.iter().chain(&top.chunks) {
        frames.push(c.framed.clone());
        all.push(c.ptr());
    }
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let mut d = soor_agent::client::Dr::connect(
            &dr.addr,
            &soor_agent::client::Identity::insecure_dev(node),
        )
        .await
        .unwrap();
        let sid = d
            .rpc
            .open_session(OpenSessionReq {
                priority: 1,
                ..OpenSessionReq::default()
            })
            .await
            .unwrap()
            .into_inner()
            .session_id;
        let puts: Vec<PutChunk> = frames
            .into_iter()
            .map(|framed| PutChunk {
                framed,
                priority: 0,
                session_id: sid.clone(),
            })
            .collect();
        d.rpc.put_chunks(tokio_stream::iter(puts)).await.unwrap();
        d.rpc
            .stage_manifest(tokio_stream::iter(vec![ManifestPart {
                session_id: sid.clone(),
                chunks: all.iter().map(|c| (*c).into()).collect(),
                reset: true,
            }]))
            .await
            .unwrap();
        d.rpc
            .commit_snapshot(CommitReq {
                session_id: sid,
                snapshot_id: id.to_vec(),
                snapshot_record: Some(rec.ptr().into()),
                root: Some(top.root.into()),
                series_id: vec![0x5e; 16],
                ..CommitReq::default()
            })
            .await
            .unwrap();
    });
    folder
}

#[test]
fn a_snapshot_from_another_system_restores_with_its_permissions_kept_aside() {
    let dr = TestDr::start(0);
    let a = Agent::new(&dr);
    commit_foreign(&dr, &a);
    // Not to the original place: those paths mean nothing here.
    let (code, out) = a.soor(
        &["restore", "--snapshot", "latest", "--original", "--yes"],
        "",
    );
    assert_ne!(code, 0, "{out}");
    let out_dir = tempfile::tempdir().unwrap();
    let t = out_dir.path().to_str().unwrap();
    let (code, out) = a.soor(
        &[
            "restore",
            "--snapshot",
            "latest",
            "--target",
            t,
            "--dry-run",
        ],
        "",
    );
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("1 files would be restored"), "{out}");
    if cfg!(unix) {
        // From Windows: no owners to map, so the preview lists none.
        assert!(!out.contains("owner "), "{out}");
    }
    let (code, out) = a.soor(&["restore", "--snapshot", "latest", "--target", t], "");
    assert_eq!(code, 0, "{out}");
    let rel: PathBuf = if cfg!(windows) {
        ["home", "u", "data", "a.txt"].iter().collect()
    } else {
        ["C", "data", "a.txt"].iter().collect()
    };
    let f = out_dir.path().join(&rel);
    assert_eq!(std::fs::read(&f).unwrap(), b"from another system");
    let side = out_dir
        .path()
        .join(".soor-meta")
        .join(rel.with_file_name("a.txt.json"));
    #[cfg(windows)]
    {
        // Unix owner and mode cannot apply here: kept aside.
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&side).unwrap()).unwrap();
        assert_eq!(v["user"], "nobody-here-54321");
        assert_eq!(v["mode"], 0o4755);
        assert!(out.contains("warning:"), "{out}");
    }
    #[cfg(unix)]
    {
        // From Windows: read-only becomes 0444; the data stream is kept
        // aside with its content.
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&f).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o444);
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&side).unwrap()).unwrap();
        assert_eq!(v["stream_files"][0], "Zone.Identifier");
        let stream = side.with_file_name("a.txt.streams").join("Zone.Identifier");
        assert_eq!(std::fs::read(stream).unwrap(), b"from another system");
    }
}

#[cfg(unix)]
#[test]
fn setuid_is_dropped_when_the_owner_changes() {
    use std::os::unix::fs::PermissionsExt;
    if !nix::unistd::geteuid().is_root() {
        eprintln!("skipped: needs root to change owners");
        return;
    }
    let dr = TestDr::start(0);
    let a = Agent::new(&dr);
    let p = a.data().join("tool");
    std::fs::write(&p, b"#!/bin/sh\n").unwrap();
    // Owner first: Linux clears setuid on every chown, root's too.
    std::os::unix::fs::chown(&p, Some(54_321), Some(54_321)).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o4755)).unwrap();
    a.backup();
    let out_dir = tempfile::tempdir().unwrap();
    let t = out_dir.path().to_str().unwrap();
    // By number the owner is the same: the bit stays.
    let (code, out) = a.soor(
        &[
            "restore",
            "--snapshot",
            "latest",
            "--target",
            t,
            "--numeric-ids",
        ],
        "",
    );
    assert_eq!(code, 0, "{out}");
    let r = under(out_dir.path(), &p);
    assert_eq!(
        std::fs::metadata(&r).unwrap().permissions().mode() & 0o7777,
        0o4755
    );
}

#[cfg(unix)]
#[test]
fn the_dry_run_shows_how_owners_map() {
    let dr = TestDr::start(0);
    let a = Agent::new(&dr);
    a.write("mine.txt", b"x");
    a.backup();
    let out_dir = tempfile::tempdir().unwrap();
    let t = out_dir.path().to_str().unwrap();
    let (code, out) = a.soor(
        &[
            "restore",
            "--snapshot",
            "latest",
            "--target",
            t,
            "--dry-run",
        ],
        "",
    );
    assert_eq!(code, 0, "{out}");
    let uid = nix::unistd::getuid().as_raw();
    let Some(me) = nix::unistd::User::from_uid(nix::unistd::getuid())
        .unwrap()
        .map(|u| u.name)
    else {
        eprintln!("skipped: this user has no name");
        return;
    };
    assert!(
        out.contains(&format!("owner {me} ({uid}) -> {me} ({uid})")),
        "{out}"
    );
}

#[test]
fn a_restore_test_checks_a_sample_and_wipes_it() {
    let dr = TestDr::start(0);
    let a = Agent::new(&dr);
    for i in 0..30 {
        a.write(&format!("f{i}.bin"), &noise(20_000, i));
    }
    a.backup();
    let before: Vec<_> = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("soor-verify-"))
        .map(|e| e.file_name())
        .collect();
    let (code, out) = a.soor(&["verify", "--sample", "10"], "");
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("level 2 restore test") && out.contains(": ok (10 files checked, 0 failed)"),
        "{out}"
    );
    let (code, out) = a.soor(&["verify", "--full"], "");
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("level 3") && out.contains("30 files checked"),
        "{out}"
    );
    // Nothing left behind.
    let after: Vec<_> = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("soor-verify-"))
        .map(|e| e.file_name())
        .collect();
    assert_eq!(before, after);
    // A failing app check fails the test.
    let (code, out) = a.soor(&["verify", "--full", "--hook", "exit 3"], "");
    assert_ne!(code, 0, "{out}");
    assert!(out.contains("problem: app check"), "{out}");
}

#[cfg(windows)]
#[test]
fn windows_permissions_come_back() {
    let dr = TestDr::start(0);
    let a = Agent::new(&dr);
    a.write("acl.txt", b"guarded");
    let p = a.data().join("acl.txt");
    // An extra entry no default inheritance would give: read for Everyone
    // (well-known SID, so it works in any language).
    let st = std::process::Command::new("icacls")
        .arg(&p)
        .args(["/grant", "*S-1-1-0:(R)"])
        .output()
        .unwrap();
    assert!(st.status.success(), "{st:?}");
    a.backup();
    let out_dir = tempfile::tempdir().unwrap();
    let t = out_dir.path().to_str().unwrap();
    let (code, out) = a.soor(&["restore", "--snapshot", "latest", "--target", t], "");
    assert_eq!(code, 0, "{out}");
    let r = under(out_dir.path(), &p);
    assert_eq!(std::fs::read(&r).unwrap(), b"guarded");
    let acl = |f: &std::path::Path| {
        String::from_utf8_lossy(
            &std::process::Command::new("icacls")
                .arg(f)
                .output()
                .unwrap()
                .stdout,
        )
        .to_string()
    };
    let (before, after) = (acl(&p), acl(&r));
    // "Everyone" in whatever language: the line for S-1-1-0 is the one
    // icacls prints the same way on both.
    let everyone = |s: &str| {
        s.lines()
            .filter(|l| l.contains(":(R)") && !l.contains("(I)"))
            .count()
    };
    assert!(everyone(&before) >= 1, "{before}");
    assert_eq!(everyone(&after), everyone(&before), "{after}");
}

#[cfg(windows)]
#[test]
fn data_streams_come_back() {
    use soor_agent::ads::{names, stream_path};
    let dr = TestDr::start(0);
    let a = Agent::new(&dr);
    a.write("downloaded.exe", b"main bytes");
    let p = a.data().join("downloaded.exe");
    let zone = stream_path(&p, "Zone.Identifier".as_ref());
    std::fs::write(
        &zone,
        b"[ZoneTransfer]
ZoneId=3
",
    )
    .unwrap();
    // Big enough for several chunks.
    let big = noise(3 << 20, 11);
    std::fs::write(stream_path(&p, "big".as_ref()), &big).unwrap();
    a.backup();
    // Unchanged: the second run reuses the file and its streams.
    a.backup();
    let restore = || {
        let out_dir = tempfile::tempdir().unwrap();
        let t = out_dir.path().to_str().unwrap();
        let (code, out) = a.soor(&["restore", "--snapshot", "latest", "--target", t], "");
        assert_eq!(code, 0, "{out}");
        assert!(!out_dir.path().join(".soor-meta").exists(), "{out}");
        out_dir
    };
    let out_dir = restore();
    let r = under(out_dir.path(), &p);
    assert_eq!(std::fs::read(&r).unwrap(), b"main bytes");
    assert_eq!(names(&r).unwrap(), names(&p).unwrap());
    assert_eq!(
        std::fs::read(stream_path(&r, "Zone.Identifier".as_ref())).unwrap(),
        b"[ZoneTransfer]
ZoneId=3
"
    );
    assert!(std::fs::read(stream_path(&r, "big".as_ref())).unwrap() == big);
    // Writing a stream changes the file's time: read again.
    std::fs::write(&zone, b"changed").unwrap();
    a.backup();
    let out_dir = restore();
    let r = under(out_dir.path(), &p);
    assert_eq!(
        std::fs::read(stream_path(&r, "Zone.Identifier".as_ref())).unwrap(),
        b"changed"
    );
    assert!(std::fs::read(stream_path(&r, "big".as_ref())).unwrap() == big);
    // The restored file keeps its time though its streams were written.
    assert_eq!(mtime(&r), mtime(&p));
}

#[cfg(target_os = "linux")]
#[test]
fn extended_attributes_come_back() {
    use soor_core::catalogue::pb::Xattr;
    let dr = TestDr::start(0);
    let a = Agent::new(&dr);
    a.write("tagged.txt", b"x");
    let p = a.data().join("tagged.txt");
    let attr = Xattr {
        name: b"user.soor.test".to_vec(),
        value: b"kept".to_vec(),
    };
    if !soor_agent::secattr::set_xattrs(&p, std::slice::from_ref(&attr)).is_empty() {
        eprintln!("skipped: this filesystem has no user extended attributes");
        return;
    }
    a.backup();
    let out_dir = tempfile::tempdir().unwrap();
    let t = out_dir.path().to_str().unwrap();
    let (code, out) = a.soor(&["restore", "--snapshot", "latest", "--target", t], "");
    assert_eq!(code, 0, "{out}");
    let r = under(out_dir.path(), &p);
    let got = soor_agent::secattr::xattrs(&r);
    assert!(got.contains(&attr), "{got:?}");
    // Nothing kept aside: it was applied.
    assert!(!out_dir.path().join(".soor-meta").exists());
}

#[test]
fn backups_snapshots_and_restores_report_as_json() {
    let dr = TestDr::start(0);
    let a = Agent::new(&dr);
    a.write("j.txt", b"json");
    let (code, out) = a.soor(&["backup", "--json"], "");
    assert_eq!(code, 0, "{out}");
    let b: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(b[0]["files"], 1);
    let id = b[0]["snapshot_id"].as_str().unwrap().to_owned();
    let (code, out) = a.soor(&["snapshots", "--json"], "");
    assert_eq!(code, 0, "{out}");
    let s: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(s[0]["snapshot_id"], id);
    let out_dir = tempfile::tempdir().unwrap();
    let t = out_dir.path().to_str().unwrap();
    let (code, out) = a.soor(&["restore", "--snapshot", &id, "--target", t, "--json"], "");
    assert_eq!(code, 0, "{out}");
    let r: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(
        (r["ok"].as_bool(), r["restored"].as_u64()),
        (Some(true), Some(1))
    );
    let (code, out) = a.soor(
        &["restore", "--snapshot", "nope", "--target", t, "--json"],
        "",
    );
    assert_eq!(code, 1);
    let r: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert!(r["error"].as_str().is_some(), "{r}");
}
