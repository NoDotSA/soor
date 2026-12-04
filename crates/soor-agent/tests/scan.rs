//! Scanning folders into a catalogue, and reading it back.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use soor_agent::Error;
use soor_agent::config::{self, Config, Options};
use soor_agent::meta;
use soor_agent::scan::{DirCache, Dirty, FileCache, Scanned, Scanner, Sink};
use soor_core::catalogue::pb::entry::Type;
use soor_core::{ChunkPtr, KeyRing, Kind, MasterKey, Sealed};

fn ring() -> KeyRing {
    KeyRing::new(MasterKey::from_bytes([9; 32]))
}

/// Stores everything, like a DR that has nothing yet.
#[derive(Default)]
struct MemSink {
    chunks: HashMap<ChunkPtr, Vec<u8>>,
    data_calls: Vec<ChunkPtr>,
    reused: Vec<ChunkPtr>,
    /// Called with each data chunk (to change files while they are read).
    on_data: Option<Box<dyn FnMut()>>,
    fail_data: bool,
}

impl Sink for MemSink {
    fn data(&mut self, chunk: Sealed, plain_len: u32) -> Result<(), Error> {
        if self.fail_data {
            return Err(Error::Unreachable("sink down".into()));
        }
        if let Some(f) = &mut self.on_data {
            f();
        }
        // The scanner hands over the exact sealed copy it references.
        let header = soor_core::format::parse_framed(&chunk.framed)?;
        assert_eq!(header.kind, Kind::Data);
        assert_eq!(header.plain_len, plain_len);
        assert_eq!(soor_core::storage_hash(&chunk.framed), chunk.storage_hash);
        self.data_calls.push(chunk.ptr());
        self.chunks.insert(chunk.ptr(), chunk.framed);
        Ok(())
    }
    fn reuse(&mut self, ids: &[ChunkPtr]) -> Result<(), Error> {
        for id in ids {
            assert!(self.chunks.contains_key(id), "reused chunk is not stored");
        }
        self.reused.extend_from_slice(ids);
        Ok(())
    }
    fn catalogue(&mut self, c: Sealed) -> Result<(), Error> {
        self.chunks.insert(c.ptr(), c.framed);
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Node {
    File(Vec<u8>),
    Dir,
    Link(Vec<u8>),
    Hard(Vec<u8>),
}

/// Reads a whole catalogue back into `path -> node` (paths joined by `/`
/// below each root entry's name).
fn materialize(sink: &MemSink, root: &ChunkPtr) -> BTreeMap<String, Node> {
    let r = ring();
    let fetch = |id: &ChunkPtr| -> Result<Vec<u8>, soor_core::Error> {
        Ok(sink.chunks.get(id).cloned().expect("chunk missing"))
    };
    let mut out = BTreeMap::new();
    let mut stack = vec![(String::new(), *root)];
    while let Some((prefix, tree)) = stack.pop() {
        for e in r.read_dir(&tree, fetch).unwrap() {
            let name = meta::name_from_bytes(&e.name)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let path = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            match Type::try_from(e.r#type).unwrap() {
                Type::Dir => {
                    let sub = ChunkPtr::try_from(e.subtree.as_ref().unwrap()).unwrap();
                    stack.push((path.clone(), sub));
                    out.insert(path, Node::Dir);
                }
                Type::File => {
                    let refs = r.read_content(&e.content, &e.content_lists, fetch).unwrap();
                    let mut data = Vec::new();
                    for c in refs {
                        let id = c.ptr().unwrap().unwrap();
                        let o = r.open(&sink.chunks[&id]).unwrap();
                        assert_eq!(o.plaintext.len(), c.plain_len as usize);
                        assert_eq!(c.offset as usize, data.len());
                        data.extend_from_slice(&o.plaintext);
                    }
                    assert_eq!(data.len() as u64, e.size);
                    out.insert(path, Node::File(data));
                }
                Type::Symlink => {
                    out.insert(path, Node::Link(e.link_target));
                }
                Type::Hardlink => {
                    out.insert(path, Node::Hard(e.hardlink_target));
                }
                _ => {}
            }
        }
    }
    out
}

fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn write(p: &Path, data: &[u8]) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, data).unwrap();
}

/// Parses a config whose folders live under `root` (`@` in `folders`).
fn config(root: &Path, folders: &str) -> Config {
    let base = root.to_str().unwrap().replace('\\', "/");
    let src = format!(
        "config_version = 1\n[[dr]]\naddress = \"a:1\"\n{}",
        folders.replace('@', &base)
    );
    let r = config::parse(Path::new("t.toml"), &src, Options::default());
    r.config
        .unwrap_or_else(|| panic!("bad test config: {:?}", r.diagnostics))
}

fn scan(cfg: &Config, sink: &mut MemSink, previous: &FileCache) -> Scanned {
    let r = ring();
    let sc = Scanner {
        ring: &r,
        default_exclusions: true,
        always_excluded: vec![],
        previous,
        read_tries: 3,
        read_from: Vec::new(),
        previous_dirs: &DirCache::new(),
        dirty: None,
    };
    let folders: Vec<_> = cfg.folders.iter().collect();
    sc.scan(&folders, sink).unwrap()
}

fn key(root: &Path, rel: &str) -> String {
    let base: PathBuf = root.components().collect();
    let s = base.to_string_lossy().into_owned();
    if rel.is_empty() {
        s
    } else {
        format!("{s}/{rel}")
    }
}

#[test]
fn folder_round_trips() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().join("data");
    let big = noise(3 * 1024 * 1024 + 17, 1);
    write(&d.join("a.txt"), b"hello");
    write(&d.join("empty"), b"");
    write(&d.join("sub/deeper/big.bin"), &big);
    write(&d.join("sub/z.txt"), b"zzz");
    std::fs::create_dir_all(d.join("emptydir")).unwrap();

    let cfg = config(dir.path(), "[[folder]]\npath = \"@/data\"\n");
    let mut sink = MemSink::default();
    let s = scan(&cfg, &mut sink, &FileCache::new());
    assert_eq!(s.stats.files, 4);
    assert_eq!(s.stats.dirs, 4);
    assert_eq!(s.stats.logical_bytes, 5 + 3 + big.len() as u64);
    assert_eq!(s.stats.skipped, 0);
    assert!(s.problems.is_empty());

    let got = materialize(&sink, &s.root);
    let k = |rel: &str| key(&d, rel);
    let want: BTreeMap<String, Node> = [
        (k(""), Node::Dir),
        (k("a.txt"), Node::File(b"hello".to_vec())),
        (k("empty"), Node::File(vec![])),
        (k("emptydir"), Node::Dir),
        (k("sub"), Node::Dir),
        (k("sub/deeper"), Node::Dir),
        (k("sub/deeper/big.bin"), Node::File(big.clone())),
        (k("sub/z.txt"), Node::File(b"zzz".to_vec())),
    ]
    .into_iter()
    .collect();
    assert_eq!(got, want);
    // The big file was cut into several content-defined chunks.
    assert!(sink.data_calls.len() >= 4, "{}", sink.data_calls.len());
    assert_eq!(s.cache.len(), 4);
}

#[test]
fn identical_scans_give_the_same_root() {
    let dir = tempfile::tempdir().unwrap();
    write(&dir.path().join("d/x"), &noise(100_000, 2));
    write(&dir.path().join("d/y/z"), b"z");
    let cfg = config(dir.path(), "[[folder]]\npath = \"@/d\"\n");
    let a = scan(&cfg, &mut MemSink::default(), &FileCache::new());
    let b = scan(&cfg, &mut MemSink::default(), &FileCache::new());
    assert_eq!(a.root, b.root);
}

#[test]
fn exclusions_nested_folders_and_size_limit() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().join("app");
    write(&d.join("keep.txt"), b"k");
    write(&d.join("junk.tmp"), b"j");
    write(&d.join("keep.tmp"), b"kt");
    write(&d.join("node_modules/lib.js"), b"m");
    write(&d.join("src/node_modules/x.js"), b"m");
    write(&d.join("huge.bin"), &[0u8; 2048]);
    write(&d.join("pics/p.jpg"), b"jpg");
    write(&d.join("state/master.key"), &[1; 32]);

    let cfg = config(
        dir.path(),
        r#"[[folder]]
path = "@/app"
exclude = ["*.tmp", "!keep.tmp", "node_modules/"]
max_file_size = "1KiB"
[[folder]]
path = "@/app/pics"
priority = "high"
"#,
    );
    let r = ring();
    let normal: Vec<_> = cfg.folders.iter().take(1).collect();
    let mut sink = MemSink::default();
    let sc = Scanner {
        ring: &r,
        default_exclusions: true,
        always_excluded: vec![d.join("state").components().collect()],
        previous: &FileCache::new(),
        read_tries: 3,
        read_from: Vec::new(),
        previous_dirs: &DirCache::new(),
        dirty: None,
    };
    let s = sc.scan(&normal, &mut sink).unwrap();
    let got: Vec<String> = materialize(&sink, &s.root).into_keys().collect();
    let k = |rel: &str| key(&d, rel);
    assert_eq!(
        got,
        [k(""), k("keep.tmp"), k("keep.txt"), k("src")],
        "pics is configured separately, state is the agent's own"
    );

    // The nested folder is its own root entry in its group.
    let high: Vec<_> = cfg.folders.iter().skip(1).collect();
    let mut sink = MemSink::default();
    let s = sc.scan(&high, &mut sink).unwrap();
    let got: Vec<String> = materialize(&sink, &s.root).into_keys().collect();
    let pics = d.join("pics");
    assert_eq!(got, [key(&pics, ""), key(&pics, "p.jpg")]);
}

#[test]
fn one_group_holds_several_folders() {
    let dir = tempfile::tempdir().unwrap();
    write(&dir.path().join("a/1"), b"1");
    write(&dir.path().join("b/2"), b"2");
    let cfg = config(
        dir.path(),
        "[[folder]]\npath = \"@/a\"\n[[folder]]\npath = \"@/b\"\n",
    );
    let mut sink = MemSink::default();
    let s = scan(&cfg, &mut sink, &FileCache::new());
    let got: Vec<String> = materialize(&sink, &s.root).into_keys().collect();
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    assert_eq!(got, [key(&a, ""), key(&a, "1"), key(&b, ""), key(&b, "2")]);
}

#[test]
fn unchanged_files_are_not_read_again() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().join("d");
    for i in 0..20u64 {
        write(&d.join(format!("f{i}")), &noise(50_000, i + 10));
    }
    let cfg = config(dir.path(), "[[folder]]\npath = \"@/d\"\n");
    let mut sink = MemSink::default();
    let first = scan(&cfg, &mut sink, &FileCache::new());
    assert_eq!(first.stats.unchanged, 0);
    let first_calls = sink.data_calls.len();
    assert!(first_calls >= 20);

    // Nothing changed: no file is read, the root is identical.
    sink.data_calls.clear();
    let second = scan(&cfg, &mut sink, &first.cache);
    assert_eq!(second.stats.unchanged, 20);
    assert!(sink.data_calls.is_empty());
    assert_eq!(second.root, first.root);
    assert_eq!(sink.reused.len(), first_calls);

    // One file changes (size differs): only it is read.
    std::fs::write(d.join("f3"), noise(60_000, 99)).unwrap();
    sink.data_calls.clear();
    let third = scan(&cfg, &mut sink, &second.cache);
    assert_eq!(third.stats.unchanged, 19);
    assert!(!sink.data_calls.is_empty());
    assert_ne!(third.root, first.root);
    let got = materialize(&sink, &third.root);
    assert_eq!(got[&key(&d, "f3")], Node::File(noise(60_000, 99)));
}

#[test]
fn fixed_chunking_cuts_one_mib_blocks() {
    let dir = tempfile::tempdir().unwrap();
    let data = noise(2 * 1024 * 1024 + 512 * 1024, 5);
    write(&dir.path().join("db/disk.img"), &data);
    let cfg = config(
        dir.path(),
        "[[folder]]\npath = \"@/db\"\nchunking = \"fixed\"\n",
    );
    let mut sink = MemSink::default();
    let s = scan(&cfg, &mut sink, &FileCache::new());
    assert_eq!(sink.data_calls.len(), 3);
    let refs = &s.cache.values().next().unwrap().refs;
    let lens: Vec<u32> = refs.iter().map(|r| r.plain_len).collect();
    assert_eq!(lens, [1 << 20, 1 << 20, 512 << 10]);
    let got = materialize(&sink, &s.root);
    assert_eq!(
        got[&key(&dir.path().join("db"), "disk.img")],
        Node::File(data)
    );
}

#[test]
fn a_file_changing_while_read_is_retried_then_flagged() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("d/log");
    write(&f, b"v0");
    let cfg = config(dir.path(), "[[folder]]\npath = \"@/d\"\n");

    // Changes on every read: flagged after the retries.
    let mut sink = MemSink::default();
    let target = f.clone();
    let mut n = 0;
    sink.on_data = Some(Box::new(move || {
        n += 1;
        std::fs::write(&target, format!("v{n} {}", "x".repeat(n))).unwrap();
    }));
    let s = scan(&cfg, &mut sink, &FileCache::new());
    assert_eq!(s.stats.inconsistent, 1);
    assert_eq!(sink.data_calls.len(), 3, "three tries");

    // Changes once: the second read is clean and holds the new content.
    let mut sink = MemSink::default();
    write(&f, b"v0");
    let target = f.clone();
    let mut done = false;
    sink.on_data = Some(Box::new(move || {
        if !done {
            done = true;
            std::fs::write(&target, b"changed once").unwrap();
        }
    }));
    let s = scan(&cfg, &mut sink, &FileCache::new());
    assert_eq!(s.stats.inconsistent, 0);
    let got = materialize(&sink, &s.root);
    assert_eq!(
        got[&key(&dir.path().join("d"), "log")],
        Node::File(b"changed once".to_vec())
    );
}

#[test]
fn sink_failure_stops_the_scan() {
    let dir = tempfile::tempdir().unwrap();
    write(&dir.path().join("d/f"), b"data");
    let cfg = config(dir.path(), "[[folder]]\npath = \"@/d\"\n");
    let r = ring();
    let sc = Scanner {
        ring: &r,
        default_exclusions: true,
        always_excluded: vec![],
        previous: &FileCache::new(),
        read_tries: 3,
        read_from: Vec::new(),
        previous_dirs: &DirCache::new(),
        dirty: None,
    };
    let mut sink = MemSink {
        fail_data: true,
        ..MemSink::default()
    };
    let folders: Vec<_> = cfg.folders.iter().collect();
    assert!(sc.scan(&folders, &mut sink).is_err());
}

#[test]
fn missing_folder_is_reported_not_fatal() {
    let dir = tempfile::tempdir().unwrap();
    write(&dir.path().join("here/f"), b"x");
    let cfg = config(
        dir.path(),
        "[[folder]]\npath = \"@/here\"\n[[folder]]\npath = \"@/gone\"\n",
    );
    let mut sink = MemSink::default();
    let s = scan(&cfg, &mut sink, &FileCache::new());
    assert_eq!(s.stats.skipped, 1);
    assert_eq!(s.problems.len(), 1);
    assert_eq!(s.stats.files, 1);
}

#[cfg(unix)]
#[test]
fn symlinks_and_hardlinks() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().join("d");
    write(&d.join("a"), b"shared");
    std::fs::hard_link(d.join("a"), d.join("b")).unwrap();
    std::os::unix::fs::symlink("a", d.join("link")).unwrap();
    std::os::unix::fs::symlink("/nowhere", d.join("dangling")).unwrap();
    let cfg = config(dir.path(), "[[folder]]\npath = \"@/d\"\n");
    let mut sink = MemSink::default();
    let s = scan(&cfg, &mut sink, &FileCache::new());
    let got = materialize(&sink, &s.root);
    let k = |rel: &str| key(&d, rel);
    assert_eq!(got[&k("a")], Node::File(b"shared".to_vec()));
    assert_eq!(got[&k("b")], Node::Hard(k("a").into_bytes()));
    assert_eq!(got[&k("link")], Node::Link(b"a".to_vec()));
    assert_eq!(got[&k("dangling")], Node::Link(b"/nowhere".to_vec()));
    assert_eq!(s.stats.files, 1);
}

#[cfg(unix)]
#[test]
fn unix_metadata_is_recorded() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("d/x");
    write(&f, b"x");
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o4751)).unwrap();
    let cfg = config(dir.path(), "[[folder]]\npath = \"@/d\"\n");
    let mut sink = MemSink::default();
    let s = scan(&cfg, &mut sink, &FileCache::new());
    let r = ring();
    let fetch =
        |id: &ChunkPtr| -> Result<Vec<u8>, soor_core::Error> { Ok(sink.chunks[id].clone()) };
    let top = r.read_dir(&s.root, fetch).unwrap();
    let sub = ChunkPtr::try_from(top[0].subtree.as_ref().unwrap()).unwrap();
    let e = &r.read_dir(&sub, fetch).unwrap()[0];
    assert_eq!(e.mode & 0o7777, 0o4751);
    assert_eq!(e.uid, nix::unistd::getuid().as_raw());
    assert!(!e.user.is_empty());
    assert!(e.mtime_ns > 1_600_000_000_000_000_000);
}

fn scan_with(
    cfg: &Config,
    sink: &mut MemSink,
    previous: &FileCache,
    dirs: &DirCache,
    dirty: Option<&Dirty>,
) -> Scanned {
    let r = ring();
    let sc = Scanner {
        ring: &r,
        default_exclusions: true,
        always_excluded: vec![],
        previous,
        read_tries: 3,
        read_from: Vec::new(),
        previous_dirs: dirs,
        dirty,
    };
    let folders: Vec<_> = cfg.folders.iter().collect();
    sc.scan(&folders, sink).unwrap()
}

#[test]
fn unchanged_directories_are_reused_and_the_catalogue_is_the_same() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().join("data");
    write(&d.join("a/x.txt"), b"x");
    write(&d.join("a/deep/y.txt"), &noise(200_000, 3));
    write(&d.join("b/z.txt"), b"before");
    let cfg = config(
        dir.path(),
        "[[folder]]
path = \"@/data\"
",
    );
    let mut sink = MemSink::default();
    let first = scan_with(&cfg, &mut sink, &FileCache::new(), &DirCache::new(), None);
    assert_eq!(
        first.dirs.len(),
        4,
        "{:?}",
        first.dirs.keys().collect::<Vec<_>>()
    );

    // b changed: a (and a/deep) are reused without being listed.
    write(&d.join("b/z.txt"), b"after, longer");
    let folder_b: PathBuf = cfg.folders[0].path.join("b");
    let dirty = Dirty::new([folder_b]);
    let second = scan_with(&cfg, &mut sink, &first.cache, &first.dirs, Some(&dirty));
    assert_eq!(
        second.stats.reused_dirs, 1,
        "only a, the top clean directory"
    );
    assert_eq!(second.stats.files, 3);
    assert_eq!(second.dirs.len(), 4, "records carried for the next run");
    assert_eq!(second.cache.len(), 3, "file records carried too");

    // The same catalogue as listing everything.
    let full = scan_with(&cfg, &mut sink, &first.cache, &DirCache::new(), None);
    assert_eq!(second.root, full.root);
    let got = materialize(&sink, &second.root);
    assert_eq!(
        got[&key(&d, "b/z.txt")],
        Node::File(b"after, longer".to_vec())
    );

    // Nothing changed at all: the whole folder is reused.
    let none = Dirty::new(std::iter::empty::<PathBuf>());
    let third = scan_with(&cfg, &mut sink, &second.cache, &second.dirs, Some(&none));
    assert_eq!(third.stats.reused_dirs, 1);
    assert_eq!(third.root, full.root);
    assert_eq!(third.stats.files, 3);

    // Swapped by renames (`mv a old; mv b a`): a journal reports only the
    // parent, and the directory now at `a` is another one: listed, never
    // reused from a's record.
    std::fs::rename(d.join("a"), d.join("old")).unwrap();
    std::fs::rename(d.join("b"), d.join("a")).unwrap();
    let parent = Dirty::new([cfg.folders[0].path.clone()]);
    let fourth = scan_with(&cfg, &mut sink, &third.cache, &third.dirs, Some(&parent));
    let full = scan_with(&cfg, &mut sink, &FileCache::new(), &DirCache::new(), None);
    assert_eq!(fourth.root, full.root);
    let got = materialize(&sink, &fourth.root);
    assert_eq!(
        got[&key(&d, "a/z.txt")],
        Node::File(b"after, longer".to_vec())
    );
    assert!(!got.contains_key(&key(&d, "a/x.txt")));
    assert_eq!(fourth.stats.files, 3);
}

#[cfg(unix)]
#[test]
fn directories_with_hard_links_are_always_listed() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().join("data");
    write(&d.join("a/f"), b"before");
    std::fs::create_dir_all(d.join("b")).unwrap();
    std::fs::hard_link(d.join("a/f"), d.join("b/f")).unwrap();
    let cfg = config(
        dir.path(),
        "[[folder]]
path = \"@/data\"
",
    );
    let mut sink = MemSink::default();
    let first = scan_with(&cfg, &mut sink, &FileCache::new(), &DirCache::new(), None);
    // Changed through b: a journal names only b.
    std::fs::write(d.join("b/f"), b"after, through the other link").unwrap();
    let dirty = Dirty::new([cfg.folders[0].path.join("b")]);
    let second = scan_with(&cfg, &mut sink, &first.cache, &first.dirs, Some(&dirty));
    assert_eq!(second.stats.reused_dirs, 0);
    let full = scan_with(&cfg, &mut sink, &FileCache::new(), &DirCache::new(), None);
    assert_eq!(second.root, full.root);
}
