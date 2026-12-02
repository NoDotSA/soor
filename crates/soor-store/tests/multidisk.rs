//! The store on many disks: buffer copies, erasure-coded segments, reading
//! through lost and damaged shards.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::{HashMap, HashSet};
use std::path::Path;

use soor_core::{ChunkPtr, KeyRing, Kind, MasterKey, seal::CompressionMode};
use soor_store::disk::{DiskConfig, DiskId, DiskSet, ShardStore, shard_name};
use soor_store::ec;
use soor_store::store::{Store, StoreConfig};

const DR: [u8; 32] = [0xd1; 32];
const T0: u64 = 1_700_000_000_000;

/// `n` labelled disks plus a data directory.
struct Rig {
    data: tempfile::TempDir,
    disks: Vec<tempfile::TempDir>,
    ids: Vec<DiskId>,
}

impl Rig {
    fn new(n: usize) -> Self {
        let data = tempfile::tempdir().unwrap();
        let disks: Vec<_> = (0..n).map(|_| tempfile::tempdir().unwrap()).collect();
        let mut set = DiskSet::open(DR, &[], &HashMap::new(), T0);
        let ids = disks
            .iter()
            .map(|d| set.add(d.path(), None, data.path(), true, T0).unwrap())
            .collect();
        Self { data, disks, ids }
    }

    fn cfg(&self, segment_max_bytes: u64) -> StoreConfig {
        StoreConfig {
            segment_max_bytes,
            reserve: Some(0),
            disks: self
                .disks
                .iter()
                .map(|d| DiskConfig {
                    path: d.path().to_path_buf(),
                    enclosure: None,
                })
                .collect(),
            ..StoreConfig::default()
        }
    }

    fn open(&self, segment_max_bytes: u64) -> Store {
        Store::open(self.data.path(), DR, self.cfg(segment_max_bytes), T0).unwrap()
    }

    fn path_of(&self, id: &DiskId) -> &Path {
        let i = self.ids.iter().position(|x| x == id).unwrap();
        self.disks[i].path()
    }

    /// Destroys a disk: everything on it, label included, is gone.
    fn destroy(&self, id: &DiskId) {
        let p = self.path_of(id);
        std::fs::remove_dir_all(p).unwrap();
        std::fs::create_dir(p).unwrap();
    }
}

fn chunk(n: u32) -> (ChunkPtr, Vec<u8>) {
    let s = KeyRing::new(MasterKey::from_bytes([4; 32]))
        .seal(
            Kind::Data,
            &n.to_le_bytes().repeat(2_000 + (n as usize % 7) * 300),
            CompressionMode::Never,
        )
        .unwrap();
    (s.ptr(), s.framed)
}

fn fill(s: &mut Store, n: u32) -> Vec<(ChunkPtr, Vec<u8>)> {
    let chunks: Vec<_> = (0..n).map(chunk).collect();
    for c in chunks.chunks(10) {
        let refs: Vec<&[u8]> = c.iter().map(|(_, f)| f.as_slice()).collect();
        s.put_batch(&refs, 1, T0).unwrap();
    }
    s.maybe_seal(T0 + 60_000).unwrap();
    chunks
}

#[test]
fn open_buffers_have_m_plus_one_copies() {
    let rig = Rig::new(11);
    let mut s = rig.open(64 << 20);
    let (p, f) = chunk(1);
    s.put_batch(&[&f], 1, T0).unwrap();
    let seg = s.open_segments()[1].unwrap();
    let paths = s.buffer_paths(seg).unwrap();
    assert_eq!(paths.len(), 4, "8+3 layout: 3 + 1 copies");
    let disks: HashSet<_> = paths
        .iter()
        .map(|p| p.ancestors().nth(4).unwrap())
        .collect();
    assert_eq!(disks.len(), 4, "on distinct disks");
    for p in &paths {
        assert_eq!(std::fs::read(p).unwrap(), f);
    }
    assert_eq!(s.get(&p).unwrap().unwrap(), f);

    // Smaller DRs: copies follow the layout.
    for (n, copies) in [(1usize, 1usize), (2, 2), (4, 2), (7, 3)] {
        let rig = Rig::new(n);
        let mut s = rig.open(64 << 20);
        s.put_batch(&[&f], 1, T0).unwrap();
        let seg = s.open_segments()[1].unwrap();
        assert_eq!(s.buffer_paths(seg).unwrap().len(), copies, "{n} disks");
    }
}

#[test]
fn sealed_segments_spread_over_eleven_disks() {
    let rig = Rig::new(11);
    let mut s = rig.open(40_000);
    let chunks = fill(&mut s, 60);
    let sealed = s.sealed_segments().unwrap();
    assert!(sealed.len() >= 3, "{}", sealed.len());
    for seg in &sealed {
        let disks = s.shard_disks(*seg).unwrap();
        assert_eq!(disks.len(), 11);
        assert_eq!(
            disks.iter().collect::<HashSet<_>>().len(),
            11,
            "distinct disks"
        );
        for (i, d) in disks.iter().enumerate() {
            let file = std::fs::read(
                rig.path_of(d)
                    .join("soor/shards")
                    .join(format!("{:02x}", seg.0[0]))
                    .join(shard_name(*seg, i as u8)),
            )
            .unwrap();
            let (info, _) = ec::open_shard(&file).unwrap();
            assert_eq!((info.layout.k, info.layout.m, info.index), (8, 3, i as u8));
        }
        let h = s.verify_segment(*seg).unwrap();
        assert!(h.readable && h.bad_shards.is_empty());
        assert!(s.buffer_paths(*seg).unwrap().is_empty(), "buffers removed");
    }
    for (p, f) in &chunks {
        assert_eq!(&s.get(p).unwrap().unwrap(), f);
    }
    // No buffer files are left anywhere.
    for d in &rig.disks {
        for e in walk(d.path()) {
            assert!(!e.ends_with(".buf"), "{e}");
        }
    }
}

fn walk(p: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![p.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                if e.path().is_dir() {
                    stack.push(e.path());
                } else {
                    out.push(e.path().to_string_lossy().into_owned());
                }
            }
        }
    }
    out
}

#[test]
fn any_three_lost_disks_lose_nothing_four_do() {
    let rig = Rig::new(11);
    let chunks = {
        let mut s = rig.open(40_000);
        fill(&mut s, 60)
    };
    // Several different sets of three disks.
    for lost in [[0usize, 1, 2], [3, 7, 10], [8, 9, 10], [0, 5, 10]] {
        let saved: Vec<_> = lost
            .iter()
            .map(|i| copy_dir(rig.disks[*i].path()))
            .collect();
        for i in lost {
            rig.destroy(&rig.ids[i]);
        }
        let s = rig.open(40_000);
        for (p, f) in &chunks {
            assert_eq!(&s.get(p).unwrap().unwrap(), f, "lost {lost:?}");
        }
        for seg in s.sealed_segments().unwrap() {
            let h = s.verify_segment(seg).unwrap();
            assert!(h.readable, "lost {lost:?}");
            assert_eq!(h.bad_shards.len(), 3);
        }
        drop(s);
        for (i, saved) in lost.iter().zip(saved) {
            restore_dir(rig.disks[*i].path(), saved);
        }
    }
    // A fourth lost disk makes segments unreadable.
    for i in [0usize, 1, 2, 3] {
        rig.destroy(&rig.ids[i]);
    }
    let s = rig.open(40_000);
    let unreadable = s
        .sealed_segments()
        .unwrap()
        .into_iter()
        .filter(|seg| !s.verify_segment(*seg).unwrap().readable)
        .count();
    assert!(unreadable > 0);
}

fn copy_dir(p: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    walk(p)
        .into_iter()
        .map(|f| {
            let f = std::path::PathBuf::from(f);
            let b = std::fs::read(&f).unwrap();
            (f.strip_prefix(p).unwrap().to_path_buf(), b)
        })
        .collect()
}

fn restore_dir(p: &Path, files: Vec<(std::path::PathBuf, Vec<u8>)>) {
    for (rel, b) in files {
        let f = p.join(rel);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, b).unwrap();
    }
}

#[test]
fn a_damaged_shard_is_read_around_and_reported() {
    let rig = Rig::new(11);
    let mut s = rig.open(40_000);
    let chunks = fill(&mut s, 20);
    let seg = s.segment_of(&chunks[0].0).unwrap().unwrap();
    let disk0 = s.shard_disks(seg).unwrap()[0];
    let file = rig
        .path_of(&disk0)
        .join("soor/shards")
        .join(format!("{:02x}", seg.0[0]))
        .join(shard_name(seg, 0));
    let mut bytes = std::fs::read(&file).unwrap();
    bytes[100] ^= 0xff; // bit rot inside the first data shard
    let _ = soor_store::disk::set_immutable(&file, false);
    std::fs::write(&file, &bytes).unwrap();

    for (p, f) in chunks
        .iter()
        .filter(|(p, _)| s.segment_of(p).unwrap() == Some(seg))
    {
        assert_eq!(&s.get(p).unwrap().unwrap(), f);
    }
    let h = s.verify_segment(seg).unwrap();
    assert!(h.readable);
    assert_eq!(h.bad_shards, [0]);
}

#[test]
fn buffered_chunks_survive_losing_m_buffer_disks() {
    let rig = Rig::new(11);
    let chunks = {
        let mut s = rig.open(64 << 20);
        let chunks: Vec<_> = (0..5).map(chunk).collect();
        let refs: Vec<&[u8]> = chunks.iter().map(|(_, f)| f.as_slice()).collect();
        s.put_batch(&refs, 1, T0).unwrap();
        let seg = s.open_segments()[1].unwrap();
        // Three of the four disks holding the buffer die before sealing.
        let paths = s.buffer_paths(seg).unwrap();
        drop(s);
        for p in paths.iter().take(3) {
            let disk = p.ancestors().nth(4).unwrap();
            std::fs::remove_dir_all(disk).unwrap();
            std::fs::create_dir(disk).unwrap();
        }
        chunks
    };
    let mut s = rig.open(64 << 20);
    for (p, f) in &chunks {
        assert_eq!(&s.get(p).unwrap().unwrap(), f);
    }
    // Sealing still works on the 8 healthy disks (layout for 8 disks).
    s.maybe_seal(T0 + 60_000).unwrap();
    let seg = s.sealed_segments().unwrap()[0];
    assert_eq!(s.shard_disks(seg).unwrap().len(), 6, "4+2 on 8 disks");
    for (p, f) in &chunks {
        assert_eq!(&s.get(p).unwrap().unwrap(), f);
    }
}

#[test]
fn leftovers_of_an_interrupted_seal_are_replaced() {
    let rig = Rig::new(4);
    let mut s = rig.open(64 << 20);
    let (p, f) = chunk(3);
    s.put_batch(&[&f], 1, T0).unwrap();
    let seg = s.open_segments()[1].unwrap();
    // A crash left a stale shard of this segment on every disk.
    for d in &rig.disks {
        soor_store::disk::LocalDisk::new(d.path())
            .put(&shard_name(seg, 0), b"stale")
            .unwrap();
    }
    s.maybe_seal(T0 + 60_000).unwrap();
    assert_eq!(s.get(&p).unwrap().unwrap(), f);
    assert!(s.verify_segment(seg).unwrap().readable);
}
