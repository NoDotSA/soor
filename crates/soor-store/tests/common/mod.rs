//! A DR with many data disks in temporary directories.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use soor_core::{ChunkPtr, KeyRing, Kind, MasterKey, seal::CompressionMode};
use soor_store::disk::{DiskConfig, DiskId, DiskSet, shard_name};
use soor_store::segment::SegmentId;
use soor_store::store::{Store, StoreConfig};

pub const DR: [u8; 32] = [0xd1; 32];
pub const T0: u64 = 1_700_000_000_000;

/// `n` labelled disks plus a data directory.
pub struct Rig {
    pub data: tempfile::TempDir,
    pub disks: Vec<tempfile::TempDir>,
    pub ids: Vec<DiskId>,
    /// The DR's node ID.
    pub node: [u8; 32],
}

impl Rig {
    pub fn new(n: usize) -> Self {
        Self::for_node(n, DR)
    }

    /// Disks labelled for the DR with this node ID.
    pub fn for_node(n: usize, node: [u8; 32]) -> Self {
        let data = tempfile::tempdir().unwrap();
        let disks: Vec<_> = (0..n).map(|_| tempfile::tempdir().unwrap()).collect();
        let mut set = DiskSet::open(node, &[], &HashMap::new(), T0);
        let ids = disks
            .iter()
            .map(|d| set.add(d.path(), None, data.path(), true, T0).unwrap())
            .collect();
        Self {
            data,
            disks,
            ids,
            node,
        }
    }

    pub fn cfg(&self, segment_max_bytes: u64) -> StoreConfig {
        StoreConfig {
            segment_max_bytes,
            reserve: Some(0),
            pause_at_percent: [u64::MAX; 3],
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

    pub fn open(&self, segment_max_bytes: u64) -> Store {
        Store::open(self.data.path(), self.node, self.cfg(segment_max_bytes), T0).unwrap()
    }

    pub fn path_of(&self, id: &DiskId) -> &Path {
        let i = self.ids.iter().position(|x| x == id).unwrap();
        self.disks[i].path()
    }

    /// Destroys a disk: everything on it, label included, is gone.
    pub fn destroy(&self, id: &DiskId) {
        let p = self.path_of(id);
        // Sealed shards are immutable where the system allows it (root on
        // Linux): released first, as a disk swap would not care.
        unlock_all(p);
        std::fs::remove_dir_all(p).unwrap();
        std::fs::create_dir(p).unwrap();
    }
}

/// Clears the immutable flag of every file under `dir`.
pub fn unlock_all(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            unlock_all(&p);
        } else {
            let _ = soor_store::disk::set_immutable(&p, false);
        }
    }
}

pub fn chunk(n: u32) -> (ChunkPtr, Vec<u8>) {
    let s = KeyRing::new(MasterKey::from_bytes([4; 32]))
        .seal(
            Kind::Data,
            &n.to_le_bytes().repeat(2_000 + (n as usize % 7) * 300),
            CompressionMode::Never,
        )
        .unwrap();
    (s.ptr(), s.framed)
}

pub fn fill(s: &mut Store, n: u32) -> Vec<(ChunkPtr, Vec<u8>)> {
    let chunks: Vec<_> = (0..n).map(chunk).collect();
    for c in chunks.chunks(10) {
        let refs: Vec<&[u8]> = c.iter().map(|(_, f)| f.as_slice()).collect();
        s.put_batch(&refs, 1, T0).unwrap();
    }
    s.maybe_seal(T0 + 60_000).unwrap();
    chunks
}

impl Rig {
    pub fn shard_path(&self, disk: &DiskId, seg: SegmentId, index: u8) -> PathBuf {
        self.path_of(disk)
            .join("soor/shards")
            .join(format!("{:02x}", seg.0[0]))
            .join(shard_name(seg, index))
    }
}

pub fn walk(p: &Path) -> Vec<String> {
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

pub fn copy_dir(p: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    walk(p)
        .into_iter()
        .map(|f| {
            let f = PathBuf::from(f);
            let b = std::fs::read(&f).unwrap();
            (f.strip_prefix(p).unwrap().to_path_buf(), b)
        })
        .collect()
}

pub fn restore_dir(p: &Path, files: Vec<(PathBuf, Vec<u8>)>) {
    for (rel, b) in files {
        let f = p.join(rel);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, b).unwrap();
    }
}
