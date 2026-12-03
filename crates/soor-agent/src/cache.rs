//! The offline cache (`offline.mode = "cache"`): when no DR is reachable a
//! group is backed up into `cache_dir` instead, and uploaded and committed
//! when a DR returns.
//!
//! ```text
//! cache_dir/chunks/<hex id||hash>   framed chunks, encrypted as on a DR
//! cache_dir/pending/<hex snapshot>  one snapshot waiting for a DR (JSON)
//! ```
//!
//! Everything in `chunks/` is sealed with the key ring, so the cache holds
//! no plaintext; a pending file holds only IDs, sizes and times. The total
//! size of `chunks/` stays under `cache_max_bytes`: a group that does not
//! fit fails (and alerts) rather than evicting snapshots already waiting.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use soor_core::{ChunkPtr, Sealed};

use crate::Error;
use crate::scan::Sink;

/// A snapshot backed up while offline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub snapshot_id: String,
    pub series_id: String,
    pub priority: u32,
    /// Policy as its protobuf bytes, hex.
    pub retention: String,
    /// Pointers as hex of id || hash.
    pub record: String,
    pub root: String,
    pub all: Vec<String>,
    /// Chunks the file cache said the DR already had (checked at upload).
    pub reused: Vec<String>,
    pub partial: bool,
    pub logical_bytes: u64,
    pub created_ms: u64,
}

pub fn ptr_hex(p: &ChunkPtr) -> String {
    hex::encode(p.key())
}

pub fn ptr_of(s: &str) -> Result<ChunkPtr, Error> {
    let mut k = [0u8; 64];
    hex::decode_to_slice(s, &mut k)
        .map_err(|_| Error::Protocol("malformed cached chunk pointer"))?;
    Ok(ChunkPtr::from_key(&k))
}

/// The cache directory.
pub struct Cache {
    dir: PathBuf,
    max_bytes: u64,
}

fn io(p: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |e| Error::Io(p.to_path_buf(), e)
}

impl Cache {
    pub fn open(dir: &Path, max_bytes: u64) -> Result<Self, Error> {
        for d in [dir.join("chunks"), dir.join("pending")] {
            std::fs::create_dir_all(&d).map_err(io(&d))?;
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            max_bytes,
        })
    }

    fn chunk_path(&self, p: &ChunkPtr) -> PathBuf {
        self.dir.join("chunks").join(ptr_hex(p))
    }

    /// Bytes held in `chunks/`.
    pub fn used_bytes(&self) -> Result<u64, Error> {
        let d = self.dir.join("chunks");
        let mut n = 0;
        for e in std::fs::read_dir(&d).map_err(io(&d))? {
            let e = e.map_err(io(&d))?;
            n += e.metadata().map_err(io(&d))?.len();
        }
        Ok(n)
    }

    /// Stores a framed chunk (once).
    pub fn put(&self, s: &Sealed, used: &mut u64) -> Result<(), Error> {
        let p = self.chunk_path(&s.ptr());
        if p.exists() {
            return Ok(());
        }
        let len = s.framed.len() as u64;
        if used.saturating_add(len) > self.max_bytes {
            return Err(Error::CacheFull(self.max_bytes));
        }
        let tmp = p.with_extension("tmp");
        std::fs::write(&tmp, &s.framed).map_err(io(&tmp))?;
        std::fs::rename(&tmp, &p).map_err(io(&p))?;
        *used += len;
        Ok(())
    }

    /// A cached framed chunk.
    pub fn get(&self, p: &ChunkPtr) -> Result<Option<Vec<u8>>, Error> {
        let path = self.chunk_path(p);
        match std::fs::read(&path) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::Io(path, e)),
        }
    }

    pub fn add_pending(&self, p: &Pending) -> Result<(), Error> {
        let path = self.dir.join("pending").join(&p.snapshot_id);
        let tmp = path.with_extension("tmp");
        let json =
            serde_json::to_vec(p).map_err(|e| Error::Io(path.clone(), std::io::Error::other(e)))?;
        std::fs::write(&tmp, json).map_err(io(&tmp))?;
        std::fs::rename(&tmp, &path).map_err(io(&path))
    }

    /// Snapshots waiting for a DR, oldest first.
    pub fn pending(&self) -> Result<Vec<Pending>, Error> {
        let d = self.dir.join("pending");
        let mut v = Vec::new();
        for e in std::fs::read_dir(&d).map_err(io(&d))? {
            let path = e.map_err(io(&d))?.path();
            if path.extension().is_some() {
                continue;
            }
            let bytes = std::fs::read(&path).map_err(io(&path))?;
            match serde_json::from_slice::<Pending>(&bytes) {
                Ok(p) => v.push(p),
                Err(e) => {
                    tracing::error!(file = %path.display(), error = %e, "unreadable cached snapshot; skipped")
                }
            }
        }
        v.sort_by_key(|p| p.created_ms);
        Ok(v)
    }

    pub fn remove_pending(&self, snapshot_id: &str) -> Result<(), Error> {
        let path = self.dir.join("pending").join(snapshot_id);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::Io(path, e)),
        }
    }

    /// Deletes cached chunks no waiting snapshot refers to.
    pub fn collect(&self) -> Result<u64, Error> {
        let keep: HashSet<String> = self
            .pending()?
            .iter()
            .flat_map(|p| p.all.iter().cloned())
            .collect();
        let d = self.dir.join("chunks");
        let mut freed = 0;
        for e in std::fs::read_dir(&d).map_err(io(&d))? {
            let e = e.map_err(io(&d))?;
            let name = e.file_name().to_string_lossy().into_owned();
            if !keep.contains(&name) {
                freed += e.metadata().map_err(io(&d))?.len();
                let p = e.path();
                std::fs::remove_file(&p).map_err(io(&p))?;
            }
        }
        Ok(freed)
    }
}

/// Collects a group's chunks into the cache while it is scanned.
pub struct CacheSink<'a> {
    pub cache: &'a Cache,
    pub used: u64,
    pub all: Vec<ChunkPtr>,
    pub reused: Vec<ChunkPtr>,
    seen: HashSet<ChunkPtr>,
    pub new_bytes: u64,
}

impl<'a> CacheSink<'a> {
    pub fn new(cache: &'a Cache) -> Result<Self, Error> {
        Ok(Self {
            used: cache.used_bytes()?,
            cache,
            all: Vec::new(),
            reused: Vec::new(),
            seen: HashSet::new(),
            new_bytes: 0,
        })
    }

    fn track(&mut self, p: ChunkPtr) -> bool {
        if self.seen.insert(p) {
            self.all.push(p);
            true
        } else {
            false
        }
    }
}

impl Sink for CacheSink<'_> {
    fn data(&mut self, chunk: Sealed, plain_len: u32) -> Result<(), Error> {
        if self.track(chunk.ptr()) {
            self.cache.put(&chunk, &mut self.used)?;
            self.new_bytes += u64::from(plain_len);
        }
        Ok(())
    }

    fn reuse(&mut self, ids: &[ChunkPtr]) -> Result<(), Error> {
        for id in ids {
            if self.track(*id) {
                self.reused.push(*id);
            }
        }
        Ok(())
    }

    fn catalogue(&mut self, chunk: Sealed) -> Result<(), Error> {
        if self.track(chunk.ptr()) {
            self.cache.put(&chunk, &mut self.used)?;
        }
        Ok(())
    }
}
