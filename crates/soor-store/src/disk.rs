//! Data disks: where shards live, how disks are identified, and how a
//! segment's shards are placed on them.
//!
//! Every disk carries a SOOR label (`<disk>/soor/label`) with its own disk
//! ID and the owning DR's node ID; disks are matched by label, never by
//! slot or path. A configured path without a valid label is never written
//! to: an admin adds it explicitly (`soor-dr disk add`), so a failed mount
//! cannot make the DR fill the system disk.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use prost::Message;

use crate::Error;
use crate::pb::DiskLabel;
use crate::segment::SegmentId;

/// A missing disk is declared dead after this long.
pub const MISSING_TIMEOUT_MS: u64 = 30 * 60 * 1000;
/// This many I/O errors within [`IO_ERROR_WINDOW_MS`] declare a disk dead.
pub const IO_ERROR_LIMIT: usize = 10;
pub const IO_ERROR_WINDOW_MS: u64 = 10 * 60 * 1000;

const LABEL: &str = "label";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DiskId(pub [u8; 16]);

impl DiskId {
    pub fn hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Space on a disk, in bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Space {
    pub total: u64,
    pub available: u64,
}

/// Where shards are stored. Every write is durable when `put` returns.
pub trait ShardStore: Send + Sync {
    /// Writes a new shard file durably; fails if it already exists.
    fn put(&self, name: &str, bytes: &[u8]) -> Result<(), Error>;
    fn read(&self, name: &str) -> Result<Vec<u8>, Error>;
    fn read_range(&self, name: &str, offset: u64, len: usize) -> Result<Vec<u8>, Error>;
    /// Removes a shard (clearing its immutable flag first).
    fn delete(&self, name: &str) -> Result<(), Error>;
    fn exists(&self, name: &str) -> bool;
    /// Size of a shard file in bytes.
    fn len(&self, name: &str) -> Result<u64, Error>;
    /// Every shard file name on the store.
    fn list(&self) -> Result<Vec<String>, Error>;
    fn space(&self) -> Result<Space, Error>;
}

/// Shard file name of one piece of a segment.
pub fn shard_name(segment: SegmentId, index: u8) -> String {
    format!("{}.{index}", segment.hex())
}

/// A local disk (or directory) holding `<root>/soor/shards/<aa>/<name>`.
pub struct LocalDisk {
    root: PathBuf,
}

/// fsync a directory so a rename or create in it is durable. Directory
/// handles cannot be synced on Windows; DRs run on Linux.
fn sync_dir(dir: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Sets or clears the immutable attribute (`chattr +i`) on Linux. Returns
/// whether it was applied; filesystems or processes without support (tmpfs,
/// no CAP_LINUX_IMMUTABLE, other systems) leave files mutable.
pub fn set_immutable(path: &Path, on: bool) -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    std::process::Command::new("chattr")
        .arg(if on { "+i" } else { "-i" })
        .arg(path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

impl LocalDisk {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn soor_dir(&self) -> PathBuf {
        self.root.join("soor")
    }

    fn path_of(&self, name: &str) -> Result<PathBuf, Error> {
        let valid = !name.is_empty()
            && name.len() > 2
            && name
                .bytes()
                .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase() || b == b'.');
        if !valid || name.contains("..") {
            return Err(Error::Corrupt("invalid shard name"));
        }
        let aa = name.get(..2).ok_or(Error::Corrupt("invalid shard name"))?;
        Ok(self.soor_dir().join("shards").join(aa).join(name))
    }

    pub fn label_path(&self) -> PathBuf {
        self.soor_dir().join(LABEL)
    }

    /// Reads and checks the label; `None` if there is none.
    pub fn read_label(&self) -> Result<Option<DiskLabel>, Error> {
        let bytes = match fs::read(self.label_path()) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if bytes.len() < 32 {
            return Err(Error::Corrupt("disk label too short"));
        }
        let (body, sum) = bytes.split_at(bytes.len() - 32);
        if blake3::hash(body).as_bytes() != sum {
            return Err(Error::Corrupt("disk label checksum mismatch"));
        }
        let label = DiskLabel::decode(body).map_err(|_| Error::Corrupt("malformed disk label"))?;
        if label.disk_id.len() != 16 || label.node_id.len() != 32 {
            return Err(Error::Corrupt("malformed disk label"));
        }
        Ok(Some(label))
    }

    /// Writes the label atomically (temporary file, fsync, rename).
    pub fn write_label(&self, label: &DiskLabel) -> Result<(), Error> {
        let dir = self.soor_dir();
        fs::create_dir_all(&dir)?;
        let mut bytes = label.encode_to_vec();
        let sum = blake3::hash(&bytes);
        bytes.extend_from_slice(sum.as_bytes());
        let tmp = dir.join("label.tmp");
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, self.label_path())?;
        sync_dir(&dir)
    }
}

impl ShardStore for LocalDisk {
    fn put(&self, name: &str, bytes: &[u8]) -> Result<(), Error> {
        let path = self.path_of(name)?;
        let dir = path.parent().ok_or(Error::Corrupt("invalid shard name"))?;
        fs::create_dir_all(dir)?;
        let tmp = path.with_file_name(format!("{name}.tmp"));
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        if path.exists() {
            let _ = fs::remove_file(&tmp);
            return Err(Error::Corrupt("shard already exists"));
        }
        fs::rename(&tmp, &path)?;
        sync_dir(dir)?;
        set_immutable(&path, true);
        Ok(())
    }

    fn read(&self, name: &str) -> Result<Vec<u8>, Error> {
        Ok(fs::read(self.path_of(name)?)?)
    }

    fn read_range(&self, name: &str, offset: u64, len: usize) -> Result<Vec<u8>, Error> {
        let mut f = File::open(self.path_of(name)?)?;
        f.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; len];
        f.read_exact(&mut buf)?;
        Ok(buf)
    }

    fn delete(&self, name: &str) -> Result<(), Error> {
        let path = self.path_of(name)?;
        set_immutable(&path, false);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn exists(&self, name: &str) -> bool {
        self.path_of(name).is_ok_and(|p| p.is_file())
    }

    fn len(&self, name: &str) -> Result<u64, Error> {
        Ok(fs::metadata(self.path_of(name)?)?.len())
    }

    fn list(&self) -> Result<Vec<String>, Error> {
        let base = self.soor_dir().join("shards");
        let mut out = Vec::new();
        let Ok(dirs) = fs::read_dir(&base) else {
            return Ok(out);
        };
        for d in dirs {
            let d = d?;
            if !d.file_type()?.is_dir() {
                continue;
            }
            for f in fs::read_dir(d.path())? {
                let f = f?;
                let name = f.file_name().to_string_lossy().into_owned();
                if f.file_type()?.is_file() && !name.ends_with(".tmp") {
                    out.push(name);
                }
            }
        }
        out.sort();
        Ok(out)
    }

    fn space(&self) -> Result<Space, Error> {
        Ok(Space {
            total: fs4::total_space(&self.root)?,
            available: fs4::available_space(&self.root)?,
        })
    }
}

/// What the DR knows about a configured disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskState {
    /// Labelled for this DR and readable.
    Healthy,
    /// Not reachable since this time; declared dead after the timeout.
    Missing { since_ms: u64 },
    /// Declared dead: its shards are rebuilt elsewhere.
    Dead,
    /// The path exists but carries no valid label: never used until added.
    Unlabeled,
    /// Labelled by another DR: never used.
    Foreign,
}

/// One configured disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskConfig {
    pub path: PathBuf,
    pub enclosure: Option<String>,
}

pub struct Disk {
    pub config: DiskConfig,
    pub id: Option<DiskId>,
    pub state: DiskState,
    pub store: LocalDisk,
    errors: VecDeque<u64>,
}

impl Disk {
    pub fn is_healthy(&self) -> bool {
        self.state == DiskState::Healthy
    }
}

/// Devices of two paths are the same filesystem.
pub fn same_filesystem(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (fs::metadata(a), fs::metadata(b)) {
            (Ok(x), Ok(y)) => x.dev() == y.dev(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        let vol = |p: &Path| {
            std::path::absolute(p).ok().and_then(|p| {
                p.components()
                    .next()
                    .map(|c| c.as_os_str().to_ascii_lowercase())
            })
        };
        vol(a).is_some() && vol(a) == vol(b)
    }
}

/// The DR's configured disks.
pub struct DiskSet {
    node: [u8; 32],
    disks: Vec<Disk>,
}

fn random16() -> Result<[u8; 16], Error> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|_| Error::Random)?;
    Ok(b)
}

impl DiskSet {
    /// Opens the configured disks and classifies them by their labels.
    /// `missing_since` carries missing times across restarts.
    pub fn open(
        node: [u8; 32],
        configs: &[DiskConfig],
        missing_since: &HashMap<DiskId, u64>,
        now_ms: u64,
    ) -> Self {
        let disks = configs
            .iter()
            .map(|c| {
                let store = LocalDisk::new(&c.path);
                let (id, state) = if !c.path.is_dir() {
                    (None, DiskState::Missing { since_ms: now_ms })
                } else {
                    match store.read_label() {
                        Ok(Some(l)) if l.node_id == node => {
                            let mut b = [0u8; 16];
                            b.copy_from_slice(&l.disk_id);
                            (Some(DiskId(b)), DiskState::Healthy)
                        }
                        Ok(Some(_)) => (None, DiskState::Foreign),
                        Ok(None) | Err(_) => (None, DiskState::Unlabeled),
                    }
                };
                Disk {
                    config: c.clone(),
                    id,
                    state,
                    store,
                    errors: VecDeque::new(),
                }
            })
            .collect::<Vec<_>>();
        let mut set = Self { node, disks };
        // A disk known to be missing keeps its original time.
        for d in &mut set.disks {
            if let (Some(id), DiskState::Missing { .. }) = (d.id, d.state)
                && let Some(t) = missing_since.get(&id)
            {
                d.state = DiskState::Missing { since_ms: *t };
            }
        }
        set
    }

    pub fn disks(&self) -> &[Disk] {
        &self.disks
    }

    pub fn get(&self, id: &DiskId) -> Option<&Disk> {
        self.disks.iter().find(|d| d.id.as_ref() == Some(id))
    }

    pub fn healthy(&self) -> impl Iterator<Item = &Disk> {
        self.disks.iter().filter(|d| d.is_healthy())
    }

    /// Labels a new disk for this DR. Refuses paths on the filesystem of
    /// `data_dir` or `/` unless `force`, and disks labelled by another DR.
    pub fn add(
        &mut self,
        path: &Path,
        enclosure: Option<String>,
        data_dir: &Path,
        force: bool,
        now_ms: u64,
    ) -> Result<DiskId, Error> {
        if !path.is_dir() {
            return Err(Error::DiskRefused("the path is not a directory"));
        }
        if !force
            && (same_filesystem(path, data_dir)
                || same_filesystem(path, Path::new(if cfg!(windows) { "C:\\" } else { "/" })))
        {
            return Err(Error::DiskRefused(
                "the path is on the same filesystem as the DR's data or the system; pass --force if this is intended",
            ));
        }
        let store = LocalDisk::new(path);
        match store.read_label() {
            Ok(Some(l)) if l.node_id != self.node => {
                return Err(Error::DiskRefused("the disk belongs to another DR"));
            }
            Ok(Some(l)) => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&l.disk_id);
                return Err(Error::DiskRefused(if self.get(&DiskId(b)).is_some() {
                    "the disk is already added"
                } else {
                    "the disk is already labelled for this DR"
                }));
            }
            Ok(None) | Err(_) => {}
        }
        let id = DiskId(random16()?);
        store.write_label(&DiskLabel {
            disk_id: id.0.to_vec(),
            node_id: self.node.to_vec(),
            created_ms: now_ms,
            enclosure: enclosure.clone().unwrap_or_default(),
            index_seq: 0,
            index_head: None,
        })?;
        let config = DiskConfig {
            path: path.to_path_buf(),
            enclosure,
        };
        if let Some(d) = self.disks.iter_mut().find(|d| d.config.path == path) {
            d.id = Some(id);
            d.state = DiskState::Healthy;
            d.config = config;
        } else {
            self.disks.push(Disk {
                config,
                id: Some(id),
                state: DiskState::Healthy,
                store,
                errors: VecDeque::new(),
            });
        }
        Ok(id)
    }

    /// Records an I/O error; too many in the window declare the disk dead.
    pub fn note_io_error(&mut self, id: &DiskId, now_ms: u64) -> DiskState {
        let Some(d) = self.disks.iter_mut().find(|d| d.id.as_ref() == Some(id)) else {
            return DiskState::Dead;
        };
        d.errors.push_back(now_ms);
        while d
            .errors
            .front()
            .is_some_and(|t| now_ms.saturating_sub(*t) > IO_ERROR_WINDOW_MS)
        {
            d.errors.pop_front();
        }
        if d.errors.len() >= IO_ERROR_LIMIT && d.state != DiskState::Dead {
            d.state = DiskState::Dead;
        }
        d.state
    }

    /// An admin declares a disk dead.
    pub fn mark_dead(&mut self, id: &DiskId) {
        if let Some(d) = self.disks.iter_mut().find(|d| d.id.as_ref() == Some(id)) {
            d.state = DiskState::Dead;
        }
    }

    /// Re-checks every disk: healthy disks that vanished become missing,
    /// missing ones that returned with their label become healthy again, and
    /// missing ones past the timeout become dead. Returns the disks whose
    /// state changed.
    pub fn refresh(&mut self, now_ms: u64) -> Vec<(usize, DiskState)> {
        let mut changed = Vec::new();
        for (i, d) in self.disks.iter_mut().enumerate() {
            let label_ok = d.config.path.is_dir()
                && matches!(d.store.read_label(), Ok(Some(l)) if l.node_id == self.node
                    && d.id.is_some_and(|id| l.disk_id == id.0));
            let next = match d.state {
                DiskState::Healthy if !label_ok => DiskState::Missing { since_ms: now_ms },
                DiskState::Missing { .. } if label_ok => DiskState::Healthy,
                DiskState::Missing { since_ms }
                    if now_ms.saturating_sub(since_ms) >= MISSING_TIMEOUT_MS =>
                {
                    DiskState::Dead
                }
                s => s,
            };
            if next != d.state {
                d.state = next;
                changed.push((i, next));
            }
        }
        changed
    }

    /// Missing disks and since when, to persist across restarts.
    pub fn missing_since(&self) -> HashMap<DiskId, u64> {
        self.disks
            .iter()
            .filter_map(|d| match (d.id, d.state) {
                (Some(id), DiskState::Missing { since_ms }) => Some((id, since_ms)),
                _ => None,
            })
            .collect()
    }
}

/// One disk a segment could go to.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub id: DiskId,
    /// Placement weight: free space in bytes.
    pub weight: u64,
    pub enclosure: Option<String>,
}

/// Picks `width` distinct disks for a segment by weighted rendezvous
/// hashing of `(seed, segment, disk)`, weight = free space. Each disk goes
/// to a distinct enclosure while enough enclosures are left; after that
/// distinct disks are used. `None` if there are fewer than `width` disks.
pub fn place(
    seed: &[u8; 32],
    segment: SegmentId,
    candidates: &[Candidate],
    width: usize,
) -> Option<Vec<DiskId>> {
    let usable: Vec<&Candidate> = candidates.iter().filter(|c| c.weight > 0).collect();
    if usable.len() < width {
        return None;
    }
    let mut scored: Vec<(f64, &Candidate)> = usable
        .into_iter()
        .map(|c| {
            let mut h = blake3::Hasher::new_keyed(seed);
            h.update(b"soor v1 placement");
            h.update(&segment.0);
            h.update(&c.id.0);
            let mut b = [0u8; 8];
            b.copy_from_slice(h.finalize().as_bytes().get(..8).unwrap_or(&[0; 8]));
            // Uniform in (0, 1), never 0 or 1.
            let u = ((u64::from_le_bytes(b) >> 11) as f64 + 0.5) / (1u64 << 53) as f64;
            // Weighted rendezvous: the largest w / -ln(u) wins.
            (c.weight as f64 / -u.ln(), c)
        })
        .collect();
    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.id.cmp(&b.1.id)));

    let mut chosen: Vec<DiskId> = Vec::with_capacity(width);
    let mut used_encl: HashSet<&str> = HashSet::new();
    // First pass: distinct enclosures (a disk without one is its own).
    for (_, c) in &scored {
        if chosen.len() == width {
            break;
        }
        let fresh = c.enclosure.as_deref().is_none_or(|e| used_encl.insert(e));
        if fresh {
            chosen.push(c.id);
        }
    }
    // Second pass: fill with the best remaining disks.
    for (_, c) in &scored {
        if chosen.len() == width {
            break;
        }
        if !chosen.contains(&c.id) {
            chosen.push(c.id);
        }
    }
    (chosen.len() == width).then_some(chosen)
}
