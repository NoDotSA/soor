//! `soor restore`: bring a snapshot (or part of it) back onto disk.
//!
//! Every file is written to a temporary name in its target directory and
//! renamed into place only when complete, so an interrupted restore never
//! leaves half-written files. Each chunk is checked on the way: opening it
//! recomputes its keyed chunk ID from the plaintext, the hash recorded at
//! backup time, and its length must match the reference.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use soor_core::catalogue::pb::{AltStream, ChunkRef, Entry, entry::Type};
use soor_core::{ChunkPtr, KeyRing};
use soor_proto::MAX_HAVE_IDS;
use soor_proto::v1::GetChunksReq;
use tokio::runtime::Handle;

use crate::Error;
use crate::client::Backup;
use crate::meta;

/// What to do when a file already exists at the target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Existing {
    Skip,
    Overwrite,
    /// Restore next to it as `name.soor-restored-<timestamp>`.
    KeepBoth,
    /// Overwrite only if the backed-up file is newer.
    OverwriteIfNewer,
}

impl std::str::FromStr for Existing {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        Ok(match s {
            "skip" => Self::Skip,
            "overwrite" => Self::Overwrite,
            "keep-both" => Self::KeepBoth,
            "overwrite-if-newer" => Self::OverwriteIfNewer,
            _ => {
                return Err(format!(
                    "`{s}`: expected skip, overwrite, keep-both or overwrite-if-newer"
                ));
            }
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// Where the files were backed up from.
    Original,
    /// Under this directory, keeping the full original path below it
    /// (`/home/a/x` -> `<dir>/home/a/x`, `C:\a\x` -> `<dir>\C\a\x`).
    Into(PathBuf),
}

/// One thing to restore.
#[derive(Clone, Debug)]
pub struct Item {
    /// Path it was backed up from.
    pub source: PathBuf,
    pub dest: PathBuf,
    pub entry: Entry,
    /// Its path in the catalogue, as hard links name their first link.
    pub cat_path: Vec<u8>,
}

/// What a restore would do (dry run) or did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub restored: u64,
    /// Files whose every chunk was verified.
    pub verified: u64,
    /// Existing files replaced (or, in a dry run, that would be).
    pub replaced: u64,
    /// Existing files left alone.
    pub skipped: Vec<PathBuf>,
    pub failed: Vec<(PathBuf, String)>,
    /// Restored files that were flagged as changing during the backup.
    pub inconsistent: u64,
    pub dirs: u64,
    /// Entries whose permissions could not be applied here (another
    /// system's security descriptors, owners or attributes); their
    /// originals are in `.soor-meta/`.
    pub untranslated: Vec<PathBuf>,
    /// Entries whose security attributes could not be applied here (kept
    /// in `.soor-meta/` too).
    pub meta_failed: Vec<PathBuf>,
    /// Owners as mapped: "ali (1001) -> ali (1004)".
    pub owners: std::collections::BTreeSet<String>,
    /// Of the failures, those of this machine (writing, disk space) rather
    /// than of the backup (missing or damaged data).
    pub failed_here: u64,
}

/// Where chunks are read from: a DR (gRPC, and its data lane while it
/// works), or a portable disk a DR wrote (`soor-dr restore --to-disk`).
// A few of these per restore: their size does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub enum Source {
    Dr {
        address: String,
        rpc: Backup,
        lane: std::sync::Arc<tokio::sync::Mutex<Option<crate::lane::Lane>>>,
    },
    Disk(PathBuf),
    /// A DR's control port, under an admin read grant (`soor ui`).
    Grant {
        address: String,
        client: soor_proto::v1::control_client::ControlClient<tonic::transport::Channel>,
        /// The current grant; replaced by `renew` when it runs out.
        grant_id: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        renew: Option<Renew>,
    },
}

/// Gets a fresh read grant (its ID) when one runs out mid-restore.
pub type Renew = std::sync::Arc<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, Error>> + Send>>
        + Send
        + Sync,
>;

/// Reads chunks under a grant once.
async fn read_granted(
    client: &soor_proto::v1::control_client::ControlClient<tonic::transport::Channel>,
    grant_id: Vec<u8>,
    ids: &[ChunkPtr],
) -> Result<Vec<Option<Vec<u8>>>, tonic::Status> {
    let mut out = Vec::with_capacity(ids.len());
    for part in ids.chunks(MAX_HAVE_IDS) {
        let mut c = client.clone();
        let mut s = c
            .read_chunks(soor_proto::v1::ReadChunksReq {
                grant_id: grant_id.clone(),
                chunks: part.iter().map(|c| (*c).into()).collect(),
            })
            .await?
            .into_inner();
        while let Some(g) = s.message().await? {
            out.push((!g.missing).then_some(g.framed));
        }
    }
    Ok(out)
}

impl Source {
    pub fn new(address: String, rpc: Backup, lane: Option<crate::lane::Lane>) -> Self {
        Self::Dr {
            address,
            rpc,
            lane: std::sync::Arc::new(tokio::sync::Mutex::new(lane)),
        }
    }

    fn name(&self) -> String {
        match self {
            Self::Dr { address, .. } => address.clone(),
            Self::Disk(d) => d.display().to_string(),
            Self::Grant { address, .. } => address.clone(),
        }
    }

    /// These copies, in order; `None` for copies this source lacks. A copy
    /// whose bytes are not the one asked for is an error (on a disk: as
    /// good as missing).
    async fn fetch(&self, ids: &[ChunkPtr]) -> Result<Vec<Option<Vec<u8>>>, Error> {
        let (address, rpc, lane) = match self {
            Self::Dr { address, rpc, lane } => (address, rpc, lane),
            Self::Grant {
                client,
                grant_id,
                renew,
                ..
            } => {
                let id = grant_id.lock().map(|g| g.clone()).unwrap_or_default();
                let out = match read_granted(client, id, ids).await {
                    Ok(v) => v,
                    // The grant ran out mid-restore: a new one, then again.
                    Err(s) if s.code() == tonic::Code::PermissionDenied && renew.is_some() => {
                        let fresh = match renew {
                            Some(r) => r().await?,
                            None => Vec::new(),
                        };
                        if let Ok(mut g) = grant_id.lock() {
                            *g = fresh.clone();
                        }
                        read_granted(client, fresh, ids)
                            .await
                            .map_err(|s| Error::Restore(s.message().to_owned()))?
                    }
                    Err(s) => return Err(Error::Restore(s.message().to_owned())),
                };
                for (got, want) in out.iter().zip(ids) {
                    if let Some(framed) = got
                        && soor_core::storage_hash(framed) != want.hash
                    {
                        return Err(Error::Restore(
                            "the DR returned a different copy than the one asked for".into(),
                        ));
                    }
                }
                return Ok(out);
            }
            Self::Disk(dir) => {
                return ids
                    .iter()
                    .map(|p| {
                        soor_proto::disk::read_chunk(dir, p).map_err(|e| Error::Io(dir.clone(), e))
                    })
                    .collect();
            }
        };
        let mut out = None;
        {
            let mut guard = lane.lock().await;
            if let Some(lane) = guard.as_mut() {
                match lane.get(ids).await {
                    Ok(v) => out = Some(v),
                    Err(e) => {
                        tracing::warn!(dr = %address, error = %e, "data lane failed; continuing over gRPC");
                        *guard = None;
                    }
                }
            }
        }
        let out = match out {
            Some(v) => v,
            None => {
                let mut v = Vec::with_capacity(ids.len());
                for part in ids.chunks(MAX_HAVE_IDS) {
                    let mut rpc = rpc.clone();
                    let req = GetChunksReq {
                        chunks: part.iter().map(|c| (*c).into()).collect(),
                    };
                    let mut s = rpc
                        .get_chunks(req)
                        .await
                        .map_err(|s| Error::Restore(s.message().to_owned()))?
                        .into_inner();
                    while let Some(g) = s
                        .message()
                        .await
                        .map_err(|s| Error::Restore(s.message().to_owned()))?
                    {
                        v.push((!g.missing).then_some(g.framed));
                    }
                }
                v
            }
        };
        if out.len() != ids.len() {
            return Err(Error::Protocol(
                "GetChunks returned the wrong number of chunks",
            ));
        }
        for (got, want) in out.iter().zip(ids) {
            if let Some(framed) = got
                && soor_core::storage_hash(framed) != want.hash
            {
                return Err(Error::Restore(
                    "the DR returned a different copy than the one asked for".into(),
                ));
            }
        }
        Ok(out)
    }
}

/// Reads chunks on behalf of synchronous code, from one DR or several in
/// parallel: a request is split across them, and what one DR fails or
/// lacks is asked of the others.
pub struct Fetcher {
    pub rt: Handle,
    pub sources: Vec<Source>,
}

/// Below this many chunks a request is not split.
const SPLIT_AT: usize = 16;

/// Asks `sources` in turn, starting at `start`, until every copy is found
/// or all were asked.
async fn fetch_from(
    sources: std::sync::Arc<Vec<Source>>,
    start: usize,
    ids: Vec<ChunkPtr>,
) -> Result<Vec<Option<Vec<u8>>>, Error> {
    let n = sources.len();
    let mut out: Vec<Option<Vec<u8>>> = vec![None; ids.len()];
    let mut last_err = None;
    for k in 0..n {
        let Some(src) = sources.get((start + k) % n) else {
            continue;
        };
        let want: Vec<usize> = (0..ids.len())
            .filter(|i| out.get(*i).is_some_and(Option::is_none))
            .collect();
        if want.is_empty() {
            break;
        }
        let asked: Vec<ChunkPtr> = want.iter().filter_map(|i| ids.get(*i).copied()).collect();
        match src.fetch(&asked).await {
            Ok(got) => {
                for (i, g) in want.into_iter().zip(got) {
                    if let Some(slot) = out.get_mut(i) {
                        *slot = g;
                    }
                }
            }
            Err(e) => {
                tracing::warn!(source = %src.name(), error = %e, "reading from this source failed; trying another");
                last_err = Some(e);
            }
        }
    }
    if out.iter().all(Option::is_none)
        && !ids.is_empty()
        && let Some(e) = last_err
    {
        return Err(e);
    }
    Ok(out)
}

impl Fetcher {
    /// One DR.
    pub fn single(
        rt: Handle,
        address: String,
        rpc: Backup,
        lane: Option<crate::lane::Lane>,
    ) -> Self {
        Self {
            rt,
            sources: vec![Source::new(address, rpc, lane)],
        }
    }

    /// Fetches exactly these copies, in request order; `None` for copies no
    /// DR has.
    pub fn get(&self, ids: &[ChunkPtr]) -> Result<Vec<Option<Vec<u8>>>, Error> {
        let n = self.sources.len().max(1);
        let sources = std::sync::Arc::new(self.sources.clone());
        if n == 1 || ids.len() < SPLIT_AT {
            return self.rt.block_on(fetch_from(sources, 0, ids.to_vec()));
        }
        let per = ids.len().div_ceil(n);
        self.rt.block_on(async move {
            let mut tasks = tokio::task::JoinSet::new();
            for (k, part) in ids.chunks(per).enumerate() {
                let (sources, part) = (std::sync::Arc::clone(&sources), part.to_vec());
                tasks.spawn(async move { (k, fetch_from(sources, k, part).await) });
            }
            let mut parts: Vec<Option<Vec<Option<Vec<u8>>>>> = vec![None; ids.chunks(per).count()];
            while let Some(j) = tasks.join_next().await {
                let (k, r) = j.map_err(|e| Error::Restore(e.to_string()))?;
                if let Some(p) = parts.get_mut(k) {
                    *p = Some(r?);
                }
            }
            Ok(parts.into_iter().flatten().flatten().collect())
        })
    }

    pub fn one(&self, id: &ChunkPtr) -> Result<Vec<u8>, soor_core::Error> {
        match self.get(std::slice::from_ref(id)) {
            Ok(mut v) => v.pop().flatten().ok_or(soor_core::Error::InvalidCatalogue(
                "catalogue chunk missing on the DR",
            )),
            Err(_) => Err(soor_core::Error::InvalidCatalogue(
                "catalogue chunk could not be fetched",
            )),
        }
    }
}

/// `path` with its root and drive turned into plain components.
fn relative(path: &Path) -> PathBuf {
    path.components()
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
        .collect()
}

fn dest_for(target: &Target, source: &Path) -> PathBuf {
    match target {
        Target::Original => source.to_path_buf(),
        Target::Into(dir) => dir.join(relative(source)),
    }
}

/// A folder path written on another system, as a path here: `C:\data`
/// becomes `C/data` on Unix (restored under a target directory).
pub(crate) fn foreign_root(name: &std::ffi::OsStr, os: meta::SourceOs) -> PathBuf {
    if os == meta::SourceOs::local() {
        return PathBuf::from(name);
    }
    let s = name.to_string_lossy();
    let bs = char::from(92);
    s.split(['/', bs])
        .filter(|c| !c.is_empty())
        .map(|c| meta::safe_component(std::ffi::OsStr::new(c.trim_end_matches(':')), os))
        .collect()
}

/// The catalogue path of a child (names joined with `/` in the writing
/// system's encoding).
fn cat_join(parent: &[u8], name: &[u8], os: meta::SourceOs) -> Vec<u8> {
    let mut v = parent.to_vec();
    match os {
        meta::SourceOs::Windows => v.extend_from_slice(&u16::from(b'/').to_le_bytes()),
        meta::SourceOs::Unix => v.push(b'/'),
    }
    v.extend_from_slice(name);
    v
}

/// Walks the catalogue and lists what falls under `scope` (all when empty).
pub fn plan(
    ring: &KeyRing,
    fetch: &Fetcher,
    root: &ChunkPtr,
    scope: &[PathBuf],
    target: &Target,
) -> Result<Vec<Item>, Error> {
    plan_from(ring, fetch, root, scope, target, meta::SourceOs::local())
}

/// `plan` for a catalogue written on `os`.
pub fn plan_from(
    ring: &KeyRing,
    fetch: &Fetcher,
    root: &ChunkPtr,
    scope: &[PathBuf],
    target: &Target,
    os: meta::SourceOs,
) -> Result<Vec<Item>, Error> {
    let wanted = |p: &Path| scope.is_empty() || scope.iter().any(|s| p.starts_with(s));
    let needed =
        |p: &Path| scope.is_empty() || scope.iter().any(|s| p.starts_with(s) || s.starts_with(p));
    let mut items = Vec::new();
    // (parent path and catalogue path, tree)
    type Pending = (Option<(PathBuf, Vec<u8>)>, ChunkPtr);
    let mut stack: Vec<Pending> = vec![(None, *root)];
    while let Some((parent, tree)) = stack.pop() {
        let entries = ring.read_dir(&tree, |id| fetch.one(id))?;
        for e in entries {
            let Some(name) = meta::name_from(&e.name, os) else {
                continue;
            };
            let (source, cat_path) = match &parent {
                None => (foreign_root(&name, os), e.name.clone()),
                Some((p, cp)) => (
                    p.join(meta::safe_component(&name, os)),
                    cat_join(cp, &e.name, os),
                ),
            };
            if !needed(&source) {
                continue;
            }
            if e.r#type == Type::Dir as i32
                && let Some(sub) = e.subtree.as_ref().and_then(|s| ChunkPtr::try_from(s).ok())
            {
                stack.push((Some((source.clone(), cat_path.clone())), sub));
            }
            if wanted(&source) {
                items.push(Item {
                    dest: dest_for(target, &source),
                    source,
                    entry: e,
                    cat_path,
                });
            }
        }
    }
    // Parents before children, so directories exist when files arrive.
    items.sort_by(|a, b| a.source.cmp(&b.source));
    Ok(items)
}

fn time_of(ns: i64) -> SystemTime {
    if ns >= 0 {
        UNIX_EPOCH + Duration::from_nanos(ns.unsigned_abs())
    } else {
        UNIX_EPOCH - Duration::from_nanos(ns.unsigned_abs())
    }
}

fn keep_both_name(dest: &Path, stamp: &str) -> PathBuf {
    let mut name = dest.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".soor-restored-{stamp}"));
    dest.with_file_name(name)
}

/// Decides where a file goes given what exists; `None` = skip.
fn resolve(dest: &Path, e: &Entry, existing: Existing, stamp: &str) -> (Option<PathBuf>, bool) {
    let Ok(m) = fs::symlink_metadata(dest) else {
        return (Some(dest.to_path_buf()), false);
    };
    match existing {
        Existing::Skip => (None, false),
        Existing::Overwrite => (Some(dest.to_path_buf()), true),
        Existing::KeepBoth => (Some(keep_both_name(dest, stamp)), false),
        Existing::OverwriteIfNewer => {
            let current = meta::stamp(&m).mtime_ns;
            if e.mtime_ns > current {
                (Some(dest.to_path_buf()), true)
            } else {
                (None, false)
            }
        }
    }
}

pub struct Restorer<'a> {
    pub ring: &'a KeyRing,
    pub fetch: &'a Fetcher,
    pub existing: Existing,
    pub dry_run: bool,
    /// Timestamp used in keep-both names.
    pub stamp: String,
    /// The system the snapshot was taken on.
    pub source_os: meta::SourceOs,
    /// Owners by their numeric IDs, not by name.
    pub numeric_ids: bool,
    /// Where permissions that cannot be applied are kept
    /// (`<dir>/.soor-meta/<path>.json`).
    pub meta_dir: Option<PathBuf>,
    /// Apply extended attributes and security descriptors (off for scratch
    /// restores this process reads back: tests and downloads).
    pub security: bool,
    /// Counted as entries are restored, for whoever watches.
    pub progress: Option<&'a Progress>,
}

/// How far a restore is: files and file bytes, done and in all.
#[derive(Debug, Default)]
pub struct Progress {
    pub files_done: std::sync::atomic::AtomicU64,
    pub files_total: std::sync::atomic::AtomicU64,
    pub bytes_done: std::sync::atomic::AtomicU64,
    pub bytes_total: std::sync::atomic::AtomicU64,
}

impl Progress {
    /// (files done, files in all, bytes done, bytes in all).
    pub fn get(&self) -> (u64, u64, u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        (
            self.files_done.load(Relaxed),
            self.files_total.load(Relaxed),
            self.bytes_done.load(Relaxed),
            self.bytes_total.load(Relaxed),
        )
    }
}

/// What to do with one entry's ownership and permissions here.
struct Applied {
    #[cfg_attr(not(unix), allow(dead_code))]
    owner: Option<(u32, u32)>,
    #[cfg_attr(not(unix), allow(dead_code))]
    mode: Option<u32>,
    #[cfg_attr(not(windows), allow(dead_code))]
    readonly: bool,
    /// Something could not be applied: keep the originals aside.
    untranslated: bool,
    /// Apply the entry's extended attributes / security descriptor.
    xattrs: bool,
    sd: bool,
}

impl Restorer<'_> {
    pub fn run(&self, items: &[Item]) -> Report {
        let mut r = Report::default();
        let mut restored_at: HashMap<Vec<u8>, PathBuf> = HashMap::new();
        let mut dirs: Vec<(PathBuf, &Entry)> = Vec::new();
        let progress = self.progress.filter(|_| !self.dry_run);
        let is_file = |it: &Item| it.entry.r#type == Type::File as i32;
        if let Some(p) = progress {
            use std::sync::atomic::Ordering::Relaxed;
            let files = items.iter().filter(|it| is_file(it));
            p.files_total.store(files.clone().count() as u64, Relaxed);
            p.bytes_total
                .store(files.map(|it| it.entry.size).sum(), Relaxed);
        }
        for it in items {
            if let Some(p) = progress
                && is_file(it)
            {
                // Counted as it starts: a failed file is done with too.
                use std::sync::atomic::Ordering::Relaxed;
                p.files_done.fetch_add(1, Relaxed);
                p.bytes_done.fetch_add(it.entry.size, Relaxed);
            }
            let ty = Type::try_from(it.entry.r#type).unwrap_or(Type::Socket);
            let res = match ty {
                Type::Dir => self.dir(it, &mut r, &mut dirs),
                Type::File => self.file(it, &mut r, &mut restored_at),
                Type::Symlink => self.symlink(it, &mut r),
                Type::Hardlink => self.hardlink(it, &mut r, &restored_at),
                _ => Err(Error::Restore(
                    "device, FIFO and socket entries are not restored".into(),
                )),
            };
            if let Err(e) = res {
                if matches!(e, Error::Io(..) | Error::Permissions(..)) {
                    r.failed_here += 1;
                }
                r.failed.push((it.dest.clone(), e.to_string()));
            }
        }
        if !self.dry_run {
            // Deepest first, once their contents are written: a read-only
            // directory would refuse new children.
            for (p, e) in dirs.iter().rev() {
                let _ = set_mtime(p, e.mtime_ns);
                let a = self.translate(e, false, &mut r);
                if !apply_meta(p, &a, false, e) {
                    r.meta_failed.push(p.clone());
                }
            }
        }
        // What could not be applied, kept next to the restore.
        let streams_here = self.streams_here();
        for it in items {
            let ty = Type::try_from(it.entry.r#type).unwrap_or(Type::Socket);
            let a = self.translate(&it.entry, ty == Type::File, &mut Report::default());
            let failed = r.meta_failed.contains(&it.dest);
            if a.untranslated || failed {
                r.untranslated.push(it.dest.clone());
                if !self.dry_run {
                    self.sidecar(it, !streams_here || failed);
                }
            }
        }
        r
    }

    /// How an entry's owner and permissions apply on this system.
    fn translate(&self, e: &Entry, is_file: bool, r: &mut Report) -> Applied {
        const READONLY: u32 = 0x1;
        const PLAIN_ATTRS: u32 = 0x1 | 0x20 | 0x80 | 0x10; // read-only, archive, normal, directory
        let local = meta::SourceOs::local();
        let has_extra = !e.xattrs.is_empty() || !e.windows_sd.is_empty() || !e.ads.is_empty();
        match (self.source_os, local) {
            (meta::SourceOs::Unix, meta::SourceOs::Unix) => {
                let (uid, gid) = self.map_owner(e, r);
                let mut mode = e.mode & 0o7777;
                if uid != e.uid || gid != e.gid {
                    // Never hand setuid/setgid to someone else.
                    mode &= !0o6000;
                }
                Applied {
                    owner: Some((uid, gid)),
                    mode: Some(mode),
                    readonly: false,
                    // Applied; whatever fails is kept aside then.
                    untranslated: false,
                    xattrs: self.security && !e.xattrs.is_empty(),
                    sd: false,
                }
            }
            (meta::SourceOs::Windows, meta::SourceOs::Windows) => Applied {
                owner: None,
                mode: None,
                readonly: is_file && e.windows_attrs & READONLY != 0,
                // Data streams are written with the file.
                untranslated: false,
                xattrs: false,
                sd: self.security && !e.windows_sd.is_empty(),
            },
            (meta::SourceOs::Windows, meta::SourceOs::Unix) => {
                let ro = e.windows_attrs & READONLY != 0;
                Applied {
                    owner: None,
                    mode: Some(match (is_file, ro) {
                        (true, true) => 0o444,
                        (true, false) => 0o644,
                        (false, _) => 0o755,
                    }),
                    readonly: false,
                    untranslated: has_extra || e.windows_attrs & !PLAIN_ATTRS != 0,
                    xattrs: false,
                    sd: false,
                }
            }
            (meta::SourceOs::Unix, meta::SourceOs::Windows) => Applied {
                owner: None,
                mode: None,
                readonly: is_file && e.mode & 0o222 == 0,
                // Owner and mode bits have no place here.
                untranslated: true,
                xattrs: false,
                sd: false,
            },
        }
    }

    /// The owner here: by user and group name, else the numeric IDs (always
    /// with `numeric_ids`). Records the mapping for the report.
    fn map_owner(&self, e: &Entry, r: &mut Report) -> (u32, u32) {
        #[cfg(unix)]
        {
            use nix::unistd::{Gid, Group, Uid, User};
            let uid = if self.numeric_ids || e.user.is_empty() {
                e.uid
            } else {
                User::from_name(&e.user)
                    .ok()
                    .flatten()
                    .map_or(e.uid, |u| u.uid.as_raw())
            };
            let gid = if self.numeric_ids || e.group.is_empty() {
                e.gid
            } else {
                Group::from_name(&e.group)
                    .ok()
                    .flatten()
                    .map_or(e.gid, |g| g.gid.as_raw())
            };
            if !e.user.is_empty() {
                let here = User::from_uid(Uid::from_raw(uid))
                    .ok()
                    .flatten()
                    .map_or_else(|| "?".to_owned(), |u| u.name);
                r.owners
                    .insert(format!("{} ({}) -> {here} ({uid})", e.user, e.uid));
            }
            if !e.group.is_empty() {
                let here = Group::from_gid(Gid::from_raw(gid))
                    .ok()
                    .flatten()
                    .map_or_else(|| "?".to_owned(), |g| g.name);
                r.owners
                    .insert(format!("group {} ({}) -> {here} ({gid})", e.group, e.gid));
            }
            (uid, gid)
        }
        #[cfg(not(unix))]
        {
            let _ = r;
            (e.uid, e.gid)
        }
    }

    /// Whether data streams are written onto restored files here (Windows
    /// to Windows).
    fn streams_here(&self) -> bool {
        self.source_os == meta::SourceOs::Windows
            && meta::SourceOs::local() == meta::SourceOs::Windows
    }

    /// The plaintext of a data stream.
    fn stream_bytes(&self, a: &AltStream) -> Result<Vec<u8>, Error> {
        let refs = self
            .ring
            .read_content(&a.content, &a.content_lists, |id| self.fetch.one(id))?;
        let mut f = std::io::Cursor::new(Vec::new());
        let end = self.write_refs(&mut f, &refs, 0, &mut |e| {
            Error::Restore(format!("data stream: {e}"))
        })?;
        let mut v = f.into_inner();
        // A hole at the end.
        v.resize(usize::try_from(end).unwrap_or(usize::MAX), 0);
        Ok(v)
    }

    /// Writes a file's data streams onto `path`. False when one could not
    /// be written (all of them are then kept aside too).
    fn write_streams(&self, path: &Path, e: &Entry) -> bool {
        let mut ok = true;
        for a in &e.ads {
            let res = stream_name(&a.name, self.source_os)
                .ok_or_else(|| Error::Restore("bad data stream name".into()))
                .and_then(|n| {
                    let bytes = self.stream_bytes(a)?;
                    let sp = crate::ads::stream_path(path, &n);
                    fs::write(&sp, bytes).map_err(|e| Error::Io(sp, e))
                });
            if let Err(err) = res {
                tracing::debug!(path = %path.display(), error = %err, "data stream not written");
                ok = false;
            }
        }
        ok
    }

    /// Writes an entry's original ownership and permissions to
    /// `.soor-meta/<path>.json` under the restore's target directory, and
    /// with `streams` its data streams to `.soor-meta/<path>.streams/`.
    fn sidecar(&self, it: &Item, streams: bool) {
        let Some(dir) = &self.meta_dir else { return };
        let mut p = dir.join(".soor-meta").join(relative(&it.source));
        let base = p.file_name().unwrap_or_default().to_os_string();
        let mut name = base.clone();
        name.push(".json");
        p.set_file_name(name);
        let e = &it.entry;
        let files: Vec<String> = e
            .ads
            .iter()
            .map(|a| sidecar_stream_name(&a.name, self.source_os))
            .collect();
        if streams && !e.ads.is_empty() {
            let mut sdir = base;
            sdir.push(".streams");
            let sdir = p.with_file_name(sdir);
            let _ = fs::create_dir_all(&sdir);
            for (a, f) in e.ads.iter().zip(&files) {
                match self.stream_bytes(a) {
                    Ok(b) => {
                        let _ = fs::write(sdir.join(f), b);
                    }
                    Err(err) => {
                        tracing::warn!(path = %it.dest.display(), error = %err, "data stream not restored");
                    }
                }
            }
        }
        let v = serde_json::json!({
            "path": it.source.to_string_lossy(),
            "system": match self.source_os { meta::SourceOs::Unix => "unix", meta::SourceOs::Windows => "windows" },
            "mode": e.mode,
            "uid": e.uid,
            "gid": e.gid,
            "user": e.user,
            "group": e.group,
            "windows_attrs": e.windows_attrs,
            "windows_sd": hex::encode(&e.windows_sd),
            "xattrs": e.xattrs.iter().map(|x| serde_json::json!({"name": hex::encode(&x.name), "value": hex::encode(&x.value)})).collect::<Vec<_>>(),
            "streams": e.ads.iter().map(|a| hex::encode(&a.name)).collect::<Vec<_>>(),
            "stream_files": if streams { files } else { Vec::new() },
        });
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(&p, serde_json::to_vec_pretty(&v).unwrap_or_default());
    }

    fn dir<'i>(
        &self,
        it: &'i Item,
        r: &mut Report,
        dirs: &mut Vec<(PathBuf, &'i Entry)>,
    ) -> Result<(), Error> {
        r.dirs += 1;
        if self.dry_run {
            return Ok(());
        }
        fs::create_dir_all(&it.dest).map_err(|e| Error::Io(it.dest.clone(), e))?;
        dirs.push((it.dest.clone(), &it.entry));
        Ok(())
    }

    fn file(
        &self,
        it: &Item,
        r: &mut Report,
        restored_at: &mut HashMap<Vec<u8>, PathBuf>,
    ) -> Result<(), Error> {
        let (dest, replaces) = resolve(&it.dest, &it.entry, self.existing, &self.stamp);
        let Some(dest) = dest else {
            r.skipped.push(it.dest.clone());
            return Ok(());
        };
        if replaces {
            r.replaced += 1;
        }
        let key = it.cat_path.clone();
        if self.dry_run {
            let _ = self.translate(&it.entry, true, r);
            r.restored += 1;
            restored_at.insert(key, dest);
            return Ok(());
        }
        let refs = self
            .ring
            .read_content(&it.entry.content, &it.entry.content_lists, |id| {
                self.fetch.one(id)
            })?;
        let parent = dest
            .parent()
            .ok_or_else(|| Error::Restore("target has no parent directory".into()))?;
        fs::create_dir_all(parent).map_err(|e| Error::Io(parent.to_path_buf(), e))?;
        // Named after the content, so an interrupted restore resumes it.
        let tmp = part_name(&dest, &refs);
        // On failure the part stays for the next run to resume.
        self.write_file(&tmp, &refs, it.entry.size)?;
        // Streams before the time: writing them changes it.
        if self.streams_here() && !it.entry.ads.is_empty() && !self.write_streams(&tmp, &it.entry) {
            r.meta_failed.push(it.dest.clone());
        }
        // Time first: a read-only file cannot be opened to set it.
        if let Err(e) = set_mtime(&tmp, it.entry.mtime_ns) {
            let _ = fs::remove_file(&tmp);
            return Err(Error::Io(tmp, e));
        }
        let a = self.translate(&it.entry, true, r);
        // The security descriptor goes on after the rename: it may take
        // away this process's right to rename the file.
        let late_sd = Applied {
            owner: None,
            mode: None,
            readonly: false,
            untranslated: false,
            xattrs: false,
            sd: a.sd,
        };
        let a = Applied { sd: false, ..a };
        if !apply_meta(&tmp, &a, true, &it.entry) {
            r.meta_failed.push(it.dest.clone());
        }
        if replaces && cfg!(windows) {
            // rename does not replace a read-only file on Windows.
            if let Ok(m) = fs::metadata(&dest) {
                let mut p = m.permissions();
                #[allow(clippy::permissions_set_readonly_false)]
                p.set_readonly(false);
                let _ = fs::set_permissions(&dest, p);
            }
        }
        fs::rename(&tmp, &dest).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            Error::Io(dest.clone(), e)
        })?;
        if late_sd.sd && !apply_meta(&dest, &late_sd, true, &it.entry) {
            r.meta_failed.push(it.dest.clone());
        }
        r.restored += 1;
        r.verified += 1;
        if it.entry.possibly_inconsistent {
            r.inconsistent += 1;
        }
        restored_at.insert(key, dest);
        Ok(())
    }

    /// How much of a part file left by an interrupted restore is right:
    /// the number of leading refs whose bytes there match their chunk IDs,
    /// and the offset after them.
    fn resume_point(&self, tmp: &Path, refs: &[ChunkRef]) -> (usize, u64) {
        let Ok(mut f) = std::fs::File::open(tmp) else {
            return (0, 0);
        };
        let mut pos = 0u64;
        let mut buf = Vec::new();
        for (i, c) in refs.iter().enumerate() {
            buf.resize(c.plain_len as usize, 0);
            if f.read_exact(&mut buf).is_err() {
                return (i, pos);
            }
            let ok = if c.hole {
                buf.iter().all(|b| *b == 0)
            } else {
                matches!(c.ptr(), Ok(Some(p)) if self.ring.chunk_id(&buf) == p.id)
            };
            if !ok {
                return (i, pos);
            }
            pos += u64::from(c.plain_len);
        }
        (refs.len(), pos)
    }

    fn write_file(&self, tmp: &Path, refs: &[ChunkRef], size: u64) -> Result<(), Error> {
        let io = |e| Error::Io(tmp.to_path_buf(), e);
        let (done, pos) = self.resume_point(tmp, refs);
        if done > 0 {
            tracing::info!(file = %tmp.display(), bytes = pos, "resuming a partly restored file");
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(tmp)
            .map_err(io)?;
        f.set_len(pos).map_err(io)?;
        f.seek(SeekFrom::Start(pos)).map_err(io)?;
        let refs = refs.get(done..).unwrap_or_default();
        let pos = self.write_refs(&mut f, refs, pos, &mut |e| io(e))?;
        if pos != size {
            return Err(Error::Restore("restored size does not match".into()));
        }
        f.set_len(size).map_err(io)?;
        f.sync_all().map_err(io)
    }

    /// Writes `refs` (starting at `pos`) to `f`; returns the end offset.
    fn write_refs<W: Write + Seek>(
        &self,
        f: &mut W,
        refs: &[ChunkRef],
        mut pos: u64,
        io: &mut dyn FnMut(std::io::Error) -> Error,
    ) -> Result<u64, Error> {
        for part in refs.chunks(MAX_HAVE_IDS) {
            let ids: Vec<ChunkPtr> = part
                .iter()
                .filter_map(|c| c.ptr().transpose())
                .collect::<Result<_, _>>()?;
            let mut chunks = self.fetch.get(&ids)?.into_iter();
            for c in part {
                if c.offset != pos {
                    return Err(Error::Restore("chunk offsets are not contiguous".into()));
                }
                if c.hole {
                    pos += u64::from(c.plain_len);
                    f.seek(SeekFrom::Start(pos)).map_err(&mut *io)?;
                    continue;
                }
                let framed = chunks
                    .next()
                    .flatten()
                    .ok_or_else(|| Error::Restore("a chunk is missing on the DR".into()))?;
                let opened = self.ring.open(&framed)?;
                if opened.plaintext.len() != c.plain_len as usize {
                    return Err(Error::Restore("chunk length does not match".into()));
                }
                f.write_all(&opened.plaintext).map_err(&mut *io)?;
                pos += u64::from(c.plain_len);
            }
        }
        Ok(pos)
    }

    fn symlink(&self, it: &Item, r: &mut Report) -> Result<(), Error> {
        if fs::symlink_metadata(&it.dest).is_ok() {
            if self.existing == Existing::Overwrite && !self.dry_run {
                fs::remove_file(&it.dest).map_err(|e| Error::Io(it.dest.clone(), e))?;
                r.replaced += 1;
            } else {
                r.skipped.push(it.dest.clone());
                return Ok(());
            }
        }
        r.restored += 1;
        if self.dry_run {
            return Ok(());
        }
        let target = meta::name_from(&it.entry.link_target, self.source_os)
            .ok_or_else(|| Error::Restore("bad link target".into()))?;
        make_symlink(Path::new(&target), &it.dest).map_err(|e| Error::Io(it.dest.clone(), e))
    }

    fn hardlink(
        &self,
        it: &Item,
        r: &mut Report,
        restored_at: &HashMap<Vec<u8>, PathBuf>,
    ) -> Result<(), Error> {
        let first = restored_at
            .get(&it.entry.hardlink_target)
            .ok_or_else(|| Error::Restore("its first link was not restored".into()))?;
        if fs::symlink_metadata(&it.dest).is_ok() {
            r.skipped.push(it.dest.clone());
            return Ok(());
        }
        r.restored += 1;
        if self.dry_run {
            return Ok(());
        }
        fs::hard_link(first, &it.dest).map_err(|e| Error::Io(it.dest.clone(), e))
    }
}

/// A data stream's name as written here: refused when it could name
/// something other than a stream of the file.
fn stream_name(name: &[u8], os: meta::SourceOs) -> Option<std::ffi::OsString> {
    let n = meta::name_from(name, os)?;
    let s = n.to_string_lossy();
    let bad = s.is_empty() || s.chars().any(|c| matches!(c, '\\' | '/' | ':' | '\0'));
    (!bad).then_some(n)
}

/// A data stream's file name in the sidecar: readable when it is plain,
/// else the hex of its recorded name.
fn sidecar_stream_name(name: &[u8], os: meta::SourceOs) -> String {
    match meta::name_from(name, os) {
        Some(n)
            if n.to_str().is_some_and(|s| {
                !s.is_empty()
                    && !s.starts_with('.')
                    && s.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ' '))
            }) =>
        {
            n.to_string_lossy().into_owned()
        }
        _ => format!("x-{}", hex::encode(name)),
    }
}

/// The part file a restore writes before renaming it into place: named
/// after the file's content (its chunk list), so a rerun finds it.
fn part_name(dest: &Path, refs: &[ChunkRef]) -> PathBuf {
    let mut h = blake3::Hasher::new();
    for c in refs {
        h.update(&c.offset.to_le_bytes());
        h.update(&c.plain_len.to_le_bytes());
        h.update(&c.hash);
    }
    let mut name = std::ffi::OsString::from(".");
    name.push(dest.file_name().unwrap_or_default());
    name.push(format!(".soor-part-{}", &h.finalize().to_hex()[..16]));
    dest.with_file_name(name)
}

fn set_mtime(path: &Path, ns: i64) -> std::io::Result<()> {
    if cfg!(windows) && path.is_dir() {
        // Directory handles need backup semantics on Windows; skipped.
        return Ok(());
    }
    let f = File::options()
        .write(!path.is_dir())
        .read(true)
        .open(path)?;
    f.set_modified(time_of(ns))
}

/// Permissions (and ownership when running as root). Best effort.
/// Applies ownership, permissions and security attributes; false when
/// some security attribute could not be set (it is then kept aside).
fn apply_meta(path: &Path, a: &Applied, is_file: bool, e: &Entry) -> bool {
    // Mode first: POSIX ACLs (set as attributes) then keep their mask.
    apply_basic(path, a, is_file);
    let mut ok = true;
    if a.xattrs {
        let failed = crate::secattr::set_xattrs(path, &e.xattrs);
        if !failed.is_empty() {
            tracing::debug!(path = %path.display(), ?failed, "extended attributes not set");
            ok = false;
        }
    }
    if a.sd && !crate::secattr::set_security_descriptor(path, &e.windows_sd) {
        ok = false;
    }
    ok
}

fn apply_basic(path: &Path, a: &Applied, is_file: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Some((uid, gid)) = a.owner
            && nix::unistd::geteuid().is_root()
        {
            let _ = std::os::unix::fs::chown(path, Some(uid), Some(gid));
        }
        if let Some(mode) = a.mode {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
        }
        let _ = is_file;
    }
    #[cfg(windows)]
    {
        if is_file
            && a.readonly
            && let Ok(m) = fs::metadata(path)
        {
            let mut p = m.permissions();
            p.set_readonly(true);
            let _ = fs::set_permissions(path, p);
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, a, is_file);
    }
}

#[cfg(unix)]
fn make_symlink(target: &Path, at: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, at)
}

#[cfg(windows)]
fn make_symlink(target: &Path, at: &Path) -> std::io::Result<()> {
    std::os::windows::fs::symlink_file(target, at)
}

#[cfg(not(any(unix, windows)))]
fn make_symlink(_target: &Path, _at: &Path) -> std::io::Result<()> {
    Err(std::io::Error::other("symlinks are not supported here"))
}

#[cfg(test)]
mod resume_tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn a_part_file_resumes_after_its_last_good_chunk() {
        let ring = KeyRing::new(soor_core::MasterKey::from_bytes([1; 32]));
        let chunks: Vec<Vec<u8>> = (0..3u8)
            .map(|i| vec![i + 1; 1000 + usize::from(i)])
            .collect();
        let mut refs = Vec::new();
        let mut off = 0u64;
        for c in &chunks {
            refs.push(ChunkRef {
                id: Some(ring.chunk_id(c).into()),
                plain_len: u32::try_from(c.len()).unwrap(),
                offset: off,
                hole: false,
                hash: vec![9; 32],
            });
            off += c.len() as u64;
        }
        // A hole between: zeros.
        refs.insert(
            1,
            ChunkRef {
                id: None,
                plain_len: 500,
                offset: 0,
                hole: true,
                hash: Vec::new(),
            },
        );
        let rt = tokio::runtime::Runtime::new().unwrap();
        let fetch = Fetcher {
            rt: rt.handle().clone(),
            sources: Vec::new(),
        };
        let r = Restorer {
            ring: &ring,
            fetch: &fetch,
            existing: Existing::Skip,
            dry_run: false,
            stamp: String::new(),
            source_os: meta::SourceOs::local(),
            numeric_ids: true,
            meta_dir: None,
            security: false,
            progress: None,
        };
        let dir = tempfile::tempdir().unwrap();
        let part = dir.path().join("p");
        // Chunk 0, the hole, chunk 1, then a damaged start of chunk 2.
        let mut bytes = chunks[0].clone();
        bytes.extend([0u8; 500]);
        bytes.extend(&chunks[1]);
        bytes.extend([7u8; 300]);
        std::fs::write(&part, &bytes).unwrap();
        assert_eq!(r.resume_point(&part, &refs), (3, 1000 + 500 + 1001));
        // Damage in chunk 1: resume from there.
        bytes[1500 + 10] ^= 1;
        std::fs::write(&part, &bytes).unwrap();
        assert_eq!(r.resume_point(&part, &refs), (2, 1500));
        // No part file: from the start.
        assert_eq!(r.resume_point(&dir.path().join("none"), &refs), (0, 0));
        // The name follows the content.
        let dest = dir.path().join("f");
        assert_eq!(part_name(&dest, &refs), part_name(&dest, &refs));
        assert_ne!(part_name(&dest, &refs), part_name(&dest, &refs[..2]));
    }
}

#[cfg(test)]
mod progress_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn files_are_counted_as_they_are_restored_and_dry_runs_count_nothing() {
        let ring = KeyRing::new(soor_core::MasterKey::from_bytes([1; 32]));
        let rt = tokio::runtime::Runtime::new().unwrap();
        let fetch = Fetcher {
            rt: rt.handle().clone(),
            sources: Vec::new(),
        };
        let dir = tempfile::tempdir().unwrap();
        let item = |name: &str, ty: Type, size: u64, content: Vec<ChunkRef>| Item {
            source: PathBuf::from(name),
            dest: dir.path().join(name),
            entry: Entry {
                name: name.as_bytes().to_vec(),
                r#type: ty as i32,
                mode: 0o755,
                size,
                content,
                ..Default::default()
            },
            cat_path: name.as_bytes().to_vec(),
        };
        // An empty file restores; the other fails (no DR to read from) but
        // is done with all the same; the directory is not a file.
        let missing = ChunkRef {
            id: Some(ring.chunk_id(b"gone").into()),
            plain_len: 4,
            offset: 0,
            hole: false,
            hash: vec![9; 32],
        };
        let items = vec![
            item("d", Type::Dir, 0, Vec::new()),
            item("empty", Type::File, 0, Vec::new()),
            item("lost", Type::File, 4, vec![missing]),
        ];
        let p = Progress::default();
        let restorer = |dry_run| Restorer {
            ring: &ring,
            fetch: &fetch,
            existing: Existing::Skip,
            dry_run,
            stamp: String::new(),
            source_os: meta::SourceOs::local(),
            numeric_ids: true,
            meta_dir: None,
            security: false,
            progress: Some(&p),
        };
        restorer(true).run(&items);
        assert_eq!(p.get(), (0, 0, 0, 0));
        let r = restorer(false).run(&items);
        assert_eq!((r.restored, r.failed.len()), (1, 1));
        assert_eq!(p.get(), (2, 2, 4, 4));
    }
}
