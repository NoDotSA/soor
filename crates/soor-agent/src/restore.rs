//! `soor restore`: bring a snapshot (or part of it) back onto disk.
//!
//! Every file is written to a temporary name in its target directory and
//! renamed into place only when complete, so an interrupted restore never
//! leaves half-written files. Each chunk is checked on the way: opening it
//! recomputes its keyed chunk ID from the plaintext, the hash recorded at
//! backup time, and its length must match the reference.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use soor_core::catalogue::pb::{ChunkRef, Entry, entry::Type};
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
}

/// Reads chunks from a DR on behalf of synchronous code.
pub struct Fetcher {
    pub rt: Handle,
    pub rpc: Backup,
    /// The data lane, while it works (gRPC otherwise).
    pub lane: std::sync::Mutex<Option<crate::lane::Lane>>,
}

impl Fetcher {
    /// Fetches exactly these copies, in request order; `None` for copies the
    /// DR lacks. A chunk whose bytes are not the copy asked for is an error.
    pub fn get(&self, ids: &[ChunkPtr]) -> Result<Vec<Option<Vec<u8>>>, Error> {
        let mut out = self.get_lane(ids).unwrap_or_default();
        for part in ids.get(out.len()..).unwrap_or(&[]).chunks(MAX_HAVE_IDS) {
            let mut rpc = self.rpc.clone();
            let req = GetChunksReq {
                chunks: part.iter().map(|c| (*c).into()).collect(),
            };
            self.rt.block_on(async {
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
                    out.push((!g.missing).then_some(g.framed));
                }
                Ok::<(), Error>(())
            })?;
        }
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

    /// Over the data lane; `None` when there is none or it failed (then it
    /// is dropped and gRPC is used from here on).
    fn get_lane(&self, ids: &[ChunkPtr]) -> Option<Vec<Option<Vec<u8>>>> {
        let mut guard = self.lane.lock().ok()?;
        let lane = guard.as_mut()?;
        match self.rt.block_on(lane.get(ids)) {
            Ok(v) => Some(v),
            Err(e) => {
                tracing::warn!(error = %e, "data lane failed; continuing over gRPC");
                *guard = None;
                None
            }
        }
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

/// Walks the catalogue and lists what falls under `scope` (all when empty).
pub fn plan(
    ring: &KeyRing,
    fetch: &Fetcher,
    root: &ChunkPtr,
    scope: &[PathBuf],
    target: &Target,
) -> Result<Vec<Item>, Error> {
    let wanted = |p: &Path| scope.is_empty() || scope.iter().any(|s| p.starts_with(s));
    let needed =
        |p: &Path| scope.is_empty() || scope.iter().any(|s| p.starts_with(s) || s.starts_with(p));
    let mut items = Vec::new();
    let mut stack: Vec<(Option<PathBuf>, ChunkPtr)> = vec![(None, *root)];
    while let Some((parent, tree)) = stack.pop() {
        let entries = ring.read_dir(&tree, |id| fetch.one(id))?;
        for e in entries {
            let Some(name) = meta::name_from_bytes(&e.name) else {
                continue;
            };
            let source = match &parent {
                None => PathBuf::from(name),
                Some(p) => p.join(name),
            };
            if !needed(&source) {
                continue;
            }
            if e.r#type == Type::Dir as i32
                && let Some(sub) = e.subtree.as_ref().and_then(|s| ChunkPtr::try_from(s).ok())
            {
                stack.push((Some(source.clone()), sub));
            }
            if wanted(&source) {
                items.push(Item {
                    dest: dest_for(target, &source),
                    source,
                    entry: e,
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
}

impl Restorer<'_> {
    pub fn run(&self, items: &[Item]) -> Report {
        let mut r = Report::default();
        let mut restored_at: HashMap<Vec<u8>, PathBuf> = HashMap::new();
        let mut dirs: Vec<(PathBuf, &Entry)> = Vec::new();
        for it in items {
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
                r.failed.push((it.dest.clone(), e.to_string()));
            }
        }
        if !self.dry_run {
            // Deepest first, once their contents are written: a read-only
            // directory would refuse new children.
            for (p, e) in dirs.iter().rev() {
                let _ = set_mtime(p, e.mtime_ns);
                apply_meta(p, e, false);
            }
        }
        r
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
        let key = meta::name_bytes(it.source.as_os_str());
        if self.dry_run {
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
        let tmp = temp_name(&dest)?;
        let written = self.write_file(&tmp, &refs, it.entry.size);
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        // Time first: a read-only file cannot be opened to set it.
        if let Err(e) = set_mtime(&tmp, it.entry.mtime_ns) {
            let _ = fs::remove_file(&tmp);
            return Err(Error::Io(tmp, e));
        }
        apply_meta(&tmp, &it.entry, true);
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
        r.restored += 1;
        r.verified += 1;
        if it.entry.possibly_inconsistent {
            r.inconsistent += 1;
        }
        restored_at.insert(key, dest);
        Ok(())
    }

    fn write_file(&self, tmp: &Path, refs: &[ChunkRef], size: u64) -> Result<(), Error> {
        let io = |e| Error::Io(tmp.to_path_buf(), e);
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(tmp)
            .map_err(io)?;
        let mut pos = 0u64;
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
                    f.seek(SeekFrom::Start(pos)).map_err(io)?;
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
                f.write_all(&opened.plaintext).map_err(io)?;
                pos += u64::from(c.plain_len);
            }
        }
        if pos != size {
            return Err(Error::Restore("restored size does not match".into()));
        }
        f.set_len(size).map_err(io)?;
        f.sync_all().map_err(io)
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
        let target = meta::name_from_bytes(&it.entry.link_target)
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

fn temp_name(dest: &Path) -> Result<PathBuf, Error> {
    let mut b = [0u8; 6];
    getrandom::fill(&mut b).map_err(|_| Error::Core(soor_core::Error::Random))?;
    let mut name = std::ffi::OsString::from(".");
    name.push(dest.file_name().unwrap_or_default());
    name.push(format!(".soor-tmp-{}", hex::encode(b)));
    Ok(dest.with_file_name(name))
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
fn apply_meta(path: &Path, e: &Entry, is_file: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if nix::unistd::geteuid().is_root() {
            let _ = std::os::unix::fs::chown(path, Some(e.uid), Some(e.gid));
        }
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(e.mode & 0o7777));
        let _ = is_file;
    }
    #[cfg(windows)]
    {
        const READONLY: u32 = 0x1;
        if is_file
            && e.windows_attrs & READONLY != 0
            && let Ok(m) = fs::metadata(path)
        {
            let mut p = m.permissions();
            p.set_readonly(true);
            let _ = fs::set_permissions(path, p);
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, e, is_file);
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
