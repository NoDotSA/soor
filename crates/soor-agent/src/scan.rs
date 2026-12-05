//! Walks a snapshot group's folders and builds its catalogue.
//!
//! Directories are processed depth first: a directory's tree is sealed once
//! all its children are, so catalogue chunks are produced bottom-up and the
//! root tree comes last. Each data chunk is sealed here (sealing is
//! deterministic) so its exact stored bytes and their hash are known before
//! the DR is asked whether it holds that copy; the [`Sink`] decides what to
//! upload.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{File, Metadata};
use std::path::{Path, PathBuf};

use ignore::gitignore::Gitignore;
use soor_core::catalogue::pb::{AltStream, ChunkRef, Entry, entry::Type};
use soor_core::chunker::{CdcStream, Cut, FixedStream};
use soor_core::seal::CompressionMode;
use soor_core::{ChunkPtr, KeyRing, Kind, Sealed};

use crate::Error;
use crate::config::{Chunking, Folder};
use crate::meta::{self, Names, Stamp};

/// Where chunks go. Implemented by the uploader and by tests.
pub trait Sink {
    /// A sealed data chunk of `plain_len` plaintext bytes. The sink uploads
    /// it only if the DR does not hold exactly this copy.
    fn data(&mut self, chunk: Sealed, plain_len: u32) -> Result<(), Error>;
    /// Data chunks referenced by an unchanged file; exactly these copies
    /// must already be on the DR.
    fn reuse(&mut self, ptrs: &[ChunkPtr]) -> Result<(), Error>;
    /// A sealed catalogue chunk (tree or chunk list).
    fn catalogue(&mut self, chunk: Sealed) -> Result<(), Error>;
}

/// A file as recorded by the previous successful run.
#[derive(Clone, Debug, PartialEq)]
pub struct Cached {
    pub stamp: Stamp,
    pub refs: Vec<ChunkRef>,
    pub inconsistent: bool,
    /// Its named data streams (content unpacked), when they were read:
    /// `None` in records from before streams were kept.
    pub streams: Option<Vec<AltStream>>,
}

/// Previous-run file records, by full path.
pub type FileCache = HashMap<PathBuf, Cached>;

/// A directory as the last committed run sealed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirRecord {
    /// Its tree.
    pub subtree: ChunkPtr,
    /// Chunks it produced itself (its tree's catalogue chunks and its
    /// files' chunks), not those of its subdirectories.
    pub chunks: Vec<ChunkPtr>,
    /// Totals of the whole subtree.
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    /// Which directory this was (`meta::dir_identity`); a directory at the
    /// same path with another identity (swapped in by renames, or deleted
    /// and recreated) is never reused. Empty = unknown, never reused.
    pub ident: Vec<u8>,
}

/// Previous-run directory records, by full path.
pub type DirCache = BTreeMap<PathBuf, DirRecord>;

/// Directories that changed since the last run (from a change journal),
/// with all their ancestors. Anything else with a record is reused
/// without being listed.
#[derive(Clone, Debug, Default)]
pub struct Dirty {
    paths: HashSet<String>,
}

fn path_key(p: &Path) -> String {
    let s = p.to_string_lossy();
    let s = s.trim_end_matches(['/', '\\']);
    if cfg!(windows) {
        s.replace('/', "\\").to_lowercase()
    } else {
        s.to_owned()
    }
}

impl Dirty {
    /// Marks `dirs` and their ancestors.
    pub fn new(dirs: impl IntoIterator<Item = PathBuf>) -> Self {
        let mut paths = HashSet::new();
        for d in dirs {
            for a in d.ancestors() {
                if !paths.insert(path_key(a)) {
                    break;
                }
            }
        }
        Self { paths }
    }

    pub fn contains(&self, p: &Path) -> bool {
        self.paths.contains(&path_key(p))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub files: u64,
    pub dirs: u64,
    pub logical_bytes: u64,
    /// Files and directories that could not be read.
    pub skipped: u32,
    pub inconsistent: u32,
    /// Files reused from the cache without reading.
    pub unchanged: u64,
    /// Directories reused without being listed (change journal).
    pub reused_dirs: u64,
}

/// Result of scanning one snapshot group.
pub struct Scanned {
    pub root: ChunkPtr,
    pub stats: Stats,
    /// File records for the next run (store them only after a commit).
    pub cache: FileCache,
    /// Directory records for the next run.
    pub dirs: DirCache,
    /// Paths that could not be read, with the reason.
    pub problems: Vec<(PathBuf, String)>,
}

/// Paths and names never backed up when default exclusions are on.
fn default_excluded(path: &Path, name: &[u8], is_dir: bool) -> bool {
    if cfg!(unix) && is_dir {
        for p in ["/proc", "/sys", "/dev", "/run", "/tmp"] {
            if path == Path::new(p) {
                return true;
            }
        }
    }
    if cfg!(unix) && !is_dir && (path == Path::new("/swapfile") || path == Path::new("/swap.img")) {
        return true;
    }
    if cfg!(windows) && !is_dir {
        let lower = String::from_utf16_lossy(
            &name
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect::<Vec<_>>(),
        )
        .to_ascii_lowercase();
        return matches!(
            lower.as_str(),
            "pagefile.sys" | "hiberfil.sys" | "swapfile.sys"
        );
    }
    false
}

/// Settings shared by the whole scan.
pub struct Scanner<'a> {
    pub ring: &'a KeyRing,
    pub default_exclusions: bool,
    /// Absolute paths never backed up (state and cache directories).
    pub always_excluded: Vec<PathBuf>,
    /// The previous run's records; files that match are not read again.
    pub previous: &'a FileCache,
    /// Retries when a file changes while it is read.
    pub read_tries: u32,
    /// Read from a frozen view: (original prefix, snapshot prefix) pairs,
    /// e.g. `C:\` and the VSS shadow device. Paths are recorded as the
    /// originals; only reads go to the snapshot.
    pub read_from: Vec<(PathBuf, PathBuf)>,
    /// The previous run's directory records.
    pub previous_dirs: &'a DirCache,
    /// What changed since then; `None` = no journal, list everything.
    pub dirty: Option<&'a Dirty>,
}

impl Scanner<'_> {
    /// Where to read `p` from: inside a snapshot when one covers it.
    pub fn source(&self, p: &Path) -> PathBuf {
        let best = self
            .read_from
            .iter()
            .filter(|(orig, _)| p.starts_with(orig))
            .max_by_key(|(orig, _)| orig.components().count());
        match best {
            Some((orig, snap)) => {
                let rest = p.strip_prefix(orig).unwrap_or(p);
                if rest.as_os_str().is_empty() {
                    snap.clone()
                } else {
                    snap.join(rest)
                }
            }
            None => p.to_path_buf(),
        }
    }
}

struct Walk<'s, 'a> {
    sc: &'s Scanner<'a>,
    sink: &'s mut dyn Sink,
    folder: &'s Folder,
    excludes: Gitignore,
    skip: BTreeSet<PathBuf>,
    root_dev: Option<u64>,
    names: Names,
    links: HashMap<(u64, u64), Vec<u8>>,
    /// Directories holding a file with several hard links: never reused, as
    /// a journal names only the directory of the link a change was made
    /// through.
    linked: HashSet<PathBuf>,
    stats: Stats,
    cache: FileCache,
    problems: Vec<(PathBuf, String)>,
    /// Chunks emitted by each directory being sealed (innermost last).
    own: Vec<Vec<ChunkPtr>>,
    dirs: DirCache,
    reused: Vec<PathBuf>,
}

impl Scanner<'_> {
    /// Scans `folders` (one snapshot group) and seals their trees. The root
    /// tree has one directory entry per folder, named by its full path.
    pub fn scan(&self, folders: &[&Folder], sink: &mut dyn Sink) -> Result<Scanned, Error> {
        // The service account reads every file through its backup right.
        #[cfg(windows)]
        crate::winrestore::enable_privileges(&["SeBackupPrivilege"]);
        let mut root_entries = Vec::new();
        let mut stats = Stats::default();
        let mut cache = FileCache::new();
        let mut dirs = DirCache::new();
        let mut reused = Vec::new();
        let mut problems = Vec::new();
        for folder in folders {
            let excludes = crate::config::matcher(&folder.path, &folder.exclude)
                .map_err(|_| Error::InvalidConfig)?;
            let mut w = Walk {
                sc: self,
                sink: &mut *sink,
                folder,
                excludes,
                skip: folder.nested.iter().cloned().collect(),
                root_dev: None,
                names: Names::default(),
                links: HashMap::new(),
                linked: HashSet::new(),
                stats: Stats::default(),
                cache: FileCache::new(),
                problems: Vec::new(),
                own: Vec::new(),
                dirs: DirCache::new(),
                reused: Vec::new(),
            };
            let m = match std::fs::metadata(self.source(&folder.path)) {
                Ok(m) if m.is_dir() => m,
                Ok(_) | Err(_) => {
                    stats.skipped += 1;
                    problems.push((folder.path.clone(), "folder is missing".to_owned()));
                    continue;
                }
            };
            w.root_dev = meta::device(&m);
            let name = meta::name_bytes(folder.path.as_os_str());
            let path_name = name.clone();
            if let Some(e) = w.dir(&folder.path, name, &m, &path_name)? {
                root_entries.push(e);
            }
            stats.files += w.stats.files;
            stats.dirs += w.stats.dirs;
            stats.logical_bytes += w.stats.logical_bytes;
            stats.skipped += w.stats.skipped;
            stats.inconsistent += w.stats.inconsistent;
            stats.unchanged += w.stats.unchanged;
            stats.reused_dirs += w.stats.reused_dirs;
            cache.extend(w.cache);
            dirs.extend(w.dirs);
            reused.extend(w.reused);
            problems.extend(w.problems);
        }
        // Files below reused directories keep their records.
        if !reused.is_empty() {
            let reused: HashSet<&Path> = reused.iter().map(PathBuf::as_path).collect();
            for (p, c) in self.previous {
                if !cache.contains_key(p) && p.ancestors().skip(1).any(|a| reused.contains(a)) {
                    cache.insert(p.clone(), c.clone());
                }
            }
        }
        let sealed = self.ring.seal_dir(root_entries)?;
        let root = sealed.root;
        for c in sealed.chunks {
            sink.catalogue(c)?;
        }
        Ok(Scanned {
            root,
            stats,
            cache,
            dirs,
            problems,
        })
    }
}

type ChunkItem = Result<(Cut, Vec<u8>), soor_core::Error>;

/// Opens a file to read it. On Windows with backup semantics: with the
/// backup right enabled the file's permissions do not stop the read.
fn open_for_backup(p: &Path) -> std::io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_BACKUP_SEMANTICS
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(0x0200_0000)
            .open(p)
    }
    #[cfg(not(windows))]
    {
        File::open(p)
    }
}

/// The exact copies cached streams name, if every reference names one.
fn stream_ptrs(streams: &[AltStream]) -> Option<Vec<ChunkPtr>> {
    streams
        .iter()
        .flat_map(|s| s.content.iter().filter_map(|r| r.ptr().transpose()))
        .collect::<Result<_, _>>()
        .ok()
}

/// Joins a catalogue path (names separated by `/`).
fn join(parent: &[u8], name: &[u8]) -> Vec<u8> {
    let mut v = parent.to_vec();
    if cfg!(windows) {
        v.extend_from_slice(&u16::from(b'/').to_le_bytes());
    } else {
        v.push(b'/');
    }
    v.extend_from_slice(name);
    v
}

impl Walk<'_, '_> {
    fn skip_problem(&mut self, path: &Path, why: impl std::fmt::Display) {
        self.stats.skipped += 1;
        self.problems.push((path.to_path_buf(), why.to_string()));
    }

    /// Seals a directory and returns its entry, or `None` if it could not be
    /// read at all.
    fn dir(
        &mut self,
        path: &Path,
        name: Vec<u8>,
        m: &Metadata,
        cat_path: &[u8],
    ) -> Result<Option<Entry>, Error> {
        if let Some(e) = self.reuse_dir(path, &name, m)? {
            return Ok(Some(e));
        }
        let before = self.stats;
        self.own.push(Vec::new());
        let rd = match std::fs::read_dir(self.sc.source(path)) {
            Ok(rd) => rd,
            Err(e) => {
                self.own.pop();
                self.skip_problem(path, e);
                return Ok(None);
            }
        };
        let mut children: Vec<(Vec<u8>, PathBuf)> = Vec::new();
        for de in rd {
            match de {
                // The original path (the listing may come from a snapshot).
                Ok(de) => {
                    children.push((meta::name_bytes(&de.file_name()), path.join(de.file_name())))
                }
                Err(e) => self.skip_problem(path, e),
            }
        }
        children.sort();

        let mut entries = Vec::with_capacity(children.len());
        for (cname, cpath) in children {
            if let Some(e) = self.child(&cpath, cname, cat_path)? {
                entries.push(e);
            }
        }
        let sealed = self.sc.ring.seal_dir(entries)?;
        for c in sealed.chunks {
            self.emit_catalogue(c)?;
        }
        self.stats.dirs += 1;
        let own = self.own.pop().unwrap_or_default();
        self.dirs.insert(
            path.to_path_buf(),
            DirRecord {
                subtree: sealed.root,
                chunks: own,
                files: self.stats.files - before.files,
                dirs: self.stats.dirs - before.dirs,
                bytes: self.stats.logical_bytes - before.logical_bytes,
                ident: if self.linked.contains(path) {
                    Vec::new()
                } else {
                    meta::dir_identity(&self.sc.source(path), m)
                },
            },
        );
        let mut e = meta::entry(name, &self.sc.source(path), m, Type::Dir, &mut self.names);
        e.subtree = Some(sealed.root.into());
        Ok(Some(e))
    }

    /// An unchanged directory, from its record: its tree is reused, its
    /// chunks pinned, its entry rebuilt from fresh metadata.
    fn reuse_dir(
        &mut self,
        path: &Path,
        name: &[u8],
        m: &Metadata,
    ) -> Result<Option<Entry>, Error> {
        let Some(dirty) = self.sc.dirty else {
            return Ok(None);
        };
        if dirty.contains(path) {
            return Ok(None);
        }
        let Some(rec) = self.sc.previous_dirs.get(path) else {
            return Ok(None);
        };
        if rec.ident.is_empty() || rec.ident != meta::dir_identity(&self.sc.source(path), m) {
            return Ok(None);
        }
        let mut all = Vec::new();
        for (p, r) in self.sc.previous_dirs.range(path.to_path_buf()..) {
            if !p.starts_with(path) {
                break;
            }
            all.extend_from_slice(&r.chunks);
            self.dirs.insert(p.clone(), r.clone());
        }
        self.sink.reuse(&all)?;
        self.stats.files += rec.files;
        // Its files are unchanged too (not even listed).
        self.stats.unchanged += rec.files;
        self.stats.dirs += rec.dirs;
        self.stats.logical_bytes += rec.bytes;
        self.stats.reused_dirs += 1;
        self.reused.push(path.to_path_buf());
        let mut e = meta::entry(
            name.to_vec(),
            &self.sc.source(path),
            m,
            Type::Dir,
            &mut self.names,
        );
        e.subtree = Some(rec.subtree.into());
        Ok(Some(e))
    }

    fn own_push(&mut self, p: ChunkPtr) {
        if let Some(v) = self.own.last_mut() {
            v.push(p);
        }
    }

    fn emit_catalogue(&mut self, c: Sealed) -> Result<(), Error> {
        self.own_push(c.ptr());
        self.sink.catalogue(c)
    }

    fn emit_reuse(&mut self, ptrs: &[ChunkPtr]) -> Result<(), Error> {
        for p in ptrs {
            self.own_push(*p);
        }
        self.sink.reuse(ptrs)
    }

    fn emit_data(&mut self, s: Sealed, plain_len: u32) -> Result<(), Error> {
        self.own_push(s.ptr());
        self.sink.data(s, plain_len)
    }

    fn excluded(&self, path: &Path, name: &[u8], is_dir: bool) -> bool {
        if self.skip.contains(path) || self.sc.always_excluded.iter().any(|p| p == path) {
            return true;
        }
        if self.sc.default_exclusions && default_excluded(path, name, is_dir) {
            return true;
        }
        path.strip_prefix(&self.folder.path).is_ok_and(|rel| {
            self.excludes
                .matched_path_or_any_parents(rel, is_dir)
                .is_ignore()
        })
    }

    fn child(&mut self, path: &Path, name: Vec<u8>, parent: &[u8]) -> Result<Option<Entry>, Error> {
        let m = match std::fs::symlink_metadata(self.sc.source(path)) {
            Ok(m) => m,
            Err(e) => {
                self.skip_problem(path, e);
                return Ok(None);
            }
        };
        let Some(ty) = meta::entry_type(&m) else {
            return Ok(None);
        };
        if self.excluded(path, &name, ty == Type::Dir) {
            return Ok(None);
        }
        let cat_path = join(parent, &name);
        match ty {
            Type::Dir => {
                if self.root_dev.is_some() && meta::device(&m) != self.root_dev {
                    // Other filesystems are backed up only if configured.
                    return Ok(None);
                }
                self.dir(path, name, &m, &cat_path)
            }
            Type::File => {
                if self.folder.max_file_size.is_some_and(|max| m.len() > max) {
                    return Ok(None);
                }
                if let Some(id) = meta::link_id(&m) {
                    if let Some(p) = path.parent() {
                        self.linked.insert(p.to_path_buf());
                    }
                    if let Some(first) = self.links.get(&id) {
                        let mut e = meta::entry(
                            name,
                            &self.sc.source(path),
                            &m,
                            Type::Hardlink,
                            &mut self.names,
                        );
                        e.hardlink_target = first.clone();
                        return Ok(Some(e));
                    }
                    self.links.insert(id, cat_path);
                }
                self.file(path, name, &m)
            }
            other => Ok(Some(meta::entry(
                name,
                &self.sc.source(path),
                &m,
                other,
                &mut self.names,
            ))),
        }
    }

    fn file(&mut self, path: &Path, name: Vec<u8>, m: &Metadata) -> Result<Option<Entry>, Error> {
        let stamp = meta::stamp(m);
        // A cached file is reused only if every reference names an exact
        // copy (records from older versions without hashes are re-read).
        let cached = self
            .sc
            .previous
            .get(path)
            .filter(|c| c.stamp == stamp)
            .and_then(|c| {
                let ptrs: Option<Vec<ChunkPtr>> = c
                    .refs
                    .iter()
                    .filter_map(|r| r.ptr().transpose())
                    .collect::<Result<_, _>>()
                    .ok();
                ptrs.map(|p| (c.clone(), p))
            });
        let (refs, inconsistent, stamp, streams) = match cached {
            Some((c, ptrs)) => {
                self.emit_reuse(&ptrs)?;
                self.stats.unchanged += 1;
                let streams = match c.streams.as_deref().and_then(stream_ptrs) {
                    Some(p) => {
                        self.emit_reuse(&p)?;
                        c.streams.unwrap_or_default()
                    }
                    None => self.read_streams(path)?,
                };
                (c.refs, c.inconsistent, stamp, streams)
            }
            None => match self.read(path, stamp)? {
                Some((refs, inconsistent, stamp)) => {
                    let streams = self.read_streams(path)?;
                    (refs, inconsistent, stamp, streams)
                }
                None => return Ok(None),
            },
        };
        let packed = self.sc.ring.pack_content(refs.clone())?;
        for c in packed.chunks {
            self.emit_catalogue(c)?;
        }
        let mut ads = Vec::with_capacity(streams.len());
        for s in &streams {
            let packed = self.sc.ring.pack_content(s.content.clone())?;
            for c in packed.chunks {
                self.emit_catalogue(c)?;
            }
            ads.push(AltStream {
                name: s.name.clone(),
                content: packed.content,
                content_lists: packed.content_lists,
            });
        }
        let mut e = meta::entry(name, &self.sc.source(path), m, Type::File, &mut self.names);
        e.size = stamp.size;
        e.mtime_ns = stamp.mtime_ns;
        e.content = packed.content;
        e.content_lists = packed.content_lists;
        e.possibly_inconsistent = inconsistent;
        e.ads = ads;
        self.stats.files += 1;
        self.stats.logical_bytes += stamp.size;
        if inconsistent {
            self.stats.inconsistent += 1;
        }
        self.cache.insert(
            path.to_path_buf(),
            Cached {
                stamp,
                refs,
                inconsistent,
                streams: Some(streams),
            },
        );
        Ok(Some(e))
    }

    /// Reads and chunks a file. If it changes while being read it is read
    /// again, up to `read_tries` times, then kept as possibly inconsistent.
    fn read(
        &mut self,
        path: &Path,
        mut before: Stamp,
    ) -> Result<Option<(Vec<ChunkRef>, bool, Stamp)>, Error> {
        let tries = self.sc.read_tries.max(1);
        for attempt in 1..=tries {
            let refs = match self.chunk_file(path)? {
                Ok(r) => r,
                Err(e) => {
                    self.skip_problem(path, e);
                    return Ok(None);
                }
            };
            let after = match std::fs::symlink_metadata(self.sc.source(path)) {
                Ok(m) => meta::stamp(&m),
                Err(e) => {
                    self.skip_problem(path, e);
                    return Ok(None);
                }
            };
            let read_len: u64 = refs.iter().map(|r| u64::from(r.plain_len)).sum();
            let stable = after.size == before.size
                && after.mtime_ns == before.mtime_ns
                && read_len == after.size;
            if stable {
                return Ok(Some((refs, false, after)));
            }
            if attempt == tries {
                let mut s = after;
                s.size = read_len;
                return Ok(Some((refs, true, s)));
            }
            before = after;
        }
        Ok(None)
    }

    /// Chunks a file into the sink. The inner error is a read problem (the
    /// file is skipped); the outer one is a sink failure (the run stops).
    fn chunk_file(&mut self, path: &Path) -> Result<std::io::Result<Vec<ChunkRef>>, Error> {
        self.chunk_source(&self.sc.source(path))
    }

    /// A file's named data streams, read and chunked. A stream that cannot
    /// be read is left out (and reported); the file is kept.
    fn read_streams(&mut self, path: &Path) -> Result<Vec<AltStream>, Error> {
        let src = self.sc.source(path);
        let names = match crate::ads::names(&src) {
            Ok(n) => n,
            Err(e) => {
                self.problems
                    .push((path.to_path_buf(), format!("its data streams: {e}")));
                return Ok(Vec::new());
            }
        };
        let mut out = Vec::with_capacity(names.len());
        for n in names {
            match self.chunk_source(&crate::ads::stream_path(&src, &n))? {
                Ok(content) => out.push(AltStream {
                    name: meta::name_bytes(&n),
                    content,
                    content_lists: Vec::new(),
                }),
                Err(e) => self.problems.push((
                    path.to_path_buf(),
                    format!("its data stream {}: {e}", n.to_string_lossy()),
                )),
            }
        }
        Ok(out)
    }

    /// Chunks the file at `src` into the sink (see [`Self::chunk_file`]).
    fn chunk_source(&mut self, src: &Path) -> Result<std::io::Result<Vec<ChunkRef>>, Error> {
        let f = match open_for_backup(src) {
            Ok(f) => f,
            Err(e) => return Ok(Err(e)),
        };
        let iter: Box<dyn Iterator<Item = ChunkItem>> = match self.folder.chunking.value {
            Chunking::Cdc => Box::new(CdcStream::new(f, self.sc.ring.cdc_seed())),
            Chunking::Fixed => Box::new(FixedStream::new(f)),
        };
        let mut refs = Vec::new();
        for item in iter {
            let (cut, plain) = match item {
                Ok(c) => c,
                Err(e) => return Ok(Err(std::io::Error::other(e))),
            };
            let plain_len = u32::try_from(plain.len()).map_err(|_| Error::InvalidConfig)?;
            let sealed = self
                .sc
                .ring
                .seal(Kind::Data, &plain, CompressionMode::Auto)?;
            refs.push(ChunkRef {
                id: Some(sealed.chunk_id.into()),
                plain_len,
                offset: cut.offset as u64,
                hole: false,
                hash: sealed.storage_hash.to_vec(),
            });
            self.emit_data(sealed, plain_len)?;
        }
        Ok(Ok(refs))
    }
}
