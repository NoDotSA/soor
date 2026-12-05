//! `soor backup`: one snapshot per priority group, high first.
//!
//! Per group: open (or resume) an upload session, scan the folders while
//! asking the DR which chunks it lacks and uploading only those, upload the
//! catalogue, then the encrypted snapshot record, and commit. A snapshot
//! exists only after its commit; a crashed run resumes its session and
//! already-uploaded chunks are skipped by dedup.

use std::collections::HashSet;

pub mod database;

use soor_core::catalogue::pb::{NodeId as PbNodeId, SnapshotRecord};
use soor_core::format::FORMAT_VERSION;
use soor_core::{ChunkPtr, KeyRing, Sealed};
use soor_proto::MAX_HAVE_IDS;
use soor_proto::v1::hello_reply::SkewVerdict;
use soor_proto::v1::{
    CommitReq, HaveChunksReq, ManifestPart, OpenSessionReq, PutChunk, SessionRef,
};
use tokio::runtime::Handle;

use crate::Error;
use crate::client::{self, Backup, Dr};
use crate::config::{Config, Folder, Group, OfflineMode, Priority};
use crate::db::StateDb;
use crate::scan::{DirCache, FileCache, Scanned, Scanner, Sink, Stats};
use crate::state::StateDir;

/// Plaintext buffered before asking the DR which chunks it needs.
pub const BATCH_BYTES: usize = 64 * 1024 * 1024;
/// Framed bytes sent per PutChunks call.
const PUT_BYTES: usize = 32 * 1024 * 1024;

/// What one group's backup did.
#[derive(Clone, Debug)]
pub struct GroupReport {
    pub priority: Priority,
    pub series_id: [u8; 16],
    pub snapshot_id: [u8; 16],
    pub stats: Stats,
    pub partial: bool,
    /// Data chunks the DR did not have.
    pub uploaded_chunks: u64,
    /// Plaintext bytes of those chunks.
    pub uploaded_bytes: u64,
    /// Catalogue chunks the DR did not have.
    pub uploaded_catalogue: u64,
    pub problems: Vec<(std::path::PathBuf, String)>,
    /// Kept in the offline cache, not yet on a DR.
    pub cached: bool,
}

/// Uploads through a session: buffers chunk IDs, asks HaveChunks (which
/// also pins what the DR has), and sends only copies the DR lacks.
pub(crate) struct Uploader {
    rt: Handle,
    rpc: Backup,
    addr: String,
    session: Vec<u8>,
    /// Every chunk the snapshot references.
    pub(crate) all: Vec<ChunkPtr>,
    seen: HashSet<ChunkPtr>,
    data: Vec<(Sealed, u32)>,
    data_bytes: usize,
    reuse: Vec<ChunkPtr>,
    catalogue: Vec<Sealed>,
    catalogue_bytes: usize,
    /// A reused (cached) chunk is not on the DR: the cache cannot be trusted.
    pub stale_cache: bool,
    uploaded_chunks: u64,
    uploaded_bytes: u64,
    uploaded_catalogue: u64,
    throttle: crate::limits::Throttle,
    backoff: crate::limits::Backoff,
    /// The data lane, while it works; gRPC otherwise.
    lane: Option<crate::lane::Lane>,
    /// Seeding: chunks the DR lacks go to this portable disk instead.
    disk: Option<std::path::PathBuf>,
}

impl Uploader {
    pub(crate) fn limited(
        rt: Handle,
        rpc: Backup,
        addr: String,
        session: Vec<u8>,
        limits: &crate::config::Limits,
    ) -> Self {
        Self {
            throttle: crate::limits::Throttle::new(limits.bandwidth_bytes_per_s),
            backoff: crate::limits::Backoff::new(limits.backoff_cpu_percent),
            rt,
            rpc,
            addr,
            session,
            all: Vec::new(),
            seen: HashSet::new(),
            data: Vec::new(),
            data_bytes: 0,
            reuse: Vec::new(),
            catalogue: Vec::new(),
            catalogue_bytes: 0,
            stale_cache: false,
            uploaded_chunks: 0,
            uploaded_bytes: 0,
            uploaded_catalogue: 0,
            lane: None,
            disk: None,
        }
    }

    /// Sends chunks over the data lane. `Ok(false)`: the lane failed and is
    /// dropped; the caller sends them over gRPC.
    fn put_lane(&mut self, frames: &[Vec<u8>]) -> Result<bool, Error> {
        let Some(lane) = self.lane.as_mut() else {
            return Ok(false);
        };
        let Ok(session) = <[u8; 16]>::try_from(self.session.as_slice()) else {
            return Ok(false);
        };
        self.backoff.pause_while_busy();
        self.throttle
            .wait(frames.iter().map(|f| f.len() as u64).sum());
        match self.rt.block_on(lane.put(session, frames.to_vec())) {
            Ok(o) if o.full => Err(self.status(full_status())),
            Ok(o) if o.rejected > 0 => Err(Error::Rejected(o.rejected)),
            Ok(_) => {
                fault_after_put();
                Ok(true)
            }
            Err(e) => {
                tracing::warn!(error = %e, "data lane failed; continuing over gRPC");
                self.lane = None;
                Ok(false)
            }
        }
    }

    fn status(&self, s: tonic::Status) -> Error {
        Error::Dr {
            addr: self.addr.clone(),
            status: Box::new(s),
        }
    }

    fn track(&mut self, id: ChunkPtr) -> bool {
        if self.seen.insert(id) {
            self.all.push(id);
            true
        } else {
            false
        }
    }

    /// Indexes of `ids` the DR does not have; pins the rest to the session.
    fn missing(&mut self, ids: &[ChunkPtr]) -> Result<Vec<usize>, Error> {
        let mut out = Vec::new();
        for (n, part) in ids.chunks(MAX_HAVE_IDS).enumerate() {
            let req = HaveChunksReq {
                chunks: part.iter().map(|c| (*c).into()).collect(),
                session_id: self.session.clone(),
            };
            let mut rpc = self.rpc.clone();
            let r = self
                .rt
                .block_on(rpc.have_chunks(req))
                .map_err(|s| self.status(s))?
                .into_inner();
            out.extend(r.missing_idx.iter().map(|i| n * MAX_HAVE_IDS + *i as usize));
        }
        Ok(out)
    }

    fn put(&mut self, frames: Vec<Vec<u8>>) -> Result<(), Error> {
        if let Some(dir) = &self.disk {
            for f in &frames {
                soor_proto::disk::write_chunk(dir, f).map_err(|e| Error::Io(dir.clone(), e))?;
            }
            return Ok(());
        }
        if self.put_lane(&frames)? {
            return Ok(());
        }
        let mut batch = Vec::new();
        let mut bytes = 0;
        let send = |batch: &mut Vec<PutChunk>, this: &mut Self| -> Result<(), Error> {
            if batch.is_empty() {
                return Ok(());
            }
            let msgs = std::mem::take(batch);
            let n = msgs.len() as u64;
            this.backoff.pause_while_busy();
            this.throttle
                .wait(msgs.iter().map(|m| m.framed.len() as u64).sum());
            let mut rpc = this.rpc.clone();
            let r = this
                .rt
                .block_on(rpc.put_chunks(tokio_stream::iter(msgs)))
                .map_err(|s| this.status(s))?
                .into_inner();
            if !r.rejected.is_empty() || r.accepted != n {
                return Err(Error::Rejected(r.rejected.len()));
            }
            fault_after_put();
            Ok(())
        };
        for framed in frames {
            bytes += framed.len();
            batch.push(PutChunk {
                framed,
                priority: 0,
                session_id: self.session.clone(),
            });
            if bytes >= PUT_BYTES {
                send(&mut batch, self)?;
                bytes = 0;
            }
        }
        send(&mut batch, self)
    }

    fn flush_data(&mut self) -> Result<(), Error> {
        let pending = std::mem::take(&mut self.data);
        self.data_bytes = 0;
        if pending.is_empty() {
            return Ok(());
        }
        let ids: Vec<ChunkPtr> = pending.iter().map(|(s, _)| s.ptr()).collect();
        let missing = self.missing(&ids)?;
        let mut frames = Vec::with_capacity(missing.len());
        let mut pending: Vec<Option<(Sealed, u32)>> = pending.into_iter().map(Some).collect();
        for i in missing {
            if let Some((s, plain_len)) = pending.get_mut(i).and_then(Option::take) {
                self.uploaded_chunks += 1;
                self.uploaded_bytes += u64::from(plain_len);
                frames.push(s.framed);
            }
        }
        self.put(frames)
    }

    fn flush_reuse(&mut self) -> Result<(), Error> {
        let ids = std::mem::take(&mut self.reuse);
        if !ids.is_empty() && !self.missing(&ids)?.is_empty() {
            self.stale_cache = true;
        }
        Ok(())
    }

    fn flush_catalogue(&mut self) -> Result<(), Error> {
        let pending = std::mem::take(&mut self.catalogue);
        self.catalogue_bytes = 0;
        if pending.is_empty() {
            return Ok(());
        }
        let ids: Vec<ChunkPtr> = pending.iter().map(Sealed::ptr).collect();
        let missing = self.missing(&ids)?;
        let mut frames = Vec::with_capacity(missing.len());
        let mut pending: Vec<Option<Sealed>> = pending.into_iter().map(Some).collect();
        for i in missing {
            if let Some(s) = pending.get_mut(i).and_then(Option::take) {
                self.uploaded_catalogue += 1;
                frames.push(s.framed);
            }
        }
        self.put(frames)
    }

    /// Sends everything buffered: data first, catalogue last.
    pub(crate) fn finish(&mut self) -> Result<(), Error> {
        self.flush_data()?;
        self.flush_reuse()?;
        self.flush_catalogue()
    }
}

impl Sink for Uploader {
    fn data(&mut self, chunk: Sealed, plain_len: u32) -> Result<(), Error> {
        if !self.track(chunk.ptr()) {
            return Ok(());
        }
        self.data_bytes += chunk.framed.len();
        self.data.push((chunk, plain_len));
        if self.data_bytes >= BATCH_BYTES || self.data.len() >= MAX_HAVE_IDS {
            self.flush_data()?;
        }
        Ok(())
    }

    fn reuse(&mut self, ids: &[ChunkPtr]) -> Result<(), Error> {
        for id in ids {
            if self.track(*id) {
                self.reuse.push(*id);
            }
        }
        if self.reuse.len() >= MAX_HAVE_IDS {
            self.flush_reuse()?;
        }
        Ok(())
    }

    fn catalogue(&mut self, chunk: Sealed) -> Result<(), Error> {
        if !self.track(chunk.ptr()) {
            return Ok(());
        }
        // Catalogue chunks are uploaded only after all data they refer to.
        self.catalogue_bytes += chunk.framed.len();
        self.catalogue.push(chunk);
        if self.catalogue_bytes >= BATCH_BYTES {
            self.flush_data()?;
            self.flush_reuse()?;
            self.flush_catalogue()?;
        }
        Ok(())
    }
}

/// A change-journal position: (volume, journal ID, next USN).
pub type JournalPosition = (String, u64, i64);

/// A frozen view of a group's folders while it is read (dropping it
/// deletes the snapshots).
pub struct Frozen {
    #[cfg(windows)]
    _shadows: Option<crate::vss::Shadows>,
    #[cfg(target_os = "linux")]
    helper: Option<crate::helper::Snapshots>,
    /// Paths of the live filesystems to leave out (where the snapshots
    /// themselves appear).
    pub exclude: Vec<std::path::PathBuf>,
}

impl Frozen {
    fn none() -> Self {
        Self {
            #[cfg(windows)]
            _shadows: None,
            #[cfg(target_os = "linux")]
            helper: None,
            exclude: Vec::new(),
        }
    }

    /// Fails when a snapshot broke while it was read (an LVM snapshot that
    /// ran out of space): the backup would not be consistent.
    pub fn check(&mut self) -> Result<(), Error> {
        #[cfg(target_os = "linux")]
        if let Some(h) = &mut self.helper {
            h.check().map_err(Error::Snapshot)?;
        }
        Ok(())
    }
}

/// A group's result with its post hooks' failures (alerted, and listed as
/// problems).
fn finish_hooks(
    r: Result<GroupReport, Error>,
    post_errors: Vec<String>,
) -> Result<GroupReport, Error> {
    for e in &post_errors {
        tracing::error!(error = %e, "alert: post hook failed");
    }
    let mut r = r?;
    r.problems.extend(
        post_errors
            .into_iter()
            .map(|e| (std::path::PathBuf::from("post hook"), e)),
    );
    Ok(r)
}

/// The error a DR gives when it is full (as the data lane reports it).
fn full_status() -> tonic::Status {
    let mut md = tonic::metadata::MetadataMap::new();
    if let Ok(v) = soor_proto::errors::QUOTA_FULL.parse() {
        md.insert(soor_proto::errors::METADATA_KEY, v);
    }
    tonic::Status::with_metadata(tonic::Code::ResourceExhausted, "the DR is full", md)
}

/// Takes the filesystem snapshots a group's folders ask for. Returns the
/// view to keep alive and, per folder, where to read it from.
pub fn snapshot(
    folders: &[&Folder],
    helper_socket: &std::path::Path,
) -> Result<(Frozen, Vec<(std::path::PathBuf, std::path::PathBuf)>), Error> {
    use crate::config::SnapshotMode;
    let wanted: Vec<&Folder> = folders
        .iter()
        .copied()
        .filter(|f| f.snapshot.value != SnapshotMode::Off)
        .collect();
    let required = wanted
        .iter()
        .any(|f| f.snapshot.value == SnapshotMode::Required);
    #[cfg(windows)]
    {
        let _ = helper_socket;
        if wanted.is_empty() {
            return Ok((Frozen::none(), Vec::new()));
        }
        let paths: Vec<&std::path::Path> = wanted.iter().map(|f| f.path.as_path()).collect();
        let volumes = crate::vss::volumes(&paths);
        match crate::vss::Shadows::create(&volumes) {
            Ok(s) => {
                let mut map = Vec::new();
                for f in &wanted {
                    let Some(vol) = crate::vss::volume_of(&f.path) else {
                        continue;
                    };
                    let Some((_, dev)) = s
                        .map
                        .iter()
                        .find(|(v, _)| v.as_os_str().eq_ignore_ascii_case(vol.as_os_str()))
                    else {
                        continue;
                    };
                    let rest: std::path::PathBuf =
                        f.path.components().skip(vol.components().count()).collect();
                    map.push((f.path.clone(), dev.join(rest)));
                }
                tracing::info!(volumes = volumes.len(), "reading from VSS snapshots");
                let mut f = Frozen::none();
                f._shadows = Some(s);
                Ok((f, map))
            }
            Err(e) if required => Err(Error::Snapshot(e)),
            Err(e) => {
                tracing::error!(error = %e, "alert: no VSS snapshot; reading live files (snapshot = auto)");
                Ok((Frozen::none(), Vec::new()))
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        if wanted.is_empty() {
            return Ok((Frozen::none(), Vec::new()));
        }
        let paths: Vec<&std::path::Path> = wanted.iter().map(|f| f.path.as_path()).collect();
        match crate::helper::Snapshots::take(helper_socket, &paths) {
            Ok((h, map, exclude)) => {
                tracing::info!(folders = map.len(), "reading from filesystem snapshots");
                let mut f = Frozen::none();
                f.helper = Some(h);
                f.exclude = exclude;
                Ok((f, map))
            }
            Err(e) if required => Err(Error::Snapshot(e)),
            Err(e) => {
                // Snapshots are taken where available; plain filesystems
                // have none.
                tracing::warn!(reason = %e, "no filesystem snapshot; reading live files (snapshot = auto)");
                Ok((Frozen::none(), Vec::new()))
            }
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = helper_socket;
        if required {
            return Err(Error::Snapshot(
                "filesystem snapshots are not available on this platform yet".into(),
            ));
        }
        let _ = wanted;
        Ok((Frozen::none(), Vec::new()))
    }
}

pub(crate) fn hostname() -> String {
    #[cfg(unix)]
    {
        nix::unistd::gethostname()
            .ok()
            .and_then(|h| h.into_string().ok())
            .unwrap_or_default()
    }
    #[cfg(not(unix))]
    {
        std::env::var("COMPUTERNAME").unwrap_or_default()
    }
}

fn random16() -> Result<[u8; 16], Error> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|_| Error::Core(soor_core::Error::Random))?;
    Ok(b)
}

/// More than 1 % of entries could not be read.
pub fn is_partial(s: &Stats) -> bool {
    let total = s.files + s.dirs + u64::from(s.skipped);
    u64::from(s.skipped) * 100 > total
}

/// Settings for a backup run.
pub struct Run<'a> {
    pub cfg: &'a Config,
    pub state: &'a StateDir,
    pub db: &'a StateDb,
    pub ring: &'a KeyRing,
    pub node: [u8; 32],
    /// Only these groups (all when empty).
    pub only: Vec<Priority>,
}

impl Run<'_> {
    /// Backs up every group, high priority first.
    pub async fn run(&self) -> Result<Vec<GroupReport>, Error> {
        crate::keys::check_cache(self.state, self.db)?;
        let id = client::Identity::load(self.cfg, self.state)?;
        let mut dr = match Dr::connect_first(&self.cfg.drs, &id).await {
            Ok(d) => d,
            Err(Error::Unreachable(why)) if self.cfg.offline.value == OfflineMode::Cache => {
                tracing::warn!(reason = %why, "no DR reachable; backing up into the offline cache");
                return self.run_offline().await;
            }
            Err(e) => return Err(e),
        };
        if let Err(e) = crate::enroll::renew_if_due(&mut dr, &id, self.state).await {
            tracing::error!(error = %e, "alert: certificate renewal failed");
        }
        let hello = dr.handshake(client::now_ms()).await?;
        if hello.skew == SkewVerdict::Refuse as i32 {
            return Err(Error::ClockRefused {
                skew_ms: hello.skew_ms,
            });
        }
        for e in crate::hooks::recover(self.state.path()) {
            tracing::error!(error = %e, "alert: post hook failed");
        }
        // Snapshots taken while offline go first, oldest first.
        if self.cfg.offline.value == OfflineMode::Cache
            || self.cfg.cache_dir.value.join("pending").is_dir()
        {
            self.flush_cache(&mut dr).await?;
        }
        let mut reports = Vec::new();
        for g in self.cfg.groups() {
            if !self.only.is_empty() && !self.only.contains(&g.priority) {
                continue;
            }
            reports.push(self.group(Some(&mut dr), &g).await?);
        }
        Ok(reports)
    }

    /// Backs up every group into the offline cache.
    async fn run_offline(&self) -> Result<Vec<GroupReport>, Error> {
        for e in crate::hooks::recover(self.state.path()) {
            tracing::error!(error = %e, "alert: post hook failed");
        }
        let mut reports = Vec::new();
        for g in self.cfg.groups() {
            if !self.only.is_empty() && !self.only.contains(&g.priority) {
                continue;
            }
            reports.push(self.group(None, &g).await?);
        }
        Ok(reports)
    }

    /// The change-journal positions to record with this run, and (when
    /// every volume's journal can answer since the last commit) the
    /// directories that changed. `None` = list everything.
    #[allow(clippy::unnecessary_wraps)]
    fn journal_plan(
        &self,
        series: &[u8; 16],
        folders: &[&Folder],
    ) -> Result<(Option<crate::scan::Dirty>, Vec<JournalPosition>), Error> {
        #[cfg(windows)]
        {
            let paths: Vec<&std::path::Path> = folders.iter().map(|f| f.path.as_path()).collect();
            let previous = self.db.journals(series)?;
            let mut positions = Vec::new();
            let mut changed = Vec::new();
            let mut complete = true;
            for root in crate::vss::volumes(&paths) {
                let now = match crate::usn::position(&root) {
                    Ok(p) => p,
                    Err(e) => {
                        tracing::info!(volume = %root.display(), reason = %e, "no change journal; listing every directory");
                        return Ok((None, Vec::new()));
                    }
                };
                let since = previous
                    .iter()
                    .find(|(v, id, _)| *v == now.volume && *id == now.journal_id)
                    .map(|(v, id, usn)| crate::usn::Position {
                        volume: v.clone(),
                        journal_id: *id,
                        next_usn: *usn,
                    });
                match since.map(|s| crate::usn::changed_dirs(&root, &s, now.next_usn)) {
                    Some(Ok(Some(dirs))) => changed.extend(dirs),
                    Some(Err(e)) => {
                        tracing::warn!(error = %e, "change journal unreadable; listing every directory");
                        complete = false;
                    }
                    _ => complete = false,
                }
                positions.push((now.volume, now.journal_id, now.next_usn));
            }
            let dirty = complete.then(|| crate::scan::Dirty::new(changed));
            Ok((dirty, positions))
        }
        #[cfg(target_os = "linux")]
        {
            // One journal (the helper's) for every watched filesystem.
            const VOLUME: &str = "fanotify";
            let socket = &self.cfg.journal_socket.value;
            let paths: Vec<&std::path::Path> = folders.iter().map(|f| f.path.as_path()).collect();
            let (instance, seq) = match crate::helper::position(socket, &paths) {
                Ok(p) => p,
                Err(e) => {
                    tracing::info!(reason = %e, "no change journal; listing every directory");
                    return Ok((None, Vec::new()));
                }
            };
            let Ok(seq_i) = i64::try_from(seq) else {
                return Ok((None, Vec::new()));
            };
            let positions = vec![(VOLUME.to_owned(), instance, seq_i)];
            let since = self
                .db
                .journals(series)?
                .into_iter()
                .find(|(v, id, _)| v == VOLUME && *id == instance)
                .and_then(|(_, _, s)| u64::try_from(s).ok());
            let dirty = match since.map(|s| crate::helper::changed(socket, instance, s)) {
                Some(Ok(Some(dirs))) => Some(crate::scan::Dirty::new(dirs)),
                Some(Err(e)) => {
                    tracing::warn!(error = %e, "change journal unreadable; listing every directory");
                    None
                }
                // First run since the helper started (it keeps no history),
                // or events were lost.
                _ => None,
            };
            Ok((dirty, positions))
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = (series, folders);
            Ok((None, Vec::new()))
        }
    }

    /// The data lane to `dr`, as the configuration asks.
    pub(crate) async fn lane(&self, dr: &Dr) -> Option<crate::lane::Lane> {
        use crate::config::Transport;
        match self.cfg.transport.value {
            Transport::Grpc => None,
            _ => {
                dr.open_lane(self.cfg.lane_streams, self.cfg.transport.value)
                    .await
            }
        }
    }

    fn cache(&self) -> Result<crate::cache::Cache, Error> {
        crate::cache::Cache::open(&self.cfg.cache_dir.value, self.cfg.cache_max_bytes)
    }

    /// Paths never backed up: the state directory and the offline cache.
    fn always_excluded(&self) -> Vec<std::path::PathBuf> {
        vec![
            self.state.path().components().collect(),
            self.cfg.cache_dir.value.components().collect(),
        ]
    }

    /// Uploads and commits the snapshots kept while offline. A snapshot
    /// whose reused chunks the DR no longer has is dropped (the next run
    /// backs up the current state).
    async fn flush_cache(&self, dr: &mut Dr) -> Result<(), Error> {
        let cache = self.cache()?;
        for p in cache.pending()? {
            let series: [u8; 16] = hex::decode(&p.series_id)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or(Error::Protocol("malformed cached snapshot"))?;
            let session = self.open_fresh_session(dr, p.priority, &series).await?;
            let all: Vec<ChunkPtr> = p
                .all
                .iter()
                .map(|s| crate::cache::ptr_of(s))
                .collect::<Result<_, _>>()?;
            let record = crate::cache::ptr_of(&p.record)?;
            let root = crate::cache::ptr_of(&p.root)?;
            let rpc = dr.rpc.clone();
            let addr = dr.address.clone();
            let rt = Handle::current();
            let sess = session.clone();
            let ids = all.clone();
            let mut lane = self.lane(dr).await;
            let complete = tokio::task::block_in_place(|| {
                let mut up = Uploader::limited(rt, rpc, addr, sess, &self.cfg.limits);
                up.lane = lane.take();
                let missing = up.missing(&ids)?;
                let mut frames = Vec::new();
                for i in missing {
                    let Some(ptr) = ids.get(i) else { continue };
                    match cache.get(ptr)? {
                        Some(f) => frames.push(f),
                        None => return Ok::<bool, Error>(false),
                    }
                }
                up.put(frames)?;
                Ok(true)
            })?;
            if !complete {
                tracing::error!(
                    snapshot = %p.snapshot_id,
                    "alert: a snapshot kept offline refers to data the DR no longer has; dropped"
                );
                cache.remove_pending(&p.snapshot_id)?;
                continue;
            }
            let retention = hex::decode(&p.retention)
                .ok()
                .and_then(|b| prost::Message::decode(b.as_slice()).ok());
            self.stage_and_commit(
                dr,
                &session,
                &all,
                record,
                root,
                hex::decode(&p.snapshot_id).unwrap_or_default(),
                p.partial,
                p.logical_bytes,
                &series,
                retention,
            )
            .await?;
            cache.remove_pending(&p.snapshot_id)?;
            tracing::info!(snapshot = %p.snapshot_id, "snapshot kept offline uploaded and committed");
        }
        let freed = cache.collect()?;
        if freed > 0 {
            tracing::info!(freed_bytes = freed, "offline cache cleaned");
        }
        Ok(())
    }

    /// Opens a new session (never resuming one).
    async fn open_fresh_session(
        &self,
        dr: &mut Dr,
        priority: u32,
        _series: &[u8; 16],
    ) -> Result<Vec<u8>, Error> {
        let req = OpenSessionReq {
            priority,
            resume_session_id: vec![],
            kind: 0,
            database_id: vec![],
        };
        match dr.rpc.open_session(req).await {
            Ok(r) => Ok(r.into_inner().session_id),
            Err(s) => Err(dr.status(s)),
        }
    }

    /// Stages the manifest and commits.
    #[allow(clippy::too_many_arguments)]
    async fn stage_and_commit(
        &self,
        dr: &mut Dr,
        session: &[u8],
        all: &[ChunkPtr],
        record: ChunkPtr,
        root: ChunkPtr,
        snapshot_id: Vec<u8>,
        partial: bool,
        logical_bytes: u64,
        series: &[u8; 16],
        retention: Option<soor_core::catalogue::pb::RetentionPolicy>,
    ) -> Result<(), Error> {
        // The chunk list goes in parts (it can be far larger than one
        // message); the first part drops anything a crashed run staged.
        let parts: Vec<ManifestPart> = all
            .chunks(MAX_HAVE_IDS)
            .enumerate()
            .map(|(i, ids)| ManifestPart {
                session_id: session.to_vec(),
                chunks: ids.iter().map(|c| (*c).into()).collect(),
                reset: i == 0,
            })
            .collect();
        if let Err(s) = dr.rpc.stage_manifest(tokio_stream::iter(parts)).await {
            return Err(dr.status(s));
        }
        let commit = CommitReq {
            snapshot_record: Some(record.into()),
            root: Some(root.into()),
            all_chunks: vec![],
            session_id: session.to_vec(),
            snapshot_id,
            partial,
            logical_bytes,
            series_id: series.to_vec(),
            retention,
        };
        if let Err(s) = dr.rpc.commit_snapshot(commit).await {
            return Err(dr.status(s));
        }
        Ok(())
    }

    async fn open_session(
        &self,
        dr: &mut Dr,
        priority: Priority,
        series: &[u8; 16],
    ) -> Result<Vec<u8>, Error> {
        let resume = self.db.session(series)?;
        let req = OpenSessionReq {
            priority: priority.wire(),
            resume_session_id: resume.map(|r| r.to_vec()).unwrap_or_default(),
            kind: 0,
            database_id: vec![],
        };
        let r = match dr.rpc.open_session(req).await {
            Ok(r) => r.into_inner(),
            Err(s) => return Err(dr.status(s)),
        };
        let id: [u8; 16] = r
            .session_id
            .as_slice()
            .try_into()
            .map_err(|_| Error::Protocol("session ID is not 16 bytes"))?;
        if resume != Some(id) {
            if let Some(old) = resume {
                eprintln!(
                    "soor: previous session {} expired; starting a new one",
                    hex::encode(old)
                );
            }
            self.db.set_session(series, Some(id))?;
        }
        Ok(r.session_id)
    }

    /// Backs up one group between its folders' pre and post hooks.
    async fn group(
        &self,
        mut dr: Option<&mut Dr>,
        group: &Group<'_>,
    ) -> Result<GroupReport, Error> {
        let hook =
            |f: &Folder, phase: &str, command: &String, timeout_ms: u64| crate::hooks::Hook {
                command: command.clone(),
                timeout_ms,
                env: vec![
                    ("SOOR_HOOK".into(), phase.into()),
                    ("SOOR_FOLDER".into(), f.path.display().to_string()),
                    ("SOOR_PRIORITY".into(), group.priority.name().into()),
                ],
            };
        let mut pres = Vec::new();
        let mut posts = Vec::new();
        for f in &group.folders {
            if let Some(h) = &f.hooks {
                if let Some(c) = &h.pre {
                    pres.push(hook(f, "pre", c, h.timeout_ms));
                }
                if let Some(c) = &h.post {
                    posts.push(hook(f, "post", c, h.timeout_ms));
                }
            }
        }
        if pres.is_empty() && posts.is_empty() {
            return self.group_either(dr.as_deref_mut(), group).await;
        }
        // As root through the hook helper, when one is installed.
        #[cfg(target_os = "linux")]
        {
            let folders: Vec<&std::path::Path> = group
                .folders
                .iter()
                .filter(|f| f.hooks.is_some())
                .map(|f| f.path.as_path())
                .collect();
            if let Some(mut s) = crate::helper::HookSession::begin(
                &self.cfg.hook_socket.value,
                group.priority.name(),
                &folders,
            )
            .map_err(Error::Hook)?
            {
                for f in &group.folders {
                    if f.hooks.as_ref().is_some_and(|h| h.pre.is_some())
                        && let Err(e) = s.pre(&f.path)
                    {
                        for pe in s.end() {
                            tracing::error!(error = %pe, "alert: post hook failed");
                        }
                        return Err(Error::Hook(e));
                    }
                }
                let r = self.group_either(dr, group).await;
                return finish_hooks(r, s.end());
            }
        }
        // Post hooks undo pre hooks in reverse order.
        posts.reverse();
        let exe = crate::hooks::agent_exe();
        let guard = crate::hooks::Guard::start(self.state.path(), posts, exe.as_deref())?;
        for h in &pres {
            if let Err(e) = crate::hooks::run(h) {
                for pe in guard.finish() {
                    tracing::error!(error = %pe, "alert: post hook failed");
                }
                return Err(Error::Hook(e));
            }
        }
        let r = self.group_either(dr, group).await;
        finish_hooks(r, guard.finish())
    }

    async fn group_either(
        &self,
        dr: Option<&mut Dr>,
        group: &Group<'_>,
    ) -> Result<GroupReport, Error> {
        match dr {
            Some(dr) => self.group_inner(dr, group).await,
            None => self.group_cached(group),
        }
    }

    /// Backs up one group into the offline cache.
    fn group_cached(&self, group: &Group<'_>) -> Result<GroupReport, Error> {
        let (priority, folders) = (group.priority, &group.folders);
        let policy = group.retention.policy();
        let lineage = self.state.lineage()?.unwrap_or(self.node);
        let series = self.ring.series_id(&lineage, priority.byte(), &policy);
        let started_ms = client::now_ms();
        let cache = self.cache()?;
        let previous = self.db.load_cache(&series)?;
        let folders_owned: Vec<Folder> = folders.iter().map(|f| (*f).clone()).collect();
        let (scanned, mut sink) = tokio::task::block_in_place(|| {
            let mut sink = crate::cache::CacheSink::new(&cache)?;
            let refs: Vec<&Folder> = folders_owned.iter().collect();
            let (mut frozen, read_from) = snapshot(&refs, &self.cfg.snapshot_socket.value)?;
            let mut always_excluded = self.always_excluded();
            always_excluded.extend(frozen.exclude.iter().cloned());
            let sc = Scanner {
                ring: self.ring,
                default_exclusions: self.cfg.default_exclusions.value,
                always_excluded,
                previous: &previous,
                read_tries: 3,
                read_from,
                previous_dirs: &DirCache::new(),
                dirty: None,
            };
            let scanned = sc.scan(&refs, &mut sink)?;
            frozen.check()?;
            Ok::<_, Error>((scanned, sink))
        })?;
        let snapshot_id = random16()?;
        let stats = scanned.stats;
        let partial = is_partial(&stats);
        let record = self.record(
            snapshot_id,
            group,
            started_ms,
            scanned.root,
            sink.new_bytes,
            series,
            policy,
            partial,
            &stats,
        );
        let sealed = self.ring.seal_snapshot_record(&record)?;
        let record_ptr = sealed.ptr();
        cache.put(&sealed, &mut sink.used)?;
        sink.all.push(record_ptr);
        let retention: soor_core::catalogue::pb::RetentionPolicy = policy.into();
        cache.add_pending(&crate::cache::Pending {
            snapshot_id: hex::encode(snapshot_id),
            series_id: hex::encode(series),
            priority: priority.wire(),
            retention: hex::encode(prost::Message::encode_to_vec(&retention)),
            record: crate::cache::ptr_hex(&record_ptr),
            root: crate::cache::ptr_hex(&scanned.root),
            all: sink.all.iter().map(crate::cache::ptr_hex).collect(),
            reused: sink.reused.iter().map(crate::cache::ptr_hex).collect(),
            partial,
            logical_bytes: stats.logical_bytes,
            created_ms: started_ms,
        })?;
        Ok(GroupReport {
            priority,
            series_id: series,
            snapshot_id,
            stats,
            partial,
            uploaded_chunks: 0,
            uploaded_bytes: 0,
            uploaded_catalogue: 0,
            problems: scanned.problems,
            cached: true,
        })
    }

    /// Seeding: the first backup of every group written to a portable disk
    /// (`dir`) instead of uploaded. A seed session on the DR (30 days)
    /// pins what the DR already has; the disk is imported on the DR by an
    /// admin (`soor-dr seed import`).
    pub async fn seed(&self, dir: &std::path::Path) -> Result<Vec<GroupReport>, Error> {
        let id = client::Identity::load(self.cfg, self.state)?;
        let mut dr = Dr::connect_first(&self.cfg.drs, &id).await?;
        dr.handshake(client::now_ms()).await?;
        let req = OpenSessionReq {
            priority: Priority::Normal.wire(),
            resume_session_id: vec![],
            kind: 2,
            database_id: vec![],
        };
        let session = match dr.rpc.open_session(req).await {
            Ok(r) => r.into_inner().session_id,
            Err(s) => return Err(dr.status(s)),
        };
        let sid: [u8; 16] = session
            .as_slice()
            .try_into()
            .map_err(|_| Error::Protocol("session ID is not 16 bytes"))?;
        soor_proto::disk::write_seed(
            dir,
            &soor_proto::disk::Seed {
                agent: self.node,
                session: sid,
            },
        )
        .map_err(|e| Error::Io(dir.to_path_buf(), e))?;
        let mut reports = Vec::new();
        for g in self.cfg.groups() {
            reports.push(self.seed_group(&dr, &g, &session, dir)?);
        }
        Ok(reports)
    }

    fn seed_group(
        &self,
        dr: &Dr,
        group: &Group<'_>,
        session: &[u8],
        dir: &std::path::Path,
    ) -> Result<GroupReport, Error> {
        let (priority, folders) = (group.priority, &group.folders);
        let policy = group.retention.policy();
        let lineage = self.state.lineage()?.unwrap_or(self.node);
        let series = self.ring.series_id(&lineage, priority.byte(), &policy);
        let started_ms = client::now_ms();
        let folders_owned: Vec<Folder> = folders.iter().map(|f| (*f).clone()).collect();
        let (scanned, totals) = tokio::task::block_in_place(|| {
            let mut up = Uploader::limited(
                Handle::current(),
                dr.rpc.clone(),
                dr.address.clone(),
                session.to_vec(),
                &self.cfg.limits,
            );
            up.disk = Some(dir.to_path_buf());
            let refs: Vec<&Folder> = folders_owned.iter().collect();
            let (mut frozen, read_from) = snapshot(&refs, &self.cfg.snapshot_socket.value)?;
            let mut always_excluded = self.always_excluded();
            always_excluded.extend(frozen.exclude.iter().cloned());
            always_excluded.push(dir.components().collect());
            let sc = Scanner {
                ring: self.ring,
                default_exclusions: self.cfg.default_exclusions.value,
                always_excluded,
                previous: &FileCache::new(),
                read_tries: 3,
                read_from,
                previous_dirs: &DirCache::new(),
                dirty: None,
            };
            let scanned = sc.scan(&refs, &mut up)?;
            frozen.check()?;
            up.finish()?;
            Ok::<_, Error>((scanned, up.totals()))
        })?;
        let snapshot_id = random16()?;
        let stats = scanned.stats;
        let partial = is_partial(&stats);
        let record = self.record(
            snapshot_id,
            group,
            started_ms,
            scanned.root,
            totals.uploaded_bytes,
            series,
            policy,
            partial,
            &stats,
        );
        let sealed = self.ring.seal_snapshot_record(&record)?;
        let record_ptr = sealed.ptr();
        let io = |e| Error::Io(dir.to_path_buf(), e);
        soor_proto::disk::write_chunk(dir, &sealed.framed).map_err(io)?;
        let mut all = totals.all;
        all.push(record_ptr);
        soor_proto::disk::write_manifest(dir, &snapshot_id, &all).map_err(io)?;
        let commit = CommitReq {
            session_id: session.to_vec(),
            snapshot_id: snapshot_id.to_vec(),
            partial,
            logical_bytes: stats.logical_bytes,
            snapshot_record: Some(record_ptr.into()),
            root: Some(scanned.root.into()),
            all_chunks: vec![],
            series_id: series.to_vec(),
            retention: Some(policy.into()),
        };
        soor_proto::disk::write_message(dir, "commits", &snapshot_id, &commit).map_err(io)?;
        // Later runs need not read unchanged files again (if the import has
        // not happened yet, they find the chunks missing and read them).
        self.db
            .committed_with(&series, &scanned.cache, Some(&scanned.dirs), &[])?;
        Ok(GroupReport {
            priority,
            series_id: series,
            snapshot_id,
            stats,
            partial,
            uploaded_chunks: totals.uploaded_chunks,
            uploaded_bytes: totals.uploaded_bytes,
            uploaded_catalogue: totals.uploaded_catalogue,
            problems: scanned.problems,
            cached: false,
        })
    }

    /// The snapshot record of a group's run.
    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        snapshot_id: [u8; 16],
        group: &Group<'_>,
        started_ms: u64,
        root: ChunkPtr,
        new_bytes: u64,
        series: [u8; 16],
        policy: soor_core::retention::Policy,
        partial: bool,
        stats: &Stats,
    ) -> SnapshotRecord {
        SnapshotRecord {
            snapshot_id: snapshot_id.to_vec(),
            agent: Some(PbNodeId {
                id: self.node.to_vec(),
            }),
            hostname: hostname(),
            folders: group
                .folders
                .iter()
                .map(|f| f.path.to_string_lossy().into_owned())
                .collect(),
            priority: group.priority.wire(),
            started_ms: i64::try_from(started_ms).unwrap_or(i64::MAX),
            finished_ms: i64::try_from(client::now_ms()).unwrap_or(i64::MAX),
            root: Some(root.into()),
            partial,
            files: stats.files,
            logical_bytes: stats.logical_bytes,
            new_bytes,
            skipped_files: stats.skipped,
            format_version: u32::from(FORMAT_VERSION),
            key_id: self.ring.current_key_id(),
            series_id: series.to_vec(),
            retention: Some(policy.into()),
            os: crate::meta::SourceOs::local().wire(),
        }
    }

    async fn group_inner(&self, dr: &mut Dr, group: &Group<'_>) -> Result<GroupReport, Error> {
        let (priority, folders) = (group.priority, &group.folders);
        let policy = group.retention.policy();
        // A successor continues its predecessor's series.
        let lineage = self.state.lineage()?.unwrap_or(self.node);
        let series = self.ring.series_id(&lineage, priority.byte(), &policy);
        let started_ms = client::now_ms();
        let session = self.open_session(dr, priority, &series).await?;
        let mut previous = self.db.load_cache(&series)?;
        let mut previous_dirs = self.db.load_dirs(&series)?;
        let always_excluded = self.always_excluded();
        // What changed since the last commit, from the change journal.
        let (mut dirty, journals) =
            tokio::task::block_in_place(|| self.journal_plan(&series, folders))?;

        // At most two passes: the second without the cache if it turned out
        // to reference chunks the DR no longer has.
        let mut attempt = 0;
        let mut lane = self.lane(dr).await;
        let (scanned, up) = loop {
            attempt += 1;
            let ring = self.ring;
            let rpc = dr.rpc.clone();
            let addr = dr.address.clone();
            let session = session.clone();
            let prev = std::mem::take(&mut previous);
            let prev_dirs = std::mem::take(&mut previous_dirs);
            let dirty_now = dirty.take();
            let excluded = always_excluded.clone();
            let folders: Vec<Folder> = folders.iter().map(|f| (*f).clone()).collect();
            let default_exclusions = self.cfg.default_exclusions.value;
            let limits = self.cfg.limits.clone();
            let snapshot_socket = self.cfg.snapshot_socket.value.clone();
            // The scan reads files and blocks on uploads; it runs on a
            // blocking thread and drives the async client through `rt`.
            let rt = Handle::current();
            let result = tokio::task::block_in_place(|| {
                let mut up = Uploader::limited(rt, rpc, addr, session, &limits);
                up.lane = lane.take();
                let refs: Vec<&Folder> = folders.iter().collect();
                // The frozen view lives until the scan is done.
                let (mut frozen, read_from) = snapshot(&refs, &snapshot_socket)?;
                let mut excluded = excluded;
                excluded.extend(frozen.exclude.iter().cloned());
                let sc = Scanner {
                    ring,
                    default_exclusions,
                    always_excluded: excluded,
                    previous: &prev,
                    read_tries: 3,
                    read_from,
                    previous_dirs: &prev_dirs,
                    dirty: dirty_now.as_ref(),
                };
                let scanned = sc.scan(&refs, &mut up)?;
                frozen.check()?;
                up.finish()?;
                Ok::<(Scanned, UploadTotals), Error>((scanned, up.totals()))
            })?;
            if result.1.stale_cache && attempt == 1 {
                // Without the cache, and listing every directory.
                self.db.clear_cache(&series)?;
                previous = FileCache::new();
                continue;
            }
            if result.1.stale_cache {
                return Err(Error::Protocol(
                    "chunks vanished from the DR during the backup",
                ));
            }
            break result;
        };

        // The snapshot record, sealed like a catalogue chunk, goes last.
        let snapshot_id = random16()?;
        let stats = scanned.stats;
        let partial = is_partial(&stats);
        let record = self.record(
            snapshot_id,
            group,
            started_ms,
            scanned.root,
            up.uploaded_bytes,
            series,
            policy,
            partial,
            &stats,
        );
        let sealed = self.ring.seal_snapshot_record(&record)?;
        let record_id = sealed.ptr();
        let mut all = up.all;
        all.push(record_id);
        let put = PutChunk {
            framed: sealed.framed,
            priority: 0,
            session_id: session.clone(),
        };
        match dr.rpc.put_chunks(tokio_stream::iter(vec![put])).await {
            Ok(r) if r.get_ref().rejected.is_empty() && r.get_ref().accepted == 1 => {}
            Ok(r) => return Err(Error::Rejected(r.get_ref().rejected.len())),
            Err(s) => return Err(dr.status(s)),
        }

        self.stage_and_commit(
            dr,
            &session,
            &all,
            record_id,
            scanned.root,
            snapshot_id.to_vec(),
            partial,
            stats.logical_bytes,
            &series,
            Some(policy.into()),
        )
        .await?;
        self.db
            .committed_with(&series, &scanned.cache, Some(&scanned.dirs), &journals)?;
        Ok(GroupReport {
            priority,
            series_id: series,
            snapshot_id,
            stats,
            partial,
            uploaded_chunks: up.uploaded_chunks,
            uploaded_bytes: up.uploaded_bytes,
            uploaded_catalogue: up.uploaded_catalogue,
            problems: scanned.problems,
            cached: false,
        })
    }
}

/// Totals an uploader hands back after a scan.
pub struct UploadTotals {
    pub all: Vec<ChunkPtr>,
    pub stale_cache: bool,
    pub uploaded_chunks: u64,
    pub uploaded_bytes: u64,
    pub uploaded_catalogue: u64,
}

impl Uploader {
    fn totals(self) -> UploadTotals {
        UploadTotals {
            all: self.all,
            stale_cache: self.stale_cache,
            uploaded_chunks: self.uploaded_chunks,
            uploaded_bytes: self.uploaded_bytes,
            uploaded_catalogue: self.uploaded_catalogue,
        }
    }
}

/// Abandons a group's open session on the DR (used by tests and `--reset`).
pub async fn abort(dr: &mut Dr, session: &[u8]) -> Result<(), Error> {
    dr.rpc
        .abort_session(SessionRef {
            session_id: session.to_vec(),
        })
        .await
        .map(|_| ())
        .map_err(|s| dr.status(s))
}

/// Crash-test hook, debug builds only: `SOOR_TEST_ABORT_AFTER_PUTS=n` kills
/// the process after `n` acknowledged PutChunks calls.
#[cfg(debug_assertions)]
fn fault_after_put() {
    use std::sync::atomic::{AtomicU64, Ordering};
    static PUTS: AtomicU64 = AtomicU64::new(0);
    let done = PUTS.fetch_add(1, Ordering::SeqCst) + 1;
    if let Some(n) = std::env::var("SOOR_TEST_ABORT_AFTER_PUTS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        && done >= n
    {
        std::process::abort();
    }
}

#[cfg(not(debug_assertions))]
fn fault_after_put() {}
