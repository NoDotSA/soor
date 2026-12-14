//! The `Backup` gRPC service on top of the chunk store.
//!
//! Until certificates exist the caller's node ID is taken from the
//! `soor-node-id` metadata (64 hex characters) as is; the server only listens
//! on loopback unless told otherwise.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use soor_core::catalogue::pb::{ChunkPtr as PbChunkPtr, NodeId as PbNodeId};
use soor_core::{ChunkId, ChunkPtr, Kind, format};
use soor_proto::v1::backup_server::Backup;
use soor_proto::v1::hello::Role;
use soor_proto::v1::hello_reply::SkewVerdict;
use soor_proto::v1::{
    Ack, CommitReq, CommitResp, GetChunksReq, GotChunk, HaveChunksReq, HaveChunksResp, Hello,
    HelloReply, Hlc as PbHlc, ListSnapshotsReq, ListSnapshotsResp, ManifestPart, OpenSessionReq,
    OpenSessionResp, PutChunk, PutChunksResp, RestorePrepareReq, RestoreStatus, SessionRef,
    SnapshotInfo,
};
use soor_proto::{MAX_FRAMED_ON_WIRE, MAX_HAVE_IDS, PROTOCOL_MAX, PROTOCOL_MIN, errors};
use soor_store::disk::DiskState;
use soor_store::store::{CommitInput, CommitKind, PutResult, SessionKind, SnapshotMeta, Store};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::{MetadataMap, MetadataValue};
use tonic::{Code, Request, Response, Status, Streaming};

/// Metadata key carrying the caller's node ID (development mode).
pub const NODE_ID_METADATA: &str = "soor-node-id";

/// Chunks gathered from a `PutChunks` stream before they are written and
/// acknowledged together (one fsync per batch).
const PUT_BATCH_CHUNKS: usize = 64;
const PUT_BATCH_BYTES: usize = 16 * 1024 * 1024;

/// How often the rebuild queue is checked when nothing changed.
const REBUILD_CHECK_MS: u64 = 5 * 60 * 1000;
/// How often garbage is collected.
const GC_INTERVAL_MS: u64 = 24 * 60 * 60 * 1000;
/// How often the index is snapshotted.
const INDEX_SNAPSHOT_MS: u64 = 60 * 60 * 1000;

/// Milliseconds since the Unix epoch.
pub type Now = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn system_now() -> Now {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    })
}

type Agent = [u8; 32];

/// One entry of a peer's log: its owner and sequence number.
pub(crate) type PeerSeq = ([u8; 32], u64);

/// Shared state of one DR node.
#[derive(Clone)]
pub struct Dr {
    /// `None` once closed.
    pub(crate) store: Arc<Mutex<Option<Store>>>,
    now: Now,
    /// Last clock verdict per agent; agents whose clock is refused cannot
    /// open sessions until a handshake within limits.
    skew: Arc<Mutex<HashMap<Agent, SkewVerdict>>>,
    /// When the rebuild queue is checked next (0: on the first tick).
    rebuild_at: Arc<AtomicU64>,
    /// When garbage is collected next (0: on the first tick).
    gc_at: Arc<AtomicU64>,
    /// Last fill alert level logged (percent; 0 none).
    fill_alert: Arc<AtomicU64>,
    /// Signs index snapshots and log entries; the DR's TLS identity.
    pub(crate) key: Arc<soor_core::NodeKey>,
    /// Join tokens issued and join requests waiting for a code.
    pub(crate) joins: Arc<Mutex<crate::join::Joins>>,
    /// Woken by a peer's hint: pull now instead of at the next period.
    pub(crate) pull_now: Arc<tokio::sync::Notify>,
    /// Segments the scrubber found unreadable: repaired from peers.
    /// Entries peers hold that this DR lacks, as of the last log sync.
    pub(crate) lag: Arc<AtomicU64>,
    /// Pull rates by peer and time of day.
    pub(crate) links: Arc<Mutex<crate::links::Links>>,
    /// Where the daily cold export goes, if anywhere.
    pub(crate) export_dir: Arc<Mutex<Option<std::path::PathBuf>>>,
    /// When catching up after reconnecting began (0: caught up).
    pub(crate) unsynced_since: Arc<AtomicU64>,
    pub(crate) needs_repair: Arc<Mutex<std::collections::HashSet<soor_store::segment::SegmentId>>>,
    /// When the index is snapshotted next.
    snapshot_at: Arc<AtomicU64>,
    /// Agents waiting for approval.
    pub(crate) enrollments: Arc<Mutex<crate::enroll::Enrollments>>,
    /// The chain the agent port presents (set when it serves TLS).
    pub(crate) agent_cert: Arc<std::sync::OnceLock<Arc<crate::tls::CertSlot>>>,
    /// The data lane's port and transports, announced in handshakes.
    pub(crate) lane: Arc<std::sync::OnceLock<(u16, u32)>>,
    /// Chunks received and sent over the data lane.
    pub(crate) lane_in: Arc<AtomicU64>,
    /// Batches from data lane streams, stored together (group commit).
    pub(crate) ingest: Arc<std::sync::OnceLock<mpsc::Sender<crate::lane::Job>>>,
    pub(crate) lane_out: Arc<AtomicU64>,
    /// The data directory (release binaries live under it).
    pub(crate) data: Arc<std::sync::OnceLock<std::path::PathBuf>>,
    /// When each peer last answered a pull.
    pub(crate) reached: Arc<Mutex<HashMap<[u8; 32], u64>>>,
    /// Peer log entries (owner, seq) already reported as bad commits, so a
    /// peer cannot make this DR log the same alert on every pull.
    pub(crate) refused_commits: Arc<Mutex<std::collections::HashSet<PeerSeq>>>,
    /// Open admin read grants.
    pub(crate) grants: crate::read::Grants,
    /// When each lasting health condition was last alerted.
    pub(crate) health: Arc<Mutex<HashMap<&'static str, u64>>>,
    /// How far each running requested restore is, as its machine last
    /// reported here (memory only).
    pub(crate) restore_progress: Arc<Mutex<HashMap<[u8; 16], RestoreProgress>>>,
}

/// A running restore's last reported progress.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct RestoreProgress {
    pub files_done: u64,
    pub files_total: u64,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub at_ms: u64,
}

/// Swaps snapshots an admin rekeyed, when the list staged here (or what a
/// snapshot already references) matches the entry. Problems are logged;
/// the next tick or a peer pull tries again.
pub(crate) fn apply_local_rekeys(s: &mut Store, c: &soor_log::cluster::Cluster, immutable: bool) {
    for (id, rk) in &c.rekeys {
        let r = (|| -> Result<bool, soor_store::Error> {
            let Some(m) = s.snapshot(id)? else {
                return Ok(false);
            };
            if m.root == rk.root && m.snapshot_record == rk.snapshot_record {
                return Ok(false);
            }
            let want = (rk.manifest_hash, rk.manifest_chunks);
            let chunks = if s.manifest_list_hash(id)? == Some(want) {
                // The list is already this one (an index restored from before
                // the swap): only the root and record are behind.
                s.manifest(id)?.unwrap_or_default()
            } else {
                match s.staged_rekey(id)? {
                    Some(st)
                        if st.root == rk.root
                            && st.snapshot_record == rk.snapshot_record
                            && soor_store::store::list_hash(&st.chunks) == want =>
                    {
                        st.chunks
                    }
                    _ => return Ok(false),
                }
            };
            s.rekey_snapshot(
                id,
                rk.root,
                rk.snapshot_record,
                &chunks,
                rk.manifest_hash,
                rk.manifest_chunks,
                immutable,
            )?;
            Ok(true)
        })();
        match r {
            Ok(true) => {
                tracing::warn!(snapshot = %hex::encode(id), key_id = rk.key_id, "snapshot swapped to re-sealed copies");
            }
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(snapshot = %hex::encode(id), error = %e, "could not swap a rekeyed snapshot yet");
            }
        }
    }
}

/// How long a restore hold lasts; agents renew it while they restore.
pub const RESTORE_HOLD_MS: u64 = 24 * 60 * 60 * 1000;
/// How often restore mode reports, and how long it waits for a snapshot to
/// become complete here before saying it is unavailable.
const RESTORE_POLL: std::time::Duration = std::time::Duration::from_secs(2);
const RESTORE_WAIT: std::time::Duration = std::time::Duration::from_secs(600);

/// Agents are refused while a DR lags this many entries behind its peers.
pub const MAX_LAG: u64 = 1_000;
/// ... or has not caught up this long after reconnecting.
pub const MAX_UNSYNCED_MS: u64 = 15 * 60 * 1000;

impl Dr {
    /// Exports to `dir` every day while serving.
    pub fn set_export(&self, dir: Option<std::path::PathBuf>) {
        if let Ok(mut d) = self.export_dir.lock() {
            *d = dir;
        }
    }

    /// Sets the pull rates.
    pub fn set_links(&self, links: crate::links::Links) {
        if let Ok(mut l) = self.links.lock() {
            *l = links;
        }
    }

    /// Whether agent sessions are refused because this DR is behind.
    pub fn refusing_agents(&self) -> bool {
        let since = self.unsynced_since.load(Ordering::Relaxed);
        self.lag.load(Ordering::Relaxed) > MAX_LAG
            || (since != 0 && self.now_ms().saturating_sub(since) > MAX_UNSYNCED_MS)
    }

    pub fn new(store: Store, key: Arc<soor_core::NodeKey>, now: Now) -> Self {
        let first_snapshot = now().saturating_add(INDEX_SNAPSHOT_MS);
        Self {
            store: Arc::new(Mutex::new(Some(store))),
            now,
            skew: Arc::new(Mutex::new(HashMap::new())),
            rebuild_at: Arc::new(AtomicU64::new(0)),
            gc_at: Arc::new(AtomicU64::new(0)),
            fill_alert: Arc::new(AtomicU64::new(0)),
            key,
            joins: Arc::new(Mutex::new(crate::join::Joins::default())),
            pull_now: Arc::new(tokio::sync::Notify::new()),
            needs_repair: Arc::new(Mutex::new(std::collections::HashSet::new())),
            lag: Arc::new(AtomicU64::new(0)),
            links: Arc::new(Mutex::new(crate::links::Links::default())),
            export_dir: Arc::new(Mutex::new(None)),
            unsynced_since: Arc::new(AtomicU64::new(0)),
            snapshot_at: Arc::new(AtomicU64::new(first_snapshot)),
            enrollments: Arc::new(Mutex::new(crate::enroll::Enrollments::default())),
            agent_cert: Arc::new(std::sync::OnceLock::new()),
            lane: Arc::new(std::sync::OnceLock::new()),
            lane_in: Arc::new(AtomicU64::new(0)),
            ingest: Arc::new(std::sync::OnceLock::new()),
            lane_out: Arc::new(AtomicU64::new(0)),
            data: Arc::new(std::sync::OnceLock::new()),
            reached: Arc::new(Mutex::new(HashMap::new())),
            refused_commits: Arc::new(Mutex::new(std::collections::HashSet::new())),
            grants: Arc::new(Mutex::new(HashMap::new())),
            health: Arc::new(Mutex::new(HashMap::new())),
            restore_progress: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Chunks received and sent over the data lane since start.
    pub fn lane_chunks(&self) -> (u64, u64) {
        (
            self.lane_in.load(Ordering::Relaxed),
            self.lane_out.load(Ordering::Relaxed),
        )
    }

    /// Restore mode: holds the snapshot, then reports how much of it is
    /// here until all of it is (pulling from peers meanwhile), or gives up
    /// after `RESTORE_WAIT`.
    async fn prepare_restore(
        &self,
        agent: Agent,
        id: [u8; 16],
        tx: &mpsc::Sender<Result<RestoreStatus, Status>>,
    ) -> Result<(), Status> {
        let started = std::time::Instant::now();
        let mut last: Option<(std::time::Instant, u32)> = None;
        loop {
            // Here yet, and whose is it?
            let found = self
                .with_store(move |s, now| {
                    let Some(meta) = s
                        .list_snapshots(None)
                        .map_err(store_status)?
                        .into_iter()
                        .find(|m| m.snapshot_id == id)
                    else {
                        return Ok(None);
                    };
                    let c = s.cluster().map_err(store_status)?;
                    if !c
                        .lineage_members(&c.lineage_of(&agent))
                        .contains(&meta.agent)
                    {
                        return Err(Status::permission_denied(
                            "restoring another machine's data is an admin action",
                        ));
                    }
                    s.hold(&id, now + RESTORE_HOLD_MS).map_err(store_status)?;
                    let chunks = s.manifest(&id).map_err(store_status)?.unwrap_or_default();
                    let have = s.has(&chunks).map_err(store_status)?;
                    let here = have.iter().filter(|h| **h).count();
                    Ok(Some((here, chunks.len())))
                })
                .await?;
            let (percent, ready) = match found {
                Some((here, total)) => {
                    let p = (here * 100)
                        .checked_div(total)
                        .map_or(100, |p| u32::try_from(p).unwrap_or(100));
                    (p, here == total)
                }
                None => (0, false),
            };
            if ready {
                let _ = tx
                    .send(Ok(RestoreStatus {
                        percent_ready: 100,
                        eta_s: 0,
                        ready: true,
                        unavailable: false,
                    }))
                    .await;
                return Ok(());
            }
            if started.elapsed() > RESTORE_WAIT {
                let _ = tx
                    .send(Ok(RestoreStatus {
                        percent_ready: percent,
                        eta_s: 0,
                        ready: false,
                        unavailable: true,
                    }))
                    .await;
                return Ok(());
            }
            // Missing here: pull from peers now.
            self.pull_now.notify_one();
            let now = std::time::Instant::now();
            let eta_s = match last {
                Some((t, p)) if percent > p => {
                    let per_pct = now.duration_since(t).as_secs_f64() / f64::from(percent - p);
                    (per_pct * f64::from(100 - percent)) as u64
                }
                _ => 0,
            };
            if last.is_none_or(|(_, p)| percent != p) {
                last = Some((now, percent));
            }
            let msg = RestoreStatus {
                percent_ready: percent,
                eta_s,
                ready: false,
                unavailable: false,
            };
            if tx.send(Ok(msg)).await.is_err() {
                return Ok(());
            }
            tokio::time::sleep(RESTORE_POLL).await;
        }
    }

    pub fn now_ms(&self) -> u64 {
        (self.now)()
    }

    /// Runs `f` on the store on a blocking thread.
    pub async fn with_store<T, F>(&self, f: F) -> Result<T, Status>
    where
        T: Send + 'static,
        F: FnOnce(&mut Store, u64) -> Result<T, Status> + Send + 'static,
    {
        let store = Arc::clone(&self.store);
        let now = self.now_ms();
        tokio::task::spawn_blocking(move || {
            let mut guard = store
                .lock()
                .map_err(|_| Status::internal("store lock poisoned"))?;
            let s = guard.as_mut().ok_or_else(closed)?;
            f(s, now)
        })
        .await
        .map_err(|_| Status::internal("store task failed"))?
    }

    /// Writes an index snapshot now (normally hourly).
    pub async fn write_index_snapshot(
        &self,
    ) -> Result<soor_store::store::IndexSnapshotReport, Status> {
        let key = Arc::clone(&self.key);
        self.with_store(move |s, now| s.write_index_snapshot(&key, now).map_err(store_status))
            .await
    }

    /// Closes the store; later requests fail with `UNAVAILABLE`. Handlers
    /// still running after the server stopped cannot keep it open.
    pub fn close(&self) {
        if let Ok(mut g) = self.store.lock() {
            g.take();
        }
    }

    /// Checks the disks, rebuilds what lost shards, collects garbage,
    /// compacts, scrubs, seals due segments and drops expired sessions.
    pub async fn maintain(&self, expire: bool) -> Result<(), Status> {
        let rebuild_at = Arc::clone(&self.rebuild_at);
        let gc_at = Arc::clone(&self.gc_at);
        let fill_alert = Arc::clone(&self.fill_alert);
        let key = Arc::clone(&self.key);
        let snapshot_at = Arc::clone(&self.snapshot_at);
        let needs_repair = Arc::clone(&self.needs_repair);
        let links = Arc::clone(&self.links);
        let refusing = self.refusing_agents();
        let pull_now = Arc::clone(&self.pull_now);
        self.with_store(move |s, now| {
            let changed = s.refresh_disks(now).map_err(store_status)?;
            for (i, state) in &changed {
                let path = s
                    .disks()
                    .disks()
                    .get(*i)
                    .map(|d| d.config.path.display().to_string())
                    .unwrap_or_default();
                tracing::warn!(disk = %path, ?state, "disk state changed");
            }
            let first = rebuild_at.load(Ordering::Relaxed) == 0;
            if first || changed.iter().any(|(_, st)| *st == DiskState::Healthy) {
                // A disk came back: shards rebuilt elsewhere meanwhile are
                // now duplicates on it.
                let r = s.sweep_orphans().map_err(store_status)?;
                if r.removed > 0 || r.unknown > 0 {
                    tracing::info!(
                        removed = r.removed,
                        unknown = r.unknown,
                        "swept shard files"
                    );
                }
            }
            if !changed.is_empty() || now >= rebuild_at.load(Ordering::Relaxed) {
                let r = s.rebuild(now).map_err(store_status)?;
                let progress = !r.rebuilt.is_empty() || !r.reencoded.is_empty();
                if progress {
                    tracing::info!(
                        rebuilt = r.rebuilt.len(),
                        reencoded = r.reencoded.len(),
                        remaining = r.remaining,
                        "rebuilt segments"
                    );
                }
                if !r.waiting.is_empty() {
                    tracing::warn!(
                        segments = r.waiting.len(),
                        "segments cannot be rebuilt: too few disks or no space"
                    );
                }
                if !r.unreadable.is_empty() {
                    tracing::error!(segments = r.unreadable.len(), "segments are unreadable");
                }
                let next = if progress && r.remaining > 0 {
                    now
                } else {
                    now + REBUILD_CHECK_MS
                };
                rebuild_at.store(next.max(1), Ordering::Relaxed);
            }
            if let Ok(fill) = s.fill() {
                let level = fill.alert();
                let before = fill_alert.swap(level, Ordering::Relaxed);
                if level > before {
                    let p = crate::alerts::payload(
                        "dr.fill",
                        if level >= 85 {
                            crate::alerts::CRITICAL
                        } else {
                            crate::alerts::WARNING
                        },
                        &format!("the DR is {level} % full"),
                        &serde_json::json!({ "percent": fill.percent }),
                        false,
                        key.node_id(),
                        "DR".into(),
                    );
                    if s.append_log(soor_log::entry::types::ALERT_RAISED, p, now)
                        .is_err()
                    {
                        tracing::warn!(percent = fill.percent, "alert: the DR is {level} % full");
                    }
                } else if level < before {
                    tracing::info!(percent = fill.percent, "DR fill back below {before} %");
                }
            }
            // Admin-controlled settings and deletions.
            for p in s.apply_settings().map_err(store_status)? {
                tracing::error!(problem = %p, "an admin setting could not be applied");
            }
            s.apply_admin_deletions(now).map_err(store_status)?;
            // Legal deletions, once their delay passed (immutable DRs too).
            let legal: Vec<[u8; 16]> = s
                .cluster()
                .map_err(store_status)?
                .legal
                .iter()
                .filter(|(_, (effective, _))| now >= *effective)
                .map(|(id, _)| *id)
                .collect();
            for id in legal {
                if s.has_snapshot(&id).map_err(store_status)? {
                    s.legal_delete(&id, now).map_err(store_status)?;
                }
            }
            // Snapshots swapped to re-sealed copies, where this DR can do it
            // alone (others are pulled from peers that swapped).
            {
                let c = s.cluster().map_err(store_status)?;
                let immutable = c.is_immutable(&key.node_id(), now);
                apply_local_rekeys(s, &c, immutable);
                s.tidy_rekeys(immutable, now).map_err(store_status)?;
            }
            // Slow track: say so once this DR's clock passed a pending
            // request's deadline (not while catching up with its peers).
            if !refusing {
                let me = key.node_id();
                let due: Vec<[u8; 16]> = s
                    .cluster()
                    .map_err(store_status)?
                    .requests
                    .values()
                    .filter(|r| {
                        r.state == soor_log::cluster::RequestState::Pending
                            && now >= r.deadline_ms
                            && !r.past_deadline.contains(&me)
                    })
                    .map(|r| r.id)
                    .collect();
                for id in due {
                    let e = soor_log::pb::RequestExecuted {
                        request_id: id.to_vec(),
                    };
                    s.append_log(
                        soor_log::entry::types::REQUEST_EXECUTED,
                        prost::Message::encode_to_vec(&e),
                        now,
                    )
                    .map_err(store_status)?;
                }
            }
            if let Some(text) = s
                .cluster()
                .map_err(store_status)?
                .settings
                .get(soor_log::entry::types::settings::LINKS)
            {
                match crate::links::Links::parse(text) {
                    Ok(l) => {
                        if let Ok(mut cur) = links.lock() {
                            *cur = l;
                        }
                    }
                    Err(e) => tracing::error!(error = %e, "the admin link setting is invalid"),
                }
            }
            if now >= gc_at.load(Ordering::Relaxed) {
                gc_at.store(now + GC_INTERVAL_MS, Ordering::Relaxed);
                match s.collect_garbage(now) {
                    Ok(_) => {}
                    Err(soor_store::Error::InvalidConfig(why)) => {
                        tracing::error!(%why, "garbage collection refused");
                    }
                    Err(e) => return Err(store_status(e)),
                }
            }
            let c = s.compact_step(now).map_err(store_status)?;
            if let Some((old, new)) = c.compacted {
                tracing::info!(
                    segment = %old.hex(),
                    into = %new.map(|n| n.hex()).unwrap_or_default(),
                    moved = c.moved_chunks,
                    "segment compacted"
                );
            }
            if now >= snapshot_at.load(Ordering::Relaxed) {
                snapshot_at.store(now + INDEX_SNAPSHOT_MS, Ordering::Relaxed);
                match s.write_index_snapshot(&key, now) {
                    Ok(r) => tracing::info!(
                        seq = r.seq,
                        parts = r.parts,
                        rows = r.rows,
                        "index snapshot written"
                    ),
                    Err(e) => tracing::error!(error = %e, "index snapshot failed"),
                }
            }
            let r = s.scrub(now).map_err(store_status)?;
            if !r.repaired.is_empty() {
                tracing::warn!(segments = r.repaired.len(), "scrub repaired damaged shards");
            }
            if !r.unreadable.is_empty() {
                tracing::error!(
                    segments = r.unreadable.len(),
                    "scrub found unreadable segments; repairing from peers"
                );
                if let Ok(mut set) = needs_repair.lock() {
                    set.extend(r.unreadable.iter().copied());
                }
                pull_now.notify_one();
            }
            if r.pass_finished {
                tracing::info!("scrub pass finished");
            }
            s.maybe_seal(now).map_err(store_status)?;
            if expire {
                s.expire_sessions(now).map_err(store_status)?;
            }
            Ok(())
        })
        .await
    }

    fn skew_refused(&self, agent: &Agent) -> Result<bool, Status> {
        let m = self
            .skew
            .lock()
            .map_err(|_| Status::internal("lock poisoned"))?;
        Ok(m.get(agent) == Some(&SkewVerdict::Refuse))
    }
}

pub(crate) fn closed() -> Status {
    Status::unavailable("the DR is shutting down")
}

/// A status with the machine-readable error string in `soor-error`.
pub(crate) fn coded(code: Code, soor: &'static str, msg: impl Into<String>) -> Status {
    let mut md = MetadataMap::new();
    md.insert(errors::METADATA_KEY, MetadataValue::from_static(soor));
    Status::with_metadata(code, msg, md)
}

pub(crate) fn store_status(e: soor_store::Error) -> Status {
    use soor_store::Error as E;
    match e {
        E::SessionUnknown | E::SessionExpired => {
            coded(Code::NotFound, errors::SESSION_UNKNOWN, e.to_string())
        }
        E::SessionLimit => coded(
            Code::ResourceExhausted,
            errors::SESSION_LIMIT,
            e.to_string(),
        ),
        E::ChunksMissing(_) => coded(
            Code::FailedPrecondition,
            errors::CHUNKS_MISSING,
            e.to_string(),
        ),
        E::Chunk(_) => coded(Code::InvalidArgument, errors::CHUNK_INVALID, e.to_string()),
        E::InvalidPriority | E::InvalidSession(_) | E::InvalidCommit(_) => {
            Status::invalid_argument(e.to_string())
        }
        E::SnapshotExists => Status::already_exists(e.to_string()),
        E::Full | E::NoSpace(_) => {
            coded(Code::ResourceExhausted, errors::QUOTA_FULL, e.to_string())
        }
        E::Unsupported(_) => Status::unimplemented(e.to_string()),
        other => {
            tracing::error!(error = %other, "storage failure");
            Status::internal("storage failure")
        }
    }
}

/// Who called, as the connection shows it: the TLS certificate chain on
/// the agent port, or the development header on plaintext.
pub(crate) enum Caller {
    Tls(Vec<Vec<u8>>),
    Header(Result<Agent, Status>),
}

impl Caller {
    pub(crate) fn of<T>(req: &Request<T>) -> Self {
        match req
            .extensions()
            .get::<tonic::transport::server::TlsConnectInfo<tonic::transport::server::TcpConnectInfo>>()
        {
            Some(info) => Self::Tls(
                info.peer_certs()
                    .map(|c| c.iter().map(|d| d.as_ref().to_vec()).collect())
                    .unwrap_or_default(),
            ),
            None => Self::Header(agent_of(req.metadata())),
        }
    }

    /// The node ID of the caller's key, enrolled or not.
    pub(crate) fn node(&self) -> Result<Agent, Status> {
        match self {
            Self::Header(a) => a.clone(),
            Self::Tls(chain) => chain
                .first()
                .and_then(|c| {
                    crate::tls::node_of(&rustls::pki_types::CertificateDer::from(c.as_slice()))
                })
                .ok_or_else(|| Status::unauthenticated("no client certificate")),
        }
    }

    /// The caller's key, when it came over TLS.
    pub(crate) fn public_key(&self) -> Option<[u8; 32]> {
        match self {
            Self::Header(_) => None,
            Self::Tls(chain) => chain.first().and_then(|c| {
                crate::tls::public_key_of(&rustls::pki_types::CertificateDer::from(c.as_slice()))
            }),
        }
    }
}

impl Dr {
    /// The calling agent, enrolled: over TLS, its certificate must chain
    /// to the cluster root through a current DR's intermediate and certify
    /// an approved agent (both as the log says).
    pub(crate) async fn enrolled(&self, caller: Caller) -> Result<Agent, Status> {
        let chain = match caller {
            Caller::Header(a) => return a,
            Caller::Tls(chain) => chain,
        };
        let [leaf, inter, ..] = chain.as_slice() else {
            return Err(coded(
                Code::PermissionDenied,
                errors::NOT_APPROVED,
                "this agent is not enrolled: run `soor enroll`",
            ));
        };
        let (leaf, inter) = (leaf.clone(), inter.clone());
        self.with_store(move |s, now| {
            s.cluster()
                .map_err(store_status)?
                .check_agent(&leaf, &inter, now)
                .map_err(|e| coded(Code::PermissionDenied, errors::NOT_APPROVED, e))
        })
        .await
    }
}

fn agent_of(md: &MetadataMap) -> Result<Agent, Status> {
    let v = md
        .get(NODE_ID_METADATA)
        .ok_or_else(|| Status::unauthenticated("missing soor-node-id"))?;
    let s = v
        .to_str()
        .map_err(|_| Status::unauthenticated("malformed soor-node-id"))?;
    let mut id = [0u8; 32];
    hex::decode_to_slice(s, &mut id)
        .map_err(|_| Status::unauthenticated("malformed soor-node-id"))?;
    Ok(id)
}

pub(crate) fn id16(b: &[u8], what: &str) -> Result<[u8; 16], Status> {
    b.try_into()
        .map_err(|_| Status::invalid_argument(format!("{what} must be 16 bytes")))
}

fn no_session() -> Status {
    coded(
        Code::InvalidArgument,
        errors::SESSION_UNKNOWN,
        "a session is required",
    )
}

fn session_of(b: &[u8]) -> Result<[u8; 16], Status> {
    if b.is_empty() {
        return Err(no_session());
    }
    id16(b, "session_id")
}

fn chunk_ptr(p: Option<&PbChunkPtr>, what: &str) -> Result<ChunkPtr, Status> {
    p.and_then(|p| ChunkPtr::try_from(p).ok()).ok_or_else(|| {
        Status::invalid_argument(format!(
            "{what} must name a chunk copy (32-byte ID and 32-byte hash)"
        ))
    })
}

pub(crate) fn chunk_ptrs(ps: &[PbChunkPtr]) -> Result<Vec<ChunkPtr>, Status> {
    ps.iter().map(|p| chunk_ptr(Some(p), "chunk")).collect()
}

pub(crate) fn check_count(n: usize) -> Result<(), Status> {
    if n > MAX_HAVE_IDS {
        return Err(coded(
            Code::InvalidArgument,
            errors::TOO_MANY_IDS,
            format!("at most {MAX_HAVE_IDS} IDs per call"),
        ));
    }
    Ok(())
}

/// The chunk ID a frame claims, read from its header without validating it.
fn claimed_id(framed: &[u8]) -> Option<ChunkId> {
    let b: [u8; 32] = framed.get(11..43)?.try_into().ok()?;
    Some(ChunkId::from_bytes(b))
}

pub(crate) fn pb_hlc(h: soor_log::hlc::Hlc) -> PbHlc {
    PbHlc {
        wall_ms: h.wall_ms,
        logical: h.logical,
        node: Some(PbNodeId {
            id: h.node.to_vec(),
        }),
    }
}

pub(crate) fn snapshot_info(m: SnapshotMeta) -> SnapshotInfo {
    SnapshotInfo {
        snapshot_id: m.snapshot_id.to_vec(),
        agent: Some(PbNodeId {
            id: m.agent.to_vec(),
        }),
        priority: u32::from(m.priority),
        committed_at: Some(pb_hlc(m.committed_at)),
        partial: m.partial,
        root: (m.kind == CommitKind::Snapshot).then(|| m.root.into()),
        logical_bytes: m.logical_bytes,
        series_id: m.series_id.to_vec(),
        retention: Some(m.retention.into()),
        kind: m.kind.to_wire(),
        database_id: m.database_id,
        snapshot_record: Some(m.snapshot_record.into()),
    }
}

/// Writes one batch of uploaded frames, pins what is now stored to the
/// session, and returns (accepted, rejected IDs).
fn store_batch(s: &mut Store, upload: Upload, now: u64) -> Result<(u64, Vec<ChunkId>), Status> {
    use soor_proto::lane::{FULL, STORED};
    let jobs = [upload];
    let statuses = store_group(s, &jobs, now)
        .pop()
        .unwrap_or_else(|| Err(Status::internal("no result")))?;
    let [Upload { frames, .. }] = jobs;
    if statuses.contains(&FULL) {
        return Err(store_status(soor_store::Error::Full));
    }
    let mut accepted = 0u64;
    let mut rejected = Vec::new();
    for (st, f) in statuses.iter().zip(&frames) {
        if *st == STORED {
            accepted += 1;
        } else {
            match claimed_id(f) {
                Some(id) => rejected.push(id),
                None => {
                    return Err(coded(
                        Code::InvalidArgument,
                        errors::CHUNK_INVALID,
                        "frame shorter than a chunk header",
                    ));
                }
            }
        }
    }
    Ok((accepted, rejected))
}

/// One upload to store: agent, session and framed chunks, with each
/// chunk's pointer (`None`: malformed) worked out before the store lock is
/// taken, so uploads hash in parallel.
pub(crate) struct Upload {
    pub agent: [u8; 32],
    pub session: [u8; 16],
    pub frames: Vec<Vec<u8>>,
    pub ptrs: Vec<Option<ChunkPtr>>,
}

impl Upload {
    pub fn new(agent: [u8; 32], session: [u8; 16], frames: Vec<Vec<u8>>) -> Self {
        let ptrs = frames.iter().map(|f| ChunkPtr::of_framed(f).ok()).collect();
        Self {
            agent,
            session,
            frames,
            ptrs,
        }
    }
}

/// Stores the chunks of several uploads together, one status per frame of
/// each (data lane `ACK`): one write and sync for all chunks of a priority,
/// one transaction for all pins. An upload whose session is not the
/// agent's, or has expired, gets an error and nothing of it is stored.
pub(crate) fn store_group(
    s: &mut Store,
    jobs: &[Upload],
    now: u64,
) -> Vec<Result<Vec<u8>, Status>> {
    use soor_proto::lane::{FULL, REJECTED, STORED};
    let mut out: Vec<Result<Vec<u8>, Status>> = jobs
        .iter()
        .map(|u| Ok(vec![REJECTED; u.frames.len()]))
        .collect();
    // (job, frame) of each frame to store, by priority.
    let mut by_priority: std::collections::BTreeMap<u8, Vec<(usize, usize)>> =
        std::collections::BTreeMap::new();
    for (j, u) in jobs.iter().enumerate() {
        let info = match s.check_session(u.agent, &u.session, now) {
            Ok(i) => i,
            Err(e) => {
                if let Some(o) = out.get_mut(j) {
                    *o = Err(store_status(e));
                }
                continue;
            }
        };
        for (i, (f, p)) in u.frames.iter().zip(&u.ptrs).enumerate() {
            if f.len() > MAX_FRAMED_ON_WIRE || p.is_none() {
                continue;
            }
            match format::parse_framed(f) {
                Ok(h) if !matches!(h.kind, Kind::Data | Kind::Catalogue) => {}
                _ => by_priority.entry(info.priority).or_default().push((j, i)),
            }
        }
    }
    let mut pins: Vec<Vec<ChunkPtr>> = vec![Vec::new(); jobs.len()];
    for (priority, list) in by_priority {
        let (refs, ptrs): (Vec<&[u8]>, Vec<ChunkPtr>) = list
            .iter()
            .filter_map(|(j, i)| {
                let u = jobs.get(*j)?;
                Some((u.frames.get(*i)?.as_slice(), (*u.ptrs.get(*i)?)?))
            })
            .unzip();
        match s.put_batch_known(&refs, &ptrs, priority, now) {
            Ok(results) => {
                for (r, (j, i)) in results.into_iter().zip(list) {
                    if let PutResult::Stored(id) | PutResult::Duplicate(id) = r {
                        if let Some(Ok(st)) = out.get_mut(j)
                            && let Some(x) = st.get_mut(i)
                        {
                            *x = STORED;
                        }
                        if let Some(p) = pins.get_mut(j) {
                            p.push(id);
                        }
                    }
                }
            }
            Err(e) => {
                let st = store_status(e);
                let full = st
                    .metadata()
                    .get(errors::METADATA_KEY)
                    .and_then(|v| v.to_str().ok())
                    == Some(errors::QUOTA_FULL);
                for (j, i) in list {
                    match out.get_mut(j) {
                        Some(Ok(v)) if full => {
                            if let Some(x) = v.get_mut(i) {
                                *x = FULL;
                            }
                        }
                        Some(o) if !full => *o = Err(st.clone()),
                        _ => {}
                    }
                }
            }
        }
    }
    let items: Vec<([u8; 32], [u8; 16], Vec<ChunkPtr>)> = jobs
        .iter()
        .zip(pins)
        .zip(&out)
        .filter(|(_, o)| o.is_ok())
        .map(|((u, p), _)| (u.agent, u.session, p))
        .collect();
    if let Err(e) = s.pin_many(&items, now) {
        let st = store_status(e);
        for o in &mut out {
            if o.is_ok() {
                *o = Err(st.clone());
            }
        }
    }
    out
}

#[tonic::async_trait]
impl Backup for Dr {
    async fn handshake(&self, req: Request<Hello>) -> Result<Response<HelloReply>, Status> {
        let agent = Caller::of(&req).node()?;
        let hello = req.into_inner();
        if hello.role != Role::Agent as i32 {
            return Err(Status::permission_denied(
                "only agents are served on this port",
            ));
        }
        if let Some(n) = &hello.node
            && n.id != agent
        {
            return Err(Status::permission_denied(
                "node ID does not match the caller",
            ));
        }
        let version = soor_proto::negotiate(
            (PROTOCOL_MIN, PROTOCOL_MAX),
            (hello.min_version, hello.max_version),
        )
        .map_err(|e| {
            coded(
                Code::FailedPrecondition,
                errors::VERSION_MISMATCH,
                e.to_string(),
            )
        })?;
        let now = self.now_ms();
        let skew_ms =
            i64::try_from(i128::from(now) - i128::from(hello.wall_clock_ms)).unwrap_or(i64::MAX);
        let verdict = soor_proto::skew_verdict(skew_ms);
        self.skew
            .lock()
            .map_err(|_| Status::internal("lock poisoned"))?
            .insert(agent, verdict);
        let software = hello.software.clone();
        let removed_drs = self
            .with_store(move |s, now| {
                s.note_version(&agent, true, &software, now)
                    .map_err(store_status)?;
                Ok(s.cluster()
                    .map_err(store_status)?
                    .members
                    .values()
                    .filter(|m| m.removed.is_some())
                    .map(|m| PbNodeId {
                        id: m.node.to_vec(),
                    })
                    .collect())
            })
            .await?;
        Ok(Response::new(HelloReply {
            version,
            wall_clock_ms: now,
            skew_ms,
            skew: verdict as i32,
            log_lag: self.lag.load(Ordering::Relaxed),
            software: crate::SOFTWARE.to_owned(),
            removed_drs,
            data_port: self.lane.get().map_or(0, |l| u32::from(l.0)),
            data_transports: self.lane.get().map_or(0, |l| l.1),
            ..HelloReply::default()
        }))
    }

    async fn open_session(
        &self,
        req: Request<OpenSessionReq>,
    ) -> Result<Response<OpenSessionResp>, Status> {
        let agent = self.enrolled(Caller::of(&req)).await?;
        if self.refusing_agents() {
            return Err(Status::unavailable(
                "this DR is catching up with its peers; try another DR or later",
            ));
        }
        if self.skew_refused(&agent)? {
            return Err(coded(
                Code::FailedPrecondition,
                errors::SKEW_REFUSED,
                "the agent's clock differs from the DR's by more than 300 s",
            ));
        }
        let r = req.into_inner();
        let kind = SessionKind::from_wire(r.kind)
            .ok_or_else(|| Status::invalid_argument("unknown session kind"))?;
        let priority =
            u8::try_from(r.priority).map_err(|_| Status::invalid_argument("bad priority"))?;
        let resume = if r.resume_session_id.is_empty() {
            None
        } else {
            Some(id16(&r.resume_session_id, "resume_session_id")?)
        };
        let info = self
            .with_store(move |s, now| {
                s.open_session(agent, kind, priority, &r.database_id, resume, now)
                    .map_err(store_status)
            })
            .await?;
        Ok(Response::new(OpenSessionResp {
            session_id: info.id.to_vec(),
            expires_ms: info.expires_ms,
        }))
    }

    async fn abort_session(&self, req: Request<SessionRef>) -> Result<Response<Ack>, Status> {
        let agent = self.enrolled(Caller::of(&req)).await?;
        let id = session_of(&req.into_inner().session_id)?;
        self.with_store(move |s, _| s.abort_session(agent, &id).map_err(store_status))
            .await?;
        Ok(Response::new(Ack {}))
    }

    async fn have_chunks(
        &self,
        req: Request<HaveChunksReq>,
    ) -> Result<Response<HaveChunksResp>, Status> {
        let agent = self.enrolled(Caller::of(&req)).await?;
        let r = req.into_inner();
        check_count(r.chunks.len())?;
        let session = session_of(&r.session_id)?;
        let ids = chunk_ptrs(&r.chunks)?;
        let missing_idx = self
            .with_store(move |s, now| {
                s.touch_session(agent, &session, now)
                    .map_err(store_status)?;
                let present = s.has(&ids).map_err(store_status)?;
                let mut pin = Vec::new();
                let mut missing = Vec::new();
                for (i, (id, p)) in ids.iter().zip(&present).enumerate() {
                    if *p {
                        pin.push(*id);
                    } else {
                        missing.push(u32::try_from(i).map_err(|_| Status::internal("index"))?);
                    }
                }
                s.pin(agent, &session, &pin, now).map_err(store_status)?;
                Ok(missing)
            })
            .await?;
        Ok(Response::new(HaveChunksResp { missing_idx }))
    }

    async fn put_chunks(
        &self,
        req: Request<Streaming<PutChunk>>,
    ) -> Result<Response<PutChunksResp>, Status> {
        let agent = self.enrolled(Caller::of(&req)).await?;
        let mut stream = req.into_inner();
        let mut session: Option<[u8; 16]> = None;
        let mut accepted = 0u64;
        let mut rejected: Vec<ChunkId> = Vec::new();
        let mut batch: Vec<Vec<u8>> = Vec::new();
        let mut batch_bytes = 0usize;

        loop {
            let next = stream.message().await?;
            let done = next.is_none();
            if let Some(m) = next {
                let sid = if m.session_id.is_empty() {
                    session.ok_or_else(no_session)?
                } else {
                    session_of(&m.session_id)?
                };
                if session.is_some_and(|s| s != sid) {
                    return Err(Status::invalid_argument(
                        "one PutChunks stream carries one session",
                    ));
                }
                session = Some(sid);
                if m.framed.len() > MAX_FRAMED_ON_WIRE {
                    // Long enough to have a header, so it names a chunk.
                    rejected.extend(claimed_id(&m.framed));
                } else {
                    batch_bytes += m.framed.len();
                    batch.push(m.framed);
                }
            }
            let flush = !batch.is_empty()
                && (done || batch.len() >= PUT_BATCH_CHUNKS || batch_bytes >= PUT_BATCH_BYTES);
            if flush && let Some(sid) = session {
                let frames = std::mem::take(&mut batch);
                batch_bytes = 0;
                let upload = Upload::new(agent, sid, frames);
                let (a, r) = self
                    .with_store(move |s, now| store_batch(s, upload, now))
                    .await?;
                accepted += a;
                rejected.extend(r);
            }
            if done {
                break;
            }
        }
        Ok(Response::new(PutChunksResp {
            accepted,
            rejected: rejected.into_iter().map(Into::into).collect(),
        }))
    }

    type GetChunksStream = ReceiverStream<Result<GotChunk, Status>>;

    async fn get_chunks(
        &self,
        req: Request<GetChunksReq>,
    ) -> Result<Response<Self::GetChunksStream>, Status> {
        self.enrolled(Caller::of(&req)).await?;
        let r = req.into_inner();
        check_count(r.chunks.len())?;
        let ids = chunk_ptrs(&r.chunks)?;
        let (tx, rx) = mpsc::channel(4);
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || {
            for id in ids {
                let got = store
                    .lock()
                    .map_err(|_| Status::internal("store lock poisoned"))
                    .and_then(|g| match g.as_ref() {
                        Some(s) => s.get(&id).map_err(store_status),
                        None => Err(closed()),
                    });
                let msg = got.map(|framed| GotChunk {
                    chunk: Some(id.into()),
                    missing: framed.is_none(),
                    framed: framed.unwrap_or_default(),
                });
                let failed = msg.is_err();
                if tx.blocking_send(msg).is_err() || failed {
                    break;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn stage_manifest(
        &self,
        req: Request<Streaming<ManifestPart>>,
    ) -> Result<Response<Ack>, Status> {
        let agent = self.enrolled(Caller::of(&req)).await?;
        let mut stream = req.into_inner();
        let mut session: Option<[u8; 16]> = None;
        while let Some(part) = stream.message().await? {
            check_count(part.chunks.len())?;
            let sid = if part.session_id.is_empty() {
                session.ok_or_else(no_session)?
            } else {
                session_of(&part.session_id)?
            };
            if session.is_some_and(|s| s != sid) {
                return Err(Status::invalid_argument(
                    "one StageManifest stream carries one session",
                ));
            }
            session = Some(sid);
            let ids = chunk_ptrs(&part.chunks)?;
            let reset = part.reset;
            self.with_store(move |s, now| {
                s.stage_manifest(agent, &sid, &ids, reset, now)
                    .map_err(store_status)
            })
            .await?;
        }
        Ok(Response::new(Ack {}))
    }

    async fn commit_snapshot(
        &self,
        req: Request<CommitReq>,
    ) -> Result<Response<CommitResp>, Status> {
        let agent = self.enrolled(Caller::of(&req)).await?;
        let r = req.into_inner();
        let snapshot_record = chunk_ptr(r.snapshot_record.as_ref(), "snapshot_record")?;
        let input = CommitInput {
            session: session_of(&r.session_id)?,
            snapshot_id: id16(&r.snapshot_id, "snapshot_id")?,
            snapshot_record,
            // A database log segment has none (the store checks the
            // session's kind).
            root: r
                .root
                .as_ref()
                .map(|_| chunk_ptr(r.root.as_ref(), "root"))
                .transpose()?,
            all_chunks: chunk_ptrs(&r.all_chunks)?,
            partial: r.partial,
            logical_bytes: r.logical_bytes,
            series_id: id16(&r.series_id, "series_id")?,
            retention: r.retention.map(Into::into),
        };
        let meta = self
            .with_store(move |s, now| s.commit(agent, input, now).map_err(store_status))
            .await?;
        self.announce();
        Ok(Response::new(CommitResp {
            snapshot_id: meta.snapshot_id.to_vec(),
            committed_at: Some(pb_hlc(meta.committed_at)),
        }))
    }

    async fn stage_rekey(
        &self,
        req: Request<soor_proto::v1::StageRekeyReq>,
    ) -> Result<Response<soor_proto::v1::StageRekeyResp>, Status> {
        let agent = self.enrolled(Caller::of(&req)).await?;
        let r = req.into_inner();
        let input = soor_store::store::RekeyInput {
            session: session_of(&r.session_id)?,
            snapshot_id: id16(&r.snapshot_id, "snapshot_id")?,
            root: chunk_ptr(r.root.as_ref(), "root")?,
            snapshot_record: chunk_ptr(r.snapshot_record.as_ref(), "snapshot_record")?,
            all_chunks: chunk_ptrs(&r.all_chunks)?,
        };
        let (hash, count) = self
            .with_store(move |s, now| s.stage_rekey(agent, &input, now).map_err(store_status))
            .await?;
        Ok(Response::new(soor_proto::v1::StageRekeyResp {
            manifest_hash: hash.to_vec(),
            manifest_chunks: count,
            staged_on: self.key.node_id().to_vec(),
        }))
    }

    async fn list_snapshots(
        &self,
        req: Request<ListSnapshotsReq>,
    ) -> Result<Response<ListSnapshotsResp>, Status> {
        let agent = self.enrolled(Caller::of(&req)).await?;
        if let Some(a) = &req.get_ref().agent
            && a.id != agent
        {
            return Err(Status::permission_denied(
                "agents list only their own snapshots",
            ));
        }
        // The agent's own snapshots and those of the agents it succeeded.
        let list = self
            .with_store(move |s, _| {
                let c = s.cluster().map_err(store_status)?;
                let members = c.lineage_members(&c.lineage_of(&agent));
                Ok(s.list_snapshots(None)
                    .map_err(store_status)?
                    .into_iter()
                    .filter(|m| members.contains(&m.agent))
                    .collect::<Vec<_>>())
            })
            .await?;
        Ok(Response::new(ListSnapshotsResp {
            snapshots: list.into_iter().map(snapshot_info).collect(),
        }))
    }

    async fn key_ring(
        &self,
        req: Request<soor_proto::v1::KeyRingReq>,
    ) -> Result<Response<soor_proto::v1::KeyRingResp>, Status> {
        let agent = self.enrolled(Caller::of(&req)).await?;
        let have = req.into_inner().have_key_id;
        let c = self
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await?;
        let Some(k) = c.key_ring else {
            return Ok(Response::new(soor_proto::v1::KeyRingResp::default()));
        };
        let keys = k
            .added
            .iter()
            .filter(|(id, _)| **id > have)
            .filter_map(|(id, (reason, sealed))| {
                sealed.get(&agent).map(|s| soor_proto::v1::DeliveredKey {
                    key_id: *id,
                    reason: *reason,
                    sealed: s.clone(),
                })
            })
            .collect();
        Ok(Response::new(soor_proto::v1::KeyRingResp {
            repository: k.repository.to_vec(),
            current_key_id: k.current_key_id,
            key_file: k.key_file,
            keys,
        }))
    }

    async fn update_check(
        &self,
        req: Request<soor_proto::v1::UpdateCheckReq>,
    ) -> Result<Response<soor_proto::v1::UpdateCheckResp>, Status> {
        let agent = self.enrolled(Caller::of(&req)).await?;
        let r = req.into_inner();
        let seen = self.seen_versions().await?;
        let c = self
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await?;
        let now = self.now_ms();
        let formats = c
            .settings
            .get(soor_log::entry::types::settings::FORMATS)
            .cloned()
            .unwrap_or_default();
        Ok(Response::new(
            match crate::update::due(
                &c,
                &seen,
                &crate::update::Asker {
                    node: &agent,
                    dr: false,
                    component: &r.component,
                    platform: &r.platform,
                    running: &r.version,
                },
                now,
            ) {
                Ok(p) => soor_proto::v1::UpdateCheckResp {
                    version: p.version.clone(),
                    blake3: p.blake3.to_vec(),
                    size: p.size,
                    signature: p.signature.clone(),
                    waiting_for: String::new(),
                    formats,
                },
                Err(why) => soor_proto::v1::UpdateCheckResp {
                    waiting_for: why,
                    formats,
                    ..Default::default()
                },
            },
        ))
    }

    type GetUpdateStream =
        tokio_stream::wrappers::ReceiverStream<Result<soor_proto::v1::UpdatePart, Status>>;

    async fn get_update(
        &self,
        req: Request<soor_proto::v1::GetUpdateReq>,
    ) -> Result<Response<Self::GetUpdateStream>, Status> {
        self.enrolled(Caller::of(&req)).await?;
        let bytes = self.update_binary(&req.into_inner().blake3).await?;
        Ok(Response::new(crate::update::stream(bytes)))
    }

    async fn pending_restores(
        &self,
        req: Request<soor_proto::v1::PendingRestoresReq>,
    ) -> Result<Response<soor_proto::v1::PendingRestoresResp>, Status> {
        let agent = self.enrolled(Caller::of(&req)).await?;
        let c = self
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await?;
        use soor_log::cluster::RestoreState;
        let restores = c
            .restores
            .values()
            .filter(|j| j.agent == agent && !matches!(j.state, RestoreState::Finished { .. }))
            .map(|j| soor_proto::v1::RequestedRestore {
                request_id: j.id.to_vec(),
                snapshot_id: j.snapshot_id.clone(),
                paths: j.paths.clone(),
                target: j.target.clone(),
                existing: j.existing.clone(),
                started: j.state == RestoreState::Running,
            })
            .collect();
        Ok(Response::new(soor_proto::v1::PendingRestoresResp {
            restores,
        }))
    }

    async fn report_restore(
        &self,
        req: Request<soor_proto::v1::RestoreReport>,
    ) -> Result<Response<Ack>, Status> {
        let agent = self.enrolled(Caller::of(&req)).await?;
        let r = req.into_inner();
        let id: [u8; 16] = r
            .request_id
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("request_id must be 16 bytes"))?;
        let c = self
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await?;
        let job = c
            .restores
            .get(&id)
            .filter(|j| j.agent == agent)
            .cloned()
            .ok_or_else(|| Status::not_found("no such restore for this machine"))?;
        use soor_log::cluster::RestoreState;
        if r.finished {
            if let Ok(mut m) = self.restore_progress.lock() {
                m.remove(&id);
            }
        } else if job.state != RestoreState::Requested {
            // Already started (or over): progress only, never logged.
            if job.state == RestoreState::Running
                && r.files_total > 0
                && let Ok(mut m) = self.restore_progress.lock()
            {
                m.insert(
                    id,
                    RestoreProgress {
                        files_done: r.files_done.min(r.files_total),
                        files_total: r.files_total,
                        bytes_done: r.bytes_done.min(r.bytes_total),
                        bytes_total: r.bytes_total,
                        at_ms: (self.now)(),
                    },
                );
            }
            return Ok(Response::new(Ack {}));
        }
        let (kind, p) = if r.finished {
            (
                soor_log::entry::types::RESTORE_FINISHED,
                prost::Message::encode_to_vec(&soor_log::pb::RestoreFinished {
                    request_id: id.to_vec(),
                    ok: r.ok,
                    restored: r.restored,
                    failed: r.failed,
                    message: r.message.chars().take(4000).collect(),
                }),
            )
        } else {
            (
                soor_log::entry::types::RESTORE_STARTED,
                prost::Message::encode_to_vec(&soor_log::pb::RestoreStarted {
                    who: job.requested_by.to_vec(),
                    agent: Some(PbNodeId { id: agent.to_vec() }),
                    snapshot_id: job.snapshot_id.clone(),
                    target: job.target.clone(),
                    request_id: id.to_vec(),
                }),
            )
        };
        self.with_store(move |s, now| s.append_log(kind, p, now).map(drop).map_err(store_status))
            .await?;
        self.announce();
        Ok(Response::new(Ack {}))
    }

    async fn raise_alert(
        &self,
        req: Request<soor_proto::v1::AgentAlert>,
    ) -> Result<Response<Ack>, Status> {
        let agent = self.enrolled(Caller::of(&req)).await?;
        let r = req.into_inner();
        if r.r#type.len() > 64 || r.summary.len() > 1024 || r.details.len() > 16 * 1024 {
            return Err(Status::invalid_argument("alert too large"));
        }
        let name = self
            .with_store(move |s, _| {
                Ok(s.cluster()
                    .map_err(store_status)?
                    .agents
                    .get(&agent)
                    .map(|a| a.hostname.clone())
                    .unwrap_or_else(|| "agent".into()))
            })
            .await?;
        let details = serde_json::from_str(&r.details).unwrap_or(serde_json::Value::Null);
        let details = serde_json::json!({ "raised_ms": r.time_ms, "details": details });
        let mut p = <soor_log::pb::AlertRaised as prost::Message>::decode(
            crate::alerts::payload(
                &format!("agent.{}", r.r#type),
                r.severity,
                &r.summary,
                &details,
                true,
                agent,
                name,
            )
            .as_slice(),
        )
        .map_err(|_| Status::internal("alert payload"))?;
        p.delivered = r.delivered;
        let p = prost::Message::encode_to_vec(&p);
        self.with_store(move |s, now| {
            s.append_log(soor_log::entry::types::ALERT_RAISED, p, now)
                .map(drop)
                .map_err(store_status)
        })
        .await?;
        self.announce();
        Ok(Response::new(Ack {}))
    }

    async fn report_verified(
        &self,
        req: Request<soor_proto::v1::VerifiedReport>,
    ) -> Result<Response<Ack>, Status> {
        let agent = self.enrolled(Caller::of(&req)).await?;
        let r = req.into_inner();
        let entry = soor_log::pb::RestoreVerified {
            agent: Some(PbNodeId { id: agent.to_vec() }),
            snapshot_id: r.snapshot_id,
            level: r.level,
            files_checked: r.files_checked,
            failures: r.failures,
            test_machine: r.test_machine,
            ok: r.ok,
            problem: r.problem,
        };
        self.with_store(move |s, now| {
            s.append_log(
                soor_log::entry::types::RESTORE_VERIFIED,
                prost::Message::encode_to_vec(&entry),
                now,
            )
            .map(drop)
            .map_err(store_status)
        })
        .await?;
        self.announce();
        Ok(Response::new(Ack {}))
    }

    type RestorePrepareStream = ReceiverStream<Result<RestoreStatus, Status>>;

    async fn restore_prepare(
        &self,
        req: Request<RestorePrepareReq>,
    ) -> Result<Response<Self::RestorePrepareStream>, Status> {
        let agent = self.enrolled(Caller::of(&req)).await?;
        let r = req.into_inner();
        let id = id16(&r.snapshot_id, "snapshot_id")?;
        let (tx, rx) = mpsc::channel(4);
        if r.release {
            // Only the owning lineage may drop a hold. Otherwise one agent
            // could release another machine's hold and let cleanup remove
            // chunks that machine's restore still needs.
            self.with_store(move |s, _| {
                if let Some(meta) = s
                    .list_snapshots(None)
                    .map_err(store_status)?
                    .into_iter()
                    .find(|m| m.snapshot_id == id)
                {
                    let c = s.cluster().map_err(store_status)?;
                    if !c
                        .lineage_members(&c.lineage_of(&agent))
                        .contains(&meta.agent)
                    {
                        return Err(Status::permission_denied(
                            "releasing another machine's restore hold is an admin action",
                        ));
                    }
                    s.release(&id).map_err(store_status)?;
                }
                Ok(())
            })
            .await?;
            return Ok(Response::new(ReceiverStream::new(rx)));
        }
        let dr = self.clone();
        tokio::spawn(async move {
            let r = dr.prepare_restore(agent, id, &tx).await;
            if let Err(st) = r {
                let _ = tx.send(Err(st)).await;
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}
