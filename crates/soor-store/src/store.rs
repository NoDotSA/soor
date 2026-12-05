//! The DR chunk store: segments erasure coded over the DR's data disks, and
//! a `redb` index of chunks, segments, disks, upload sessions and committed
//! snapshots.
//!
//! Durability rule: a chunk is acknowledged only after it is fsynced in
//! every copy of its segment's buffer (on as many disks as the sealed
//! segment may lose, plus one) and its index entry is committed. Sealing
//! writes every shard before the index marks the segment sealed, and only
//! then deletes the buffer copies, so a crash at any point is recovered on
//! open.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use prost::Message;
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use soor_core::retention::Policy;
use soor_core::{ChunkId, ChunkPtr};
use soor_log::hlc::{Clock, Hlc};

pub use crate::Error;
use crate::disk::{self, Candidate, DiskConfig, DiskId, DiskSet, LocalDisk, ShardStore};
use crate::ec::{self, Layout, ShardInfo};
use crate::pb::{ClockState, SegmentRecord, SessionRecord, SnapshotMeta as PbSnapshotMeta};
use crate::segment::{self, BufferWriter, Entry, SegmentId};

/// Backup and stream sessions: 24 h, renewed by every message.
pub const BACKUP_SESSION_MS: u64 = 24 * 60 * 60 * 1000;
/// Seed sessions: 30 days, not renewed.
pub const SEED_SESSION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Concurrent backup sessions per agent (one per snapshot group).
pub const MAX_BACKUP_SESSIONS: usize = 8;
pub const PRIORITIES: usize = 3;
/// File holding the DR's placement seed (32 random bytes).
pub const PLACEMENT_SEED: &str = "placement.seed";
/// Shard indexes checked for leftovers of an interrupted seal.
const MAX_WIDTH: u8 = 32;

/// (chunk ID, storage hash) -> location: every stored copy, so several
/// copies of one ID can coexist and each is found only by its exact bytes.
const CHUNKS: TableDefinition<[u8; 64], [u8; LOC_LEN]> = TableDefinition::new("chunk_copies");
const SEGMENTS: TableDefinition<[u8; 16], &[u8]> = TableDefinition::new("segment_records");
/// disk ID -> missing since (ms), so the dead-disk timeout spans restarts.
const MISSING: TableDefinition<[u8; 16], u64> = TableDefinition::new("missing_disks");
const SESSIONS: TableDefinition<[u8; 16], &[u8]> = TableDefinition::new("sessions");
/// Keys of the pins, staged and manifest tables: 16-byte owner (session
/// or snapshot) || chunk ID || storage hash.
const REF_KEY: usize = 16 + ChunkPtr::KEY_LEN;
const PINS: TableDefinition<[u8; REF_KEY], ()> = TableDefinition::new("pin_copies");
const SNAPSHOTS: TableDefinition<[u8; 16], &[u8]> = TableDefinition::new("snapshots");
/// (session, chunk): chunk IDs an agent staged for its next commit.
const STAGED: TableDefinition<[u8; REF_KEY], ()> = TableDefinition::new("staged_copies");
/// (snapshot, chunk): every chunk a committed snapshot references.
const MANIFESTS: TableDefinition<[u8; REF_KEY], ()> = TableDefinition::new("manifest_copies");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
/// agent (32) || series (16) -> the retention policy applied to the series.
const SERIES: TableDefinition<[u8; 48], &[u8]> = TableDefinition::new("series_policies");
/// snapshot -> until when a restore holds it (ms).
const HOLDS: TableDefinition<[u8; 16], u64> = TableDefinition::new("restore_holds");
const META_CLOCK: &str = "clock";
const META_SCRUB: &str = "scrub";

const SEG_OPEN: u32 = 0;
const SEG_SEALED: u32 = 1;
const SEG_LOST: u32 = 2;
/// No longer in use (compacted away, or never made live); a tombstone.
const SEG_DELETED: u32 = 3;

/// segment id 16 | offset 8 | framed_len 4 | storage_hash 32 | first_seen 8 | priority 1
const LOC_LEN: usize = 69;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreConfig {
    /// Seal a segment once it holds this many bytes.
    pub segment_max_bytes: u64,
    /// Seal a non-empty segment this long after it was opened.
    pub segment_max_age_ms: u64,
    /// Data disks. Empty: the data directory itself is the only disk.
    pub disks: Vec<DiskConfig>,
    /// Total headroom reserve in bytes; `None` uses [`reserve_bytes`].
    pub reserve: Option<u64>,
    /// IANA time zone for retention buckets, the same on every DR.
    pub time_zone: String,
    /// Retention and garbage collection delete nothing when false.
    pub cleanup: bool,
    /// Unreferenced chunks younger than this are never collected.
    pub gc_grace_ms: u64,
    /// Most bytes per second compaction reads and writes.
    pub compaction_rate: u64,
    /// Fill (percent of usable space) at which new uploads stop, by
    /// priority: high, normal, low.
    pub pause_at_percent: [u64; 3],
    /// The scrubber checks every sealed segment once per this period.
    pub scrub_interval_ms: u64,
    /// Most bytes per second the scrubber reads, per healthy disk.
    pub scrub_rate_per_disk: u64,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            segment_max_bytes: 64 * 1024 * 1024,
            segment_max_age_ms: 30_000,
            disks: Vec::new(),
            reserve: None,
            time_zone: "UTC".to_owned(),
            cleanup: true,
            gc_grace_ms: 48 * 60 * 60 * 1000,
            compaction_rate: 100_000_000,
            pause_at_percent: PAUSE_AT_PERCENT,
            scrub_interval_ms: 30 * 24 * 60 * 60 * 1000,
            scrub_rate_per_disk: 50_000_000,
        }
    }
}

/// Outcome for one chunk of a `put_batch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PutResult {
    Stored(ChunkPtr),
    Duplicate(ChunkPtr),
    Rejected(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    Backup = 0,
    Stream = 1,
    Seed = 2,
}

impl SessionKind {
    pub fn from_wire(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::Backup),
            1 => Some(Self::Stream),
            2 => Some(Self::Seed),
            _ => None,
        }
    }
    fn lifetime_ms(self) -> u64 {
        match self {
            Self::Seed => SEED_SESSION_MS,
            Self::Backup | Self::Stream => BACKUP_SESSION_MS,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: [u8; 16],
    pub kind: SessionKind,
    pub priority: u8,
    pub expires_ms: u64,
}

/// What an agent commits.
#[derive(Clone, Debug)]
pub struct CommitInput {
    pub session: [u8; 16],
    pub snapshot_id: [u8; 16],
    pub snapshot_record: ChunkPtr,
    /// The root tree; none for a database log segment.
    pub root: Option<ChunkPtr>,
    pub all_chunks: Vec<ChunkPtr>,
    pub partial: bool,
    pub logical_bytes: u64,
    /// The agent's snapshot group (opaque).
    pub series_id: [u8; 16],
    /// The group's retention policy; `None` uses the priority's default.
    pub retention: Option<Policy>,
}

/// Plaintext metadata of a committed snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotMeta {
    pub snapshot_id: [u8; 16],
    pub agent: [u8; 32],
    pub priority: u8,
    pub committed_at: Hlc,
    pub partial: bool,
    pub root: ChunkPtr,
    pub logical_bytes: u64,
    pub snapshot_record: ChunkPtr,
    pub series_id: [u8; 16],
    pub retention: Policy,
    /// When its upload session opened.
    pub opened_ms: u64,
    /// What was committed: a snapshot, or a database log segment.
    pub kind: CommitKind,
    /// The database of a log segment (empty for snapshots).
    pub database_id: Vec<u8>,
}

/// A snapshot, or one piece of a database's streamed log (committed on a
/// stream session, which stays open; it has no root tree, `root` is its
/// record).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CommitKind {
    #[default]
    Snapshot,
    LogSegment,
}

impl CommitKind {
    pub fn to_wire(self) -> u32 {
        match self {
            Self::Snapshot => 0,
            Self::LogSegment => 1,
        }
    }

    pub fn from_wire(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::Snapshot),
            1 => Some(Self::LogSegment),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub chunks: u64,
    pub sealed_segments: u64,
    pub pins: u64,
    pub sessions: u64,
    pub snapshots: u64,
}

/// Health of one sealed segment's shards.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SegmentHealth {
    /// Shard indexes that are missing or fail their checksum.
    pub bad_shards: Vec<u8>,
    /// Whether the segment can be read (enough good shards, valid content).
    pub readable: bool,
}

/// An open segment: its buffer copies, one per disk.
struct OpenSeg {
    id: SegmentId,
    copies: Vec<(DiskId, BufferWriter)>,
    opened_ms: u64,
}

impl OpenSeg {
    fn len(&self) -> u64 {
        self.copies.first().map_or(0, |(_, w)| w.len())
    }
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn entries(&self) -> Vec<Entry> {
        self.copies
            .first()
            .map(|(_, w)| w.entries().to_vec())
            .unwrap_or_default()
    }
}

/// (control entries count, last control entry key, the fold).
type ClusterCache = (u64, Option<[u8; 52]>, soor_log::cluster::Cluster);

pub struct Store {
    db: Database,
    cfg: StoreConfig,
    open: [Option<OpenSeg>; PRIORITIES],
    clock: Clock,
    disks: DiskSet,
    seed: [u8; 32],
    /// Disks that segments refer to but that are not among the configured
    /// disks (gone at startup, wiped, or removed), and since when.
    absent: HashMap<DiskId, u64>,
    scrub: scrub::Pacer,
    compaction: gc::Pacer,
    tz: jiff::tz::TimeZone,
    probe: Option<space::SpaceProbe>,
    node: [u8; 32],
    signer: Option<std::sync::Arc<soor_core::NodeKey>>,
    /// The cluster fold, and the control entries it was folded from.
    cluster_cache: std::sync::Mutex<Option<ClusterCache>>,
}

// ---- encoding helpers --------------------------------------------------------

struct Loc {
    segment: SegmentId,
    offset: u64,
    framed_len: u32,
    storage_hash: [u8; 32],
}

fn encode_loc(seg: SegmentId, e: &Entry, first_seen: u64, priority: u8) -> [u8; LOC_LEN] {
    let mut b = [0u8; LOC_LEN];
    let mut w = 0usize;
    let mut put = |src: &[u8]| {
        if let Some(dst) = b.get_mut(w..w + src.len()) {
            dst.copy_from_slice(src);
        }
        w += src.len();
    };
    put(&seg.0);
    put(&e.offset.to_le_bytes());
    put(&e.framed_len.to_le_bytes());
    put(&e.storage_hash);
    put(&first_seen.to_le_bytes());
    put(&[priority]);
    b
}

fn arr<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    if let Some(src) = b.get(at..at + N) {
        out.copy_from_slice(src);
    }
    out
}

fn decode_loc(b: &[u8; LOC_LEN]) -> Loc {
    Loc {
        segment: SegmentId(arr(b, 0)),
        offset: u64::from_le_bytes(arr(b, 16)),
        framed_len: u32::from_le_bytes(arr(b, 24)),
        storage_hash: arr(b, 28),
    }
}

fn loc_segment(b: &[u8; LOC_LEN]) -> SegmentId {
    SegmentId(arr(b, 0))
}

fn disk_ids(v: &[Vec<u8>]) -> Vec<DiskId> {
    v.iter().map(|b| DiskId(arr(b, 0))).collect()
}

fn decode_record(b: &[u8]) -> Result<SegmentRecord, Error> {
    SegmentRecord::decode(b).map_err(|_| Error::Corrupt("malformed segment record"))
}

/// `(16-byte prefix, chunk)` key used by the pins, staged and manifest
/// tables.
fn pin_key(prefix: &[u8; 16], chunk: &ChunkPtr) -> [u8; REF_KEY] {
    let mut k = [0u8; REF_KEY];
    k[..16].copy_from_slice(prefix);
    k[16..].copy_from_slice(&chunk.key());
    k
}

/// All keys starting with `prefix`.
fn prefix_range(prefix: &[u8; 16]) -> std::ops::RangeInclusive<[u8; REF_KEY]> {
    let mut lo = [0u8; REF_KEY];
    lo[..16].copy_from_slice(prefix);
    let mut hi = [0xffu8; REF_KEY];
    hi[..16].copy_from_slice(prefix);
    lo..=hi
}

fn chunk_of(key: &[u8; REF_KEY]) -> ChunkPtr {
    ChunkPtr::from_key(&arr(key, 16))
}

fn ptr_of(e: &Entry) -> ChunkPtr {
    ChunkPtr {
        id: e.chunk_id,
        hash: e.storage_hash,
    }
}

fn random16() -> Result<[u8; 16], Error> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|_| Error::Random)?;
    Ok(b)
}

fn check_priority(p: u8) -> Result<usize, Error> {
    let i = usize::from(p);
    if i < PRIORITIES {
        Ok(i)
    } else {
        Err(Error::InvalidPriority)
    }
}

fn decode_session(bytes: &[u8]) -> Result<SessionRecord, Error> {
    SessionRecord::decode(bytes).map_err(|_| Error::Corrupt("malformed session record"))
}

fn to_meta(p: &PbSnapshotMeta) -> Result<SnapshotMeta, Error> {
    let bad = || Error::Corrupt("malformed snapshot metadata");
    let id = |c: &Option<soor_core::catalogue::pb::ChunkPtr>| {
        c.as_ref()
            .and_then(|c| ChunkPtr::try_from(c).ok())
            .ok_or_else(bad)
    };
    Ok(SnapshotMeta {
        snapshot_id: p.snapshot_id.as_slice().try_into().map_err(|_| bad())?,
        agent: p.agent.as_slice().try_into().map_err(|_| bad())?,
        priority: u8::try_from(p.priority).map_err(|_| bad())?,
        committed_at: Hlc {
            wall_ms: p.committed_wall_ms,
            logical: p.committed_logical,
            node: p.committed_node.as_slice().try_into().map_err(|_| bad())?,
        },
        partial: p.partial,
        root: id(&p.root)?,
        logical_bytes: p.logical_bytes,
        snapshot_record: id(&p.snapshot_record)?,
        series_id: p.series_id.as_slice().try_into().map_err(|_| bad())?,
        retention: p.retention.map(Policy::from).ok_or_else(bad)?,
        opened_ms: p.opened_ms,
        kind: CommitKind::from_wire(p.kind).ok_or_else(bad)?,
        database_id: p.database_id.clone(),
    })
}

/// Reads the placement seed, creating it on first use.
fn placement_seed(dir: &Path) -> Result<[u8; 32], Error> {
    let path = dir.join(PLACEMENT_SEED);
    if !path.exists() {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| Error::Random)?;
        soor_core::secret_file::create(&path, &seed)?;
    }
    Ok(*soor_core::secret_file::read(&path)?)
}

/// Headroom kept free for rebuilds and cleanup. With 3 or more disks: the
/// larger of 10 % of all capacity and the largest disk (so one disk's
/// rebuild fits), at most 30 %. With 1 or 2 disks nothing is rebuilt onto
/// other disks, so 10 %.
pub fn reserve_bytes(capacities: &[u64]) -> u64 {
    let total: u64 = capacities.iter().sum();
    if capacities.len() <= 2 {
        return total / 10;
    }
    let largest = capacities.iter().copied().max().unwrap_or(0);
    (total / 10).max(largest).min(total / 10 * 3)
}

fn shards_dir(root: &Path) -> PathBuf {
    root.join("soor").join("shards")
}

mod gc;
mod index_snapshot;
mod legal;
mod log;
mod rebuild;
mod rekey;
mod repair;
mod replica;
mod retention;
mod scrub;
mod space;
mod versions;
pub use gc::{CompactReport, GcReport};
pub use index_snapshot::{IndexSnapshotReport, RestoreReport};
pub use legal::LegalReport;
pub use log::PeerEntry;
pub use rebuild::{RebuildReport, SweepReport};
pub use rekey::{REKEY_STAGED_MS, RekeyInput, StagedRekey, list_hash};
pub use replica::{Announced, announced};
pub use retention::{
    Candidate as RetentionCandidate, LOG_MARGIN_MS, PendingShrink, kept_snapshots,
};
pub use scrub::ScrubReport;
pub use space::{ALERT_AT_PERCENT, Fill, PAUSE_AT_PERCENT, SpaceProbe};

// ---- the store ---------------------------------------------------------------

impl Store {
    /// The open-segment slot for a validated priority index.
    fn slot(&mut self, slot: usize) -> Result<&mut Option<OpenSeg>, Error> {
        self.open.get_mut(slot).ok_or(Error::InvalidPriority)
    }

    fn slot_ref(&self, slot: usize) -> Option<&OpenSeg> {
        self.open.get(slot).and_then(Option::as_ref)
    }

    /// Opens (or creates) the store in `dir` (`dir/index.redb`, the placement
    /// seed, and the data disks of `cfg`; with none configured, `dir` itself
    /// is the only disk). Recovers open segments left by a crash.
    pub fn open(dir: &Path, node: [u8; 32], cfg: StoreConfig, now_ms: u64) -> Result<Self, Error> {
        let tz = jiff::tz::TimeZone::get(&cfg.time_zone)
            .map_err(|_| Error::InvalidConfig("unknown time zone"))?;
        std::fs::create_dir_all(dir)?;
        let db = Database::create(dir.join("index.redb"))?;
        let (clock_state, missing) = {
            let tx = db.begin_write()?;
            for t in [SESSIONS, SNAPSHOTS, SEGMENTS] {
                tx.open_table(t)?;
            }
            tx.open_table(CHUNKS)?;
            tx.open_table(MISSING)?;
            tx.open_table(SERIES)?;
            tx.open_table(log::LOG)?;
            tx.open_table(log::LOG_MEMBERSHIP)?;
            tx.open_table(replica::CURSORS)?;
            tx.open_table(versions::VERSIONS)?;
            tx.open_table(retention::PENDING_SHRINKS)?;
            for t in [PINS, STAGED, MANIFESTS] {
                tx.open_table(t)?;
            }
            Self::open_rekey_tables(&tx)?;
            let state = {
                let meta = tx.open_table(META)?;
                meta.get(META_CLOCK)?
                    .map(|v| ClockState::decode(v.value()))
                    .transpose()
                    .map_err(|_| Error::Corrupt("malformed clock state"))?
            };
            let missing: HashMap<DiskId, u64> = {
                let t = tx.open_table(MISSING)?;
                let mut m = HashMap::new();
                for row in t.iter()? {
                    let (k, v) = row?;
                    m.insert(DiskId(k.value()), v.value());
                }
                m
            };
            tx.commit()?;
            (state, missing)
        };
        let clock = match clock_state {
            Some(c) => Clock::restore(
                node,
                Hlc {
                    wall_ms: c.wall_ms,
                    logical: c.logical,
                    node,
                },
            ),
            None => Clock::new(node),
        };
        let seed = placement_seed(dir)?;
        let configs = if cfg.disks.is_empty() {
            // The data directory is the DR's own: label it on first use.
            let own = LocalDisk::new(dir);
            if own.read_label()?.is_none() {
                DiskSet::open(node, &[], &HashMap::new(), now_ms)
                    .add(dir, None, dir, true, now_ms)?;
            }
            vec![DiskConfig {
                path: dir.to_path_buf(),
                enclosure: None,
            }]
        } else {
            cfg.disks.clone()
        };
        let disks = DiskSet::open(node, &configs, &missing, now_ms);
        let absent = missing
            .into_iter()
            .filter(|(id, _)| disks.get(id).is_none())
            .collect();
        let mut store = Self {
            db,
            cfg,
            open: [None, None, None],
            clock,
            disks,
            seed,
            absent,
            scrub: scrub::Pacer::default(),
            compaction: gc::Pacer::default(),
            tz,
            probe: None,
            node,
            signer: None,
            cluster_cache: std::sync::Mutex::new(None),
        };
        if store.index_lost()? {
            store.restore_index(now_ms)?;
        }
        store.recover(now_ms)?;
        Ok(store)
    }

    pub fn disks(&self) -> &DiskSet {
        &self.disks
    }

    /// Re-checks the disks (missing, returned, dead) and persists missing
    /// times. Returns the disks whose state changed.
    pub fn refresh_disks(&mut self, now_ms: u64) -> Result<Vec<(usize, disk::DiskState)>, Error> {
        let changed = self.disks.refresh(now_ms);
        let disks = &self.disks;
        self.absent.retain(|id, _| disks.get(id).is_none());
        self.save_missing()?;
        Ok(changed)
    }

    /// Persists when each missing or absent disk was last seen.
    fn save_missing(&self) -> Result<(), Error> {
        let mut missing = self.disks.missing_since();
        missing.extend(self.absent.iter().map(|(k, v)| (*k, *v)));
        let tx = self.db.begin_write()?;
        {
            let mut t = tx.open_table(MISSING)?;
            t.retain(|_, _| false)?;
            for (id, since) in missing {
                t.insert(id.0, since)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// An admin declares a disk dead, including one no longer configured.
    pub fn mark_disk_dead(&mut self, id: &DiskId) -> Result<(), Error> {
        if self.disks.get(id).is_some() {
            self.disks.mark_dead(id);
        } else {
            // Absent since the beginning of time: past any timeout.
            self.absent.insert(*id, 0);
            self.save_missing()?;
        }
        Ok(())
    }

    fn disk_root(&self, id: &DiskId) -> Option<PathBuf> {
        self.disks
            .get(id)
            .filter(|d| d.is_healthy())
            .map(|d| d.config.path.clone())
    }

    /// Healthy disks with their placement weight: free space, less the
    /// disk's share of the reserve unless `use_reserve` (rebuilds may use
    /// it; new backups may not).
    fn candidates(&mut self, now_ms: u64, use_reserve: bool) -> Vec<Candidate> {
        let mut seen: Vec<(DiskId, Option<String>, disk::Space)> = Vec::new();
        let mut failed = Vec::new();
        for d in self.disks.healthy() {
            let Some(id) = d.id else { continue };
            match self.space_of(d) {
                Ok(s) => seen.push((id, d.config.enclosure.clone(), s)),
                Err(_) => failed.push(id),
            }
        }
        for id in failed {
            self.disks.note_io_error(&id, now_ms);
        }
        let caps: Vec<u64> = seen.iter().map(|(_, _, s)| s.total).collect();
        let total: u64 = caps.iter().sum();
        let reserve = if use_reserve {
            0
        } else {
            self.cfg.reserve.unwrap_or_else(|| reserve_bytes(&caps))
        };
        seen.into_iter()
            .map(|(id, enclosure, s)| {
                let share = if total == 0 {
                    0
                } else {
                    (u128::from(reserve) * u128::from(s.total) / u128::from(total)) as u64
                };
                Candidate {
                    id,
                    weight: s.available.saturating_sub(share),
                    enclosure,
                }
            })
            .collect()
    }

    fn save_record(&self, id: SegmentId, r: &SegmentRecord) -> Result<(), Error> {
        let tx = self.db.begin_write()?;
        tx.open_table(SEGMENTS)?
            .insert(id.0, r.encode_to_vec().as_slice())?;
        tx.commit()?;
        Ok(())
    }

    fn record(&self, id: SegmentId) -> Result<Option<SegmentRecord>, Error> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(SEGMENTS)?;
        t.get(id.0)?.map(|v| decode_record(v.value())).transpose()
    }

    /// Reconciles segments marked open in the index with their buffer copies.
    fn recover(&mut self, now_ms: u64) -> Result<(), Error> {
        let open_segments: Vec<(SegmentId, SegmentRecord)> = {
            let tx = self.db.begin_read()?;
            let t = tx.open_table(SEGMENTS)?;
            let mut v = Vec::new();
            for row in t.iter()? {
                let (k, rec) = row?;
                let rec = decode_record(rec.value())?;
                if rec.state == SEG_OPEN {
                    v.push((SegmentId(k.value()), rec));
                }
            }
            v
        };
        let mut by_priority = open_segments;
        by_priority.sort_by_key(|(_, r)| (r.priority, r.opened_ms));
        for (seg, rec) in by_priority {
            let priority = u8::try_from(rec.priority).map_err(|_| Error::InvalidPriority)?;
            let mut copies: Vec<(DiskId, BufferWriter)> = Vec::new();
            for disk in disk_ids(&rec.buffer_disks) {
                let Some(root) = self.disk_root(&disk) else {
                    continue;
                };
                if let Ok(w) = BufferWriter::recover(&shards_dir(&root), seg) {
                    copies.push((disk, w));
                }
            }
            // Acknowledged chunks are in every copy; the longest copy also
            // holds anything written but not yet acknowledged.
            copies.sort_by_key(|(_, w)| std::cmp::Reverse(w.len()));
            if copies.is_empty() {
                let mut lost = rec.clone();
                lost.state = SEG_LOST;
                self.save_record(seg, &lost)?;
                continue;
            }
            let primary_len = copies.first().map_or(0, |(_, w)| w.len());
            let mut primary = copies.remove(0);
            let bytes = primary.1.bytes()?;
            let mut fixed = vec![primary];
            for (disk, w) in copies {
                if w.len() == primary_len {
                    fixed.push((disk, w));
                    continue;
                }
                w.remove()?;
                if let Some(root) = self.disk_root(&disk) {
                    let mut fresh = BufferWriter::create(&shards_dir(&root), seg)?;
                    let (entries, _) = segment::scan_frames(&bytes);
                    for e in entries {
                        let start = e.offset as usize;
                        let end = start + e.framed_len as usize;
                        if let Some(frame) = bytes.get(start..end) {
                            fresh.append(frame)?;
                        }
                    }
                    fresh.sync()?;
                    fixed.push((disk, fresh));
                }
            }
            let entries = fixed
                .first()
                .map(|(_, w)| w.entries().to_vec())
                .unwrap_or_default();
            self.index_entries(seg, &entries, priority, now_ms)?;
            {
                let tx = self.db.begin_write()?;
                log::index_log_frames(&tx, &bytes, &entries)?;
                tx.commit()?;
            }
            let mut rec = rec;
            rec.buffer_disks = fixed.iter().map(|(d, _)| d.0.to_vec()).collect();
            self.save_record(seg, &rec)?;
            let slot = check_priority(priority)?;
            if self.slot_ref(slot).is_some() {
                self.seal_slot(slot, priority, now_ms)?;
            }
            *self.slot(slot)? = Some(OpenSeg {
                id: seg,
                copies: fixed,
                opened_ms: rec.opened_ms,
            });
        }
        Ok(())
    }

    /// Adds index entries for chunks found in a segment that the index does
    /// not know yet (each exact copy is indexed once).
    fn index_entries(
        &mut self,
        seg: SegmentId,
        entries: &[Entry],
        priority: u8,
        now_ms: u64,
    ) -> Result<(), Error> {
        let stamp = self.clock.tick(now_ms);
        let tx = self.db.begin_write()?;
        {
            let mut t = tx.open_table(CHUNKS)?;
            for e in entries {
                let key = ptr_of(e).key();
                if t.get(&key)?.is_none() {
                    t.insert(&key, encode_loc(seg, e, stamp.wall_ms, priority))?;
                }
            }
        }
        self.save_clock(&tx)?;
        tx.commit()?;
        Ok(())
    }

    fn save_clock(&self, tx: &redb::WriteTransaction) -> Result<(), Error> {
        let now = self.clock.last();
        let state = ClockState {
            wall_ms: now.wall_ms,
            logical: now.logical,
        };
        tx.open_table(META)?
            .insert(META_CLOCK, state.encode_to_vec().as_slice())?;
        Ok(())
    }

    /// Seals the open segment of `slot`: erasure codes it onto disks chosen
    /// by placement, records it sealed, then deletes its buffer copies. On
    /// failure the segment stays open.
    fn seal_slot(&mut self, slot: usize, priority: u8, now_ms: u64) -> Result<(), Error> {
        let Some(seg) = self.slot(slot)?.as_mut() else {
            return Ok(());
        };
        if seg.is_empty() {
            return Ok(());
        }
        let id = seg.id;
        let opened_ms = seg.opened_ms;
        let entries = seg.entries();
        let mut chunks = None;
        for (_, w) in &mut seg.copies {
            if let Ok(b) = w.bytes() {
                chunks = Some(b);
                break;
            }
        }
        let chunks = chunks.ok_or(Error::Corrupt("no readable buffer copy"))?;
        let logical = segment::logical_segment(id, &chunks, &entries)?;

        let candidates = self.candidates(now_ms, false);
        let layout = Layout::for_disks(candidates.iter().filter(|c| c.weight > 0).count())
            .ok_or(Error::NoSpace("no disk can take a segment"))?;
        let disks = disk::place(&self.seed, id, &candidates, layout.width())
            .ok_or(Error::NoSpace("not enough disks with free space"))?;
        // Leftovers of an earlier, interrupted seal of this segment.
        for d in self.disks.healthy() {
            for i in 0..MAX_WIDTH {
                let name = disk::shard_name(id, i);
                if d.store.exists(&name) {
                    d.store.delete(&name)?;
                }
            }
        }
        let shards = ec::encode(layout, &logical)?;
        let shard_size = u32::try_from(layout.shard_size(logical.len()))
            .map_err(|_| Error::Corrupt("shard too large"))?;
        for (i, (bytes, disk)) in shards.iter().zip(&disks).enumerate() {
            let index = u8::try_from(i).map_err(|_| Error::Corrupt("too many shards"))?;
            let file = ec::shard_file(
                &ShardInfo {
                    segment: id,
                    layout,
                    index,
                    shard_size,
                    logical_len: logical.len() as u64,
                },
                bytes,
            )?;
            let d = self
                .disks
                .get(disk)
                .ok_or(Error::Corrupt("placement chose an unknown disk"))?;
            if let Err(e) = d.store.put(&disk::shard_name(id, index), &file) {
                self.disks.note_io_error(disk, now_ms);
                return Err(e);
            }
        }
        self.save_record(
            id,
            &SegmentRecord {
                state: SEG_SEALED,
                priority: u32::from(priority),
                opened_ms,
                buffer_disks: Vec::new(),
                k: u32::from(layout.k),
                m: u32::from(layout.m),
                logical_len: logical.len() as u64,
                shard_size,
                shard_disks: disks.iter().map(|d| d.0.to_vec()).collect(),
            },
        )?;
        if let Some(seg) = self.slot(slot)?.take() {
            for (_, w) in seg.copies {
                let _ = w.remove();
            }
        }
        Ok(())
    }

    /// The open segment for `priority`, created if needed: a buffer copy on
    /// as many disks as a sealed segment may lose, plus one.
    fn writer_for(
        &mut self,
        slot: usize,
        priority: u8,
        now_ms: u64,
    ) -> Result<&mut OpenSeg, Error> {
        if self.slot_ref(slot).is_none() {
            let id = SegmentId(random16()?);
            let candidates = self.candidates(now_ms, false);
            let usable = candidates.iter().filter(|c| c.weight > 0).count();
            let layout =
                Layout::for_disks(usable).ok_or(Error::NoSpace("no disk can take new data"))?;
            let copies = (usize::from(layout.m) + 1).min(usable);
            let disks = disk::place(&self.seed, id, &candidates, copies)
                .ok_or(Error::NoSpace("not enough disks with free space"))?;
            let mut writers = Vec::with_capacity(disks.len());
            for d in &disks {
                let root = self
                    .disk_root(d)
                    .ok_or(Error::Corrupt("placement chose an unknown disk"))?;
                match BufferWriter::create(&shards_dir(&root), id) {
                    Ok(w) => writers.push((*d, w)),
                    Err(e) => {
                        self.disks.note_io_error(d, now_ms);
                        for (_, w) in writers {
                            let _ = w.remove();
                        }
                        return Err(e);
                    }
                }
            }
            self.save_record(
                id,
                &SegmentRecord {
                    state: SEG_OPEN,
                    priority: u32::from(priority),
                    opened_ms: now_ms,
                    buffer_disks: disks.iter().map(|d| d.0.to_vec()).collect(),
                    ..SegmentRecord::default()
                },
            )?;
            *self.slot(slot)? = Some(OpenSeg {
                id,
                copies: writers,
                opened_ms: now_ms,
            });
        }
        self.slot(slot)?
            .as_mut()
            .ok_or(Error::Corrupt("open segment vanished"))
    }

    /// Syncs every buffer copy and commits pending index entries.
    fn flush(
        &mut self,
        slot: usize,
        pending: &mut Vec<(SegmentId, Entry)>,
        priority: u8,
        now_ms: u64,
    ) -> Result<(), Error> {
        if let Some(seg) = self.slot(slot)?.as_mut() {
            for (_, w) in &mut seg.copies {
                w.sync()?;
            }
        }
        if pending.is_empty() {
            return Ok(());
        }
        let stamp = self.clock.tick(now_ms);
        let tx = self.db.begin_write()?;
        {
            let mut t = tx.open_table(CHUNKS)?;
            for (seg, e) in pending.iter() {
                t.insert(
                    &ptr_of(e).key(),
                    encode_loc(*seg, e, stamp.wall_ms, priority),
                )?;
            }
        }
        self.save_clock(&tx)?;
        tx.commit()?;
        pending.clear();
        Ok(())
    }

    /// Validates and stores framed chunks. Returns after they are durable.
    /// A copy is a duplicate only if exactly those bytes are stored; another
    /// copy of the same chunk ID is stored next to it.
    pub fn put_batch(
        &mut self,
        chunks: &[&[u8]],
        priority: u8,
        now_ms: u64,
    ) -> Result<Vec<PutResult>, Error> {
        let ptrs = chunks.iter().map(|c| ChunkPtr::of_framed(c)).collect();
        self.put_inner(chunks, ptrs, priority, now_ms, false)
    }

    /// Like [`Store::put_batch`] for chunks whose pointers the caller
    /// already worked out with [`ChunkPtr::of_framed`] (outside the store
    /// lock, in parallel): `ptrs[i]` must be that of `chunks[i]`.
    pub fn put_batch_known(
        &mut self,
        chunks: &[&[u8]],
        ptrs: &[ChunkPtr],
        priority: u8,
        now_ms: u64,
    ) -> Result<Vec<PutResult>, Error> {
        if chunks.len() != ptrs.len() {
            return Err(Error::Corrupt("one pointer per chunk"));
        }
        let ptrs = ptrs.iter().copied().map(Ok).collect();
        self.put_inner(chunks, ptrs, priority, now_ms, false)
    }

    /// Like [`Store::put_batch`], but writes every copy even when the index
    /// knows it, and points the index at the new one: for copies whose
    /// stored bytes were lost and came back from a peer.
    pub fn replace_copies(
        &mut self,
        chunks: &[&[u8]],
        priority: u8,
        now_ms: u64,
    ) -> Result<Vec<PutResult>, Error> {
        let ptrs = chunks.iter().map(|c| ChunkPtr::of_framed(c)).collect();
        self.put_inner(chunks, ptrs, priority, now_ms, true)
    }

    fn put_inner(
        &mut self,
        chunks: &[&[u8]],
        ptrs: Vec<Result<ChunkPtr, soor_core::Error>>,
        priority: u8,
        now_ms: u64,
        replace: bool,
    ) -> Result<Vec<PutResult>, Error> {
        let slot = check_priority(priority)?;
        let known: HashSet<ChunkPtr> = {
            let tx = self.db.begin_read()?;
            let t = tx.open_table(CHUNKS)?;
            let mut s = HashSet::new();
            for p in ptrs.iter().flatten() {
                if t.get(&p.key())?.is_some() {
                    s.insert(*p);
                }
            }
            s
        };
        // Only new data needs room; duplicates are acknowledged when full.
        if ptrs
            .iter()
            .any(|p| p.as_ref().is_ok_and(|p| replace || !known.contains(p)))
        {
            self.check_room(priority)?;
        }
        let mut seen = HashSet::new();
        let mut pending = Vec::new();
        let mut results = Vec::with_capacity(chunks.len());
        for (c, ptr) in chunks.iter().zip(ptrs) {
            let ptr = match ptr {
                Ok(p) => p,
                Err(e) => {
                    results.push(PutResult::Rejected(e.to_string()));
                    continue;
                }
            };
            if (known.contains(&ptr) && !replace) || !seen.insert(ptr) {
                results.push(PutResult::Duplicate(ptr));
                continue;
            }
            let max = self.cfg.segment_max_bytes;
            let full = self
                .slot_ref(slot)
                .is_some_and(|s| !s.is_empty() && s.len() + c.len() as u64 > max);
            if full {
                self.flush(slot, &mut pending, priority, now_ms)?;
                self.seal_slot(slot, priority, now_ms)?;
            }
            let seg = self.writer_for(slot, priority, now_ms)?;
            let mut entry = None;
            for (_, w) in &mut seg.copies {
                entry = Some(w.append(c)?);
            }
            let id = seg.id;
            let entry = entry.ok_or(Error::Corrupt("open segment without copies"))?;
            pending.push((id, entry));
            results.push(PutResult::Stored(ptr));
        }
        self.flush(slot, &mut pending, priority, now_ms)?;
        self.maybe_seal(now_ms)?;
        Ok(results)
    }

    /// Seals open segments that are full or older than the age limit.
    pub fn maybe_seal(&mut self, now_ms: u64) -> Result<(), Error> {
        for slot in 0..PRIORITIES {
            let due = self.slot_ref(slot).is_some_and(|s| {
                !s.is_empty()
                    && (s.len() >= self.cfg.segment_max_bytes
                        || now_ms.saturating_sub(s.opened_ms) >= self.cfg.segment_max_age_ms)
            });
            if due {
                let priority = u8::try_from(slot).map_err(|_| Error::InvalidPriority)?;
                self.seal_slot(slot, priority, now_ms)?;
            }
        }
        Ok(())
    }

    /// Whether exactly these copies are stored.
    pub fn has(&self, ptrs: &[ChunkPtr]) -> Result<Vec<bool>, Error> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(CHUNKS)?;
        ptrs.iter()
            .map(|p| Ok(t.get(&p.key())?.is_some()))
            .collect()
    }

    /// How many copies of one chunk ID are stored (diagnostics).
    pub fn copies_of(&self, id: &ChunkId) -> Result<usize, Error> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(CHUNKS)?;
        let mut lo = [0u8; 64];
        lo[..32].copy_from_slice(id.as_bytes());
        let mut hi = [0xffu8; 64];
        hi[..32].copy_from_slice(id.as_bytes());
        let mut n = 0;
        for row in t.range(lo..=hi)? {
            row?;
            n += 1;
        }
        Ok(n)
    }

    /// Reads exactly this copy, verifying its storage hash.
    pub fn get(&self, ptr: &ChunkPtr) -> Result<Option<Vec<u8>>, Error> {
        let loc = {
            let tx = self.db.begin_read()?;
            let t = tx.open_table(CHUNKS)?;
            match t.get(&ptr.key())? {
                Some(v) => decode_loc(&v.value()),
                None => return Ok(None),
            }
        };
        let rec = self
            .record(loc.segment)?
            .ok_or(Error::Corrupt("chunk in an unknown segment"))?;
        match rec.state {
            SEG_OPEN => self.read_open(&rec, &loc).map(Some),
            SEG_SEALED => self.read_sealed(loc.segment, &rec, &loc).map(Some),
            _ => Err(Error::Corrupt("the chunk's segment is lost")),
        }
    }

    fn read_open(&self, rec: &SegmentRecord, loc: &Loc) -> Result<Vec<u8>, Error> {
        for disk in disk_ids(&rec.buffer_disks) {
            let Some(root) = self.disk_root(&disk) else {
                continue;
            };
            let path = segment::buffer_path(&shards_dir(&root), loc.segment);
            let read = (|| -> Result<Vec<u8>, Error> {
                use std::io::{Read, Seek, SeekFrom};
                let mut f = std::fs::File::open(&path)?;
                f.seek(SeekFrom::Start(loc.offset))?;
                let mut buf = vec![0u8; loc.framed_len as usize];
                f.read_exact(&mut buf)?;
                segment::check_chunk(&buf, &loc.storage_hash)?;
                Ok(buf)
            })();
            if let Ok(b) = read {
                return Ok(b);
            }
        }
        Err(Error::Corrupt("no buffer copy holds the chunk"))
    }

    /// Reads a chunk from the data shards covering it; if any of them is
    /// missing or damaged, rebuilds the segment from any k shards.
    fn read_sealed(&self, id: SegmentId, rec: &SegmentRecord, loc: &Loc) -> Result<Vec<u8>, Error> {
        let size = u64::from(rec.shard_size);
        let disks = disk_ids(&rec.shard_disks);
        let end = loc.offset + u64::from(loc.framed_len);
        if size == 0 || end > rec.logical_len {
            return Err(Error::Corrupt("chunk outside its segment"));
        }
        let direct = (|| -> Result<Vec<u8>, Error> {
            let mut out = Vec::with_capacity(loc.framed_len as usize);
            let mut pos = loc.offset;
            while pos < end {
                let i = u8::try_from(pos / size).map_err(|_| Error::Corrupt("bad offset"))?;
                let within = pos % size;
                let n = (size - within).min(end - pos);
                let disk = disks
                    .get(usize::from(i))
                    .ok_or(Error::Corrupt("no disk for shard"))?;
                let d = self
                    .disks
                    .get(disk)
                    .filter(|d| d.is_healthy())
                    .ok_or(Error::Corrupt("shard disk unavailable"))?;
                out.extend(
                    d.store
                        .read_range(&disk::shard_name(id, i), within, n as usize)?,
                );
                pos += n;
            }
            segment::check_chunk(&out, &loc.storage_hash)?;
            Ok(out)
        })();
        if let Ok(b) = direct {
            return Ok(b);
        }
        let logical = self.rebuild_logical(id, rec)?.0;
        let start = loc.offset as usize;
        let chunk = logical
            .get(start..start + loc.framed_len as usize)
            .ok_or(Error::Corrupt("chunk outside its segment"))?
            .to_vec();
        segment::check_chunk(&chunk, &loc.storage_hash)?;
        Ok(chunk)
    }

    /// Reads every shard it can, verifies each, and rebuilds the logical
    /// segment. Returns it with the indexes of shards that were bad.
    fn rebuild_logical(
        &self,
        id: SegmentId,
        rec: &SegmentRecord,
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let layout = Layout::new(
            u8::try_from(rec.k).map_err(|_| Error::Corrupt("bad layout"))?,
            u8::try_from(rec.m).map_err(|_| Error::Corrupt("bad layout"))?,
        )?;
        let disks = disk_ids(&rec.shard_disks);
        let mut shards: Vec<Option<Vec<u8>>> = vec![None; layout.width()];
        let mut bad = Vec::new();
        for (i, slot) in shards.iter_mut().enumerate() {
            let index = u8::try_from(i).map_err(|_| Error::Corrupt("bad layout"))?;
            let got = disks.get(i).and_then(|disk| {
                let d = self.disks.get(disk).filter(|d| d.is_healthy())?;
                let file = d.store.read(&disk::shard_name(id, index)).ok()?;
                let (info, bytes) = ec::open_shard(&file).ok()?;
                (info.segment == id && info.index == index && info.layout == layout)
                    .then(|| bytes.to_vec())
            });
            if got.is_none() {
                bad.push(index);
            }
            *slot = got;
        }
        ec::reconstruct(layout, &mut shards)?;
        let len = usize::try_from(rec.logical_len).map_err(|_| Error::Corrupt("bad length"))?;
        Ok((ec::join(layout, &shards, len)?, bad))
    }

    /// Checks a sealed segment: every shard's checksum and footer, and that
    /// the rebuilt segment is valid.
    pub fn verify_segment(&self, id: SegmentId) -> Result<SegmentHealth, Error> {
        let rec = self.record(id)?.ok_or(Error::NotFound)?;
        if rec.state != SEG_SEALED {
            return Err(Error::NotFound);
        }
        match self.rebuild_logical(id, &rec) {
            Ok((logical, bad)) => Ok(SegmentHealth {
                readable: segment::parse_logical(id, &logical).is_ok(),
                bad_shards: bad,
            }),
            Err(Error::Unrecoverable) => Ok(SegmentHealth {
                readable: false,
                bad_shards: (0..u8::try_from(rec.k + rec.m).unwrap_or(0)).collect(),
            }),
            Err(e) => Err(e),
        }
    }

    /// Paths of an open segment's buffer copies (diagnostics and tests).
    pub fn buffer_paths(&self, id: SegmentId) -> Result<Vec<PathBuf>, Error> {
        let rec = self.record(id)?.ok_or(Error::NotFound)?;
        Ok(disk_ids(&rec.buffer_disks)
            .iter()
            .filter_map(|d| self.disk_root(d))
            .map(|root| segment::buffer_path(&shards_dir(&root), id))
            .collect())
    }

    /// The disks holding a sealed segment's shards, by shard index.
    pub fn shard_disks(&self, id: SegmentId) -> Result<Vec<DiskId>, Error> {
        let rec = self.record(id)?.ok_or(Error::NotFound)?;
        Ok(disk_ids(&rec.shard_disks))
    }

    pub fn open_segments(&self) -> [Option<SegmentId>; PRIORITIES] {
        [0, 1, 2].map(|i| self.slot_ref(i).map(|s| s.id))
    }

    pub fn sealed_segments(&self) -> Result<Vec<SegmentId>, Error> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(SEGMENTS)?;
        let mut v = Vec::new();
        for row in t.iter()? {
            let (k, rec) = row?;
            if decode_record(rec.value())?.state == SEG_SEALED {
                v.push(SegmentId(k.value()));
            }
        }
        Ok(v)
    }

    pub fn stats(&self) -> Result<Stats, Error> {
        let tx = self.db.begin_read()?;
        let sealed = self.sealed_segments()?.len() as u64;
        Ok(Stats {
            chunks: tx.open_table(CHUNKS)?.len()?,
            sealed_segments: sealed,
            pins: tx.open_table(PINS)?.len()?,
            sessions: tx.open_table(SESSIONS)?.len()?,
            snapshots: tx.open_table(SNAPSHOTS)?.len()?,
        })
    }

    /// The segment a chunk lives in (for tests and diagnostics).
    pub fn segment_of(&self, ptr: &ChunkPtr) -> Result<Option<SegmentId>, Error> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(CHUNKS)?;
        Ok(t.get(&ptr.key())?.map(|v| loc_segment(&v.value())))
    }

    // ---- sessions ------------------------------------------------------------

    fn load_session(&self, id: &[u8; 16]) -> Result<Option<SessionRecord>, Error> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(SESSIONS)?;
        t.get(id)?.map(|v| decode_session(v.value())).transpose()
    }

    fn info(id: [u8; 16], r: &SessionRecord) -> Result<SessionInfo, Error> {
        Ok(SessionInfo {
            id,
            kind: SessionKind::from_wire(r.kind).ok_or(Error::Corrupt("unknown session kind"))?,
            priority: u8::try_from(r.priority)
                .map_err(|_| Error::Corrupt("bad session priority"))?,
            expires_ms: r.expires_ms,
        })
    }

    fn save_session(&self, id: &[u8; 16], r: &SessionRecord) -> Result<(), Error> {
        let tx = self.db.begin_write()?;
        tx.open_table(SESSIONS)?
            .insert(id, r.encode_to_vec().as_slice())?;
        tx.commit()?;
        Ok(())
    }

    /// Opens an upload session, or resumes `resume` if it is still valid and
    /// belongs to this agent.
    pub fn open_session(
        &mut self,
        agent: [u8; 32],
        kind: SessionKind,
        priority: u8,
        database_id: &[u8],
        resume: Option<[u8; 16]>,
        now_ms: u64,
    ) -> Result<SessionInfo, Error> {
        check_priority(priority)?;
        self.check_room(priority)?;
        if kind == SessionKind::Stream && database_id.is_empty() {
            return Err(Error::InvalidSession("stream sessions need a database ID"));
        }
        if let Some(id) = resume
            && let Some(r) = self.load_session(&id)?
            && r.agent == agent
            && r.kind == kind as u32
            && r.expires_ms > now_ms
        {
            return self.touch_session(agent, &id, now_ms);
        }

        let active: Vec<SessionRecord> = {
            let tx = self.db.begin_read()?;
            let t = tx.open_table(SESSIONS)?;
            let mut v = Vec::new();
            for row in t.iter()? {
                let r = decode_session(row?.1.value())?;
                if r.agent == agent && r.expires_ms > now_ms && r.kind == kind as u32 {
                    v.push(r);
                }
            }
            v
        };
        let over = match kind {
            SessionKind::Backup => active.len() >= MAX_BACKUP_SESSIONS,
            SessionKind::Seed => !active.is_empty(),
            SessionKind::Stream => active.iter().any(|r| r.database_id == database_id),
        };
        if over {
            return Err(Error::SessionLimit);
        }
        let id = random16()?;
        let r = SessionRecord {
            agent: agent.to_vec(),
            kind: kind as u32,
            priority: u32::from(priority),
            expires_ms: now_ms + kind.lifetime_ms(),
            database_id: database_id.to_vec(),
            created_ms: now_ms,
        };
        self.save_session(&id, &r)?;
        Self::info(id, &r)
    }

    /// Validates a session for `agent` and renews it (seed sessions keep
    /// their fixed expiry).
    pub fn touch_session(
        &mut self,
        agent: [u8; 32],
        id: &[u8; 16],
        now_ms: u64,
    ) -> Result<SessionInfo, Error> {
        let mut r = self.load_session(id)?.ok_or(Error::SessionUnknown)?;
        if r.agent != agent {
            return Err(Error::SessionUnknown);
        }
        if r.expires_ms <= now_ms {
            return Err(Error::SessionExpired);
        }
        if r.kind != SessionKind::Seed as u32 {
            r.expires_ms = now_ms + BACKUP_SESSION_MS;
            self.save_session(id, &r)?;
        }
        Self::info(*id, &r)
    }

    /// Pins chunks to a session (chunks reported present or uploaded in it).
    pub fn pin(
        &mut self,
        agent: [u8; 32],
        id: &[u8; 16],
        chunks: &[ChunkPtr],
        now_ms: u64,
    ) -> Result<(), Error> {
        self.touch_session(agent, id, now_ms)?;
        let tx = self.db.begin_write()?;
        {
            let mut t = tx.open_table(PINS)?;
            for c in chunks {
                t.insert(pin_key(id, c), ())?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// A session's details if it belongs to `agent` and has not expired,
    /// without renewing it (reads only).
    pub fn check_session(
        &self,
        agent: [u8; 32],
        id: &[u8; 16],
        now_ms: u64,
    ) -> Result<SessionInfo, Error> {
        let r = self.load_session(id)?.ok_or(Error::SessionUnknown)?;
        if r.agent != agent {
            return Err(Error::SessionUnknown);
        }
        if r.expires_ms <= now_ms {
            return Err(Error::SessionExpired);
        }
        Self::info(*id, &r)
    }

    /// Pins chunks to several sessions in one transaction, renewing each
    /// (group commit for many uploads at once). A session that is unknown,
    /// another agent's or expired fails the whole call; check them first.
    pub fn pin_many(
        &mut self,
        items: &[([u8; 32], [u8; 16], Vec<ChunkPtr>)],
        now_ms: u64,
    ) -> Result<(), Error> {
        let tx = self.db.begin_write()?;
        {
            let mut sessions = tx.open_table(SESSIONS)?;
            let mut pins = tx.open_table(PINS)?;
            for (agent, id, chunks) in items {
                let mut r = sessions
                    .get(id)?
                    .map(|v| decode_session(v.value()))
                    .transpose()?
                    .ok_or(Error::SessionUnknown)?;
                if r.agent != *agent {
                    return Err(Error::SessionUnknown);
                }
                if r.expires_ms <= now_ms {
                    return Err(Error::SessionExpired);
                }
                if r.kind != SessionKind::Seed as u32 {
                    r.expires_ms = now_ms + BACKUP_SESSION_MS;
                    sessions.insert(id, r.encode_to_vec().as_slice())?;
                }
                for c in chunks {
                    pins.insert(pin_key(id, c), ())?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn drop_session(&self, tx: &redb::WriteTransaction, id: &[u8; 16]) -> Result<(), Error> {
        tx.open_table(SESSIONS)?.remove(id)?;
        tx.open_table(PINS)?
            .retain_in(prefix_range(id), |_, _| false)?;
        tx.open_table(STAGED)?
            .retain_in(prefix_range(id), |_, _| false)?;
        Ok(())
    }

    /// Adds chunk IDs to the manifest a session will commit; `reset` first
    /// drops what was staged before (a run resumed after a crash starts its
    /// manifest over). Large snapshots stage their IDs in many parts.
    pub fn stage_manifest(
        &mut self,
        agent: [u8; 32],
        session: &[u8; 16],
        ids: &[ChunkPtr],
        reset: bool,
        now_ms: u64,
    ) -> Result<(), Error> {
        self.touch_session(agent, session, now_ms)?;
        let tx = self.db.begin_write()?;
        {
            let mut t = tx.open_table(STAGED)?;
            if reset {
                t.retain_in(prefix_range(session), |_, _| false)?;
            }
            for c in ids {
                t.insert(pin_key(session, c), ())?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn abort_session(&mut self, agent: [u8; 32], id: &[u8; 16]) -> Result<(), Error> {
        let r = self.load_session(id)?.ok_or(Error::SessionUnknown)?;
        if r.agent != agent {
            return Err(Error::SessionUnknown);
        }
        let tx = self.db.begin_write()?;
        self.drop_session(&tx, id)?;
        tx.commit()?;
        Ok(())
    }

    /// Removes expired sessions and their pins. Returns how many.
    pub fn expire_sessions(&mut self, now_ms: u64) -> Result<usize, Error> {
        let expired: Vec<[u8; 16]> = {
            let tx = self.db.begin_read()?;
            let t = tx.open_table(SESSIONS)?;
            let mut v = Vec::new();
            for row in t.iter()? {
                let (k, val) = row?;
                if decode_session(val.value())?.expires_ms <= now_ms {
                    v.push(k.value());
                }
            }
            v
        };
        let tx = self.db.begin_write()?;
        for id in &expired {
            self.drop_session(&tx, id)?;
        }
        tx.commit()?;
        Ok(expired.len())
    }

    // ---- commits ---------------------------------------------------------------

    /// Commits a snapshot. Its manifest is every chunk ID staged in the
    /// session plus `all_chunks`; each must be stored, and it must include
    /// the snapshot record and root tree. The manifest becomes the
    /// snapshot's reference list and the session closes.
    pub fn commit(
        &mut self,
        agent: [u8; 32],
        input: CommitInput,
        now_ms: u64,
    ) -> Result<SnapshotMeta, Error> {
        let session = self.touch_session(agent, &input.session, now_ms)?;
        // A stream session commits its database's log piece by piece and
        // stays open.
        let stream = session.kind == SessionKind::Stream;
        let root = match (stream, input.root) {
            (true, None) => input.snapshot_record,
            (false, Some(r)) => r,
            (true, Some(_)) => {
                return Err(Error::InvalidCommit("a log segment has no root tree"));
            }
            (false, None) => return Err(Error::InvalidCommit("a snapshot needs a root tree")),
        };
        {
            let tx = self.db.begin_read()?;
            if tx.open_table(SNAPSHOTS)?.get(&input.snapshot_id)?.is_some() {
                return Err(Error::SnapshotExists);
            }
        }

        let record = self.load_session(&input.session)?;
        let opened_ms = record.as_ref().map_or(now_ms, |r| r.created_ms);
        let database_id = if stream {
            record.map(|r| r.database_id).unwrap_or_default()
        } else {
            Vec::new()
        };
        let stamp = self.clock.tick(now_ms);
        let meta = SnapshotMeta {
            snapshot_id: input.snapshot_id,
            agent,
            priority: session.priority,
            committed_at: stamp,
            partial: input.partial,
            root,
            logical_bytes: input.logical_bytes,
            snapshot_record: input.snapshot_record,
            series_id: input.series_id,
            retention: input
                .retention
                .unwrap_or_else(|| Policy::default_for(session.priority)),
            opened_ms,
            kind: if stream {
                CommitKind::LogSegment
            } else {
                CommitKind::Snapshot
            },
            database_id,
        };
        let pb = PbSnapshotMeta {
            snapshot_id: meta.snapshot_id.to_vec(),
            agent: agent.to_vec(),
            priority: u32::from(meta.priority),
            committed_wall_ms: stamp.wall_ms,
            committed_logical: stamp.logical,
            committed_node: stamp.node.to_vec(),
            partial: meta.partial,
            root: Some(meta.root.into()),
            logical_bytes: meta.logical_bytes,
            snapshot_record: Some(meta.snapshot_record.into()),
            series_id: meta.series_id.to_vec(),
            retention: Some(meta.retention.into()),
            opened_ms,
            kind: meta.kind.to_wire(),
            database_id: meta.database_id.clone(),
        };
        // One transaction: anything wrong aborts it and leaves the staged
        // manifest and the session as they were.
        let tx = self.db.begin_write()?;
        {
            let mut staged = tx.open_table(STAGED)?;
            for c in &input.all_chunks {
                staged.insert(pin_key(&input.session, c), ())?;
            }
            let mut chunks = tx.open_table(CHUNKS)?;
            let mut manifest = tx.open_table(MANIFESTS)?;
            let (mut missing, mut has_record, mut has_root) = (0usize, false, false);
            for row in staged.range(prefix_range(&input.session))? {
                let id = chunk_of(&row?.0.value());
                let Some(loc) = chunks.get(&id.key())?.map(|v| v.value()) else {
                    missing += 1;
                    continue;
                };
                // A shared chunk takes the highest priority (lowest number)
                // of anything referencing it.
                if loc[LOC_LEN - 1] > meta.priority {
                    let mut loc = loc;
                    loc[LOC_LEN - 1] = meta.priority;
                    chunks.insert(&id.key(), loc)?;
                }
                has_record |= id == input.snapshot_record;
                has_root |= id == root;
                manifest.insert(pin_key(&meta.snapshot_id, &id), ())?;
            }
            if missing > 0 {
                return Err(Error::ChunksMissing(missing));
            }
            if !has_record {
                return Err(Error::InvalidCommit(
                    "the manifest must include the snapshot record",
                ));
            }
            if !has_root {
                return Err(Error::InvalidCommit(
                    "the manifest must include the root tree",
                ));
            }
        }
        tx.open_table(SNAPSHOTS)?
            .insert(&meta.snapshot_id, pb.encode_to_vec().as_slice())?;
        if stream {
            // The segment's chunks are its manifest now; the next segment
            // starts with nothing pinned or staged.
            tx.open_table(PINS)?
                .retain_in(prefix_range(&input.session), |_, _| false)?;
            tx.open_table(STAGED)?
                .retain_in(prefix_range(&input.session), |_, _| false)?;
        } else if session.kind == SessionKind::Seed {
            // A seed holds several snapshots: its pins keep the chunks of
            // those not committed yet; the importer ends it after the last.
            tx.open_table(STAGED)?
                .retain_in(prefix_range(&input.session), |_, _| false)?;
        } else {
            self.drop_session(&tx, &input.session)?;
        }
        self.save_clock(&tx)?;
        tx.commit()?;
        self.log_commit(&meta, now_ms)?;
        self.apply_retention(agent, meta.series_id, now_ms)?;
        Ok(meta)
    }

    /// Holds a snapshot for a restore until `until_ms`: retention keeps it.
    pub fn hold(&mut self, snapshot: &[u8; 16], until_ms: u64) -> Result<(), Error> {
        let tx = self.db.begin_write()?;
        tx.open_table(HOLDS)?.insert(snapshot, until_ms)?;
        tx.commit()?;
        Ok(())
    }

    /// Ends a restore hold.
    pub fn release(&mut self, snapshot: &[u8; 16]) -> Result<(), Error> {
        let tx = self.db.begin_write()?;
        tx.open_table(HOLDS)?.remove(snapshot)?;
        tx.commit()?;
        Ok(())
    }

    /// Snapshots held for a restore at `now_ms`.
    pub fn held(&self, now_ms: u64) -> Result<HashSet<[u8; 16]>, Error> {
        let tx = self.db.begin_read()?;
        let t = match tx.open_table(HOLDS) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(HashSet::new()),
            Err(e) => return Err(e.into()),
        };
        let mut out = HashSet::new();
        for row in t.iter()? {
            let (k, v) = row?;
            if v.value() > now_ms {
                out.insert(k.value());
            }
        }
        Ok(out)
    }

    /// Every chunk a committed snapshot references, in ID order.
    pub fn manifest(&self, snapshot_id: &[u8; 16]) -> Result<Option<Vec<ChunkPtr>>, Error> {
        let tx = self.db.begin_read()?;
        if tx.open_table(SNAPSHOTS)?.get(snapshot_id)?.is_none() {
            return Ok(None);
        }
        let t = tx.open_table(MANIFESTS)?;
        let mut out = Vec::new();
        for row in t.range(prefix_range(snapshot_id))? {
            out.push(chunk_of(&row?.0.value()));
        }
        Ok(Some(out))
    }

    /// Committed snapshots, oldest first; all agents when `agent` is `None`.
    pub fn list_snapshots(&self, agent: Option<[u8; 32]>) -> Result<Vec<SnapshotMeta>, Error> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(SNAPSHOTS)?;
        let mut v = Vec::new();
        for row in t.iter()? {
            let pb = PbSnapshotMeta::decode(row?.1.value())
                .map_err(|_| Error::Corrupt("malformed snapshot metadata"))?;
            let m = to_meta(&pb)?;
            if agent.is_none_or(|a| a == m.agent) {
                v.push(m);
            }
        }
        v.sort_by_key(|m| m.committed_at);
        Ok(v)
    }
}
