//! The DR chunk store: one data directory with pack segments and a `redb`
//! index of chunks, segments, upload sessions and committed snapshots.
//!
//! Durability rule: a chunk is acknowledged only after its segment bytes are
//! fsynced and its index entry is committed. Index entries are committed
//! before a segment is sealed, so a crash at any point is recovered on open.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use prost::Message;
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use soor_core::{ChunkId, ChunkPtr};
use soor_log::hlc::{Clock, Hlc};

pub use crate::Error;
use crate::pb::{ClockState, SessionRecord, SnapshotMeta as PbSnapshotMeta};
use crate::segment::{self, Entry, SegmentId, SegmentWriter};

/// Backup and stream sessions: 24 h, renewed by every message.
pub const BACKUP_SESSION_MS: u64 = 24 * 60 * 60 * 1000;
/// Seed sessions: 30 days, not renewed.
pub const SEED_SESSION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Concurrent backup sessions per agent (one per priority group).
pub const MAX_BACKUP_SESSIONS: usize = 3;
pub const PRIORITIES: usize = 3;

/// (chunk ID, storage hash) -> location: every stored copy, so several
/// copies of one ID can coexist and each is found only by its exact bytes.
const CHUNKS: TableDefinition<[u8; 64], [u8; LOC_LEN]> = TableDefinition::new("chunk_copies");
const SEGMENTS: TableDefinition<[u8; 16], [u8; 10]> = TableDefinition::new("segments");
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
const META_CLOCK: &str = "clock";

const SEG_OPEN: u8 = 0;
const SEG_SEALED: u8 = 1;

/// segment id 16 | offset 8 | framed_len 4 | storage_hash 32 | first_seen 8 | priority 1
const LOC_LEN: usize = 69;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreConfig {
    /// Seal a segment once it holds this many bytes.
    pub segment_max_bytes: u64,
    /// Seal a non-empty segment this long after it was opened.
    pub segment_max_age_ms: u64,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            segment_max_bytes: 64 * 1024 * 1024,
            segment_max_age_ms: 30_000,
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
    pub root: ChunkPtr,
    pub all_chunks: Vec<ChunkPtr>,
    pub partial: bool,
    pub logical_bytes: u64,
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
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub chunks: u64,
    pub sealed_segments: u64,
    pub pins: u64,
    pub sessions: u64,
    pub snapshots: u64,
}

struct OpenSeg {
    writer: SegmentWriter,
    opened_ms: u64,
}

pub struct Store {
    shards: PathBuf,
    db: Database,
    cfg: StoreConfig,
    open: [Option<OpenSeg>; PRIORITIES],
    clock: Clock,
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

fn seg_record(state: u8, priority: u8, opened_ms: u64) -> [u8; 10] {
    let mut b = [0u8; 10];
    b[0] = state;
    b[1] = priority;
    b[2..].copy_from_slice(&opened_ms.to_le_bytes());
    b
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
    })
}

// ---- the store ---------------------------------------------------------------

impl Store {
    /// The open-segment slot for a validated priority index.
    fn slot(&mut self, slot: usize) -> Result<&mut Option<OpenSeg>, Error> {
        self.open.get_mut(slot).ok_or(Error::InvalidPriority)
    }

    fn slot_ref(&self, slot: usize) -> Option<&OpenSeg> {
        self.open.get(slot).and_then(Option::as_ref)
    }

    /// Opens (or creates) the store in `dir`: `dir/index.redb` and
    /// `dir/shards/`. Recovers open segments left by a crash.
    pub fn open(dir: &Path, node: [u8; 32], cfg: StoreConfig, now_ms: u64) -> Result<Self, Error> {
        let shards = dir.join("shards");
        std::fs::create_dir_all(&shards)?;
        let db = Database::create(dir.join("index.redb"))?;
        let clock_state = {
            let tx = db.begin_write()?;
            for t in [SESSIONS, SNAPSHOTS] {
                tx.open_table(t)?;
            }
            tx.open_table(CHUNKS)?;
            tx.open_table(SEGMENTS)?;
            for t in [PINS, STAGED, MANIFESTS] {
                tx.open_table(t)?;
            }
            let state = {
                let meta = tx.open_table(META)?;
                meta.get(META_CLOCK)?
                    .map(|v| ClockState::decode(v.value()))
                    .transpose()
                    .map_err(|_| Error::Corrupt("malformed clock state"))?
            };
            tx.commit()?;
            state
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
        let mut store = Self {
            shards,
            db,
            cfg,
            open: [None, None, None],
            clock,
        };
        store.recover(now_ms)?;
        Ok(store)
    }

    /// Reconciles segments marked open in the index with what is on disk.
    fn recover(&mut self, now_ms: u64) -> Result<(), Error> {
        let open_segments: Vec<(SegmentId, u8, u64)> = {
            let tx = self.db.begin_read()?;
            let t = tx.open_table(SEGMENTS)?;
            let mut v = Vec::new();
            for row in t.iter()? {
                let (k, rec) = row?;
                let rec = rec.value();
                if rec[0] == SEG_OPEN {
                    v.push((
                        SegmentId(k.value()),
                        rec[1],
                        u64::from_le_bytes(arr(&rec, 2)),
                    ));
                }
            }
            v
        };
        let mut by_priority: Vec<(SegmentId, u8, u64)> = open_segments;
        by_priority.sort_by_key(|(_, p, opened)| (*p, *opened));
        for (seg, priority, opened_ms) in by_priority {
            if segment::open_path(&self.shards, seg).exists() {
                let writer = SegmentWriter::recover(&self.shards, seg)?;
                self.index_entries(seg, writer.entries(), priority, now_ms)?;
                let slot = check_priority(priority)?;
                if let Some(older) = self.slot(slot)?.take() {
                    self.seal_segment(older, priority)?;
                }
                *self.slot(slot)? = Some(OpenSeg { writer, opened_ms });
            } else if segment::sealed_path(&self.shards, seg).exists() {
                // crash between the rename and the index update
                let index = segment::verify_sealed(&self.shards, seg)?;
                let entries: Vec<Entry> = index
                    .entries
                    .iter()
                    .filter_map(|e| {
                        Some(Entry {
                            chunk_id: ChunkId::try_from(e.id.as_ref()?).ok()?,
                            offset: e.offset,
                            framed_len: e.framed_len,
                            storage_hash: e.storage_hash.as_slice().try_into().ok()?,
                        })
                    })
                    .collect();
                self.index_entries(seg, &entries, priority, now_ms)?;
                self.mark_sealed(seg, priority, opened_ms)?;
            } else {
                return Err(Error::Corrupt("an open segment's file is missing"));
            }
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

    fn mark_sealed(&self, seg: SegmentId, priority: u8, opened_ms: u64) -> Result<(), Error> {
        let tx = self.db.begin_write()?;
        tx.open_table(SEGMENTS)?
            .insert(seg.0, seg_record(SEG_SEALED, priority, opened_ms))?;
        tx.commit()?;
        Ok(())
    }

    fn seal_segment(&self, seg: OpenSeg, priority: u8) -> Result<(), Error> {
        let id = seg.writer.id();
        let opened_ms = seg.opened_ms;
        seg.writer.seal()?;
        self.mark_sealed(id, priority, opened_ms)
    }

    /// The open segment for `priority`, created if needed.
    fn writer_for(
        &mut self,
        slot: usize,
        priority: u8,
        now_ms: u64,
    ) -> Result<&mut OpenSeg, Error> {
        if self.slot_ref(slot).is_none() {
            let id = SegmentId(random16()?);
            let writer = SegmentWriter::create(&self.shards, id)?;
            let tx = self.db.begin_write()?;
            tx.open_table(SEGMENTS)?
                .insert(id.0, seg_record(SEG_OPEN, priority, now_ms))?;
            tx.commit()?;
            *self.slot(slot)? = Some(OpenSeg {
                writer,
                opened_ms: now_ms,
            });
        }
        self.slot(slot)?
            .as_mut()
            .ok_or(Error::Corrupt("open segment vanished"))
    }

    /// Syncs the open segment and commits pending index entries.
    fn flush(
        &mut self,
        slot: usize,
        pending: &mut Vec<(SegmentId, Entry)>,
        priority: u8,
        now_ms: u64,
    ) -> Result<(), Error> {
        if let Some(seg) = self.slot(slot)?.as_mut() {
            seg.writer.sync()?;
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
        let slot = check_priority(priority)?;
        let ptrs: Vec<Result<ChunkPtr, soor_core::Error>> =
            chunks.iter().map(|c| ChunkPtr::of_framed(c)).collect();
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
            if known.contains(&ptr) || !seen.insert(ptr) {
                results.push(PutResult::Duplicate(ptr));
                continue;
            }
            let max = self.cfg.segment_max_bytes;
            let full = self
                .slot_ref(slot)
                .is_some_and(|s| !s.writer.is_empty() && s.writer.len() + c.len() as u64 > max);
            if full {
                self.flush(slot, &mut pending, priority, now_ms)?;
                if let Some(seg) = self.slot(slot)?.take() {
                    self.seal_segment(seg, priority)?;
                }
            }
            let seg = self.writer_for(slot, priority, now_ms)?;
            let entry = seg.writer.append(c)?;
            pending.push((seg.writer.id(), entry));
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
                !s.writer.is_empty()
                    && (s.writer.len() >= self.cfg.segment_max_bytes
                        || now_ms.saturating_sub(s.opened_ms) >= self.cfg.segment_max_age_ms)
            });
            if due && let Some(seg) = self.slot(slot)?.take() {
                let priority = u8::try_from(slot).map_err(|_| Error::InvalidPriority)?;
                self.seal_segment(seg, priority)?;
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
        segment::read_chunk(
            &self.shards,
            loc.segment,
            loc.offset,
            loc.framed_len,
            &loc.storage_hash,
        )
        .map(Some)
    }

    pub fn open_segments(&self) -> [Option<SegmentId>; PRIORITIES] {
        [0, 1, 2].map(|i| self.slot_ref(i).map(|s| s.writer.id()))
    }

    pub fn sealed_segments(&self) -> Result<Vec<SegmentId>, Error> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(SEGMENTS)?;
        let mut v = Vec::new();
        for row in t.iter()? {
            let (k, rec) = row?;
            if rec.value()[0] == SEG_SEALED {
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
        if session.kind == SessionKind::Stream {
            return Err(Error::Unsupported("committing database log segments"));
        }
        {
            let tx = self.db.begin_read()?;
            if tx.open_table(SNAPSHOTS)?.get(&input.snapshot_id)?.is_some() {
                return Err(Error::SnapshotExists);
            }
        }

        let stamp = self.clock.tick(now_ms);
        let meta = SnapshotMeta {
            snapshot_id: input.snapshot_id,
            agent,
            priority: session.priority,
            committed_at: stamp,
            partial: input.partial,
            root: input.root,
            logical_bytes: input.logical_bytes,
            snapshot_record: input.snapshot_record,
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
        };
        // One transaction: anything wrong aborts it and leaves the staged
        // manifest and the session as they were.
        let tx = self.db.begin_write()?;
        {
            let mut staged = tx.open_table(STAGED)?;
            for c in &input.all_chunks {
                staged.insert(pin_key(&input.session, c), ())?;
            }
            let chunks = tx.open_table(CHUNKS)?;
            let mut manifest = tx.open_table(MANIFESTS)?;
            let (mut missing, mut has_record, mut has_root) = (0usize, false, false);
            for row in staged.range(prefix_range(&input.session))? {
                let id = chunk_of(&row?.0.value());
                if chunks.get(&id.key())?.is_none() {
                    missing += 1;
                    continue;
                }
                has_record |= id == input.snapshot_record;
                has_root |= id == input.root;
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
        self.drop_session(&tx, &input.session)?;
        self.save_clock(&tx)?;
        tx.commit()?;
        Ok(meta)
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
