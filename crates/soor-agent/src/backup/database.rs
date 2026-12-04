//! Databases (Postgres): base backups committed as ordinary snapshots in
//! the database's own series, and the log streamed as segments on a stream
//! session that stays open. The database ID is the series ID: base backups
//! and their log share it, so the DR keeps log as long as a base backup
//! needs it.

use std::time::Duration;

use soor_core::catalogue::pb::{
    ChunkRef, NodeId as PbNodeId, SnapshotRecord, TimelineHistory, WalSegment,
};
use soor_core::chunker::FIXED_SIZE;
use soor_core::format::FORMAT_VERSION;
use soor_core::seal::CompressionMode;
use soor_core::{ChunkPtr, Kind};
use soor_proto::v1::{CommitReq, OpenSessionReq, PutChunk};
use tokio::runtime::Handle;

use super::{GroupReport, Run, Uploader, hostname, random16};
use crate::Error;
use crate::client::{self, Dr};
use crate::config::{Database, Priority};
use crate::pg::conninfo::{self, ConnInfo};
use crate::pg::stream::{Segment, Streamer};
use crate::pg::{base, tar, tree};
use crate::scan::Stats;

/// Most WAL in one segment before it is committed.
pub const MAX_SEGMENT_BYTES: usize = 16 << 20;

/// How to connect to a database (the password from its file, if set).
pub fn connection(db: &Database) -> Result<ConnInfo, Error> {
    let mut ci = conninfo::parse(&db.connection).map_err(Error::Database)?;
    if let Some(p) = &db.password_file {
        let pw = std::fs::read_to_string(p).map_err(|e| Error::Io(p.clone(), e))?;
        ci.password = Some(pw.trim_end_matches(['\n', '\r']).to_owned());
    }
    Ok(ci)
}

fn db_err(e: String) -> Error {
    Error::Database(e)
}

impl Run<'_> {
    /// The database's ID (also the series of its base backups).
    pub fn database_id(&self, db: &Database) -> Result<[u8; 16], Error> {
        let lineage = self.state.lineage()?.unwrap_or(self.node);
        Ok(self.ring.database_id(&lineage, &db.slot))
    }

    /// Takes a base backup and commits it as a snapshot.
    pub async fn base_backup(&self, dr: &mut Dr, db: &Database) -> Result<GroupReport, Error> {
        let series = self.database_id(db)?;
        let policy = db.retention.policy();
        let started_ms = client::now_ms();
        let session = self.open_session(dr, Priority::High, &series).await?;
        let ci = connection(db)?;
        let mut conn = crate::pg::conn::Conn::connect(&ci, true)
            .await
            .map_err(db_err)?;
        let mut up = Uploader::limited(
            Handle::current(),
            dr.rpc.clone(),
            dr.address.clone(),
            session.clone(),
            &self.cfg.limits,
        );
        up.lane = self.lane(dr).await;
        let mut builder = tree::TreeBuilder::new(self.ring);
        let mut reader = tar::Reader::new();
        let mut failed: Option<Error> = None;
        let info = base::run(&mut conn, &format!("soor {}", db.slot), |p| {
            let r = match p {
                base::Part::Archive { name } => {
                    reader = tar::Reader::new();
                    match base::archive_prefix(name) {
                        Some(prefix) => {
                            let prefix: Vec<&str> = prefix.iter().map(String::as_str).collect();
                            builder.archive(&prefix);
                            Ok(())
                        }
                        None => Err(Error::Database(format!("unexpected archive {name}"))),
                    }
                }
                base::Part::Data(d) => reader.feed(d).map_err(Error::Database).and_then(|evs| {
                    tokio::task::block_in_place(|| {
                        evs.into_iter().try_for_each(|e| builder.event(e, &mut up))
                    })
                }),
            };
            r.map_err(|e| {
                let text = e.to_string();
                failed = Some(e);
                text
            })
        })
        .await;
        conn.close().await;
        if let Some(e) = failed {
            return Err(e);
        }
        let info = info.map_err(db_err)?;
        let (root, totals) = tokio::task::block_in_place(|| {
            let r = builder.finish(&mut up)?;
            up.finish()?;
            Ok::<_, Error>(r)
        })?;
        let totals_up = up.totals();
        let snapshot_id = random16()?;
        let stats = Stats {
            files: totals.files,
            dirs: totals.dirs,
            logical_bytes: totals.bytes,
            ..Stats::default()
        };
        let record = SnapshotRecord {
            snapshot_id: snapshot_id.to_vec(),
            agent: Some(PbNodeId {
                id: self.node.to_vec(),
            }),
            hostname: hostname(),
            folders: vec![format!("postgres:{}", db.slot)],
            priority: Priority::High.wire(),
            started_ms: i64::try_from(started_ms).unwrap_or(i64::MAX),
            finished_ms: i64::try_from(client::now_ms()).unwrap_or(i64::MAX),
            root: Some(root.into()),
            partial: false,
            files: stats.files,
            logical_bytes: stats.logical_bytes,
            new_bytes: totals_up.uploaded_bytes,
            skipped_files: 0,
            format_version: u32::from(FORMAT_VERSION),
            key_id: self.ring.current_key_id(),
            series_id: series.to_vec(),
            retention: Some(policy.into()),
            os: crate::meta::SourceOs::local().wire(),
        };
        let sealed = self.ring.seal_snapshot_record(&record)?;
        let record_id = sealed.ptr();
        let mut all = totals_up.all;
        all.push(record_id);
        put(dr, &session, vec![sealed.framed]).await?;
        self.stage_and_commit(
            dr,
            &session,
            &all,
            record_id,
            root,
            snapshot_id.to_vec(),
            false,
            stats.logical_bytes,
            &series,
            Some(policy.into()),
        )
        .await?;
        tracing::info!(
            database = %db.slot,
            start = %crate::pg::wire::format_lsn(info.start_lsn),
            end = %crate::pg::wire::format_lsn(info.end_lsn),
            files = stats.files,
            "base backup committed"
        );
        Ok(GroupReport {
            priority: Priority::High,
            series_id: series,
            snapshot_id,
            stats,
            partial: false,
            uploaded_chunks: totals_up.uploaded_chunks,
            uploaded_bytes: totals_up.uploaded_bytes,
            uploaded_catalogue: totals_up.uploaded_catalogue,
            problems: Vec::new(),
            cached: false,
        })
    }

    /// Opens the database's stream session on the DR.
    pub async fn open_stream(&self, dr: &mut Dr, db: &Database) -> Result<Vec<u8>, Error> {
        let req = OpenSessionReq {
            priority: Priority::High.wire(),
            resume_session_id: Vec::new(),
            kind: 1,
            database_id: self.database_id(db)?.to_vec(),
        };
        match dr.rpc.open_session(req).await {
            Ok(r) => Ok(r.into_inner().session_id),
            Err(s) => Err(dr.status(s)),
        }
    }

    /// Stores one segment of log on the stream session.
    pub async fn store_segment(
        &self,
        dr: &mut Dr,
        session: &[u8],
        db: &Database,
        system: crate::pg::stream::System,
        seg: &Segment,
    ) -> Result<[u8; 16], Error> {
        let database_id = self.database_id(db)?;
        let segment_id = random16()?;
        let mut frames = Vec::new();
        let mut refs = Vec::new();
        let mut all = Vec::new();
        let mut offset = 0u64;
        for piece in seg.data.chunks(FIXED_SIZE) {
            let sealed = self.ring.seal(Kind::Data, piece, CompressionMode::Auto)?;
            let plain_len =
                u32::try_from(piece.len()).map_err(|_| Error::Protocol("chunk too large"))?;
            refs.push(ChunkRef {
                id: Some(sealed.chunk_id.into()),
                plain_len,
                offset,
                hole: false,
                hash: sealed.storage_hash.to_vec(),
            });
            offset += u64::from(plain_len);
            all.push(sealed.ptr());
            frames.push(sealed.framed);
        }
        let w = WalSegment {
            database_id: database_id.to_vec(),
            timeline: seg.timeline,
            start_lsn: seg.start_lsn,
            end_lsn: seg.end_lsn,
            first_ms: seg.first_ms,
            last_ms: seg.last_ms,
            data: refs,
            history: seg
                .history
                .iter()
                .map(|(t, c)| TimelineHistory {
                    timeline: *t,
                    content: c.clone(),
                })
                .collect(),
            wal_segment_size: u32::try_from(system.wal_segment_size).unwrap_or(0),
            system_identifier: system.system_identifier,
            segment_id: segment_id.to_vec(),
        };
        let sealed = self.ring.seal_wal_segment(&w)?;
        let record: ChunkPtr = sealed.ptr();
        all.push(record);
        frames.push(sealed.framed);
        put(dr, session, frames).await?;
        let commit = CommitReq {
            session_id: session.to_vec(),
            snapshot_id: segment_id.to_vec(),
            partial: false,
            logical_bytes: seg.data.len() as u64,
            snapshot_record: Some(record.into()),
            root: None,
            all_chunks: all.iter().map(|c| (*c).into()).collect(),
            series_id: database_id.to_vec(),
            retention: None,
        };
        if let Err(s) = dr.rpc.commit_snapshot(commit).await {
            return Err(dr.status(s));
        }
        Ok(segment_id)
    }

    /// Streams the database's log to the DR until something fails. A slot
    /// that had to be created means log before it is missing: the caller
    /// takes a base backup (reported by `on_new_slot`).
    pub async fn stream_database(
        &self,
        dr: &mut Dr,
        db: &Database,
        mut on_new_slot: impl FnMut(),
    ) -> Result<(), Error> {
        let ci = connection(db)?;
        let mut s = Streamer::start(&ci, &db.slot).await.map_err(db_err)?;
        let lag = s.server_lsn.saturating_sub(s.confirmed());
        if lag > db.slot_lag_alert_bytes {
            tracing::error!(database = %db.slot, lag_bytes = lag, "alert: the server keeps a lot of WAL for this agent's slot");
        }
        if db.slot_lag_drop_bytes.is_some_and(|max| lag > max) {
            // The administrator chose to protect the server's disk over
            // the log not yet stored: start over from a fresh slot.
            tracing::error!(database = %db.slot, lag_bytes = lag, "alert: dropping the replication slot (slot_lag_drop); a new base backup follows");
            drop(s);
            let mut c = crate::pg::conn::Conn::connect(&ci, true)
                .await
                .map_err(db_err)?;
            c.query(&format!("DROP_REPLICATION_SLOT {} WAIT", db.slot))
                .await
                .map_err(db_err)?;
            c.close().await;
            s = Streamer::start(&ci, &db.slot).await.map_err(db_err)?;
        }
        if s.created_slot {
            on_new_slot();
        }
        let session = self.open_stream(dr, db).await?;
        let flush = Duration::from_millis(db.wal_flush_ms);
        loop {
            let seg = s.next(flush, MAX_SEGMENT_BYTES).await.map_err(db_err)?;
            self.store_segment(dr, &session, db, s.system, &seg).await?;
            s.confirm(seg.end_lsn).await.map_err(db_err)?;
        }
    }
}

async fn put(dr: &mut Dr, session: &[u8], frames: Vec<Vec<u8>>) -> Result<(), Error> {
    let n = frames.len();
    let puts: Vec<PutChunk> = frames
        .into_iter()
        .map(|framed| PutChunk {
            framed,
            priority: 0,
            session_id: session.to_vec(),
        })
        .collect();
    match dr.rpc.put_chunks(tokio_stream::iter(puts)).await {
        Ok(r) if r.get_ref().rejected.is_empty() && r.get_ref().accepted as usize == n => Ok(()),
        Ok(r) => Err(Error::Rejected(r.get_ref().rejected.len())),
        Err(s) => Err(dr.status(s)),
    }
}
