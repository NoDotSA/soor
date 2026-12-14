//! Pulling from peers: logs first, so membership changes apply before
//! anything else is pulled.

use soor_core::catalogue::pb::NodeId as PbNodeId;
use soor_log::entry::{Entry, types};
use soor_proto::v1::cluster_client::ClusterClient;
use soor_proto::v1::hello::Role;
use soor_proto::v1::hello_reply::SkewVerdict;
use soor_proto::v1::{Hello, LogFetchReq};
use soor_proto::{PROTOCOL_MAX, PROTOCOL_MIN};
use soor_store::store::PeerEntry;
use tonic::transport::Channel;

use crate::Error;
use crate::peer::LOG_FETCH_DEFAULT;
use crate::service::{Dr, store_status};

/// What one log sync with a peer did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogSync {
    /// Entries stored, over all logs.
    pub stored: u64,
    /// Logs where an entry was kept back (clock too far ahead), or that hold
    /// a different entry than ours under one number.
    pub held_back: Vec<[u8; 32]>,
    pub conflicts: Vec<[u8; 32]>,
    /// The peer says this DR was removed from the cluster.
    pub removed: bool,
    /// Entries the peer holds that this DR still lacks afterwards.
    pub remaining: u64,
    /// The peer's data lane port (0: none) and transports.
    pub data_port: u32,
    pub data_transports: u32,
}

/// Data lane streams to a peer.
const PEER_LANE_STREAMS: usize = 4;
/// Chunks fetched at once from a peer whose link has a rate limit (so
/// pacing stays smooth).
const PACED_BATCH: usize = 16;

/// A peer being pulled from: its gRPC client and, when it offers one and
/// it opened, its data lane.
pub struct Peer {
    pub rpc: ClusterClient<Channel>,
    pub lane: Option<soor_lane::Lane>,
}

impl Peer {
    pub fn new(rpc: ClusterClient<Channel>) -> Self {
        Self { rpc, lane: None }
    }

    /// Copies of `ids`, in order (`None`: the peer lacks it). Over the
    /// data lane while it works; after a lane failure, over gRPC.
    async fn fetch(&mut self, ids: &[soor_core::ChunkPtr]) -> Result<Vec<Option<Vec<u8>>>, Error> {
        if let Some(l) = &mut self.lane {
            match l.get(ids).await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    tracing::warn!(error = %e, "data lane to a peer failed; gRPC from now on");
                    self.lane = None;
                }
            }
        }
        let mut stream = self
            .rpc
            .get_chunks(soor_proto::v1::GetChunksReq {
                chunks: ids.iter().map(|c| (*c).into()).collect(),
            })
            .await
            .map_err(peer_err)?
            .into_inner();
        let mut out = Vec::with_capacity(ids.len());
        while let Some(got) = stream.message().await.map_err(peer_err)? {
            let asked = got
                .chunk
                .as_ref()
                .and_then(|c| soor_core::ChunkPtr::try_from(c).ok());
            if asked.is_none() || asked != ids.get(out.len()).copied() {
                return Err(Error::Peer(
                    "peer".into(),
                    "a reply does not match the chunk asked for".into(),
                ));
            }
            out.push((!got.missing).then_some(got.framed));
        }
        // Cut short: the rest counts as missing.
        out.resize(ids.len(), None);
        Ok(out)
    }
}

/// How many refused peer entries are remembered (see `refused_commits`).
const REFUSED_COMMITS_MAX: usize = 10_000;

fn peer_err(s: tonic::Status) -> Error {
    Error::Peer("peer".into(), s.message().to_owned())
}

impl Dr {
    /// Shakes hands with a peer and pulls every log it holds further than
    /// we do. `cluster_id` is ours (or, joining, the token's).
    pub async fn sync_logs(
        &self,
        client: &mut ClusterClient<Channel>,
        cluster_id: [u8; 16],
    ) -> Result<LogSync, Error> {
        let me = self.key.node_id();
        let reply = client
            .handshake(Hello {
                min_version: PROTOCOL_MIN,
                max_version: PROTOCOL_MAX,
                node: Some(PbNodeId { id: me.to_vec() }),
                role: Role::Dr as i32,
                wall_clock_ms: self.now_ms(),
                transports: vec!["tls".into()],
                features: vec![],
                cluster_id: cluster_id.to_vec(),
                software: crate::SOFTWARE.to_owned(),
            })
            .await
            .map_err(peer_err)?
            .into_inner();
        if reply.cluster_id != cluster_id {
            return Err(Error::Cluster("the peer is in another cluster"));
        }
        if let Some(peer) = reply
            .node
            .as_ref()
            .and_then(|n| <[u8; 32]>::try_from(n.id.as_slice()).ok())
        {
            let software = reply.software.clone();
            self.with_store(move |s, now| {
                s.note_version(&peer, false, &software, now)
                    .map_err(store_status)
            })
            .await
            .map_err(peer_err)?;
        }
        let mut sync = LogSync {
            data_port: reply.data_port,
            data_transports: reply.data_transports,
            ..LogSync::default()
        };
        if reply.removed {
            // Believe this shortcut only when a current member wrote the
            // removal and it names us. A removed or outside DR must not be
            // able to stop us pulling. The log fold still re-checks the
            // admin signature when the entry itself arrives.
            let framed = reply.removal;
            let cluster = self
                .with_store(|s, _| s.cluster().map_err(store_status))
                .await
                .map_err(peer_err)?;
            let removal = Entry::open(&framed)
                .ok()
                .filter(|(e, _)| e.kind == types::DR_REMOVED)
                .filter(|(e, _)| cluster.is_member(&e.dr_id))
                .is_some_and(|(e, _)| {
                    prost::Message::decode(e.payload.as_slice())
                        .ok()
                        .is_some_and(|r: soor_log::pb::DrRemoved| {
                            r.node.as_ref().map(|n| n.id.as_slice()) == Some(me.as_slice())
                        })
                });
            if removal {
                self.with_store(move |s, _| s.set_removed(&framed).map_err(store_status))
                    .await
                    .map_err(peer_err)?;
                sync.removed = true;
            }
            return Ok(sync);
        }
        if reply.skew == SkewVerdict::Refuse as i32 {
            tracing::error!(
                skew_ms = reply.skew_ms,
                "clocks differ too much: not pulling"
            );
            return Err(Error::Cluster("the clocks differ too much to pull"));
        }
        let heads = reply.heads.clone();
        for head in reply.heads {
            let Some(owner): Option<[u8; 32]> = head
                .owner
                .as_ref()
                .and_then(|n| n.id.as_slice().try_into().ok())
            else {
                continue;
            };
            loop {
                let after = self
                    .with_store(move |s, _| s.log_head(&owner).map_err(store_status))
                    .await
                    .map_err(peer_err)?;
                if after >= head.seq {
                    break;
                }
                let mut stream = client
                    .log_fetch(LogFetchReq {
                        log_owner: Some(PbNodeId { id: owner.to_vec() }),
                        after_seq: after,
                        limit: u32::try_from(LOG_FETCH_DEFAULT).unwrap_or(1000),
                    })
                    .await
                    .map_err(peer_err)?
                    .into_inner();
                let mut progress = false;
                let mut stop = false;
                while let Some(chunk) = stream.message().await.map_err(peer_err)? {
                    let framed = chunk.framed;
                    let outcome = self
                        .with_store(move |s, now| {
                            s.store_peer_entry(&framed, now).map_err(store_status)
                        })
                        .await
                        .map_err(peer_err)?;
                    match outcome {
                        PeerEntry::Stored => {
                            sync.stored += 1;
                            progress = true;
                        }
                        PeerEntry::Known => {}
                        PeerEntry::Gap { .. } => {
                            stop = true;
                            break;
                        }
                        PeerEntry::Deferred => {
                            tracing::warn!(owner = %hex::encode(owner), "log entry ahead of our clock; retrying later");
                            sync.held_back.push(owner);
                            stop = true;
                            break;
                        }
                        PeerEntry::Conflict | PeerEntry::Backdated => {
                            let _ = self
                                .raise_alert(
                                    "dr.log_conflict",
                                    crate::alerts::CRITICAL,
                                    "a peer holds two different log entries under one sequence number",
                                    serde_json::json!({ "log_owner": hex::encode(owner) }),
                                    false,
                                    None,
                                )
                                .await;
                            sync.conflicts.push(owner);
                            stop = true;
                            break;
                        }
                    }
                }
                if stop || !progress {
                    break;
                }
            }
        }
        for head in heads {
            let Some(owner): Option<[u8; 32]> = head
                .owner
                .as_ref()
                .and_then(|n| n.id.as_slice().try_into().ok())
            else {
                continue;
            };
            let have = self
                .with_store(move |s, _| s.log_head(&owner).map_err(store_status))
                .await
                .map_err(peer_err)?;
            sync.remaining += head.seq.saturating_sub(have);
        }
        Ok(sync)
    }
}

/// How often a DR pulls from every peer when no hint arrives.
pub const PULL_PERIOD: std::time::Duration = std::time::Duration::from_secs(120);
/// Chunks asked for per GetChunks call.
const PULL_BATCH: usize = 1_000;

/// What one snapshot replication pass did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnapshotSync {
    pub snapshots: u64,
    pub chunks: u64,
    /// Snapshots the peer could not supply yet (tried again later).
    pub waiting: u64,
    /// Copies the peer sent that were not the copy asked for.
    pub rejected: u64,
}

enum Pulled {
    Done,
    /// The peer lacks the manifest or a chunk: try again (or elsewhere).
    NotThere,
}

impl Dr {
    /// Replicates the snapshots announced in every peer's log held here,
    /// pulling manifests and chunks from `client`: high priority first,
    /// oldest first within a priority. A log's cursor moves only past
    /// entries fully acted on.
    pub async fn replicate_snapshots(
        &self,
        p: &mut Peer,
        peer: [u8; 32],
    ) -> Result<SnapshotSync, Error> {
        let me = self.key.node_id();
        let cluster = self
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await
            .map_err(peer_err)?;
        let mut sync = SnapshotSync::default();
        // Each log's next entries, and the snapshots they announce.
        struct Log {
            owner: [u8; 32],
            cursor: u64,
            seqs: Vec<u64>,
        }
        let mut logs = Vec::new();
        let mut todo = Vec::new();
        for m in cluster.members.values().filter(|m| m.node != me) {
            let owner = m.node;
            let removed_at = m.removed;
            let (cursor, frames) = self
                .with_store(move |s, _| {
                    let c = s.replication_cursor(&owner).map_err(store_status)?;
                    Ok((c, s.log_entries(&owner, c, 1000).map_err(store_status)?))
                })
                .await
                .map_err(peer_err)?;
            let mut seqs = Vec::with_capacity(frames.len());
            for framed in frames {
                let (e, _) = Entry::open(&framed)
                    .map_err(|_| Error::Cluster("a stored log entry does not verify"))?;
                seqs.push(e.seq);
                if removed_at.is_some_and(|r| e.hlc > r) {
                    continue;
                }
                let announced = match soor_store::store::announced(&e) {
                    Ok(a) => a,
                    // A bad entry is skipped: it never imports. Reported
                    // once (the set is bounded; a flood only re-reports).
                    Err(err) => {
                        let first = self.refused_commits.lock().is_ok_and(|mut set| {
                            if set.len() >= REFUSED_COMMITS_MAX {
                                set.clear();
                            }
                            set.insert((owner, e.seq))
                        });
                        if !first {
                            continue;
                        }
                        let _ = self
                            .raise_alert(
                                "dr.bad_commit",
                                crate::alerts::CRITICAL,
                                "a peer's log announces a snapshot that does not match its entry",
                                serde_json::json!({
                                    "peer": hex::encode(owner),
                                    "seq": e.seq,
                                    "error": err.to_string(),
                                }),
                                false,
                                None,
                            )
                            .await;
                        sync.rejected += 1;
                        continue;
                    }
                };
                if let Some(mut a) = announced
                    && !cluster.deletions.contains_key(&a.meta.snapshot_id)
                    && !cluster.legal.contains_key(&a.meta.snapshot_id)
                {
                    // Swapped to re-sealed copies since: replicated as it
                    // is now (the old copies may be gone everywhere).
                    if let Some(rk) = cluster.rekeys.get(&a.meta.snapshot_id) {
                        a.meta.root = rk.root;
                        a.meta.snapshot_record = rk.snapshot_record;
                        a.manifest_hash = rk.manifest_hash;
                        a.manifest_chunks = rk.manifest_chunks;
                    }
                    todo.push((owner, a));
                }
            }
            logs.push(Log {
                owner,
                cursor,
                seqs,
            });
        }
        todo.sort_by_key(|(_, a)| (a.meta.priority, a.meta.committed_at));
        // Priorities take turns by weight (high 6, normal 3, low 1),
        // oldest first within each.
        let mut queues: [std::collections::VecDeque<([u8; 32], soor_store::store::Announced)>; 3] =
            Default::default();
        for (owner, a) in todo {
            let q = usize::from(a.meta.priority).min(2);
            if let Some(q) = queues.get_mut(q) {
                q.push_back((owner, a));
            }
        }
        let mut order = Vec::new();
        while queues.iter().any(|q| !q.is_empty()) {
            for (q, w) in queues.iter_mut().zip(crate::links::WEIGHTS) {
                for _ in 0..w {
                    if let Some(x) = q.pop_front() {
                        order.push(x);
                    }
                }
            }
        }
        // Entries whose snapshot could not be pulled yet, per log.
        let mut blocked: std::collections::HashMap<[u8; 32], u64> =
            std::collections::HashMap::new();
        for (owner, a) in &order {
            match self.pull_snapshot(p, peer, a, &mut sync).await? {
                Pulled::Done => sync.snapshots += 1,
                Pulled::NotThere => {
                    sync.waiting += 1;
                    let b = blocked.entry(*owner).or_insert(a.seq);
                    *b = (*b).min(a.seq);
                }
            }
        }
        for log in logs {
            let done = match blocked.get(&log.owner) {
                Some(first_blocked) => log
                    .seqs
                    .iter()
                    .copied()
                    .take_while(|s| s < first_blocked)
                    .last()
                    .unwrap_or(log.cursor),
                None => log.seqs.last().copied().unwrap_or(log.cursor),
            };
            if done > log.cursor {
                self.set_cursor(log.owner, done).await?;
            }
        }
        for (id, rk) in &cluster.rekeys {
            if self.pull_rekey(p, peer, id, rk, &mut sync).await? {
                sync.snapshots += 1;
            }
        }
        Ok(sync)
    }

    /// Swaps a snapshot held here to the re-sealed copies an admin named,
    /// taking the chunk list (and what is missing) from `peer` once it has
    /// swapped. Whether it was swapped now.
    async fn pull_rekey(
        &self,
        p: &mut Peer,
        peer: [u8; 32],
        id: &[u8; 16],
        rk: &soor_log::cluster::Rekey,
        sync: &mut SnapshotSync,
    ) -> Result<bool, Error> {
        let (sid, want) = (*id, (rk.manifest_hash, rk.manifest_chunks));
        let me = self.key.node_id();
        let (meta, staged_here, immutable) = self
            .with_store(move |s, now| {
                let staged = s
                    .staged_rekey(&sid)
                    .map_err(store_status)?
                    .is_some_and(|st| soor_store::store::list_hash(&st.chunks) == want);
                let immutable = s.cluster().map_err(store_status)?.is_immutable(&me, now);
                Ok((s.snapshot(&sid).map_err(store_status)?, staged, immutable))
            })
            .await
            .map_err(peer_err)?;
        // Not here, already swapped, or swapped from the list staged here.
        let Some(meta) = meta else { return Ok(false) };
        if (meta.root == rk.root && meta.snapshot_record == rk.snapshot_record) || staged_here {
            return Ok(false);
        }
        let Some(chunks) = self.fetch_manifest(p, id).await? else {
            return Ok(false);
        };
        // A peer that has not swapped yet still sends the old list.
        if soor_store::store::list_hash(&chunks) != want {
            return Ok(false);
        }
        if !self
            .pull_chunks(
                p,
                peer,
                &chunks,
                [rk.snapshot_record, rk.root],
                meta.priority,
                sync,
            )
            .await?
        {
            return Ok(false);
        }
        let rk = *rk;
        self.with_store(move |s, _| {
            s.rekey_snapshot(
                &sid,
                rk.root,
                rk.snapshot_record,
                &chunks,
                rk.manifest_hash,
                rk.manifest_chunks,
                immutable,
            )
            .map_err(store_status)
        })
        .await
        .map_err(peer_err)?;
        tracing::warn!(snapshot = %hex::encode(id), key_id = rk.key_id, "snapshot swapped to re-sealed copies");
        Ok(true)
    }

    /// A snapshot's chunk list from `client` (`None`: it has no such
    /// snapshot).
    async fn fetch_manifest(
        &self,
        p: &mut Peer,
        id: &[u8; 16],
    ) -> Result<Option<Vec<soor_core::ChunkPtr>>, Error> {
        let mut stream = match p
            .rpc
            .get_manifest(soor_proto::v1::GetManifestReq {
                snapshot_id: id.to_vec(),
            })
            .await
        {
            Ok(s) => s.into_inner(),
            Err(s) if s.code() == tonic::Code::NotFound => return Ok(None),
            Err(s) => return Err(peer_err(s)),
        };
        let mut chunks = Vec::new();
        while let Some(part) = stream.message().await.map_err(peer_err)? {
            for c in &part.chunks {
                chunks.push(
                    soor_core::ChunkPtr::try_from(c)
                        .map_err(|_| Error::Cluster("malformed manifest from peer"))?,
                );
            }
        }
        Ok(Some(chunks))
    }

    async fn set_cursor(&self, owner: [u8; 32], seq: u64) -> Result<(), Error> {
        self.with_store(move |s, _| s.set_replication_cursor(&owner, seq).map_err(store_status))
            .await
            .map_err(peer_err)
    }

    async fn pull_snapshot(
        &self,
        p: &mut Peer,
        peer: [u8; 32],
        a: &soor_store::store::Announced,
        sync: &mut SnapshotSync,
    ) -> Result<Pulled, Error> {
        let id = a.meta.snapshot_id;
        if self
            .with_store(move |s, _| s.has_snapshot(&id).map_err(store_status))
            .await
            .map_err(peer_err)?
        {
            return Ok(Pulled::Done);
        }
        // The chunk list, checked against the signed entry before use.
        let Some(chunks) = self.fetch_manifest(p, &id).await? else {
            return Ok(Pulled::NotThere);
        };
        let mut keys: Vec<[u8; 64]> = chunks.iter().map(soor_core::ChunkPtr::key).collect();
        keys.sort_unstable();
        keys.dedup();
        if keys.len() as u64 != a.manifest_chunks
            || soor_log::entry::manifest_hash(&keys) != a.manifest_hash
        {
            // A rekeyed snapshot: the peer may not have swapped yet.
            let rekeyed = self
                .with_store(move |s, _| {
                    Ok(s.cluster().map_err(store_status)?.rekeys.contains_key(&id))
                })
                .await
                .map_err(peer_err)?;
            if rekeyed {
                return Ok(Pulled::NotThere);
            }
            let _ = self
                .raise_alert(
                    "dr.bad_manifest",
                    crate::alerts::CRITICAL,
                    "a peer sent a snapshot manifest that does not match its log entry",
                    serde_json::json!({ "snapshot": hex::encode(id) }),
                    false,
                    None,
                )
                .await;
            sync.rejected += 1;
            return Ok(Pulled::NotThere);
        }
        if !self
            .pull_chunks(
                p,
                peer,
                &chunks,
                [a.meta.snapshot_record, a.meta.root],
                a.meta.priority,
                sync,
            )
            .await?
        {
            return Ok(Pulled::NotThere);
        }
        let a = a.clone();
        self.with_store(move |s, now| s.import_snapshot(&a, &chunks, now).map_err(store_status))
            .await
            .map_err(peer_err)?;
        Ok(Pulled::Done)
    }

    /// Pulls the copies of `chunks` missing here from `peer`, checking
    /// every one (`first` before the rest). `false`: the peer lacks some.
    async fn pull_chunks(
        &self,
        p: &mut Peer,
        peer: [u8; 32],
        chunks: &[soor_core::ChunkPtr],
        first: [soor_core::ChunkPtr; 2],
        priority: u8,
        sync: &mut SnapshotSync,
    ) -> Result<bool, Error> {
        // Pull what is missing here, checking every copy.
        let want = chunks.to_vec();
        let have = self
            .with_store(move |s, _| s.has(&want).map_err(store_status))
            .await
            .map_err(peer_err)?;
        let mut missing: Vec<soor_core::ChunkPtr> = chunks
            .iter()
            .zip(&have)
            .filter(|(_, h)| !**h)
            .map(|(c, _)| *c)
            .collect();
        // The snapshot record and the root tree first.
        missing.sort_by_key(|c| !first.contains(c));
        let rate = {
            let tz = self
                .with_store(|s, _| Ok(s.time_zone().clone()))
                .await
                .map_err(peer_err)?;
            let now =
                jiff::Timestamp::from_millisecond(i64::try_from(self.now_ms()).unwrap_or(i64::MAX))
                    .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
                    .to_zoned_datetime(tz);
            self.links.lock().ok().and_then(|l| l.rate(&peer, &now))
        };
        let batch_size = if rate.is_some() {
            PACED_BATCH
        } else {
            PULL_BATCH
        };
        let mut pace = crate::links::Pace::new(rate);
        for batch in missing.chunks(batch_size) {
            let got = p.fetch(batch).await?;
            let mut frames = Vec::new();
            for (asked, framed) in batch.iter().zip(got) {
                let Some(framed) = framed else {
                    return Ok(false);
                };
                if soor_core::ChunkPtr::of_framed(&framed).ok() != Some(*asked) {
                    let _ = self
                        .raise_alert(
                            "dr.bad_chunk",
                            crate::alerts::CRITICAL,
                            "a peer sent a chunk copy other than the one asked for",
                            serde_json::Value::Null,
                            false,
                            None,
                        )
                        .await;
                    sync.rejected += 1;
                    return Ok(false);
                }
                pace.took(framed.len() as u64).await;
                frames.push(framed);
            }
            sync.chunks += frames.len() as u64;
            self.with_store(move |s, now| {
                for f in frames.chunks(64) {
                    let refs: Vec<&[u8]> = f.iter().map(Vec::as_slice).collect();
                    s.put_batch(&refs, priority, now).map_err(store_status)?;
                }
                Ok(())
            })
            .await
            .map_err(peer_err)?;
        }
        Ok(true)
    }

    /// Pulls logs, then snapshots, from every current peer.
    pub async fn pull_all(&self) {
        let me = self.key.node_id();
        let state = self
            .with_store(|s, _| {
                Ok((
                    s.cluster().map_err(store_status)?,
                    s.removal().map_err(store_status)?.is_some(),
                ))
            })
            .await;
        let Ok((cluster, removed)) = state else {
            return;
        };
        let Some(cluster_id) = cluster.cluster_id else {
            return;
        };
        if removed || !cluster.is_member(&me) {
            return;
        }
        let mut lag = 0u64;
        let mut reached = false;
        for m in cluster.current().filter(|m| m.node != me) {
            let peer = hex::encode(m.node);
            match self.pull_from(&m.address, m.node, cluster_id).await {
                Ok((logs, snaps)) => {
                    reached = true;
                    self.peer_reached(m.node);
                    lag = lag.max(logs.remaining);
                    if logs.stored > 0 || snaps.snapshots > 0 {
                        tracing::info!(
                            %peer,
                            entries = logs.stored,
                            snapshots = snaps.snapshots,
                            chunks = snaps.chunks,
                            "pulled from peer"
                        );
                    }
                    if logs.removed {
                        tracing::error!(
                            "alert: this DR was removed from the cluster; it stops serving peers"
                        );
                        return;
                    }
                }
                Err(e) => tracing::warn!(%peer, error = %e, "pull failed"),
            }
        }
        // Alone (no peer reachable), a DR keeps working; once a peer is
        // reached it must catch up.
        if reached {
            use std::sync::atomic::Ordering;
            self.lag.store(lag, Ordering::Relaxed);
            if lag == 0 {
                self.unsynced_since.store(0, Ordering::Relaxed);
            } else if self.unsynced_since.load(Ordering::Relaxed) == 0 {
                self.unsynced_since
                    .store(self.now_ms().max(1), Ordering::Relaxed);
            }
            if self.refusing_agents() {
                tracing::warn!(lag, "catching up with peers: agent sessions refused");
            }
            self.sync_updates().await;
        }
    }

    async fn pull_from(
        &self,
        address: &str,
        node: [u8; 32],
        cluster_id: [u8; 16],
    ) -> Result<(LogSync, SnapshotSync), Error> {
        let addr = tokio::net::lookup_host(address)
            .await
            .map_err(|e| Error::Peer(address.to_owned(), e.to_string()))?
            .next()
            .ok_or_else(|| Error::Peer(address.to_owned(), "no address".into()))?;
        let mut p = Peer::new(crate::peer::connect(&self.key, addr, node).await?);
        let logs = self.sync_logs(&mut p.rpc, cluster_id).await?;
        if logs.removed {
            return Ok((logs, SnapshotSync::default()));
        }
        p.lane = self.peer_lane(addr, node, &logs).await;
        let snaps = self.replicate_snapshots(&mut p, node).await?;
        self.repair_from(&mut p).await?;
        Ok((logs, snaps))
    }

    /// The data lane to a peer that offers one over TCP, if it opens.
    async fn peer_lane(
        &self,
        addr: std::net::SocketAddr,
        node: [u8; 32],
        logs: &LogSync,
    ) -> Option<soor_lane::Lane> {
        let port = u16::try_from(logs.data_port).ok().filter(|p| *p != 0)?;
        if logs.data_transports & soor_proto::lane::TRANSPORT_TCP == 0 {
            return None;
        }
        let sec = if self.agent_cert.get().is_some() {
            let cfg = crate::tls::client_config(&self.key, node).ok()?;
            soor_lane::Security::Tls(std::sync::Arc::new(soor_auth::tls::lane_client_config(cfg)))
        } else {
            soor_lane::Security::InsecureDev(self.key.node_id())
        };
        let at = std::net::SocketAddr::new(addr.ip(), port).to_string();
        match soor_lane::Lane::connect(&at, &sec, PEER_LANE_STREAMS).await {
            Ok(l) => Some(l),
            Err(e) => {
                tracing::debug!(peer = %hex::encode(node), error = %e, "no data lane to the peer; gRPC");
                None
            }
        }
    }

    /// Tells every current peer that this DR's log has new entries.
    pub fn announce(&self) {
        let dr = self.clone();
        tokio::spawn(async move {
            let me = dr.key.node_id();
            let Ok((cluster, head)) = dr
                .with_store(move |s, _| {
                    Ok((
                        s.cluster().map_err(store_status)?,
                        s.log_head(&me).map_err(store_status)?,
                    ))
                })
                .await
            else {
                return;
            };
            for m in cluster.current().filter(|m| m.node != me) {
                let Ok(Some(addr)) = tokio::net::lookup_host(m.address.as_str())
                    .await
                    .map(|mut a| a.next())
                else {
                    continue;
                };
                if let Ok(mut c) = crate::peer::connect(&dr.key, addr, m.node).await {
                    let _ = c
                        .notify(soor_proto::v1::Hint {
                            from: Some(PbNodeId { id: me.to_vec() }),
                            log_owner: Some(PbNodeId { id: me.to_vec() }),
                            latest_seq: head,
                        })
                        .await;
                }
            }
        });
    }
}

/// Pulls from peers every [`PULL_PERIOD`], or at once when hinted.
pub async fn replication(dr: Dr) {
    loop {
        tokio::select! {
            () = tokio::time::sleep(PULL_PERIOD) => {}
            () = dr.pull_now.notified() => {}
        }
        dr.pull_all().await;
    }
}

impl Dr {
    /// Marks a segment for repair from peers (normally the scrubber does).
    pub fn repair_soon(&self, seg: soor_store::segment::SegmentId) {
        if let Ok(mut set) = self.needs_repair.lock() {
            set.insert(seg);
        }
        self.pull_now.notify_one();
    }

    /// Fetches the copies of segments lost beyond their parity from a peer,
    /// stores them again and retires the segments once nothing points at
    /// them.
    pub async fn repair_from(&self, p: &mut Peer) -> Result<u64, Error> {
        let segs: Vec<_> = self
            .needs_repair
            .lock()
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default();
        let mut repaired = 0u64;
        for seg in segs {
            let ptrs = self
                .with_store(move |s, _| s.chunks_in(seg).map_err(store_status))
                .await
                .map_err(peer_err)?;
            for batch in ptrs.chunks(PULL_BATCH) {
                let got = p.fetch(batch).await?;
                let frames: Vec<Vec<u8>> = batch
                    .iter()
                    .zip(got)
                    .filter_map(|(asked, framed)| {
                        framed.filter(|f| soor_core::ChunkPtr::of_framed(f).ok() == Some(*asked))
                    })
                    .collect();
                repaired += frames.len() as u64;
                self.with_store(move |s, now| {
                    for f in frames.chunks(64) {
                        let refs: Vec<&[u8]> = f.iter().map(Vec::as_slice).collect();
                        s.replace_copies(&refs, 1, now).map_err(store_status)?;
                    }
                    Ok(())
                })
                .await
                .map_err(peer_err)?;
            }
            let retired = self
                .with_store(move |s, _| s.retire_if_unused(seg).map_err(store_status))
                .await
                .map_err(peer_err)?;
            if retired {
                tracing::warn!(segment = %seg.hex(), "segment repaired from a peer and retired");
                if let Ok(mut set) = self.needs_repair.lock() {
                    set.remove(&seg);
                }
            }
        }
        Ok(repaired)
    }
}
