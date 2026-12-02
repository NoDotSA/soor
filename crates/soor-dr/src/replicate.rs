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
}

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
            })
            .await
            .map_err(peer_err)?
            .into_inner();
        if reply.cluster_id != cluster_id {
            return Err(Error::Cluster("the peer is in another cluster"));
        }
        let mut sync = LogSync::default();
        if reply.removed {
            // Only believe a removal signed by a member that names us.
            let framed = reply.removal;
            let removal = Entry::open(&framed)
                .ok()
                .filter(|(e, _)| e.kind == types::DR_REMOVED)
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
                        PeerEntry::Conflict => {
                            tracing::error!(owner = %hex::encode(owner), "alert: two different entries under one sequence number");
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
        Ok(sync)
    }
}
