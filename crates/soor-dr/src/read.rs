//! Read grants: an admin reads one machine's backups (to browse or restore
//! them on their own machine with `soor ui`) under a short-lived signed
//! grant. The DR checks the admin's signature, logs `CatalogueBrowsed`, and
//! serves only chunks of that machine's snapshots while the grant lasts.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use prost::Message;
use soor_core::ChunkPtr;
use soor_core::catalogue::pb::NodeId as PbNodeId;
use soor_log::entry::types;
use soor_proto::v1::{GotChunk, OpenReadReq, OpenReadResp};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Status;

use crate::service::{Dr, check_count, chunk_ptrs, closed, store_status};

/// The action type an admin signs for a read grant.
pub const ACTION: &str = "CatalogueRead";
/// Longest a grant lasts.
pub const GRANT_MS: u64 = 10 * 60_000;

/// An open grant.
pub struct Grant {
    pub expires_ms: u64,
    /// Storage keys of every chunk the grant may read.
    pub allowed: HashSet<[u8; 64]>,
}

/// Open grants by ID.
pub type Grants = Arc<std::sync::Mutex<HashMap<[u8; 16], Grant>>>;

impl Dr {
    pub(crate) async fn open_read(&self, r: OpenReadReq) -> Result<OpenReadResp, Status> {
        let now = self.now_ms();
        let req = soor_proto::v1::CatalogueRead::decode(r.payload.as_slice())
            .map_err(|_| Status::invalid_argument("malformed CatalogueRead"))?;
        let agent: [u8; 32] = req
            .agent
            .as_ref()
            .and_then(|n| n.id.as_slice().try_into().ok())
            .ok_or_else(|| Status::invalid_argument("agent must be a 32-byte node ID"))?;
        let a = soor_auth::pb::AdminAssertion::decode(r.grant.as_slice())
            .map_err(|_| Status::invalid_argument("malformed grant"))?;
        let c = self
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await?;
        let v = soor_auth::action::verify(&a, |id| c.passkey(id))
            .map_err(|e| Status::permission_denied(e.to_string()))?;
        if !v.action.authorises(ACTION, &r.payload) {
            return Err(Status::permission_denied("the grant is for another read"));
        }
        if !c.is_admin(&v.action.requester) {
            return Err(Status::permission_denied("not signed by a current admin"));
        }
        c.admissible(&v, now).map_err(Status::permission_denied)?;
        let members = c.lineage_members(&c.lineage_of(&agent));
        let expires_ms = v.action.not_after_ms.min(now + GRANT_MS);
        let who = v.action.requester;
        let (snapshots, allowed) = self
            .with_store(move |s, now| {
                let list: Vec<_> = s
                    .list_snapshots(None)
                    .map_err(store_status)?
                    .into_iter()
                    .filter(|m| members.contains(&m.agent))
                    .collect();
                let mut allowed = HashSet::new();
                for m in &list {
                    allowed.insert(m.snapshot_record.key());
                    allowed.insert(m.root.key());
                    for p in s
                        .manifest(&m.snapshot_id)
                        .map_err(store_status)?
                        .unwrap_or_default()
                    {
                        allowed.insert(p.key());
                    }
                }
                let p = soor_log::pb::CatalogueBrowsed {
                    who: who.to_vec(),
                    agent: Some(PbNodeId { id: agent.to_vec() }),
                    snapshot_id: Vec::new(),
                }
                .encode_to_vec();
                s.append_log(types::CATALOGUE_BROWSED, p, now)
                    .map_err(store_status)?;
                Ok((list, allowed))
            })
            .await?;
        self.announce();
        let mut grant_id = [0u8; 16];
        getrandom::fill(&mut grant_id).map_err(|_| Status::internal("random source failed"))?;
        if let Ok(mut g) = self.grants.lock() {
            g.retain(|_, x| x.expires_ms > now);
            g.insert(
                grant_id,
                Grant {
                    expires_ms,
                    allowed,
                },
            );
        }
        Ok(OpenReadResp {
            grant_id: grant_id.to_vec(),
            expires_ms,
            snapshots: snapshots
                .into_iter()
                .map(crate::service::snapshot_info)
                .collect(),
        })
    }

    pub(crate) fn read_chunks(
        &self,
        grant_id: &[u8],
        chunks: &[soor_core::catalogue::pb::ChunkPtr],
    ) -> Result<ReceiverStream<Result<GotChunk, Status>>, Status> {
        check_count(chunks.len())?;
        let ids = chunk_ptrs(chunks)?;
        let id: [u8; 16] = grant_id
            .try_into()
            .map_err(|_| Status::invalid_argument("grant_id must be 16 bytes"))?;
        let now = self.now_ms();
        let allowed: Vec<bool> = {
            let g = self
                .grants
                .lock()
                .map_err(|_| Status::internal("lock poisoned"))?;
            let grant = g
                .get(&id)
                .filter(|x| x.expires_ms > now)
                .ok_or_else(|| Status::permission_denied("no such grant, or it expired"))?;
            ids.iter()
                .map(|p: &ChunkPtr| grant.allowed.contains(&p.key()))
                .collect()
        };
        let (tx, rx) = mpsc::channel(4);
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || {
            for (id, ok) in ids.into_iter().zip(allowed) {
                let got = if ok {
                    store
                        .lock()
                        .map_err(|_| Status::internal("store lock poisoned"))
                        .and_then(|g| match g.as_ref() {
                            Some(s) => s.get(&id).map_err(store_status),
                            None => Err(closed()),
                        })
                } else {
                    Ok(None)
                };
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
        Ok(ReceiverStream::new(rx))
    }
}
