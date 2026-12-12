//! The `Control` service: admin actions submitted from anywhere over the
//! peer TLS port, authorised by the admin signatures they carry.
//!
//! Admission (this DR): each signature verifies, is fresh on this DR's
//! clock, its nonce was never used and a passkey's counter does not go
//! back; and the entry would apply to the cluster as it stands. Only then
//! is it logged. Every DR re-checks the signatures when it folds the log.

use prost::Message;
use soor_auth::action;
use soor_auth::pb::AdminAssertion;
use soor_log::entry::{Entry, types};
use soor_log::hlc::Hlc;
use soor_proto::v1::control_server::Control;
use soor_proto::v1::{
    PendingJoinReq, PendingJoinResp, PendingShrinksReq, PendingShrinksResp, RequestInfo,
    RequestsReq, RequestsResp, SubmitReq, SubmitResp,
};
use tonic::{Request, Response, Status};

use crate::service::{Dr, store_status};

/// Entry types an admin may submit.
const SUBMITTABLE: [&str; 36] = [
    types::RESTORE_REQUESTED,
    types::USER_ADDED,
    types::USER_REMOVED,
    types::USER_ROLE_CHANGED,
    types::ALERT_TARGET_CHANGED,
    types::MANAGEMENT_APPROVED,
    types::MANAGEMENT_REVOKED,
    types::KEY_RING_UPDATED,
    types::UPDATE_PUBLISHED,
    types::ENROLLMENT_TOKEN_CREATED,
    types::ENROLLMENT_TOKEN_REVOKED,
    types::AGENT_RETIRED,
    types::AGENT_SUCCEEDED,
    types::ROOT_CA_SET,
    types::CERTIFICATE_ISSUED,
    types::CERTIFICATE_REVOKED,
    types::AGENT_APPROVED,
    types::AGENT_REVOKED,
    types::LICENCE_INSTALLED,
    types::LICENCE_RELEASED,
    types::LEGAL_DELETION,
    types::SNAPSHOT_REKEYED,
    types::REQUEST_CREATED,
    types::REQUEST_APPROVED,
    types::REQUEST_CANCELLED,
    types::REQUEST_OBJECTED,
    types::SETTING_CHANGED,
    types::SNAPSHOT_DELETED,
    types::RETENTION_SHRINK_APPROVED,
    types::ADMINS_INITIALIZED,
    types::ADMIN_ADDED,
    types::ADMIN_REMOVED,
    types::RECOVERY_KEY_USED,
    types::RECOVERY_KEY_ROTATED,
    types::DR_JOINED,
    types::DR_REMOVED,
];

fn same_join(signed: &soor_log::pb::DrJoined, pending: &crate::join::Pending) -> bool {
    signed.node.as_ref().map(|n| n.id.as_slice()) == Some(pending.node.as_slice())
        && signed.public_key.as_slice() == pending.public_key.as_slice()
        && signed.address == pending.address
        && signed.placement_seed_hash == pending.placement_seed_hash
}

#[tonic::async_trait]
impl Control for Dr {
    async fn submit(&self, req: Request<SubmitReq>) -> Result<Response<SubmitResp>, Status> {
        let r = req.into_inner();
        if !SUBMITTABLE.contains(&r.entry_type.as_str()) {
            return Err(Status::invalid_argument("not an entry type admins submit"));
        }
        let now = self.now_ms();
        let me = self.key.node_id();
        let cluster = self
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await?;
        if cluster.cluster_id.is_none() || !cluster.is_member(&me) {
            return Err(Status::failed_precondition(
                "this DR is not a cluster member",
            ));
        }
        // Every signature: valid, fresh, unused.
        if r.admin_sigs.is_empty() {
            return Err(Status::permission_denied("no admin signature"));
        }
        for raw in &r.admin_sigs {
            let a = AdminAssertion::decode(raw.as_slice())
                .map_err(|_| Status::invalid_argument("malformed admin signature"))?;
            let v = action::verify(&a, |id| cluster.passkey(id))
                .map_err(|e| Status::permission_denied(e.to_string()))?;
            if !v.action.authorises(&r.entry_type, &r.payload) {
                return Err(Status::permission_denied(
                    "the signature is for another action",
                ));
            }
            cluster
                .admissible(&v, now)
                .map_err(Status::permission_denied)?;
        }
        // Entry-specific gates.
        let mut join = None;
        if r.entry_type == types::ADMINS_INITIALIZED {
            let ok = self
                .joins
                .lock()
                .map_err(|_| Status::internal("lock poisoned"))?
                .take_setup(&r.setup_code, now);
            if !ok {
                return Err(Status::permission_denied(
                    "a valid setup code from this DR is needed",
                ));
            }
        }
        if r.entry_type == types::DR_JOINED {
            let signed = soor_log::pb::DrJoined::decode(r.payload.as_slice())
                .map_err(|_| Status::invalid_argument("malformed DrJoined"))?;
            let pending = self
                .joins
                .lock()
                .map_err(|_| Status::internal("lock poisoned"))?
                .peek(&r.join_code, now)
                .ok_or_else(|| Status::permission_denied("no join request with that code"))?;
            if !same_join(&signed, &pending) {
                return Err(Status::permission_denied(
                    "the signed join does not match the request",
                ));
            }
            join = Some(r.join_code.clone());
        }
        // The entry must apply to the cluster as it stands.
        let mut trial = cluster.clone();
        let candidate = Entry {
            dr_id: me,
            seq: 0,
            hlc: Hlc {
                wall_ms: now,
                logical: u32::MAX,
                node: me,
            },
            kind: r.entry_type.clone(),
            payload: r.payload.clone(),
            admin_sigs: r.admin_sigs.clone(),
        };
        trial
            .apply(&candidate)
            .map_err(|e| Status::failed_precondition(e.to_string()))?;
        if let Some(code) = join {
            self.joins
                .lock()
                .map_err(|_| Status::internal("lock poisoned"))?
                .approve(&code, now)
                .map_err(|e| Status::permission_denied(e.to_string()))?;
        }
        let (kind, payload, sigs) = (r.entry_type, r.payload, r.admin_sigs);
        let seq = self
            .with_store(move |s, now| {
                s.append_log_signed(&kind, payload, sigs, now)
                    .map_err(store_status)
            })
            .await?
            .ok_or_else(|| Status::internal("this DR cannot sign its log"))?;
        tracing::warn!(seq, "admin action logged");
        self.announce();
        self.refresh_agent_cert().await;
        let entry = self
            .with_store(move |s, _| {
                s.log_entries(&me, seq - 1, 1)
                    .map_err(store_status)
                    .map(|mut v| v.pop().unwrap_or_default())
            })
            .await?;
        Ok(Response::new(SubmitResp { seq, entry }))
    }

    async fn pending_join(
        &self,
        req: Request<PendingJoinReq>,
    ) -> Result<Response<PendingJoinResp>, Status> {
        let p = self
            .joins
            .lock()
            .map_err(|_| Status::internal("lock poisoned"))?
            .peek(&req.get_ref().code, self.now_ms())
            .ok_or_else(|| Status::not_found("no join request with that code"))?;
        let payload = soor_log::pb::DrJoined {
            node: Some(soor_core::catalogue::pb::NodeId {
                id: p.node.to_vec(),
            }),
            public_key: p.public_key.to_vec(),
            address: p.address,
            immutable: false,
            placement_seed_hash: p.placement_seed_hash,
        };
        Ok(Response::new(PendingJoinResp {
            payload: payload.encode_to_vec(),
        }))
    }

    async fn pending_enroll(
        &self,
        req: Request<soor_proto::v1::PendingEnrollReq>,
    ) -> Result<Response<soor_proto::v1::PendingEnrollResp>, Status> {
        let r = req.into_inner();
        let found = self.pending_enroll(&r.code, r.known).await?;
        if found.is_empty() && !r.known {
            return Err(Status::not_found("no agent is waiting with that code"));
        }
        Ok(Response::new(soor_proto::v1::PendingEnrollResp {
            payloads: found.iter().map(crate::enroll::Pending::approval).collect(),
        }))
    }

    async fn members(
        &self,
        _req: Request<soor_proto::v1::MembersReq>,
    ) -> Result<Response<soor_proto::v1::MembersResp>, Status> {
        let c = self
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await?;
        Ok(Response::new(soor_proto::v1::MembersResp {
            cluster_id: c.cluster_id.map(|i| i.to_vec()).unwrap_or_default(),
            root_ca_certificate: c.root_ca.clone(),
            members: c
                .current()
                .map(|m| soor_proto::v1::MemberInfo {
                    node: Some(soor_core::catalogue::pb::NodeId {
                        id: m.node.to_vec(),
                    }),
                    public_key: m.public_key.to_vec(),
                    address: m.address.clone(),
                    intermediate: c.intermediates.get(&m.node).cloned().unwrap_or_default(),
                })
                .collect(),
        }))
    }

    async fn view(
        &self,
        req: Request<soor_proto::v1::ViewReq>,
    ) -> Result<Response<soor_proto::v1::ViewResp>, Status> {
        let who = crate::peer::caller_id(&req)?;
        let (c, list) = self
            .with_store(|s, _| {
                Ok((
                    s.cluster().map_err(store_status)?,
                    s.list_snapshots(None).map_err(store_status)?,
                ))
            })
            .await?;
        if !c.is_management(&who) && !c.is_member(&who) {
            return Err(Status::permission_denied(
                "not an approved management server",
            ));
        }
        let status = self.status_resp().await?;
        let id = |n: &[u8; 32]| soor_core::catalogue::pb::NodeId { id: n.to_vec() };
        Ok(Response::new(soor_proto::v1::ViewResp {
            status: Some(status),
            agents: c
                .agents
                .values()
                .map(|a| soor_proto::v1::AgentView {
                    node: Some(id(&a.node)),
                    hostname: a.hostname.clone(),
                    approved_ms: a.approved.wall_ms,
                    revoked: a.revoked.is_some(),
                    retired: a.retired.is_some(),
                    lineage: Some(id(&a.lineage)),
                })
                .collect(),
            snapshots: list
                .into_iter()
                .map(crate::service::snapshot_info)
                .collect(),
            key_id: c.key_ring.as_ref().map_or(0, |k| k.current_key_id),
            update_version: c
                .settings
                .get(types::settings::UPDATE_VERSION)
                .cloned()
                .unwrap_or_default(),
            restores: self.restore_views(&c),
            alerts: c
                .alerts
                .iter()
                .rev()
                .take(200)
                .map(|a| soor_proto::v1::AlertView {
                    time_ms: a.at.wall_ms,
                    severity: a.severity,
                    kind: a.kind.clone(),
                    source_name: a.source_name.clone(),
                    source: Some(id(&a.source)),
                    summary: a.summary.clone(),
                })
                .collect(),
            principals: c
                .principals()
                .into_iter()
                .map(|p| soor_proto::v1::PrincipalView {
                    id: p.id,
                    name: p.name,
                    role: p.role.name().into(),
                    passkeys: p
                        .passkeys
                        .iter()
                        .map(prost::Message::encode_to_vec)
                        .collect(),
                })
                .collect(),
        }))
    }

    async fn open_read(
        &self,
        req: Request<soor_proto::v1::OpenReadReq>,
    ) -> Result<Response<soor_proto::v1::OpenReadResp>, Status> {
        Ok(Response::new(self.open_read(req.into_inner()).await?))
    }

    type ReadChunksStream =
        tokio_stream::wrappers::ReceiverStream<Result<soor_proto::v1::GotChunk, Status>>;

    async fn read_chunks(
        &self,
        req: Request<soor_proto::v1::ReadChunksReq>,
    ) -> Result<Response<Self::ReadChunksStream>, Status> {
        let r = req.into_inner();
        Ok(Response::new(self.read_chunks(&r.grant_id, &r.chunks)?))
    }

    async fn audit(
        &self,
        req: Request<soor_proto::v1::AuditReq>,
    ) -> Result<Response<soor_proto::v1::AuditResp>, Status> {
        let who = crate::peer::caller_id(&req)?;
        let entries = self.audit(who, req.into_inner()).await?;
        Ok(Response::new(soor_proto::v1::AuditResp { entries }))
    }

    async fn put_update(
        &self,
        req: Request<tonic::Streaming<soor_proto::v1::UpdatePart>>,
    ) -> Result<Response<soor_proto::v1::Ack>, Status> {
        let data = self.data_dir()?;
        let (publication, bytes) =
            crate::update::collect(req.into_inner(), crate::update::MAX_BINARY).await?;
        let p = crate::update::publication(&publication).map_err(Status::invalid_argument)?;
        // The release key vouches for the file: nothing else is stored.
        tokio::task::spawn_blocking(move || crate::update::store(&data, &p, &bytes))
            .await
            .map_err(|_| Status::internal("store task failed"))?
            .map_err(Status::permission_denied)?;
        Ok(Response::new(soor_proto::v1::Ack {}))
    }

    async fn key_ring_info(
        &self,
        req: Request<soor_proto::v1::KeyRingInfoReq>,
    ) -> Result<Response<soor_proto::v1::KeyRingInfoResp>, Status> {
        let who = crate::peer::caller_id(&req)?;
        let c = self
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await?;
        let k = c.key_ring.clone().unwrap_or_default();
        // The locked key file goes only to an enrolled agent, a member DR
        // or the approved dashboard. Admin commands read the repository ID
        // and key number with a throwaway identity, so those stay open; the
        // key file does not, or anyone could pull it and guess the
        // passphrase offline.
        let trusted = c.is_member(&who)
            || c.is_management(&who)
            || c.agents.get(&who).is_some_and(|a| a.revoked.is_none());
        Ok(Response::new(soor_proto::v1::KeyRingInfoResp {
            repository: if c.key_ring.is_some() {
                k.repository.to_vec()
            } else {
                Vec::new()
            },
            current_key_id: k.current_key_id,
            key_file: if trusted { k.key_file } else { Vec::new() },
            agents: c
                .agents
                .values()
                .filter(|a| a.revoked.is_none())
                .map(|a| soor_proto::v1::AgentKey {
                    node: Some(soor_core::catalogue::pb::NodeId {
                        id: a.node.to_vec(),
                    }),
                    public_key: a.public_key.to_vec(),
                    hostname: a.hostname.clone(),
                })
                .collect(),
        }))
    }

    async fn pending_shrinks(
        &self,
        _req: Request<PendingShrinksReq>,
    ) -> Result<Response<PendingShrinksResp>, Status> {
        let shrinks = self
            .with_store(|s, _| s.pending_shrinks().map_err(store_status))
            .await?
            .into_iter()
            .map(|p| soor_proto::v1::PendingShrink {
                agent: p.agent.to_vec(),
                series: p.series.to_vec(),
                policy: Some(p.policy.into()),
            })
            .collect();
        Ok(Response::new(PendingShrinksResp { shrinks }))
    }

    async fn requests(&self, _req: Request<RequestsReq>) -> Result<Response<RequestsResp>, Status> {
        use soor_log::cluster::RequestState;
        let c = self
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await?;
        let required = u32::try_from(c.required_approvals()).unwrap_or(u32::MAX);
        let mut requests: Vec<RequestInfo> = c
            .requests
            .values()
            .map(|r| RequestInfo {
                request_id: r.id.to_vec(),
                entry_type: r.kind.clone(),
                payload: r.payload.clone(),
                reason: r.reason.clone(),
                requester: r.requester.to_vec(),
                state: match &r.state {
                    RequestState::Pending => "pending".into(),
                    RequestState::Executed(_) => "executed".into(),
                    RequestState::Cancelled(_) => "cancelled".into(),
                    RequestState::Expired => "expired".into(),
                    RequestState::Failed(why) => format!("failed: {why}"),
                },
                approvals: u32::try_from(r.approvals.len()).unwrap_or(u32::MAX),
                required,
                deadline_ms: r.deadline_ms,
                objections: r.objections.iter().map(|(_, n)| n.clone()).collect(),
                slow_only: r.slow_only,
            })
            .collect();
        requests.sort_by_key(|r| std::cmp::Reverse(r.deadline_ms));
        Ok(Response::new(RequestsResp { requests }))
    }
}

impl Dr {
    /// Requested restores, newest first, with the progress last reported
    /// here for those running.
    pub fn restore_views(
        &self,
        c: &soor_log::cluster::Cluster,
    ) -> Vec<soor_proto::v1::RestoreView> {
        let id = |n: &[u8; 32]| soor_core::catalogue::pb::NodeId { id: n.to_vec() };
        use soor_log::cluster::RestoreState;
        let progress = self
            .restore_progress
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();
        let mut v: Vec<_> = c
            .restores
            .values()
            .map(|j| {
                let (state, restored, failed, message) = match &j.state {
                    RestoreState::Requested => ("requested", 0, 0, String::new()),
                    RestoreState::Running => ("running", 0, 0, String::new()),
                    RestoreState::Finished {
                        ok,
                        restored,
                        failed,
                        message,
                    } => (
                        if *ok { "done" } else { "failed" },
                        *restored,
                        *failed,
                        message.clone(),
                    ),
                };
                let p = match j.state {
                    RestoreState::Running => progress.get(&j.id).copied().unwrap_or_default(),
                    _ => crate::service::RestoreProgress::default(),
                };
                soor_proto::v1::RestoreView {
                    request_id: j.id.to_vec(),
                    agent: Some(id(&j.agent)),
                    snapshot_id: j.snapshot_id.clone(),
                    target: j.target.clone(),
                    state: state.into(),
                    restored,
                    failed,
                    message: message.chars().take(500).collect(),
                    requested_ms: j.requested.wall_ms,
                    files_done: p.files_done,
                    files_total: p.files_total,
                    bytes_done: p.bytes_done,
                    bytes_total: p.bytes_total,
                    progress_ms: p.at_ms,
                }
            })
            .collect();
        v.sort_by_key(|r| std::cmp::Reverse(r.requested_ms));
        v
    }
}
