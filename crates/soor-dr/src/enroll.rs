//! Agent enrollment on the agent port.
//!
//! 1. The agent connects over TLS with a self-signed certificate for its
//!    node key and calls `Enroll`; it checked the DR's intermediate against
//!    the cluster fingerprint it was given.
//! 2. Both show an 8-digit code derived from the two node IDs. An admin
//!    types it on the DR (`soor-dr agent approve --code`) and signs an
//!    `AgentApproved` entry for that agent's key.
//! 3. `EnrollStatus` then issues the agent a certificate with this DR's
//!    node key (its intermediate's key), logs it, and returns it with the
//!    intermediate and the root. Called again near expiry, it renews.
//!
//! Pending requests live in memory only: at most [`MAX_PENDING`], each for
//! [`PENDING_MS`].

use std::collections::HashMap;
use std::sync::Arc;

use prost::Message;
use soor_auth::ca;
use soor_core::catalogue::pb::NodeId as PbNodeId;
use soor_log::entry::types;
use soor_proto::v1::enroll_status_resp::State;
use soor_proto::v1::enrollment_server::Enrollment;
use soor_proto::v1::{EnrollReq, EnrollResp, EnrollStatusReq, EnrollStatusResp};
use tonic::{Request, Response, Status};

use crate::service::{Caller, Dr, store_status};

/// Most enrollment requests waiting at once.
pub const MAX_PENDING: usize = 1_000;
/// How long a request waits for an admin.
pub const PENDING_MS: u64 = 24 * 60 * 60 * 1000;
/// Longest hostname accepted.
const MAX_HOSTNAME: usize = 255;

/// An agent waiting for approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    pub node: [u8; 32],
    pub public_key: [u8; 32],
    pub hostname: String,
    pub code: String,
    pub expires_ms: u64,
}

impl Pending {
    /// The `AgentApproved` payload an admin signs for it.
    pub fn approval(&self) -> Vec<u8> {
        soor_log::pb::AgentApproved {
            node: Some(PbNodeId {
                id: self.node.to_vec(),
            }),
            public_key: self.public_key.to_vec(),
            hostname: self.hostname.clone(),
            policy: Vec::new(),
            ..Default::default()
        }
        .encode_to_vec()
    }
}

/// Enrollment requests waiting on this DR.
#[derive(Debug, Default)]
pub struct Enrollments {
    pending: HashMap<[u8; 32], Pending>,
}

impl Enrollments {
    fn expire(&mut self, now_ms: u64) {
        self.pending.retain(|_, p| p.expires_ms > now_ms);
    }

    /// Records (or refreshes) a request.
    pub fn add(&mut self, p: Pending, now_ms: u64) -> Result<(), Status> {
        self.expire(now_ms);
        if !self.pending.contains_key(&p.node) && self.pending.len() >= MAX_PENDING {
            return Err(Status::resource_exhausted(
                "too many agents are waiting for approval",
            ));
        }
        self.pending.insert(p.node, p);
        Ok(())
    }

    /// The request whose code is `code`; refused when two match.
    pub fn by_code(&mut self, code: &str, now_ms: u64) -> Option<Pending> {
        self.expire(now_ms);
        let code: String = code.chars().filter(char::is_ascii_digit).collect();
        let mut found = self.pending.values().filter(|p| p.code == code);
        let first = found.next().cloned();
        if found.next().is_some() {
            return None;
        }
        first
    }

    /// Every request still waiting.
    pub fn all(&mut self, now_ms: u64) -> Vec<Pending> {
        self.expire(now_ms);
        self.pending.values().cloned().collect()
    }

    pub fn waiting(&mut self, node: &[u8; 32], now_ms: u64) -> bool {
        self.expire(now_ms);
        self.pending.contains_key(node)
    }

    pub fn remove(&mut self, node: &[u8; 32]) {
        self.pending.remove(node);
    }
}

impl Dr {
    /// Approves an agent holding an enrollment token: checked against the
    /// log here, logged by this DR with the token signature (which every
    /// DR checks again).
    async fn enroll_with_token(
        &self,
        node: [u8; 32],
        public_key: [u8; 32],
        hostname: String,
        token_id: Vec<u8>,
        token_signature: Vec<u8>,
    ) -> Result<Response<EnrollResp>, Status> {
        let id: [u8; 16] = token_id
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("a token ID has 16 bytes"))?;
        let me = self.key.node_id();
        self.with_store(move |s, now| {
            let c = s.cluster().map_err(store_status)?;
            if c.agents.contains_key(&node) {
                return Err(Status::failed_precondition(
                    "this machine is already known; an admin must approve it",
                ));
            }
            c.may_approve_agent(now)
                .map_err(|e| Status::resource_exhausted(e.to_string()))?;
            let t = c
                .tokens
                .get(&id)
                .filter(|t| t.usable_by(&me, now))
                .ok_or_else(|| {
                    Status::permission_denied("the token is unknown, revoked, expired or used up")
                })?;
            soor_auth::token::verify(&t.public_key, &id, &public_key, &token_signature)
                .map_err(|_| Status::permission_denied("the token signature is wrong"))?;
            let p = soor_log::pb::AgentApproved {
                node: Some(PbNodeId { id: node.to_vec() }),
                public_key: public_key.to_vec(),
                hostname: hostname.clone(),
                policy: Vec::new(),
                token_id: id.to_vec(),
                token_signature: token_signature.clone(),
            };
            s.append_log(types::AGENT_APPROVED, p.encode_to_vec(), now)
                .map_err(store_status)?;
            if t.total_uses() + 1 >= t.max_uses {
                tracing::warn!(token = %hex::encode(id), "enrollment token used up");
            }
            tracing::warn!(node = %hex::encode(node), %hostname, "agent approved with an enrollment token");
            Ok(())
        })
        .await?;
        self.announce();
        Ok(Response::new(EnrollResp { expires_ms: 0 }))
    }

    /// The chain this DR presents to agents: its intermediate and the
    /// root, once the log has them; empty (self-signed) before.
    pub async fn agent_chain(&self) -> Result<Vec<Vec<u8>>, Status> {
        let me = self.key.node_id();
        self.with_store(move |s, _| {
            let c = s.cluster().map_err(store_status)?;
            Ok(match c.intermediates.get(&me) {
                Some(i) if !c.root_ca.is_empty() => vec![i.clone(), c.root_ca.clone()],
                _ => Vec::new(),
            })
        })
        .await
    }

    /// Presents the current chain on the agent port, if it changed.
    pub async fn refresh_agent_cert(&self) {
        let Some(slot) = self.agent_cert.get() else {
            return;
        };
        let Ok(chain) = self.agent_chain().await else {
            return;
        };
        if chain != slot.chain() && !(chain.is_empty() && slot.chain().len() == 1) {
            match slot.set(&crate::tls::signing_key(&self.key), chain) {
                Ok(()) => tracing::info!("agent port certificate updated"),
                Err(e) => tracing::error!(error = %e, "agent port certificate"),
            }
        }
    }

    fn enrollments(&self) -> Result<std::sync::MutexGuard<'_, Enrollments>, Status> {
        self.enrollments
            .lock()
            .map_err(|_| Status::internal("lock poisoned"))
    }

    /// Pending approvals for the admin CLI: by code, or every one whose
    /// node already has snapshots here (`known`, to migrate agents that
    /// backed up before enrollment existed).
    pub async fn pending_enroll(&self, code: &str, known: bool) -> Result<Vec<Pending>, Status> {
        let now = self.now_ms();
        if !known {
            return Ok(self.enrollments()?.by_code(code, now).into_iter().collect());
        }
        let all = self.enrollments()?.all(now);
        self.with_store(move |s, _| {
            let mut out = Vec::new();
            for p in all {
                if !s
                    .list_snapshots(Some(p.node))
                    .map_err(store_status)?
                    .is_empty()
                {
                    out.push(p);
                }
            }
            Ok(out)
        })
        .await
    }
}

#[tonic::async_trait]
impl Enrollment for Dr {
    async fn enroll(&self, req: Request<EnrollReq>) -> Result<Response<EnrollResp>, Status> {
        let caller = Caller::of(&req);
        let public_key = caller
            .public_key()
            .ok_or_else(|| Status::unauthenticated("enrollment needs TLS"))?;
        let r = req.into_inner();
        let hostname = r.hostname;
        if hostname.is_empty()
            || hostname.len() > MAX_HOSTNAME
            || hostname.chars().any(char::is_control)
        {
            return Err(Status::invalid_argument(
                "a hostname of 1 to 255 printable characters",
            ));
        }
        let node = *blake3::hash(&public_key).as_bytes();
        let now = self.now_ms();
        if !r.token_id.is_empty() {
            return self
                .enroll_with_token(node, public_key, hostname, r.token_id, r.token_signature)
                .await;
        }
        let expires_ms = now.saturating_add(PENDING_MS);
        self.enrollments()?.add(
            Pending {
                node,
                public_key,
                code: ca::enrollment_code(&self.key.node_id(), &node),
                hostname: hostname.clone(),
                expires_ms,
            },
            now,
        )?;
        tracing::warn!(node = %hex::encode(node), %hostname, "agent waiting for approval");
        Ok(Response::new(EnrollResp { expires_ms }))
    }

    async fn enroll_status(
        &self,
        req: Request<EnrollStatusReq>,
    ) -> Result<Response<EnrollStatusResp>, Status> {
        let caller = Caller::of(&req);
        let public_key = caller
            .public_key()
            .ok_or_else(|| Status::unauthenticated("enrollment needs TLS"))?;
        let node = *blake3::hash(&public_key).as_bytes();
        let now = self.now_ms();
        let waiting = self.enrollments()?.waiting(&node, now);
        let key = Arc::clone(&self.key);
        let resp = self
            .with_store(move |s, now| {
                let c = s.cluster().map_err(store_status)?;
                let state = |st: State| EnrollStatusResp {
                    state: st as i32,
                    ..EnrollStatusResp::default()
                };
                match c.agents.get(&node) {
                    Some(a) if a.public_key == public_key && a.revoked.is_none() => {}
                    Some(a) if a.public_key == public_key => return Ok(state(State::Revoked)),
                    _ if waiting => return Ok(state(State::Pending)),
                    _ => return Ok(state(State::Unknown)),
                }
                let me = key.node_id();
                let inter = c.intermediates.get(&me).cloned().ok_or_else(|| {
                    Status::unavailable("this DR has no intermediate certificate yet")
                })?;
                let root = c.root_ca.clone();
                // The last certificate this DR issued, while far from expiry.
                if let Some(i) = c.issued.get(&node)
                    && i.by == me
                    && i.not_after_ms.saturating_sub(now) > ca::LEAF_RENEW_MS
                    && !c.revoked.contains(&(node, i.serial.clone()))
                    && c.check_agent(&i.certificate, &inter, now).is_ok()
                {
                    return Ok(EnrollStatusResp {
                        state: State::Approved as i32,
                        certificate: i.certificate.clone(),
                        intermediate: inter,
                        root,
                        lineage: Some(PbNodeId {
                            id: c.lineage_of(&node).to_vec(),
                        }),
                    });
                }
                let lineage = c.lineage_of(&node);
                drop(c);
                let serial = ca::random_serial().map_err(|e| Status::internal(e.to_string()))?;
                let cert = ca::leaf(
                    &crate::tls::signing_key(&key),
                    &inter,
                    &public_key,
                    &serial,
                    now,
                )
                .map_err(|e| Status::internal(e.to_string()))?;
                let info = ca::info(&cert).map_err(|e| Status::internal(e.to_string()))?;
                let entry = soor_log::pb::CertificateIssued {
                    node: Some(PbNodeId { id: node.to_vec() }),
                    serial,
                    not_after_ms: info.not_after_ms,
                    certificate: cert.clone(),
                };
                s.append_log(types::CERTIFICATE_ISSUED, entry.encode_to_vec(), now)
                    .map_err(store_status)?;
                Ok(EnrollStatusResp {
                    state: State::Approved as i32,
                    certificate: cert,
                    intermediate: inter,
                    root,
                    lineage: Some(PbNodeId {
                        id: lineage.to_vec(),
                    }),
                })
            })
            .await?;
        if resp.state == State::Approved as i32 {
            self.enrollments()?.remove(&node);
        }
        Ok(Response::new(resp))
    }
}
