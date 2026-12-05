//! The audit log: every entry of the signed cluster log plus read events,
//! filtered by kind, person, machine and time. Only an auditor or admin
//! signed in at an approved management (proof re-checked here), or a
//! management API token, may export it; each export is itself logged.

use prost::Message;
use soor_core::catalogue::pb::NodeId as PbNodeId;
use soor_log::cluster::{Cluster, Role};
use soor_log::entry::{Entry, types};
use soor_proto::v1::{AuditEntry, AuditReq, SessionProof};
use tonic::Status;

use crate::service::{Dr, store_status};

/// Most entries one export returns.
pub const MAX_ENTRIES: usize = 100_000;

/// Who a valid sign-in proof names, with their role.
pub fn signed_in(
    c: &Cluster,
    p: &SessionProof,
    management: &[u8; 32],
    now_ms: u64,
) -> Result<(Vec<u8>, Role), Status> {
    let who = c
        .principals()
        .into_iter()
        .find(|x| x.id == p.principal)
        .ok_or_else(|| Status::permission_denied("unknown or removed user"))?;
    let nonce: [u8; 16] = p
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| Status::invalid_argument("nonce must be 16 bytes"))?;
    let a = soor_auth::pb::WebAuthnAssertion::decode(p.assertion.as_slice())
        .map_err(|_| Status::invalid_argument("malformed assertion"))?;
    soor_auth::passkey::verify_sign_in(
        &who.passkeys,
        &a,
        management,
        p.not_after_ms,
        &nonce,
        now_ms,
    )
    .map_err(|e| Status::permission_denied(format!("sign-in: {e}")))?;
    Ok((who.id, who.role))
}

fn node(n: Option<&PbNodeId>) -> Vec<u8> {
    n.map(|n| n.id.clone()).unwrap_or_default()
}

/// The person (read events) and machine an entry concerns.
fn about(e: &Entry) -> (Vec<u8>, Vec<u8>) {
    let p = e.payload.as_slice();
    use soor_log::pb;
    match e.kind.as_str() {
        types::CATALOGUE_BROWSED => pb::CatalogueBrowsed::decode(p)
            .map(|x| (x.who, node(x.agent.as_ref())))
            .unwrap_or_default(),
        types::RESTORE_STARTED => pb::RestoreStarted::decode(p)
            .map(|x| (x.who, node(x.agent.as_ref())))
            .unwrap_or_default(),
        types::AUDIT_EXPORTED => pb::AuditExported::decode(p)
            .map(|x| (x.who, Vec::new()))
            .unwrap_or_default(),
        types::AGENT_APPROVED => pb::AgentApproved::decode(p)
            .map(|x| (Vec::new(), node(x.node.as_ref())))
            .unwrap_or_default(),
        types::AGENT_REVOKED => pb::AgentRevoked::decode(p)
            .map(|x| (Vec::new(), node(x.node.as_ref())))
            .unwrap_or_default(),
        types::AGENT_RETIRED => pb::AgentRetired::decode(p)
            .map(|x| (Vec::new(), node(x.node.as_ref())))
            .unwrap_or_default(),
        types::AGENT_SUCCEEDED => pb::AgentSucceeded::decode(p)
            .map(|x| (Vec::new(), node(x.node.as_ref())))
            .unwrap_or_default(),
        types::ALERT_RAISED => pb::AlertRaised::decode(p)
            .map(|x| (Vec::new(), node(x.source.as_ref())))
            .unwrap_or_default(),
        types::SNAPSHOT_COMMITTED => pb::SnapshotCommitted::decode(p)
            .map(|x| (Vec::new(), node(x.agent.as_ref())))
            .unwrap_or_default(),
        _ => (Vec::new(), Vec::new()),
    }
}

/// Admin IDs that signed an entry.
fn signers(e: &Entry) -> Vec<Vec<u8>> {
    e.admin_sigs
        .iter()
        .filter_map(|s| soor_auth::pb::AdminAssertion::decode(s.as_slice()).ok())
        .filter_map(|a| soor_auth::action::Action::decode(&a.action).ok())
        .map(|a| a.requester.to_vec())
        .collect()
}

impl Dr {
    /// Answers an audit export for the management `caller`.
    pub(crate) async fn audit(
        &self,
        caller: [u8; 32],
        r: AuditReq,
    ) -> Result<Vec<AuditEntry>, Status> {
        let now = self.now_ms();
        let c = self
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await?;
        if !c.is_management(&caller) && !c.is_member(&caller) {
            return Err(Status::permission_denied(
                "not an approved management server",
            ));
        }
        let who = match &r.proof {
            Some(p) => {
                let (id, role) = signed_in(&c, p, &caller, now)?;
                if role < Role::Auditor {
                    return Err(Status::permission_denied(
                        "the audit log is for auditors and admins",
                    ));
                }
                id
            }
            None if !r.token_name.is_empty() => format!("token:{}", r.token_name).into_bytes(),
            None => {
                return Err(Status::unauthenticated(
                    "a sign-in proof or token is required",
                ));
            }
        };
        let to = if r.to_ms == 0 { now } else { r.to_ms };
        let (from, kind, filter_who, filter_agent) = (r.from_ms, r.kind, r.who, r.agent);
        let entries = self
            .with_store(move |s, _| {
                let mut out = Vec::new();
                for (owner, _) in s.log_heads().map_err(store_status)? {
                    let mut after = 0;
                    loop {
                        let batch = s.log_entries(&owner, after, 1000).map_err(store_status)?;
                        if batch.is_empty() {
                            break;
                        }
                        for framed in &batch {
                            let Ok((e, _)) = Entry::open(framed) else {
                                continue;
                            };
                            after = e.seq;
                            if e.hlc.wall_ms < from || e.hlc.wall_ms > to {
                                continue;
                            }
                            if !kind.is_empty() && e.kind != kind {
                                continue;
                            }
                            let (reader, agent) = about(&e);
                            let sig = signers(&e);
                            if !filter_who.is_empty()
                                && reader != filter_who
                                && !sig.contains(&filter_who)
                            {
                                continue;
                            }
                            if !filter_agent.is_empty() && agent != filter_agent {
                                continue;
                            }
                            out.push(AuditEntry {
                                time_ms: e.hlc.wall_ms,
                                dr: Some(PbNodeId {
                                    id: e.dr_id.to_vec(),
                                }),
                                seq: e.seq,
                                summary: crate::admin_cli::describe(&e.kind, &e.payload),
                                kind: e.kind,
                                signers: sig,
                                who: reader,
                                agent,
                            });
                        }
                        if out.len() > MAX_ENTRIES {
                            break;
                        }
                    }
                }
                out.sort_by_key(|x| (x.time_ms, x.seq));
                out.truncate(MAX_ENTRIES);
                Ok(out)
            })
            .await?;
        let p = soor_log::pb::AuditExported {
            who,
            via: Some(PbNodeId {
                id: caller.to_vec(),
            }),
            from_ms: from,
            to_ms: to,
            entries: u32::try_from(entries.len()).unwrap_or(u32::MAX),
        }
        .encode_to_vec();
        self.with_store(move |s, now| {
            s.append_log(types::AUDIT_EXPORTED, p, now)
                .map(drop)
                .map_err(store_status)
        })
        .await?;
        self.announce();
        Ok(entries)
    }
}
