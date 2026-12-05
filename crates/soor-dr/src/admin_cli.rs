//! Admin actions from the command line: build the entry, show what is
//! being signed, sign it with the admin key, submit it to a DR.

use std::net::SocketAddr;
use std::path::Path;

use ed25519_dalek::SigningKey;
use prost::Message;
use soor_auth::action::{self, Action, admin_id};
use soor_auth::keyfile;
use soor_core::catalogue::pb::NodeId;
use soor_log::entry::types;
use soor_log::pb;
use soor_proto::v1::control_client::ControlClient;
use soor_proto::v1::{PendingJoinReq, PendingShrinksReq, RequestsReq, SubmitReq};
use tonic::transport::Channel;

use crate::Error;

/// How long a signature made here stays valid.
const LIFETIME_MS: u64 = 5 * 60 * 1000;

fn now_ms() -> u64 {
    (crate::system_now())()
}

/// A connection to a DR's `Control` service.
pub struct Conn {
    client: ControlClient<Channel>,
}

impl Conn {
    /// Dials the DR `dr_id` at `addr` (its peer port) over pinned TLS. The
    /// connection itself proves nothing; the signatures do.
    pub async fn connect(addr: SocketAddr, dr_id: [u8; 32]) -> Result<Self, Error> {
        let throwaway =
            soor_core::NodeKey::generate().map_err(|_| Error::Cluster("random source failed"))?;
        let ch = crate::peer::channel(&throwaway, addr, dr_id).await?;
        Ok(Self {
            client: ControlClient::new(ch),
        })
    }

    /// Dials the DR as `key` (an approved management server's identity).
    pub async fn connect_as(
        key: &soor_core::NodeKey,
        addr: SocketAddr,
        dr_id: [u8; 32],
    ) -> Result<Self, Error> {
        let ch = crate::peer::channel(key, addr, dr_id).await?;
        Ok(Self {
            client: ControlClient::new(ch).max_decoding_message_size(soor_proto::MAX_GRPC_MESSAGE),
        })
    }

    /// The audit log (see `Audit`).
    pub async fn audit(
        &mut self,
        r: soor_proto::v1::AuditReq,
    ) -> Result<Vec<soor_proto::v1::AuditEntry>, Error> {
        Ok(self
            .client
            .audit(r)
            .await
            .map_err(|s| Error::Peer("DR".into(), s.message().to_owned()))?
            .into_inner()
            .entries)
    }

    /// The cluster's state (for approved management servers).
    pub async fn view(&mut self) -> Result<soor_proto::v1::ViewResp, Error> {
        Ok(self
            .client
            .view(soor_proto::v1::ViewReq {})
            .await
            .map_err(|s| Error::Peer("DR".into(), s.message().to_owned()))?
            .into_inner())
    }

    pub async fn submit(
        &mut self,
        kind: &str,
        payload: Vec<u8>,
        admin_sigs: Vec<Vec<u8>>,
        setup_code: &str,
        join_code: &str,
    ) -> Result<u64, Error> {
        Ok(self
            .submit_entry(kind, payload, admin_sigs, setup_code, join_code)
            .await?
            .0)
    }

    /// Like [`Conn::submit`]; also returns the logged entry as stored.
    pub async fn submit_entry(
        &mut self,
        kind: &str,
        payload: Vec<u8>,
        admin_sigs: Vec<Vec<u8>>,
        setup_code: &str,
        join_code: &str,
    ) -> Result<(u64, Vec<u8>), Error> {
        let r = self
            .client
            .submit(SubmitReq {
                entry_type: kind.to_owned(),
                payload,
                admin_sigs,
                setup_code: setup_code.to_owned(),
                join_code: join_code.to_owned(),
            })
            .await
            .map_err(|s| Error::Peer("DR".into(), s.message().to_owned()))?
            .into_inner();
        Ok((r.seq, r.entry))
    }

    /// The join request waiting for `code`, as a DrJoined payload.
    pub async fn pending_join(&mut self, code: &str) -> Result<pb::DrJoined, Error> {
        let r = self
            .client
            .pending_join(PendingJoinReq {
                code: code.to_owned(),
            })
            .await
            .map_err(|s| Error::Peer("DR".into(), s.message().to_owned()))?;
        pb::DrJoined::decode(r.into_inner().payload.as_slice())
            .map_err(|_| Error::Cluster("malformed join request"))
    }
}

impl Conn {
    /// Uploads a release binary with its publication payload.
    pub async fn put_update(&mut self, publication: Vec<u8>, binary: &[u8]) -> Result<(), Error> {
        let mut parts = vec![soor_proto::v1::UpdatePart {
            publication,
            data: Vec::new(),
        }];
        parts.extend(
            binary
                .chunks(crate::update::PART)
                .map(|c| soor_proto::v1::UpdatePart {
                    publication: Vec::new(),
                    data: c.to_vec(),
                }),
        );
        self.client
            .put_update(tokio_stream::iter(parts))
            .await
            .map_err(|s| Error::Peer("DR".into(), s.message().to_owned()))?;
        Ok(())
    }

    /// The published key file and the agents keys are sent to.
    pub async fn key_ring_info(&mut self) -> Result<soor_proto::v1::KeyRingInfoResp, Error> {
        Ok(self
            .client
            .key_ring_info(soor_proto::v1::KeyRingInfoReq {})
            .await
            .map_err(|s| Error::Peer("DR".into(), s.message().to_owned()))?
            .into_inner())
    }

    /// The cluster's root and current DRs.
    pub async fn members(&mut self) -> Result<soor_proto::v1::MembersResp, Error> {
        Ok(self
            .client
            .members(soor_proto::v1::MembersReq {})
            .await
            .map_err(|s| Error::Peer("DR".into(), s.message().to_owned()))?
            .into_inner())
    }

    /// AgentApproved payloads waiting on the DR: by code, or (`known`) for
    /// agents that already have snapshots.
    pub async fn pending_enroll(&mut self, code: &str, known: bool) -> Result<Vec<Vec<u8>>, Error> {
        Ok(self
            .client
            .pending_enroll(soor_proto::v1::PendingEnrollReq {
                code: code.to_owned(),
                known,
            })
            .await
            .map_err(|s| Error::Peer("DR".into(), s.message().to_owned()))?
            .into_inner()
            .payloads)
    }

    /// Every request the DR knows.
    pub async fn requests(&mut self) -> Result<Vec<soor_proto::v1::RequestInfo>, Error> {
        let r = self
            .client
            .requests(RequestsReq {})
            .await
            .map_err(|s| Error::Peer("DR".into(), s.message().to_owned()))?;
        Ok(r.into_inner().requests)
    }

    /// Retention shrinks waiting for an admin.
    pub async fn pending_shrinks(&mut self) -> Result<Vec<soor_proto::v1::PendingShrink>, Error> {
        let r = self
            .client
            .pending_shrinks(PendingShrinksReq {})
            .await
            .map_err(|s| Error::Peer("DR".into(), s.message().to_owned()))?;
        Ok(r.into_inner().shrinks)
    }
}

/// Wraps an action into a request; returns its ID and payload.
pub fn request(kind: &str, payload: Vec<u8>, reason: &str) -> Result<([u8; 16], Vec<u8>), Error> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| Error::Cluster("random source failed"))?;
    let p = pb::RequestCreated {
        request_id: id.to_vec(),
        entry_type: kind.to_owned(),
        payload,
        reason: reason.to_owned(),
    }
    .encode_to_vec();
    Ok((id, p))
}

pub fn approve(id: &[u8; 16]) -> Vec<u8> {
    pb::RequestApproved {
        request_id: id.to_vec(),
    }
    .encode_to_vec()
}

pub fn cancel(id: &[u8; 16], reason: &str) -> Vec<u8> {
    pb::RequestCancelled {
        request_id: id.to_vec(),
        reason: reason.to_owned(),
    }
    .encode_to_vec()
}

pub fn object(id: &[u8; 16], note: &str) -> Vec<u8> {
    pb::RequestObjected {
        request_id: id.to_vec(),
        note: note.to_owned(),
    }
    .encode_to_vec()
}

pub fn quorum(enabled: bool, slow_track_days: u32, required_approvals: u32) -> Vec<u8> {
    pb::QuorumModeChanged {
        enabled,
        slow_track_days,
        required_approvals,
    }
    .encode_to_vec()
}

pub fn legal_deletion(ids: &[[u8; 16]], reference: &str, reason: &str) -> Vec<u8> {
    pb::LegalDeletion {
        snapshot_ids: ids.iter().map(|i| i.to_vec()).collect(),
        reference: reference.to_owned(),
        reason: reason.to_owned(),
    }
    .encode_to_vec()
}

/// Publishes `key_file` (no new key): the first publication, or a key file
/// with a new passphrase.
pub fn key_file_published(repository: &[u8; 32], key_id: u32, key_file: Vec<u8>) -> Vec<u8> {
    pb::KeyRingUpdated {
        repository: repository.to_vec(),
        key_id,
        reason: 0,
        key_file,
        keys: Vec::new(),
    }
    .encode_to_vec()
}

/// Adds a key to an opened key file: the new key file and the
/// `KeyRingUpdated` payload sending the key to each of `agents`.
pub fn rotation(
    opened: &mut soor_auth::ringfile::Opened,
    key_file: &[u8],
    reason: soor_auth::ringfile::Reason,
    agents: &[soor_proto::v1::AgentKey],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let bad = |e: soor_auth::Error| Error::Admin(e.to_string());
    let id = opened.ring.rotate(reason).map_err(bad)?;
    let new_file = opened.rewrite(key_file).map_err(bad)?;
    let (_, key) = opened
        .ring
        .key(id)
        .ok_or(Error::Cluster("the new key is missing"))?;
    let mut plain = zeroize::Zeroizing::new(Vec::with_capacity(37));
    plain.extend_from_slice(&id.to_le_bytes());
    plain.push(reason.wire());
    plain.extend_from_slice(key.as_slice());
    let mut keys = Vec::with_capacity(agents.len());
    for a in agents {
        let node: [u8; 32] = a
            .node
            .as_ref()
            .and_then(|n| n.id.as_slice().try_into().ok())
            .ok_or(Error::Cluster("malformed agent ID"))?;
        let pk: [u8; 32] = a
            .public_key
            .as_slice()
            .try_into()
            .map_err(|_| Error::Cluster("malformed agent public key"))?;
        keys.push(pb::SealedKey {
            node: Some(self::node(&node)),
            sealed: soor_auth::delivery::seal_for(&pk, &node, &plain).map_err(bad)?,
        });
    }
    let payload = pb::KeyRingUpdated {
        repository: opened.ring.master_key_id().to_vec(),
        key_id: id,
        reason: u32::from(reason.wire()),
        key_file: new_file.clone(),
        keys,
    }
    .encode_to_vec();
    Ok((new_file, payload))
}

/// The publication of a signed release binary, read from the trusted
/// comment of its signature (`soor-update component=.. version=..
/// platform=.. blake3=..`), checked against the file.
pub fn update_published(binary: &[u8], minisig: &str) -> Result<Vec<u8>, Error> {
    let s = soor_auth::release::verify(binary, minisig, &soor_auth::release::release_keys())
        .map_err(|e| Error::Admin(format!("release signature: {e}")))?;
    let field = |name: &str| {
        s.trusted_comment
            .split_whitespace()
            .find_map(|w| w.strip_prefix(name).and_then(|v| v.strip_prefix('=')))
            .map(str::to_owned)
            .ok_or_else(|| Error::Admin(format!("the signature's trusted comment has no {name}")))
    };
    let (component, version, platform) =
        (field("component")?, field("version")?, field("platform")?);
    let blake3 = *blake3::hash(binary).as_bytes();
    if s.trusted_comment
        != soor_auth::release::update_comment(&component, &version, &platform, &blake3)
    {
        return Err(Error::Admin(
            "the signature's trusted comment does not name this file".into(),
        ));
    }
    Ok(pb::UpdatePublished {
        component,
        version,
        platform,
        blake3: blake3.to_vec(),
        size: binary.len() as u64,
        signature: minisig.to_owned(),
    }
    .encode_to_vec())
}

/// A webhook target: the secret sealed to each current DR (`members`:
/// node ID and public key).
pub fn alert_target(
    id: &str,
    url: &str,
    secret: &[u8],
    quiet_hours: &str,
    min_severity: u32,
    members: &[([u8; 32], [u8; 32])],
) -> Result<Vec<u8>, Error> {
    let mut secrets = Vec::new();
    for (node, pk) in members {
        secrets.push(pb::SealedKey {
            node: Some(self::node(node)),
            sealed: soor_auth::delivery::seal_for(pk, node, secret)
                .map_err(|e| Error::Admin(e.to_string()))?,
        });
    }
    Ok(pb::AlertTargetChanged {
        target_id: id.to_owned(),
        kind: "webhook".into(),
        url: url.to_owned(),
        secret_hash: blake3::hash(secret).as_bytes().to_vec(),
        secrets,
        quiet_hours: quiet_hours.to_owned(),
        min_severity,
        removed: false,
    }
    .encode_to_vec())
}

pub fn alert_target_removed(id: &str) -> Vec<u8> {
    pb::AlertTargetChanged {
        target_id: id.to_owned(),
        removed: true,
        ..Default::default()
    }
    .encode_to_vec()
}

/// Approves a management server by its Ed25519 public key.
pub fn management_approved(public_key: &[u8; 32], name: &str) -> Vec<u8> {
    pb::ManagementApproved {
        node: Some(node(blake3::hash(public_key).as_bytes())),
        public_key: public_key.to_vec(),
        name: name.to_owned(),
    }
    .encode_to_vec()
}

pub fn management_revoked(id: &[u8; 32], reason: &str) -> Vec<u8> {
    pb::ManagementRevoked {
        node: Some(node(id)),
        reason: reason.to_owned(),
    }
    .encode_to_vec()
}

pub fn licence_installed(file: Vec<u8>) -> Vec<u8> {
    pb::LicenceInstalled { licence_file: file }.encode_to_vec()
}

pub fn licence_released(cluster_id: &[u8], licence_id: &[u8], reason: &str) -> Vec<u8> {
    pb::LicenceReleased {
        cluster_id: cluster_id.to_vec(),
        licence_id: licence_id.to_vec(),
        time_ms: now_ms(),
        reason: reason.to_owned(),
    }
    .encode_to_vec()
}

pub fn setting(key: &str, value: &str) -> Vec<u8> {
    pb::SettingChanged {
        key: key.to_owned(),
        value: value.to_owned(),
    }
    .encode_to_vec()
}

pub fn snapshot_deleted(id: &[u8; 16], reason: &str) -> Vec<u8> {
    pb::SnapshotDeleted {
        snapshot_id: id.to_vec(),
        reason: reason.to_owned(),
        request_id: Vec::new(),
    }
    .encode_to_vec()
}

pub fn retention_approved(s: &soor_proto::v1::PendingShrink) -> Vec<u8> {
    pb::RetentionShrinkApproved {
        agent: s.agent.clone(),
        series: s.series.clone(),
        policy: s.policy,
    }
    .encode_to_vec()
}

/// Signs `payload` as an entry of `kind` with `key`.
pub fn sign(
    key: &SigningKey,
    kind: &str,
    target: Vec<u8>,
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    let requester = admin_id(&key.verifying_key().to_bytes());
    let a = Action::new(kind, target, payload, requester, now_ms(), LIFETIME_MS)
        .map_err(|e| Error::Admin(e.to_string()))?;
    Ok(action::sign(key, &a).encode_to_vec())
}

fn node(id: &[u8; 32]) -> NodeId {
    NodeId { id: id.to_vec() }
}

/// The first admin and the recovery admin key.
pub fn admins_initialized(first: &SigningKey, name: &str, recovery: &SigningKey) -> Vec<u8> {
    pb::AdminsInitialized {
        first_admin_public_key: first.verifying_key().to_bytes().to_vec(),
        first_admin_name: name.to_owned(),
        recovery_public_key: recovery.verifying_key().to_bytes().to_vec(),
        root_ca_certificate: Vec::new(),
    }
    .encode_to_vec()
}

/// Adds an admin by its public key.
pub fn admin_added(public_key: &[u8; 32], name: &str) -> Vec<u8> {
    admin_with_passkeys(Some(public_key), &[], name)
}

/// An admin with an admin key and/or passkeys (`soor_auth::passkey`
/// credentials). A passkey-only admin's ID is BLAKE3 of
/// "soor v1 passkey admin" and its first credential ID. Adding an existing
/// admin again replaces its passkeys.
pub fn admin_with_passkeys(
    public_key: Option<&[u8; 32]>,
    passkeys: &[soor_auth::pb::WebAuthnCredential],
    name: &str,
) -> Vec<u8> {
    let id = match public_key {
        Some(pk) => admin_id(pk),
        None => {
            let mut h = blake3::Hasher::new();
            h.update(b"soor v1 passkey admin");
            if let Some(p) = passkeys.first() {
                h.update(&p.credential_id);
            }
            *h.finalize().as_bytes()
        }
    };
    pb::AdminAdded {
        admin_id: id.to_vec(),
        public_key: public_key.map(|k| k.to_vec()).unwrap_or_default(),
        passkeys: passkeys.iter().map(Message::encode_to_vec).collect(),
        name: name.to_owned(),
    }
    .encode_to_vec()
}

/// Asks `agent` to restore a snapshot; returns (request ID, payload).
pub fn restore_requested(
    agent: &[u8; 32],
    snapshot_id: &[u8],
    paths: &[String],
    target: &str,
    existing: &str,
) -> Result<([u8; 16], Vec<u8>), Error> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| Error::Cluster("random source failed"))?;
    Ok((
        id,
        pb::RestoreRequested {
            request_id: id.to_vec(),
            agent: Some(node(agent)),
            snapshot_id: snapshot_id.to_vec(),
            paths: paths.to_vec(),
            target: target.to_owned(),
            existing: existing.to_owned(),
        }
        .encode_to_vec(),
    ))
}

/// A dashboard user with a new random ID; returns (ID, payload).
pub fn user_added(
    name: &str,
    role: u32,
    passkeys: &[soor_auth::pb::WebAuthnCredential],
) -> Result<([u8; 16], Vec<u8>), Error> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| Error::Cluster("random source failed"))?;
    Ok((
        id,
        pb::UserAdded {
            user_id: id.to_vec(),
            name: name.to_owned(),
            role,
            passkeys: passkeys.iter().map(Message::encode_to_vec).collect(),
        }
        .encode_to_vec(),
    ))
}

pub fn user_removed(id: &[u8; 16], reason: &str) -> Vec<u8> {
    pb::UserRemoved {
        user_id: id.to_vec(),
        reason: reason.to_owned(),
    }
    .encode_to_vec()
}

pub fn user_role_changed(id: &[u8; 16], role: u32) -> Vec<u8> {
    pb::UserRoleChanged {
        user_id: id.to_vec(),
        role,
    }
    .encode_to_vec()
}

pub fn admin_removed(id: &[u8; 32], reason: &str) -> Vec<u8> {
    pb::AdminRemoved {
        admin_id: id.to_vec(),
        reason: reason.to_owned(),
    }
    .encode_to_vec()
}

pub fn dr_removed(id: &[u8; 32], reason: &str) -> Vec<u8> {
    pb::DrRemoved {
        node: Some(node(id)),
        reason: reason.to_owned(),
    }
    .encode_to_vec()
}

pub fn recovery_rotated(public_key: &[u8; 32]) -> Vec<u8> {
    pb::RecoveryKeyRotated {
        public_key: public_key.to_vec(),
    }
    .encode_to_vec()
}

/// What an entry does, in words, shown before signing it.
pub fn describe(kind: &str, payload: &[u8]) -> String {
    let short = |b: &[u8]| hex::encode(b.get(..8).unwrap_or(b));
    let who = |b: &[u8]| match std::str::from_utf8(b) {
        Ok(s) if s.starts_with("token:") => s.to_owned(),
        _ => short(b),
    };
    let node =
        |n: Option<&soor_core::catalogue::pb::NodeId>| n.map_or_else(String::new, |n| short(&n.id));
    match kind {
        types::ROOT_CA_SET => pb::RootCaSet::decode(payload).map_or_else(
            |_| "malformed".into(),
            |r| {
                format!(
                    "set the cluster root CA (fingerprint {}) with {} DR intermediates",
                    hex::encode(soor_auth::ca::fingerprint(&r.root_ca_certificate)),
                    r.intermediates.len()
                )
            },
        ),
        types::CERTIFICATE_ISSUED => pb::CertificateIssued::decode(payload).map_or_else(
            |_| "malformed".into(),
            |c| format!("issue an intermediate certificate to DR {}", node(c.node.as_ref())),
        ),
        types::CERTIFICATE_REVOKED => pb::CertificateRevoked::decode(payload).map_or_else(
            |_| "malformed".into(),
            |c| {
                format!(
                    "revoke certificate {} of {} ({})",
                    hex::encode(&c.serial),
                    node(c.node.as_ref()),
                    c.reason
                )
            },
        ),
        types::AGENT_APPROVED => pb::AgentApproved::decode(payload).map_or_else(
            |_| "malformed".into(),
            |a| {
                format!(
                    "approve agent \"{}\" ({})",
                    a.hostname,
                    a.node.as_ref().map_or_else(String::new, |n| hex::encode(&n.id))
                )
            },
        ),
        types::AGENT_RETIRED => pb::AgentRetired::decode(payload).map_or_else(
            |_| "malformed".into(),
            |a| {
                format!(
                    "retire agent {} ({}){}",
                    node(a.node.as_ref()),
                    a.reason,
                    if a.keep_snapshots { ", keeping its snapshots" } else { "" }
                )
            },
        ),
        types::AGENT_SUCCEEDED => pb::AgentSucceeded::decode(payload).map_or_else(
            |_| "malformed".into(),
            |a| {
                format!(
                    "approve agent \"{}\" ({}) as the successor of {} (which is revoked)",
                    a.hostname,
                    a.node.as_ref().map_or_else(String::new, |n| hex::encode(&n.id)),
                    node(a.old_node.as_ref())
                )
            },
        ),
        types::ENROLLMENT_TOKEN_CREATED => pb::EnrollmentTokenCreated::decode(payload).map_or_else(
            |_| "malformed".into(),
            |t| {
                format!(
                    "create enrollment token \"{}\" for up to {} agents per DR",
                    t.name, t.max_uses
                )
            },
        ),
        types::ENROLLMENT_TOKEN_REVOKED => pb::EnrollmentTokenRevoked::decode(payload).map_or_else(
            |_| "malformed".into(),
            |t| format!("revoke enrollment token {}", hex::encode(&t.token_id)),
        ),
        types::AGENT_REVOKED => pb::AgentRevoked::decode(payload).map_or_else(
            |_| "malformed".into(),
            |a| format!("revoke agent {} ({})", node(a.node.as_ref()), a.reason),
        ),
        types::ADMINS_INITIALIZED => pb::AdminsInitialized::decode(payload).map_or_else(
            |_| "malformed".into(),
            |p| {
                format!(
                    "set up the first admin \"{}\" ({}) and the recovery key",
                    p.first_admin_name,
                    short(&admin_id(
                        &p.first_admin_public_key
                            .as_slice()
                            .try_into()
                            .unwrap_or([0; 32])
                    ))
                )
            },
        ),
        types::ADMIN_ADDED | types::RECOVERY_KEY_USED => pb::AdminAdded::decode(payload)
            .map_or_else(
                |_| "malformed".into(),
                |p| format!("add admin \"{}\" ({})", p.name, short(&p.admin_id)),
            ),
        types::ADMIN_REMOVED => pb::AdminRemoved::decode(payload).map_or_else(
            |_| "malformed".into(),
            |p| format!("remove admin {} ({})", short(&p.admin_id), p.reason),
        ),
        types::DR_JOINED => pb::DrJoined::decode(payload).map_or_else(
            |_| "malformed".into(),
            |p| {
                format!(
                    "admit DR {} at {}{}",
                    short(&p.node.map(|n| n.id).unwrap_or_default()),
                    p.address,
                    if p.immutable { " (immutable)" } else { "" }
                )
            },
        ),
        types::DR_REMOVED => pb::DrRemoved::decode(payload).map_or_else(
            |_| "malformed".into(),
            |p| {
                format!(
                    "remove DR {} ({})",
                    short(&p.node.map(|n| n.id).unwrap_or_default()),
                    p.reason
                )
            },
        ),
        types::RECOVERY_KEY_ROTATED => "replace the recovery admin key".into(),
        types::LICENCE_INSTALLED => pb::LicenceInstalled::decode(payload).map_or_else(
            |_| "malformed".into(),
            |i| {
                soor_auth::pb::LicenceFile::decode(i.licence_file.as_slice())
                    .ok()
                    .and_then(|f| soor_auth::pb::Licence::decode(f.payload.as_slice()).ok())
                    .map_or_else(
                        || "install a licence (unreadable)".into(),
                        |l| format!("install the licence of {} for {} agents", l.company, l.max_agents),
                    )
            },
        ),
        types::LICENCE_RELEASED => pb::LicenceReleased::decode(payload).map_or_else(
            |_| "malformed".into(),
            |r| {
                format!(
                    "RELEASE licence {} of this cluster ({}): new agent approvals stop",
                    hex::encode(&r.licence_id),
                    r.reason
                )
            },
        ),
        types::LEGAL_DELETION => pb::LegalDeletion::decode(payload).map_or_else(
            |_| "malformed".into(),
            |l| {
                format!(
                    "LEGALLY DELETE {} snapshot(s) on every DR, immutable ones too, in 24 hours: {} (reference {}, reason: {})",
                    l.snapshot_ids.len(),
                    l.snapshot_ids.iter().map(hex::encode).collect::<Vec<_>>().join(", "),
                    l.reference,
                    l.reason
                )
            },
        ),
        types::SNAPSHOT_REKEYED => pb::SnapshotRekeyed::decode(payload).map_or_else(
            |_| "malformed".into(),
            |r| {
                format!(
                    "swap snapshot {} to {} copies re-sealed under key {} (staged on DR {}); its old copies are then removed",
                    hex::encode(&r.snapshot_id),
                    r.manifest_chunks,
                    r.key_id,
                    hex::encode(r.staged_on.get(..8).unwrap_or_default())
                )
            },
        ),
        types::REQUEST_CREATED => pb::RequestCreated::decode(payload).map_or_else(
            |_| "malformed".into(),
            |r| {
                format!(
                    "request {} to {} (reason: {})",
                    hex::encode(&r.request_id),
                    describe(&r.entry_type, &r.payload),
                    r.reason
                )
            },
        ),
        types::REQUEST_APPROVED => pb::RequestApproved::decode(payload).map_or_else(
            |_| "malformed".into(),
            |r| format!("approve request {}", hex::encode(&r.request_id)),
        ),
        types::REQUEST_CANCELLED => pb::RequestCancelled::decode(payload).map_or_else(
            |_| "malformed".into(),
            |r| format!("cancel request {} ({})", hex::encode(&r.request_id), r.reason),
        ),
        types::REQUEST_OBJECTED => pb::RequestObjected::decode(payload).map_or_else(
            |_| "malformed".into(),
            |r| format!("object to request {}: {}", hex::encode(&r.request_id), r.note),
        ),
        types::RESTORE_REQUESTED => pb::RestoreRequested::decode(payload).map_or_else(
            |_| "request a restore (unreadable)".into(),
            |r| format!(
                "RESTORE snapshot {} on {} to {}{}",
                short(&r.snapshot_id),
                node(r.agent.as_ref()),
                if r.target.is_empty() { "its ORIGINAL location" } else { r.target.as_str() },
                if r.existing.is_empty() { String::new() } else { format!(" ({} existing files)", r.existing) }
            ),
        ),
        types::RESTORE_FINISHED => pb::RestoreFinished::decode(payload).map_or_else(
            |_| "restore finished".into(),
            |r| format!("restore {} finished: {} restored, {} failed", short(&r.request_id), r.restored, r.failed),
        ),
        types::USER_ADDED => pb::UserAdded::decode(payload).map_or_else(
            |_| "add a user (unreadable)".into(),
            |u| format!("add {} user {} ({})", if u.role == 2 { "auditor" } else { "viewer" }, u.name, short(&u.user_id)),
        ),
        types::USER_REMOVED => pb::UserRemoved::decode(payload).map_or_else(
            |_| "remove a user (unreadable)".into(),
            |u| format!("REMOVE user {}", short(&u.user_id)),
        ),
        types::USER_ROLE_CHANGED => pb::UserRoleChanged::decode(payload).map_or_else(
            |_| "change a user's role (unreadable)".into(),
            |u| format!("make user {} {}", short(&u.user_id), if u.role == 2 { "an auditor" } else { "a viewer" }),
        ),
        types::CATALOGUE_BROWSED => pb::CatalogueBrowsed::decode(payload).map_or_else(
            |_| "catalogue browsed".into(),
            |r| format!("{} browsed the files of {}", who(&r.who), node(r.agent.as_ref())),
        ),
        types::RESTORE_STARTED => pb::RestoreStarted::decode(payload).map_or_else(
            |_| "restore started".into(),
            |r| format!("{} restored {} of {} to {}", who(&r.who), short(&r.snapshot_id), node(r.agent.as_ref()), r.target),
        ),
        types::AUDIT_EXPORTED => pb::AuditExported::decode(payload).map_or_else(
            |_| "audit log exported".into(),
            |r| format!("{} exported {} audit entries", who(&r.who), r.entries),
        ),
        types::ALERT_RAISED => pb::AlertRaised::decode(payload).map_or_else(
            |_| "alert".into(),
            |a| format!("alert ({}): {}", soor_auth::webhook::severity_name(a.severity), a.summary),
        ),
        types::ALERT_TARGET_CHANGED => pb::AlertTargetChanged::decode(payload).map_or_else(
            |_| "change an alert target (unreadable)".into(),
            |t| {
                if t.removed {
                    format!("REMOVE alert target {}", t.target_id)
                } else {
                    format!("send alerts to {} ({})", t.target_id, t.url)
                }
            },
        ),
        types::MANAGEMENT_APPROVED => pb::ManagementApproved::decode(payload).map_or_else(
            |_| "approve a management server (unreadable)".into(),
            |m| format!("approve management server {} ({})", m.name, hex::encode(m.node.map(|n| n.id).unwrap_or_default())),
        ),
        types::MANAGEMENT_REVOKED => pb::ManagementRevoked::decode(payload).map_or_else(
            |_| "revoke a management server (unreadable)".into(),
            |m| format!("REVOKE management server {}", hex::encode(m.node.map(|n| n.id).unwrap_or_default())),
        ),
        types::UPDATE_PUBLISHED => pb::UpdatePublished::decode(payload).map_or_else(
            |_| "publish an update (unreadable)".into(),
            |u| format!(
                "publish {} {} for {} ({} bytes)",
                u.component, u.version, u.platform, u.size
            ),
        ),
        types::KEY_RING_UPDATED => pb::KeyRingUpdated::decode(payload).map_or_else(
            |_| "update the key ring (unreadable)".into(),
            |k| match k.reason {
                0 => format!(
                    "PUBLISH the key file of repository {} (key {})",
                    hex::encode(&k.repository),
                    k.key_id
                ),
                r => format!(
                    "ADD key {} ({}) to repository {}, sent to {} agent(s)",
                    k.key_id,
                    if r == 2 { "compromise" } else { "routine" },
                    hex::encode(&k.repository),
                    k.keys.len()
                ),
            },
        ),
        types::QUORUM_MODE_CHANGED => pb::QuorumModeChanged::decode(payload).map_or_else(
            |_| "malformed".into(),
            |q| {
                if q.enabled {
                    format!(
                        "turn Quorum mode on (slow track {} days, approvals {})",
                        q.slow_track_days,
                        if q.required_approvals == 0 {
                            "default".to_owned()
                        } else {
                            q.required_approvals.to_string()
                        }
                    )
                } else {
                    "turn Quorum mode off".into()
                }
            },
        ),
        types::SETTING_CHANGED => pb::SettingChanged::decode(payload).map_or_else(
            |_| "malformed".into(),
            |p| format!("set {} = {}", p.key, p.value),
        ),
        types::SNAPSHOT_DELETED => pb::SnapshotDeleted::decode(payload).map_or_else(
            |_| "malformed".into(),
            |p| format!("delete snapshot {} ({})", hex::encode(&p.snapshot_id), p.reason),
        ),
        types::RETENTION_SHRINK_APPROVED => pb::RetentionShrinkApproved::decode(payload)
            .map_or_else(
                |_| "malformed".into(),
                |p| {
                    let k = p.policy.unwrap_or_default();
                    format!(
                        "let series {} of agent {} keep less: last {}, hourly {}, daily {}, weekly {}, monthly {}, yearly {}",
                        hex::encode(&p.series),
                        short(&p.agent),
                        k.keep_last,
                        k.hourly,
                        k.daily,
                        k.weekly,
                        k.monthly,
                        k.yearly
                    )
                },
            ),
        other => format!("{other} (unknown)"),
    }
}

/// The admin key in `path`, unlocked with `passphrase`.
pub fn load_key(path: &Path, passphrase: &str) -> Result<SigningKey, Error> {
    let file = std::fs::read(path).map_err(|e| Error::Io(path.to_path_buf(), e))?;
    keyfile::unlock(&file, passphrase).map_err(|e| Error::Admin(e.to_string()))
}

/// Creates a new admin key file; returns the admin ID.
pub fn keygen(path: &Path, passphrase: &str, cost: keyfile::Cost) -> Result<[u8; 32], Error> {
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut_slice()).map_err(|_| Error::Cluster("random source failed"))?;
    let key = SigningKey::from_bytes(&seed);
    let file = keyfile::lock(&key, passphrase, cost).map_err(|e| Error::Admin(e.to_string()))?;
    keyfile::create(path, &file).map_err(|e| Error::Admin(e.to_string()))?;
    Ok(admin_id(&key.verifying_key().to_bytes()))
}

/// A new random recovery admin key.
pub fn new_recovery_key() -> Result<SigningKey, Error> {
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut_slice()).map_err(|_| Error::Cluster("random source failed"))?;
    Ok(SigningKey::from_bytes(&seed))
}
