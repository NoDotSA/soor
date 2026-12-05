//! Local administration of a running DR: the `Admin` service on loopback,
//! and the CLI side that calls it.
//!
//! Each call carries the data directory's admin secret (`admin.secret`,
//! 32 random bytes, owner-only), so only someone who can read the data
//! directory can administer the DR.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use prost::Message;
use soor_core::catalogue::pb::NodeId as PbNodeId;
use soor_log::entry::types;
use soor_proto::v1::admin_client::AdminClient;
use soor_proto::v1::admin_server::{Admin, AdminServer};
use soor_proto::v1::{
    Ack, ApproveJoinReq, ApproveJoinResp, ClusterMember, ClusterStatusReq, ClusterStatusResp,
    CreateJoinTokenReq, CreateJoinTokenResp, CreateSetupCodeReq, CreateSetupCodeResp, RemoveDrReq,
};
use tokio::net::TcpListener;
use tonic::metadata::MetadataValue;
use tonic::transport::Channel;
use tonic::{Request, Response, Status};

use crate::join::{TOKEN_LIFETIME_MS, Token};
use crate::service::{Dr, store_status};
use crate::{Error, NodeKey};

/// Metadata key carrying the admin secret (hex).
pub const SECRET_METADATA: &str = "soor-admin-secret";
/// Default address of the admin service.
pub const DEFAULT_ADMIN_LISTEN: &str = "127.0.0.1:7446";
const SECRET_FILE: &str = "admin.secret";

pub fn secret_path(data: &Path) -> PathBuf {
    data.join(SECRET_FILE)
}

/// The data directory's admin secret, created on first use (by the DR
/// when it opens the directory, before serving; the CLI only reads it).
pub fn secret(data: &Path) -> Result<[u8; 32], Error> {
    let p = secret_path(data);
    if !p.exists() {
        let mut s = [0u8; 32];
        getrandom::fill(&mut s).map_err(|_| Error::Cluster("the random source failed"))?;
        soor_core::secret_file::create(&p, &s).map_err(|e| Error::Io(p.clone(), e))?;
    }
    read_secret(data)
}

/// The admin secret, which must already exist.
fn read_secret(data: &Path) -> Result<[u8; 32], Error> {
    let p = secret_path(data);
    Ok(*soor_core::secret_file::read(&p).map_err(|e| Error::Io(p, e))?)
}

/// The `Admin` service of one DR.
#[derive(Clone)]
pub struct AdminService {
    dr: Dr,
    secret: [u8; 32],
}

impl AdminService {
    fn check<T>(&self, req: &Request<T>) -> Result<(), Status> {
        let given = req
            .metadata()
            .get(SECRET_METADATA)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| hex::decode(s).ok())
            .unwrap_or_default();
        let expected = self.secret;
        let ok = given.len() == expected.len()
            && given
                .iter()
                .zip(expected.iter())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0;
        if ok {
            Ok(())
        } else {
            Err(Status::unauthenticated("wrong admin secret"))
        }
    }
}

fn node(id: &[u8; 32]) -> PbNodeId {
    PbNodeId { id: id.to_vec() }
}

#[tonic::async_trait]
impl Admin for AdminService {
    async fn create_join_token(
        &self,
        req: Request<CreateJoinTokenReq>,
    ) -> Result<Response<CreateJoinTokenResp>, Status> {
        self.check(&req)?;
        let me = self.dr.key.node_id();
        let cluster = self
            .dr
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await?;
        let cluster_id = cluster
            .cluster_id
            .ok_or_else(|| Status::failed_precondition("this DR is not in a cluster"))?;
        let address = cluster
            .members
            .get(&me)
            .filter(|m| m.removed.is_none())
            .map(|m| m.address.clone())
            .ok_or_else(|| Status::failed_precondition("this DR is not a member"))?;
        let mut secret = [0u8; 16];
        getrandom::fill(&mut secret).map_err(|_| Status::internal("random source failed"))?;
        let expires_ms = self.dr.now_ms() + TOKEN_LIFETIME_MS;
        self.dr
            .joins
            .lock()
            .map_err(|_| Status::internal("lock poisoned"))?
            .issue(&secret, expires_ms);
        let token = Token {
            cluster_id,
            dr1: me,
            secret,
            expires_ms,
            address,
        };
        Ok(Response::new(CreateJoinTokenResp {
            token: token.encode(),
            expires_ms,
        }))
    }

    async fn approve_join(
        &self,
        req: Request<ApproveJoinReq>,
    ) -> Result<Response<ApproveJoinResp>, Status> {
        self.check(&req)?;
        let r = req.into_inner();
        let now = self.dr.now_ms();
        let c = self
            .dr
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await?;
        if c.has_admins() {
            return Err(Status::failed_precondition(
                "the cluster has admins: approve with `soor-dr admin approve-dr`",
            ));
        }
        c.may_join_dr(now)
            .map_err(|e| Status::resource_exhausted(e.to_string()))?;
        let p = self
            .dr
            .joins
            .lock()
            .map_err(|_| Status::internal("lock poisoned"))?
            .approve(&r.code, now)
            .map_err(|e| Status::permission_denied(e.to_string()))?;
        let entry = soor_log::pb::DrJoined {
            node: Some(node(&p.node)),
            public_key: p.public_key.to_vec(),
            address: p.address.clone(),
            immutable: r.immutable,
            placement_seed_hash: p.placement_seed_hash.clone(),
        };
        self.dr
            .with_store(move |s, now| {
                s.append_log(types::DR_JOINED, entry.encode_to_vec(), now)
                    .map_err(store_status)
            })
            .await?;
        tracing::warn!(node = %hex::encode(p.node), address = %p.address, "DR joined the cluster");
        self.dr.announce();
        Ok(Response::new(ApproveJoinResp {
            node: Some(node(&p.node)),
            address: p.address,
        }))
    }

    async fn remove_dr(&self, req: Request<RemoveDrReq>) -> Result<Response<Ack>, Status> {
        self.check(&req)?;
        let r = req.into_inner();
        let who: [u8; 32] = r
            .node
            .as_ref()
            .and_then(|n| n.id.as_slice().try_into().ok())
            .ok_or_else(|| Status::invalid_argument("node must be a 32-byte node ID"))?;
        if who == self.dr.key.node_id() {
            return Err(Status::invalid_argument(
                "remove this DR from another member",
            ));
        }
        let entry = soor_log::pb::DrRemoved {
            node: Some(node(&who)),
            reason: r.reason,
        };
        self.dr
            .with_store(move |s, now| {
                let c = s.cluster().map_err(store_status)?;
                if c.has_admins() {
                    return Err(Status::failed_precondition(
                        "the cluster has admins: remove with `soor-dr admin remove-dr`",
                    ));
                }
                if !c.is_member(&who) {
                    return Err(Status::not_found("not a current member"));
                }
                s.append_log(types::DR_REMOVED, entry.encode_to_vec(), now)
                    .map_err(store_status)
            })
            .await?;
        tracing::warn!(node = %hex::encode(who), "DR removed from the cluster");
        self.dr.announce();
        Ok(Response::new(Ack {}))
    }

    async fn create_setup_code(
        &self,
        req: Request<CreateSetupCodeReq>,
    ) -> Result<Response<CreateSetupCodeResp>, Status> {
        self.check(&req)?;
        if self
            .dr
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await?
            .has_admins()
        {
            return Err(Status::failed_precondition(
                "the cluster already has admins",
            ));
        }
        let mut b = [0u8; 10];
        getrandom::fill(&mut b).map_err(|_| Status::internal("random source failed"))?;
        let code = data_encoding::BASE32_NOPAD.encode(&b);
        let expires_ms = self.dr.now_ms() + crate::join::TOKEN_LIFETIME_MS;
        self.dr
            .joins
            .lock()
            .map_err(|_| Status::internal("lock poisoned"))?
            .issue_setup(&code, expires_ms);
        Ok(Response::new(CreateSetupCodeResp { code, expires_ms }))
    }

    async fn import_seed(
        &self,
        req: Request<soor_proto::v1::ImportSeedReq>,
    ) -> Result<Response<soor_proto::v1::ImportSeedResp>, Status> {
        self.check(&req)?;
        let path = std::path::PathBuf::from(req.into_inner().path);
        Ok(Response::new(self.dr.import_seed(&path).await?))
    }

    async fn test_alert(
        &self,
        req: Request<soor_proto::v1::TestAlertReq>,
    ) -> Result<Response<soor_proto::v1::TestAlertResp>, Status> {
        self.check(&req)?;
        let only = req.into_inner().target_id;
        let results = self
            .dr
            .test_alert((!only.is_empty()).then_some(only.as_str()))
            .await?
            .into_iter()
            .map(|(target_id, r)| soor_proto::v1::TestAlertResult {
                target_id,
                ok: r.is_ok(),
                detail: match r {
                    Ok(code) => format!("delivered ({code})"),
                    Err(e) => e,
                },
            })
            .collect();
        Ok(Response::new(soor_proto::v1::TestAlertResp { results }))
    }

    async fn snapshot_to_disk(
        &self,
        req: Request<soor_proto::v1::SnapshotToDiskReq>,
    ) -> Result<Response<soor_proto::v1::SnapshotToDiskResp>, Status> {
        self.check(&req)?;
        let r = req.into_inner();
        let id: [u8; 16] = r
            .snapshot_id
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("snapshot ID must be 16 bytes"))?;
        Ok(Response::new(
            self.dr
                .snapshot_to_disk(id, std::path::Path::new(&r.path))
                .await?,
        ))
    }

    async fn cluster_status(
        &self,
        req: Request<ClusterStatusReq>,
    ) -> Result<Response<ClusterStatusResp>, Status> {
        self.check(&req)?;
        Ok(Response::new(self.dr.status_resp().await?))
    }
}

impl Dr {
    /// The cluster as this DR sees it (admin status, management view).
    pub(crate) async fn status_resp(&self) -> Result<ClusterStatusResp, Status> {
        let (cluster_id, members, versions, own, admins, licence, verified, limits) = self
            .with_store(|s, now| {
                let c = s.cluster().map_err(store_status)?;
                let mut members = Vec::new();
                for m in c.members.values() {
                    members.push(ClusterMember {
                        node: Some(node(&m.node)),
                        address: m.address.clone(),
                        immutable: m.immutable,
                        removed: m.removed.is_some(),
                        log_seq: s.log_head(&m.node).map_err(store_status)?,
                    });
                }
                let versions = s
                    .versions()
                    .map_err(store_status)?
                    .into_iter()
                    .map(|(n, v)| soor_proto::v1::SeenVersion {
                        node: Some(node(&n)),
                        agent: v.agent,
                        software: v.software,
                        since_ms: v.since_ms,
                        seen_ms: v.seen_ms,
                    })
                    .collect();
                let own = s.own_version(crate::SOFTWARE, now).map_err(store_status)?;
                let admins = c
                    .admins
                    .values()
                    .map(|a| soor_proto::v1::AdminInfo {
                        admin_id: a.id.to_vec(),
                        name: a.name.clone(),
                        removed: a.removed.is_some(),
                    })
                    .collect();
                let verified = c
                    .verified
                    .iter()
                    .map(|(a, v)| soor_proto::v1::AgentVerified {
                        agent: Some(node(a)),
                        snapshot_id: v.snapshot_id.clone(),
                        level: v.level,
                        ok: v.ok,
                        at_ms: v.at.wall_ms,
                        test_machine: v.test_machine.clone(),
                        problem: v.problem.clone(),
                        files_checked: v.files_checked,
                        failures: v.failures,
                    })
                    .collect::<Vec<_>>();
                let limits = (c.limits(now), c.agents_in_use());
                Ok((
                    c.cluster_id.map(|i| i.to_vec()).unwrap_or_default(),
                    members,
                    versions,
                    own,
                    admins,
                    c.licence,
                    verified,
                    limits,
                ))
            })
            .await?;
        let pending = self
            .joins
            .lock()
            .map_err(|_| Status::internal("lock poisoned"))?
            .pending_count(self.now_ms());
        Ok(ClusterStatusResp {
            cluster_id,
            members,
            pending_joins: u32::try_from(pending).unwrap_or(u32::MAX),
            software: own.software,
            versions,
            log_lag: self.lag.load(std::sync::atomic::Ordering::Relaxed),
            refusing_agents: self.refusing_agents(),
            admins,
            licence_company: licence
                .as_ref()
                .map(|l| l.licence.company.clone())
                .unwrap_or_default(),
            licence_max_agents: licence.as_ref().map_or(0, |l| l.licence.max_agents),
            licence_expires_ms: licence.as_ref().map_or(0, |l| l.licence.expires_ms),
            licence_released: licence.as_ref().is_some_and(|l| l.released),
            licence_id: licence
                .as_ref()
                .map(|l| l.licence.licence_id.clone())
                .unwrap_or_default(),
            verified,
            agents_in_use: limits.1,
            agent_limit: limits.0.max_agents,
            dr_limit: limits.0.max_drs.unwrap_or(0),
            licence_standing: match limits.0.standing {
                Some(soor_auth::licence::Standing::Valid) => "valid",
                Some(soor_auth::licence::Standing::Grace) => "grace",
                _ => "free",
            }
            .into(),
        })
    }
}

/// Serves the `Admin` service on a loopback `listener` until `shutdown`.
pub async fn serve_admin(
    dr: Dr,
    data: &Path,
    listener: TcpListener,
    shutdown: impl std::future::Future<Output = ()> + Send,
) -> Result<(), Error> {
    let addr = listener
        .local_addr()
        .map_err(|e| Error::Io(data.to_path_buf(), e))?;
    if !addr.ip().is_loopback() {
        return Err(Error::Cluster("the admin service only listens on loopback"));
    }
    let svc = AdminService {
        dr,
        secret: read_secret(data)?,
    };
    tonic::transport::Server::builder()
        .add_service(AdminServer::new(svc))
        .serve_with_incoming_shutdown(
            tokio_stream::wrappers::TcpListenerStream::new(listener),
            shutdown,
        )
        .await?;
    Ok(())
}

/// A CLI connection to a running DR's admin service.
pub struct AdminConn {
    client: AdminClient<Channel>,
    secret: String,
}

impl AdminConn {
    pub async fn connect(data: &Path, addr: SocketAddr) -> Result<Self, Error> {
        if !NodeKey::path(data).exists() {
            return Err(Error::NotInitialized(data.to_path_buf()));
        }
        let secret = hex::encode(read_secret(data).map_err(|_| {
            Error::Peer(
                addr.to_string(),
                "is the DR running? (no admin secret yet)".into(),
            )
        })?);
        let channel = tonic::transport::Endpoint::from_shared(format!("http://{addr}"))
            .map_err(|e| Error::Peer(addr.to_string(), e.to_string()))?
            .connect()
            .await
            .map_err(|e| Error::Peer(addr.to_string(), format!("is the DR running? ({e})")))?;
        Ok(Self {
            client: AdminClient::new(channel),
            secret,
        })
    }

    fn req<T>(&self, msg: T) -> Result<Request<T>, Error> {
        let mut r = Request::new(msg);
        let v = MetadataValue::try_from(self.secret.as_str())
            .map_err(|_| Error::Cluster("bad admin secret"))?;
        r.metadata_mut().insert(SECRET_METADATA, v);
        Ok(r)
    }

    pub async fn create_token(&mut self) -> Result<CreateJoinTokenResp, Error> {
        let r = self.req(CreateJoinTokenReq {})?;
        Ok(self
            .client
            .create_join_token(r)
            .await
            .map_err(status)?
            .into_inner())
    }

    pub async fn approve(&mut self, code: &str, immutable: bool) -> Result<ApproveJoinResp, Error> {
        let r = self.req(ApproveJoinReq {
            code: code.to_owned(),
            immutable,
        })?;
        Ok(self
            .client
            .approve_join(r)
            .await
            .map_err(status)?
            .into_inner())
    }

    pub async fn remove(&mut self, node_id: [u8; 32], reason: &str) -> Result<(), Error> {
        let r = self.req(RemoveDrReq {
            node: Some(node(&node_id)),
            reason: reason.to_owned(),
        })?;
        self.client.remove_dr(r).await.map_err(status)?;
        Ok(())
    }

    pub async fn setup_code(&mut self) -> Result<CreateSetupCodeResp, Error> {
        let r = self.req(CreateSetupCodeReq {})?;
        Ok(self
            .client
            .create_setup_code(r)
            .await
            .map_err(status)?
            .into_inner())
    }

    /// Imports a seed disk mounted on the DR at `path`.
    pub async fn import_seed(
        &mut self,
        path: &Path,
    ) -> Result<soor_proto::v1::ImportSeedResp, Error> {
        let r = self.req(soor_proto::v1::ImportSeedReq {
            path: path.to_string_lossy().into_owned(),
        })?;
        Ok(self
            .client
            .import_seed(r)
            .await
            .map_err(status)?
            .into_inner())
    }

    /// Writes a snapshot to a portable disk mounted on the DR at `path`.
    pub async fn snapshot_to_disk(
        &mut self,
        id: [u8; 16],
        path: &Path,
    ) -> Result<soor_proto::v1::SnapshotToDiskResp, Error> {
        let r = self.req(soor_proto::v1::SnapshotToDiskReq {
            snapshot_id: id.to_vec(),
            path: path.to_string_lossy().into_owned(),
        })?;
        Ok(self
            .client
            .snapshot_to_disk(r)
            .await
            .map_err(status)?
            .into_inner())
    }

    pub async fn test_alert(
        &mut self,
        target: &str,
    ) -> Result<soor_proto::v1::TestAlertResp, Error> {
        let r = self.req(soor_proto::v1::TestAlertReq {
            target_id: target.to_owned(),
        })?;
        Ok(self
            .client
            .test_alert(r)
            .await
            .map_err(status)?
            .into_inner())
    }

    pub async fn status(&mut self) -> Result<ClusterStatusResp, Error> {
        let r = self.req(ClusterStatusReq {})?;
        Ok(self
            .client
            .cluster_status(r)
            .await
            .map_err(status)?
            .into_inner())
    }
}

fn status(s: Status) -> Error {
    Error::Peer("admin".into(), s.message().to_owned())
}

/// How long a DR runs a new release before the next DR is upgraded.
pub const SOAK_MS: u64 = 7 * 24 * 60 * 60 * 1000;

fn minor(v: &str) -> Option<(u64, u64)> {
    let mut it = v.split('.');
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

/// Upgrade warnings for a cluster status: anything a minor release or more
/// behind the newest release seen, and DRs still in their soak period.
pub fn version_warnings(s: &ClusterStatusResp, now_ms: u64) -> Vec<String> {
    let mut out = Vec::new();
    let releases =
        std::iter::once(s.software.as_str()).chain(s.versions.iter().map(|v| v.software.as_str()));
    let Some(newest) = releases.filter_map(minor).max() else {
        return out;
    };
    let name = |v: &soor_proto::v1::SeenVersion| {
        let id = v
            .node
            .as_ref()
            .map(|n| hex::encode(&n.id))
            .unwrap_or_default();
        format!(
            "{} {}",
            if v.agent { "agent" } else { "DR" },
            id.get(..16).unwrap_or(&id)
        )
    };
    if minor(&s.software).is_some_and(|m| m < newest) {
        out.push(format!(
            "this DR runs {} while {}.{} is in use: upgrade it",
            s.software, newest.0, newest.1
        ));
    }
    for v in &s.versions {
        if minor(&v.software).is_some_and(|m| m < newest) {
            out.push(format!(
                "{} runs {}, behind {}.{}",
                name(v),
                v.software,
                newest.0,
                newest.1
            ));
        }
        if !v.agent && now_ms.saturating_sub(v.since_ms) < SOAK_MS {
            out.push(format!(
                "{} started {} {} day(s) ago: wait for its 7-day soak before upgrading another DR",
                name(v),
                v.software,
                now_ms.saturating_sub(v.since_ms) / (24 * 60 * 60 * 1000)
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;
    use soor_proto::v1::SeenVersion;

    fn seen(agent: bool, software: &str, since_ms: u64) -> SeenVersion {
        SeenVersion {
            node: Some(PbNodeId { id: vec![1; 32] }),
            agent,
            software: software.into(),
            since_ms,
            seen_ms: since_ms,
        }
    }

    #[test]
    fn warnings_for_old_releases_and_soak() {
        let day = 24 * 60 * 60 * 1000;
        let s = ClusterStatusResp {
            software: "1.4.0".into(),
            versions: vec![
                seen(true, "1.3.9", 0),
                seen(false, "1.4.2", 100 * day - 2 * day),
                seen(false, "1.4.0", 0),
            ],
            ..ClusterStatusResp::default()
        };
        let w = version_warnings(&s, 100 * day);
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(w[0].starts_with("agent") && w[0].contains("1.3.9"));
        assert!(w[1].contains("soak") && w[1].contains("2 day"));
        // All current and soaked: quiet.
        let quiet = ClusterStatusResp {
            software: "1.4.0".into(),
            versions: vec![seen(false, "1.4.1", 0)],
            ..ClusterStatusResp::default()
        };
        assert!(version_warnings(&quiet, 100 * day).is_empty());
    }
}
