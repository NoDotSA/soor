//! The `Cluster` service: what a DR serves its peers over TLS pinned to
//! node keys, and how it connects to them.

use std::net::SocketAddr;
use std::sync::Arc;

use prost::Message;
use soor_core::catalogue::pb::NodeId as PbNodeId;
use soor_log::entry::{Entry, types};
use soor_proto::v1::cluster_client::ClusterClient;
use soor_proto::v1::cluster_server::{Cluster, ClusterServer};
use soor_proto::v1::hello::Role;
use soor_proto::v1::{
    Ack, GetChunksReq, GetManifestReq, GotChunk, HaveChunksReq, HaveChunksResp, Hello, HelloReply,
    Hint, JoinReq, JoinResp, JoinStatusReq, JoinStatusResp, LogChunk, LogFetchReq, LogHead,
    ManifestPart,
};
use soor_proto::{PROTOCOL_MAX, PROTOCOL_MIN, errors};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::{TcpConnectInfo, TlsConnectInfo};
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request, Response, Status};

use crate::join::Pending;
use crate::service::{Dr, check_count, chunk_ptrs, closed, coded, id16, store_status};
use crate::tls;

/// Default address peers connect to.
pub const DEFAULT_PEER_LISTEN: &str = "0.0.0.0:7445";
/// Default and largest number of log entries per fetch.
pub const LOG_FETCH_DEFAULT: usize = 1_000;
pub const LOG_FETCH_MAX: usize = 10_000;
/// Chunk pointers per manifest part.
const MANIFEST_PART: usize = 10_000;

/// The caller's node ID and public key, from its TLS certificate.
fn caller<T>(req: &Request<T>) -> Result<([u8; 32], [u8; 32]), Status> {
    let certs = req
        .extensions()
        .get::<TlsConnectInfo<TcpConnectInfo>>()
        .and_then(|i| i.peer_certs())
        .ok_or_else(|| Status::unauthenticated("no client certificate"))?;
    let cert = certs
        .first()
        .ok_or_else(|| Status::unauthenticated("no client certificate"))?;
    let key = tls::public_key_of(cert)
        .ok_or_else(|| Status::unauthenticated("not an Ed25519 certificate"))?;
    Ok((*blake3::hash(&key).as_bytes(), key))
}

/// The calling node's ID, from its TLS certificate.
pub(crate) fn caller_id<T>(req: &Request<T>) -> Result<[u8; 32], Status> {
    caller(req).map(|(id, _)| id)
}

fn node(id: &[u8; 32]) -> PbNodeId {
    PbNodeId { id: id.to_vec() }
}

fn node_id(n: Option<&PbNodeId>, what: &str) -> Result<[u8; 32], Status> {
    n.and_then(|n| n.id.as_slice().try_into().ok())
        .ok_or_else(|| Status::invalid_argument(format!("{what} must be a 32-byte node ID")))
}

impl Dr {
    /// A peer says a log has new entries: pull now rather than at the next
    /// period. A hint is never a command.
    fn hint(&self, from: [u8; 32], owner: [u8; 32], latest_seq: u64) {
        tracing::debug!(
            from = %hex::encode(from),
            owner = %hex::encode(owner),
            latest_seq,
            "hint"
        );
        self.pull_now.notify_one();
    }

    /// Refuses callers that are not current members.
    async fn member<T>(&self, req: &Request<T>) -> Result<[u8; 32], Status> {
        let (who, _) = caller(req)?;
        let ok = self
            .with_store(move |s, _| Ok(s.cluster().map_err(store_status)?.is_member(&who)))
            .await?;
        if ok {
            Ok(who)
        } else {
            Err(Status::permission_denied("not a member of this cluster"))
        }
    }
}

#[tonic::async_trait]
impl Cluster for Dr {
    async fn handshake(&self, req: Request<Hello>) -> Result<Response<HelloReply>, Status> {
        let (who, _) = caller(&req)?;
        let hello = req.into_inner();
        if hello.role != Role::Dr as i32 {
            return Err(Status::permission_denied("only DRs are served here"));
        }
        if hello.node.as_ref().map(|n| n.id.as_slice()) != Some(who.as_slice()) {
            return Err(Status::permission_denied(
                "node ID does not match the certificate",
            ));
        }
        let version = soor_proto::negotiate(
            (PROTOCOL_MIN, PROTOCOL_MAX),
            (hello.min_version, hello.max_version),
        )
        .map_err(|e| {
            coded(
                Code::FailedPrecondition,
                errors::VERSION_MISMATCH,
                e.to_string(),
            )
        })?;
        let me = self.key.node_id();
        let wall = hello.wall_clock_ms;
        let cluster_id = hello.cluster_id;
        let software = hello.software;
        let (reply_cluster, heads, removed) = self
            .with_store(move |s, now| {
                let c = s.cluster().map_err(store_status)?;
                let ours = c.cluster_id.map(|i| i.to_vec()).unwrap_or_default();
                if ours.is_empty() || cluster_id != ours {
                    return Err(Status::permission_denied("not the same cluster"));
                }
                s.note_version(&who, false, &software, now)
                    .map_err(store_status)?;
                let removed = match c.members.get(&who) {
                    Some(m) if m.removed.is_none() => None,
                    Some(_) => Some(removal_of(s, &who)?),
                    None => return Err(Status::permission_denied("not a member of this cluster")),
                };
                let mut heads = Vec::new();
                for m in c.members.values() {
                    heads.push(LogHead {
                        owner: Some(node(&m.node)),
                        seq: s.log_head(&m.node).map_err(store_status)?,
                    });
                }
                Ok((ours, heads, removed))
            })
            .await?;
        let now = self.now_ms();
        let skew_ms = i64::try_from(i128::from(now) - i128::from(wall)).unwrap_or(i64::MAX);
        let verdict = soor_proto::skew_verdict(skew_ms);
        Ok(Response::new(HelloReply {
            version,
            wall_clock_ms: now,
            skew_ms,
            skew: verdict as i32,
            log_lag: 0,
            node: Some(node(&me)),
            cluster_id: reply_cluster,
            heads: if removed.is_some() { Vec::new() } else { heads },
            removed: removed.is_some(),
            removal: removed.unwrap_or_default(),
            software: crate::SOFTWARE.to_owned(),
            // Peers read the log themselves.
            removed_drs: Vec::new(),
            data_port: self.lane.get().map_or(0, |l| u32::from(l.0)),
            data_transports: self.lane.get().map_or(0, |l| l.1),
        }))
    }

    type LogFetchStream = ReceiverStream<Result<LogChunk, Status>>;

    async fn log_fetch(
        &self,
        req: Request<LogFetchReq>,
    ) -> Result<Response<Self::LogFetchStream>, Status> {
        self.member(&req).await?;
        let r = req.into_inner();
        let owner = node_id(r.log_owner.as_ref(), "log_owner")?;
        let limit = match r.limit as usize {
            0 => LOG_FETCH_DEFAULT,
            n => n.min(LOG_FETCH_MAX),
        };
        let after = r.after_seq;
        let entries = self
            .with_store(move |s, _| s.log_entries(&owner, after, limit).map_err(store_status))
            .await?;
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            for framed in entries {
                if tx.send(Ok(LogChunk { framed })).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn notify(&self, req: Request<Hint>) -> Result<Response<Ack>, Status> {
        let from = self.member(&req).await?;
        let h = req.into_inner();
        if let Ok(owner) = node_id(h.log_owner.as_ref(), "log_owner") {
            self.hint(from, owner, h.latest_seq);
        }
        Ok(Response::new(Ack {}))
    }

    type GetChunksStream = ReceiverStream<Result<GotChunk, Status>>;

    async fn get_chunks(
        &self,
        req: Request<GetChunksReq>,
    ) -> Result<Response<Self::GetChunksStream>, Status> {
        self.member(&req).await?;
        let r = req.into_inner();
        check_count(r.chunks.len())?;
        let ids = chunk_ptrs(&r.chunks)?;
        let (tx, rx) = mpsc::channel(4);
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || {
            for id in ids {
                let got = store
                    .lock()
                    .map_err(|_| Status::internal("store lock poisoned"))
                    .and_then(|g| match g.as_ref() {
                        Some(s) => s.get(&id).map_err(store_status),
                        None => Err(closed()),
                    });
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
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn have_chunks(
        &self,
        req: Request<HaveChunksReq>,
    ) -> Result<Response<HaveChunksResp>, Status> {
        self.member(&req).await?;
        let r = req.into_inner();
        check_count(r.chunks.len())?;
        let ptrs = chunk_ptrs(&r.chunks)?;
        let have = self
            .with_store(move |s, _| s.has(&ptrs).map_err(store_status))
            .await?;
        let missing_idx = have
            .iter()
            .enumerate()
            .filter(|(_, h)| !**h)
            .filter_map(|(i, _)| u32::try_from(i).ok())
            .collect();
        Ok(Response::new(HaveChunksResp { missing_idx }))
    }

    type GetManifestStream = ReceiverStream<Result<ManifestPart, Status>>;

    async fn get_manifest(
        &self,
        req: Request<GetManifestReq>,
    ) -> Result<Response<Self::GetManifestStream>, Status> {
        self.member(&req).await?;
        let id = id16(&req.get_ref().snapshot_id, "snapshot_id")?;
        let chunks = self
            .with_store(move |s, _| s.manifest(&id).map_err(store_status))
            .await?
            .ok_or_else(|| Status::not_found("no such snapshot"))?;
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            for (i, part) in chunks.chunks(MANIFEST_PART).enumerate() {
                let msg = ManifestPart {
                    session_id: Vec::new(),
                    reset: i == 0,
                    chunks: part.iter().map(|c| (*c).into()).collect(),
                };
                if tx.send(Ok(msg)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    type GetUpdateStream = ReceiverStream<Result<soor_proto::v1::UpdatePart, Status>>;

    async fn get_update(
        &self,
        req: Request<soor_proto::v1::GetUpdateReq>,
    ) -> Result<Response<Self::GetUpdateStream>, Status> {
        self.member(&req).await?;
        let bytes = self.update_binary(&req.into_inner().blake3).await?;
        Ok(Response::new(crate::update::stream(bytes)))
    }

    async fn join(&self, req: Request<JoinReq>) -> Result<Response<JoinResp>, Status> {
        let (who, public_key) = caller(&req)?;
        let r = req.into_inner();
        let secret: [u8; 16] = r
            .secret
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("secret must be 16 bytes"))?;
        let me = self.key.node_id();
        let now = self.now_ms();
        let cluster_id = self
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await?
            .cluster_id
            .ok_or_else(|| Status::failed_precondition("this DR is not in a cluster"))?;
        self.joins
            .lock()
            .map_err(|_| Status::internal("lock poisoned"))?
            .request(
                &secret,
                &me,
                Pending::new(who, public_key, r.address, r.placement_seed_hash),
                now,
            )
            .map_err(|e| Status::permission_denied(e.to_string()))?;
        tracing::warn!(node = %hex::encode(who), "join request waiting for its code");
        Ok(Response::new(JoinResp {
            cluster_id: cluster_id.to_vec(),
        }))
    }

    async fn join_status(
        &self,
        req: Request<JoinStatusReq>,
    ) -> Result<Response<JoinStatusResp>, Status> {
        let (who, _) = caller(&req)?;
        let member = self
            .with_store(move |s, _| Ok(s.cluster().map_err(store_status)?.is_member(&who)))
            .await?;
        let waiting = self
            .joins
            .lock()
            .map_err(|_| Status::internal("lock poisoned"))?
            .waiting(&who, self.now_ms());
        Ok(Response::new(JoinStatusResp {
            member,
            refused: !member && !waiting,
        }))
    }
}

/// The signed entry that removed `node`.
fn removal_of(s: &soor_store::store::Store, who: &[u8; 32]) -> Result<Vec<u8>, Status> {
    for framed in s.membership_chunks().map_err(store_status)? {
        if let Ok((e, _)) = Entry::open(&framed)
            && e.kind == types::DR_REMOVED
            && let Ok(r) = soor_log::pb::DrRemoved::decode(e.payload.as_slice())
            && r.node.as_ref().map(|n| n.id.as_slice()) == Some(who.as_slice())
        {
            return Ok(framed);
        }
    }
    Err(Status::internal("removal entry not found"))
}

/// Serves the `Cluster` service on `listener` over TLS until `shutdown`.
pub async fn serve_peers(
    dr: Dr,
    listener: TcpListener,
    shutdown: impl std::future::Future<Output = ()> + Send,
) -> Result<(), crate::Error> {
    let cfg = tls::server_config(&dr.key).map_err(|e| crate::Error::Tls(e.to_string()))?;
    let (incoming, accept) = tls_incoming(listener, cfg);
    let r = tonic::transport::Server::builder()
        .add_service(
            ClusterServer::new(dr.clone())
                .max_decoding_message_size(soor_proto::MAX_GRPC_MESSAGE)
                .max_encoding_message_size(soor_proto::MAX_GRPC_MESSAGE),
        )
        .add_service(soor_proto::v1::control_server::ControlServer::new(dr))
        .serve_with_incoming_shutdown(incoming, shutdown)
        .await;
    accept.abort();
    Ok(r?)
}

/// TLS connections accepted on `listener` (handshakes time out after 10
/// s), and the task accepting them.
pub fn tls_incoming(
    listener: TcpListener,
    cfg: rustls::ServerConfig,
) -> (
    ReceiverStream<Result<tokio_rustls::server::TlsStream<tokio::net::TcpStream>, std::io::Error>>,
    tokio::task::JoinHandle<()>,
) {
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let (tx, rx) = mpsc::channel(16);
    let accept = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                continue;
            };
            let acceptor = acceptor.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                if let Ok(Ok(tls)) =
                    tokio::time::timeout(std::time::Duration::from_secs(10), acceptor.accept(tcp))
                        .await
                {
                    let _ = tx.send(Ok::<_, std::io::Error>(tls)).await;
                }
            });
        }
    });
    (ReceiverStream::new(rx), accept)
}

/// A client to the peer `expected` at `addr`, over TLS pinned to it.
pub async fn connect(
    key: &soor_core::NodeKey,
    addr: SocketAddr,
    expected: [u8; 32],
) -> Result<ClusterClient<Channel>, crate::Error> {
    Ok(ClusterClient::new(channel(key, addr, expected).await?)
        .max_decoding_message_size(soor_proto::MAX_GRPC_MESSAGE)
        .max_encoding_message_size(soor_proto::MAX_GRPC_MESSAGE))
}

/// A channel to the DR `expected` at `addr` (its peer port), over TLS
/// pinned to it, presenting `key`.
pub async fn channel(
    key: &soor_core::NodeKey,
    addr: SocketAddr,
    expected: [u8; 32],
) -> Result<Channel, crate::Error> {
    let cfg =
        Arc::new(tls::client_config(key, expected).map_err(|e| crate::Error::Tls(e.to_string()))?);
    let connector = tower::service_fn(move |_uri: tonic::codegen::http::Uri| {
        let cfg = Arc::clone(&cfg);
        async move {
            let tcp = tokio::net::TcpStream::connect(addr).await?;
            let name = rustls::pki_types::ServerName::try_from("soor-dr")
                .map_err(std::io::Error::other)?;
            let tls = tokio_rustls::TlsConnector::from(cfg)
                .connect(name, tcp)
                .await?;
            Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(tls))
        }
    });
    Ok(Endpoint::from_static("http://soor-dr")
        .connect_timeout(std::time::Duration::from_secs(10))
        .connect_with_connector(connector)
        .await?)
}
