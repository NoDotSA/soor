//! gRPC connection to a DR's Backup service.
//!
//! Over TLS, a DR is trusted when its intermediate chains to the cluster
//! root whose BLAKE3 is the configured `cluster_fingerprint`; the agent
//! presents its certificate (or, before enrolling, a self-signed one for
//! its node key). With `insecure_dev` it speaks plaintext and names itself
//! by a header, for DRs serving `--insecure-dev`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use soor_core::catalogue::pb::NodeId as PbNodeId;
use soor_proto::v1::backup_client::BackupClient;
use soor_proto::v1::enrollment_client::EnrollmentClient;
use soor_proto::v1::hello::Role;
use soor_proto::v1::{Hello, HelloReply};
use soor_proto::{MAX_GRPC_MESSAGE, PROTOCOL_MAX, PROTOCOL_MIN};
use tonic::metadata::AsciiMetadataValue;
use tonic::service::Interceptor;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Status};

use crate::Error;
use crate::config::Config;
use crate::state::StateDir;

/// Metadata key carrying the agent's node ID on plaintext (development).
pub const NODE_ID_METADATA: &str = "soor-node-id";
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct Identify(Option<AsciiMetadataValue>);

impl Interceptor for Identify {
    fn call(&mut self, mut req: Request<()>) -> Result<Request<()>, Status> {
        if let Some(v) = &self.0 {
            req.metadata_mut().insert(NODE_ID_METADATA, v.clone());
        }
        Ok(req)
    }
}

pub type Backup = BackupClient<InterceptedService<Channel, Identify>>;

/// How this agent proves who it is and recognises DRs.
#[derive(Clone)]
pub struct Identity {
    pub node: [u8; 32],
    key: Option<SigningKey>,
    trust: Trust,
    /// The agent's certificate and its issuing DR's intermediate, once
    /// enrolled.
    pub chain: Vec<Vec<u8>>,
    /// DRs the cluster removed: never trusted.
    pub removed: Vec<[u8; 32]>,
    /// The state directory, where removed DRs learned from handshakes go.
    state: Option<std::path::PathBuf>,
}

#[derive(Clone, Copy)]
enum Trust {
    Cluster([u8; 32]),
    InsecureDev,
    None,
}

impl Identity {
    /// The agent's identity from its config and state directory.
    pub fn load(cfg: &Config, state: &StateDir) -> Result<Self, Error> {
        let nk = state.node_key()?;
        let trust = match (cfg.cluster_fingerprint, cfg.insecure_dev) {
            (Some(f), _) => Trust::Cluster(f),
            (None, true) => Trust::InsecureDev,
            (None, false) => Trust::None,
        };
        Ok(Self {
            node: nk.node_id(),
            key: Some(SigningKey::from_bytes(&nk.seed())),
            trust,
            chain: state.certificate()?,
            removed: state.removed_drs()?,
            state: Some(state.path().to_path_buf()),
        })
    }

    /// Plaintext as `node`, to a DR serving `--insecure-dev` (tests).
    pub fn insecure_dev(node: [u8; 32]) -> Self {
        Self {
            node,
            key: None,
            trust: Trust::InsecureDev,
            chain: Vec::new(),
            removed: Vec::new(),
            state: None,
        }
    }

    /// The node's public key (zeros for a development identity).
    pub fn public_key(&self) -> [u8; 32] {
        self.key
            .as_ref()
            .map_or([0; 32], |k| k.verifying_key().to_bytes())
    }

    /// Whether DRs are reached over TLS.
    pub fn is_tls(&self) -> bool {
        matches!(self.trust, Trust::Cluster(_))
    }

    /// The agent's certificate expiry, once enrolled.
    pub fn certificate_expiry_ms(&self) -> Option<u64> {
        self.chain
            .first()
            .and_then(|c| soor_auth::ca::info(c).ok())
            .map(|i| i.not_after_ms)
    }
}

/// The node ID of the DR at the other end of the latest TLS connection.
type SeenDr = Arc<Mutex<Option<[u8; 32]>>>;

async fn channel(address: &str, id: &Identity, seen: &SeenDr) -> Result<Channel, Error> {
    let unreachable = |e: &dyn std::fmt::Display| Error::Unreachable(format!("{address}: {e}"));
    let fingerprint = match id.trust {
        Trust::InsecureDev => {
            return Endpoint::from_shared(format!("http://{address}"))
                .map_err(|e| unreachable(&e))?
                .connect_timeout(CONNECT_TIMEOUT)
                .connect()
                .await
                .map_err(|e| unreachable(&e));
        }
        Trust::None => return Err(Error::NoClusterFingerprint),
        Trust::Cluster(f) => f,
    };
    let key = id
        .key
        .as_ref()
        .ok_or_else(|| Error::Enroll("no node key".into()))?;
    let cfg = Arc::new(
        soor_auth::tls::cluster_client_config(
            key,
            id.chain.clone(),
            fingerprint,
            None,
            id.removed.clone(),
        )
        .map_err(|e| unreachable(&e))?,
    );
    let addr = address.to_owned();
    let seen = Arc::clone(seen);
    let connector = tower::service_fn(move |_uri: tonic::codegen::http::Uri| {
        let (cfg, addr, seen) = (Arc::clone(&cfg), addr.clone(), Arc::clone(&seen));
        async move {
            let tcp = tokio::net::TcpStream::connect(addr.as_str()).await?;
            let name = rustls::pki_types::ServerName::try_from("soor-dr")
                .map_err(std::io::Error::other)?;
            let tls = tokio_rustls::TlsConnector::from(cfg)
                .connect(name, tcp)
                .await?;
            let dr = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .and_then(soor_auth::tls::node_of);
            if let Ok(mut s) = seen.lock() {
                *s = dr;
            }
            Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(tls))
        }
    });
    Endpoint::from_static("http://soor-dr")
        .connect_timeout(CONNECT_TIMEOUT)
        .connect_with_connector(connector)
        .await
        .map_err(|e| unreachable(&e))
}

/// A connected DR.
pub struct Dr {
    pub address: String,
    pub node: [u8; 32],
    pub rpc: Backup,
    pub enroll: EnrollmentClient<Channel>,
    seen: SeenDr,
    state: Option<std::path::PathBuf>,
    /// How to secure data lane connections to this DR.
    lane_sec: Option<crate::lane::Security>,
    /// The DR's data lane port, from the handshake (`None`: it has none).
    pub lane_port: Option<u16>,
    /// The transports it offers there (`soor_proto::lane::TRANSPORT_*`).
    pub lane_transports: u32,
}

/// The data lane's security for an identity: the same certificates as the
/// control lane.
fn lane_security(id: &Identity) -> Option<crate::lane::Security> {
    match id.trust {
        Trust::InsecureDev => Some(crate::lane::Security::InsecureDev(id.node)),
        Trust::None => None,
        Trust::Cluster(fingerprint) => {
            let key = id.key.as_ref()?;
            let cfg = soor_auth::tls::cluster_client_config(
                key,
                id.chain.clone(),
                fingerprint,
                None,
                id.removed.clone(),
            )
            .ok()?;
            Some(crate::lane::Security::Tls(Arc::new(
                soor_auth::tls::lane_client_config(cfg),
            )))
        }
    }
}

impl Dr {
    pub async fn connect(address: &str, id: &Identity) -> Result<Self, Error> {
        let seen = SeenDr::default();
        let ch = channel(address, id, &seen).await?;
        let header = match id.trust {
            Trust::InsecureDev => Some(
                AsciiMetadataValue::try_from(hex::encode(id.node))
                    .map_err(|e| Error::Unreachable(format!("{address}: {e}")))?,
            ),
            _ => None,
        };
        let rpc = BackupClient::with_interceptor(ch.clone(), Identify(header))
            .max_decoding_message_size(MAX_GRPC_MESSAGE)
            .max_encoding_message_size(MAX_GRPC_MESSAGE);
        Ok(Self {
            address: address.to_owned(),
            node: id.node,
            rpc,
            enroll: EnrollmentClient::new(ch),
            seen,
            state: id.state.clone(),
            lane_sec: lane_security(id),
            lane_port: None,
            lane_transports: 0,
        })
    }

    /// Connects to the first reachable address, in order (the home DR first).
    pub async fn connect_first(addresses: &[String], id: &Identity) -> Result<Self, Error> {
        let mut errs = Vec::new();
        for a in addresses {
            match Self::connect(a, id).await {
                Ok(d) => return Ok(d),
                Err(Error::NoClusterFingerprint) => return Err(Error::NoClusterFingerprint),
                Err(e) => errs.push(e.to_string()),
            }
        }
        Err(Error::Unreachable(errs.join("; ")))
    }

    /// The DR's node ID, as its certificate showed it (TLS only).
    pub fn dr_node(&self) -> Option<[u8; 32]> {
        self.seen.lock().ok().and_then(|s| *s)
    }

    pub fn status(&self, s: Status) -> Error {
        Error::Dr {
            addr: self.address.clone(),
            status: Box::new(s),
        }
    }

    pub async fn handshake(&mut self, now_ms: u64) -> Result<HelloReply, Error> {
        let hello = Hello {
            min_version: PROTOCOL_MIN,
            max_version: PROTOCOL_MAX,
            node: Some(PbNodeId {
                id: self.node.to_vec(),
            }),
            role: Role::Agent as i32,
            wall_clock_ms: now_ms,
            transports: vec![],
            features: vec![],
            cluster_id: vec![],
            software: env!("CARGO_PKG_VERSION").to_owned(),
        };
        let r = match self.rpc.handshake(hello).await {
            Ok(r) => r.into_inner(),
            Err(s) => return Err(self.status(s)),
        };
        self.lane_port = u16::try_from(r.data_port).ok().filter(|p| *p != 0);
        self.lane_transports = r.data_transports;
        // Remember removed DRs, so they are refused from now on.
        let removed: Vec<[u8; 32]> = r
            .removed_drs
            .iter()
            .filter_map(|n| n.id.as_slice().try_into().ok())
            .collect();
        if let Some(dir) = &self.state
            && !removed.is_empty()
        {
            let state = StateDir::open(dir)?;
            if state.add_removed_drs(&removed)? > 0 {
                tracing::warn!(
                    count = removed.len(),
                    "learned of removed DRs; they are refused from now on"
                );
            }
        }
        Ok(r)
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl Dr {
    /// Opens the data lane to this DR with `streams` parallel streams, if
    /// it has one; `None` (gRPC is used) when it cannot be reached.
    pub async fn open_lane(
        &self,
        streams: usize,
        transport: crate::config::Transport,
    ) -> Option<crate::lane::Lane> {
        use crate::config::Transport;
        use soor_proto::lane::{TRANSPORT_QUIC, TRANSPORT_TCP};
        let (Some(port), Some(sec)) = (self.lane_port, self.lane_sec.as_ref()) else {
            return None;
        };
        let host = match self.address.rsplit_once(':') {
            Some((h, _)) => h,
            None => self.address.as_str(),
        };
        let addr = format!("{host}:{port}");
        let tcp = self.lane_transports & TRANSPORT_TCP != 0;
        let quic = self.lane_transports & TRANSPORT_QUIC != 0;
        // TCP (kernel TLS) first unless QUIC is asked for; the other one
        // when the first cannot be reached.
        let order: Vec<bool> = match transport {
            Transport::Grpc => return None,
            Transport::Quic => vec![true],
            Transport::Tcp => vec![false],
            Transport::Auto => vec![false, true],
        };
        let mut last = String::from("not offered by the DR");
        for use_quic in order {
            if (use_quic && !quic) || (!use_quic && !tcp) {
                continue;
            }
            let r = if use_quic {
                crate::lane::Lane::connect_quic(&addr, sec, streams).await
            } else {
                crate::lane::Lane::connect(&addr, sec, streams).await
            };
            match r {
                Ok(l) => {
                    let (n, kernel) = l.streams();
                    tracing::debug!(%addr, streams = n, quic = use_quic, kernel_tls = kernel, "data lane open");
                    return Some(l);
                }
                Err(e) => last = e,
            }
        }
        tracing::warn!(%addr, error = %last, "data lane unavailable; using gRPC");
        None
    }
}
