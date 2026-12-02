//! gRPC connection to a DR's Backup service.

use std::time::Duration;

use soor_core::catalogue::pb::NodeId as PbNodeId;
use soor_proto::v1::backup_client::BackupClient;
use soor_proto::v1::hello::Role;
use soor_proto::v1::{Hello, HelloReply};
use soor_proto::{MAX_GRPC_MESSAGE, PROTOCOL_MAX, PROTOCOL_MIN};
use tonic::metadata::AsciiMetadataValue;
use tonic::service::Interceptor;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, Endpoint};
use tonic::{Request, Status};

use crate::Error;

/// Metadata key carrying the agent's node ID until certificates exist.
pub const NODE_ID_METADATA: &str = "soor-node-id";
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct Identify(AsciiMetadataValue);

impl Interceptor for Identify {
    fn call(&mut self, mut req: Request<()>) -> Result<Request<()>, Status> {
        req.metadata_mut().insert(NODE_ID_METADATA, self.0.clone());
        Ok(req)
    }
}

pub type Backup = BackupClient<InterceptedService<Channel, Identify>>;

/// A connected DR.
pub struct Dr {
    pub address: String,
    pub node: [u8; 32],
    pub rpc: Backup,
}

impl Dr {
    pub async fn connect(address: &str, node: [u8; 32]) -> Result<Self, Error> {
        let unreachable = |e: &dyn std::fmt::Display| Error::Unreachable(format!("{address}: {e}"));
        let ch = Endpoint::from_shared(format!("http://{address}"))
            .map_err(|e| unreachable(&e))?
            .connect_timeout(CONNECT_TIMEOUT)
            .connect()
            .await
            .map_err(|e| unreachable(&e))?;
        let id = AsciiMetadataValue::try_from(hex::encode(node)).map_err(|e| unreachable(&e))?;
        let rpc = BackupClient::with_interceptor(ch, Identify(id))
            .max_decoding_message_size(MAX_GRPC_MESSAGE)
            .max_encoding_message_size(MAX_GRPC_MESSAGE);
        Ok(Self {
            address: address.to_owned(),
            node,
            rpc,
        })
    }

    /// Connects to the first reachable address, in order (the home DR first).
    pub async fn connect_first(addresses: &[String], node: [u8; 32]) -> Result<Self, Error> {
        let mut errs = Vec::new();
        for a in addresses {
            match Self::connect(a, node).await {
                Ok(d) => return Ok(d),
                Err(e) => errs.push(e.to_string()),
            }
        }
        Err(Error::Unreachable(errs.join("; ")))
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
        match self.rpc.handshake(hello).await {
            Ok(r) => Ok(r.into_inner()),
            Err(s) => Err(self.status(s)),
        }
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
