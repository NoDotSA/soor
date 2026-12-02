//! Cluster membership commands run on a stopped DR: founding a cluster and
//! showing who is in it.

use std::path::Path;
use std::sync::Arc;

use prost::Message;
use soor_log::cluster::Cluster;
use soor_log::entry::types;
use soor_store::store::{Store, StoreConfig};

use crate::{Error, NodeKey, disks};

/// Opens the store of a data directory with its signing key.
pub(crate) fn open_store(
    data: &Path,
    now_ms: u64,
) -> Result<(Store, Arc<soor_core::NodeKey>), Error> {
    if !NodeKey::path(data).exists() {
        return Err(Error::NotInitialized(data.to_path_buf()));
    }
    let key = Arc::new(NodeKey::load(data)?.into_inner());
    let cfg = StoreConfig {
        disks: disks::load(data)?,
        ..StoreConfig::default()
    };
    let mut store = Store::open(data, key.node_id(), cfg, now_ms)?;
    store.set_signer(Arc::clone(&key));
    Ok((store, key))
}

/// Founds a cluster with this DR as its first member, reachable by peers
/// at `address`. Returns the new cluster ID.
pub fn init(data: &Path, address: &str, now_ms: u64) -> Result<[u8; 16], Error> {
    init_with(data, address, false, now_ms)
}

/// Like [`init`]; `immutable`: the founding DR never deletes (but by
/// legal deletion).
pub fn init_with(
    data: &Path,
    address: &str,
    immutable: bool,
    now_ms: u64,
) -> Result<[u8; 16], Error> {
    let (mut store, key) = open_store(data, now_ms)?;
    if store.cluster()?.cluster_id.is_some() {
        return Err(Error::Cluster("this DR is already in a cluster"));
    }
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| Error::Cluster("the random source failed"))?;
    let genesis = soor_log::pb::ClusterGenesis {
        cluster_id: id.to_vec(),
        founder: Some(soor_core::catalogue::pb::NodeId {
            id: key.node_id().to_vec(),
        }),
        founder_public_key: key.public_key().to_vec(),
        founder_address: address.to_owned(),
        founder_immutable: immutable,
    };
    store.append_log(types::CLUSTER_GENESIS, genesis.encode_to_vec(), now_ms)?;
    Ok(id)
}

/// The cluster as this DR's logs describe it.
pub fn status(data: &Path, now_ms: u64) -> Result<Cluster, Error> {
    Ok(open_store(data, now_ms)?.0.cluster()?)
}

/// Joins this (stopped) DR to a cluster with a token created on a member.
/// Prints nothing itself: `on_code` gets the code to type on the member.
/// Waits until the member admits it, then pulls the cluster's logs.
pub async fn join(
    data: &Path,
    token: &str,
    address: &str,
    now: crate::Now,
    on_code: impl FnOnce(&str),
) -> Result<[u8; 16], Error> {
    let t = crate::join::Token::decode(token).ok_or(Error::Cluster("not a join token"))?;
    if now() >= t.expires_ms {
        return Err(Error::Cluster("the join token has expired"));
    }
    let (store, key) = open_store(data, now())?;
    if store.cluster()?.cluster_id.is_some() {
        return Err(Error::Cluster("this DR is already in a cluster"));
    }
    let seed_path = data.join(soor_store::store::PLACEMENT_SEED);
    let seed = std::fs::read(&seed_path).map_err(|e| Error::Io(seed_path, e))?;
    let me = key.node_id();
    let dr = crate::Dr::new(store, Arc::clone(&key), now.clone());
    let addr = tokio::net::lookup_host(t.address.as_str())
        .await
        .map_err(|e| Error::Peer(t.address.clone(), e.to_string()))?
        .next()
        .ok_or_else(|| Error::Peer(t.address.clone(), "no address".into()))?;
    let mut client = crate::peer::connect(&key, addr, t.dr1).await?;
    let peer = |s: tonic::Status| Error::Peer(t.address.clone(), s.message().to_owned());
    client
        .join(soor_proto::v1::JoinReq {
            secret: t.secret.to_vec(),
            address: address.to_owned(),
            placement_seed_hash: blake3::hash(&seed).as_bytes().to_vec(),
        })
        .await
        .map_err(peer)?;
    on_code(&crate::join::code(&t.secret, &t.dr1, &me));
    loop {
        let s = client
            .join_status(soor_proto::v1::JoinStatusReq {})
            .await
            .map_err(peer)?
            .into_inner();
        if s.member {
            break;
        }
        if s.refused || now() >= t.expires_ms {
            return Err(Error::Cluster("the join was refused or the token expired"));
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    dr.sync_logs(&mut client, t.cluster_id).await?;
    let c = dr
        .with_store(|s, _| s.cluster().map_err(crate::service::store_status))
        .await
        .map_err(|s| Error::Peer(t.address.clone(), s.message().to_owned()))?;
    if c.cluster_id != Some(t.cluster_id) || !c.is_member(&me) {
        return Err(Error::Cluster("the member's log does not admit this DR"));
    }
    dr.close();
    Ok(t.cluster_id)
}
