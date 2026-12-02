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
fn open_store(data: &Path, now_ms: u64) -> Result<(Store, Arc<soor_core::NodeKey>), Error> {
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
    };
    store.append_log(types::CLUSTER_GENESIS, genesis.encode_to_vec(), now_ms)?;
    Ok(id)
}

/// The cluster as this DR's logs describe it.
pub fn status(data: &Path, now_ms: u64) -> Result<Cluster, Error> {
    Ok(open_store(data, now_ms)?.0.cluster()?)
}
