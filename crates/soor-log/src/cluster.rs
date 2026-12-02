//! Who is in the cluster, folded from the membership entries of every
//! DR's log in HLC order.
//!
//! The founding DR's genesis entry names the cluster and its first member.
//! After that only a current member may add or remove members. A DR
//! removed from the cluster can no longer change membership.

use std::collections::BTreeMap;

use prost::Message;

use crate::entry::{Entry, Error, types};
use crate::hlc::Hlc;
use crate::pb;

/// One DR the cluster knows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub node: [u8; 32],
    pub public_key: [u8; 32],
    pub address: String,
    pub immutable: bool,
    pub joined: Hlc,
    pub removed: Option<Hlc>,
}

/// The cluster as the membership entries describe it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cluster {
    pub cluster_id: Option<[u8; 16]>,
    pub members: BTreeMap<[u8; 32], Member>,
}

/// Why a membership entry was not applied (it is kept in the log anyway).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("the cluster already has a genesis entry")]
    SecondGenesis,
    #[error("genesis must name its own signer as founder")]
    BadGenesis,
    #[error("only a current member may change membership")]
    NotAMember,
    #[error("malformed membership entry")]
    Malformed,
}

fn node_of(n: Option<&soor_core::catalogue::pb::NodeId>) -> Result<[u8; 32], Refused> {
    n.and_then(|n| n.id.as_slice().try_into().ok())
        .ok_or(Refused::Malformed)
}

fn key32(b: &[u8]) -> Result<[u8; 32], Refused> {
    b.try_into().map_err(|_| Refused::Malformed)
}

/// Node ID of an Ed25519 public key.
fn node_id_of(public_key: &[u8; 32]) -> [u8; 32] {
    *blake3::hash(public_key).as_bytes()
}

impl Cluster {
    /// Whether `node` is a member now.
    pub fn is_member(&self, node: &[u8; 32]) -> bool {
        self.members.get(node).is_some_and(|m| m.removed.is_none())
    }

    /// Current members.
    pub fn current(&self) -> impl Iterator<Item = &Member> {
        self.members.values().filter(|m| m.removed.is_none())
    }

    /// Applies one entry; entries must come in HLC order. Entries of other
    /// types are ignored.
    pub fn apply(&mut self, e: &Entry) -> Result<(), Refused> {
        match e.kind.as_str() {
            types::CLUSTER_GENESIS => {
                if self.cluster_id.is_some() {
                    return Err(Refused::SecondGenesis);
                }
                let g = pb::ClusterGenesis::decode(e.payload.as_slice())
                    .map_err(|_| Refused::Malformed)?;
                let founder = node_of(g.founder.as_ref())?;
                let public_key = key32(&g.founder_public_key)?;
                if founder != e.dr_id || node_id_of(&public_key) != founder {
                    return Err(Refused::BadGenesis);
                }
                self.cluster_id = Some(
                    g.cluster_id
                        .as_slice()
                        .try_into()
                        .map_err(|_| Refused::Malformed)?,
                );
                self.members.insert(
                    founder,
                    Member {
                        node: founder,
                        public_key,
                        address: g.founder_address,
                        immutable: false,
                        joined: e.hlc,
                        removed: None,
                    },
                );
                Ok(())
            }
            types::DR_JOINED => {
                if !self.is_member(&e.dr_id) {
                    return Err(Refused::NotAMember);
                }
                let j =
                    pb::DrJoined::decode(e.payload.as_slice()).map_err(|_| Refused::Malformed)?;
                let node = node_of(j.node.as_ref())?;
                let public_key = key32(&j.public_key)?;
                if node_id_of(&public_key) != node {
                    return Err(Refused::Malformed);
                }
                self.members.insert(
                    node,
                    Member {
                        node,
                        public_key,
                        address: j.address,
                        immutable: j.immutable,
                        joined: e.hlc,
                        removed: None,
                    },
                );
                Ok(())
            }
            types::DR_REMOVED => {
                if !self.is_member(&e.dr_id) {
                    return Err(Refused::NotAMember);
                }
                let r =
                    pb::DrRemoved::decode(e.payload.as_slice()).map_err(|_| Refused::Malformed)?;
                let node = node_of(r.node.as_ref())?;
                if let Some(m) = self.members.get_mut(&node)
                    && m.removed.is_none()
                {
                    m.removed = Some(e.hlc);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Folds membership entries (any order; sorted by HLC here).
    pub fn from_entries<'a>(entries: impl IntoIterator<Item = &'a Entry>) -> Self {
        let mut v: Vec<&Entry> = entries
            .into_iter()
            .filter(|e| types::is_membership(&e.kind))
            .collect();
        v.sort_by_key(|e| (e.hlc, e.dr_id, e.seq));
        let mut c = Self::default();
        for e in v {
            let _ = c.apply(e);
        }
        c
    }
}

/// Decodes a membership entry's payload for display; `Error::Malformed`
/// when it does not parse.
pub fn describe(e: &Entry) -> Result<String, Error> {
    Ok(match e.kind.as_str() {
        types::DR_JOINED => {
            let j = pb::DrJoined::decode(e.payload.as_slice()).map_err(|_| Error::Malformed)?;
            format!("joined {}", j.address)
        }
        types::DR_REMOVED => {
            let r = pb::DrRemoved::decode(e.payload.as_slice()).map_err(|_| Error::Malformed)?;
            format!("removed: {}", r.reason)
        }
        other => other.to_owned(),
    })
}
