//! Keeping the key ring current: keys added by a rotation arrive from the
//! DR, each encrypted to this machine's node key.

use soor_proto::v1::KeyRingReq;

use crate::Error;
use crate::client::Dr;
use crate::keystore;
use crate::state::StateDir;

/// What a refresh found.
#[derive(Debug, PartialEq, Eq)]
pub enum Refreshed {
    /// No key file is published in the cluster yet.
    NotPublished,
    Unchanged,
    /// New keys arrived (their IDs).
    Added(Vec<u32>),
}

/// Fetches keys added since this machine's newest one, adds them to the
/// ring and keeps them (sealed to the node key) for later starts. Also
/// keeps the published key file.
pub async fn refresh(dr: &mut Dr, state: &StateDir) -> Result<Refreshed, Error> {
    let mut ring = keystore::load(state.path())?;
    let have = ring.current_key_id();
    let r = dr
        .rpc
        .key_ring(KeyRingReq { have_key_id: have })
        .await
        .map_err(|s| Error::Dr {
            addr: dr.address.clone(),
            status: Box::new(s),
        })?
        .into_inner();
    if r.repository.is_empty() {
        return Ok(Refreshed::NotPublished);
    }
    if r.repository.as_slice() != ring.master_key_id().as_slice() {
        return Err(Error::Key(
            "the cluster's key file belongs to another repository than this machine's key ring"
                .into(),
        ));
    }
    let node = state.node_key()?;
    let mut added = Vec::new();
    let mut kept = Vec::new();
    for k in &r.keys {
        let id = keystore::apply(&mut ring, &node, &k.sealed)?;
        if id != k.key_id {
            return Err(Error::Key(format!(
                "the DR sent key {id} as key {}",
                k.key_id
            )));
        }
        added.push(id);
        kept.push(k.sealed.clone());
    }
    if !kept.is_empty() {
        keystore::keep_updates(state.path(), &kept)?;
    }
    let local = std::fs::read(state.key_file_path()).unwrap_or_default();
    if !r.key_file.is_empty() && r.key_file != local {
        keystore::save_key_file(state.path(), &r.key_file)?;
    }
    if ring.current_key_id() < r.current_key_id {
        tracing::warn!(
            have = ring.current_key_id(),
            cluster = r.current_key_id,
            "alert: the cluster has newer keys that were not sent to this machine; run `soor key fetch`"
        );
    }
    Ok(if added.is_empty() {
        Refreshed::Unchanged
    } else {
        tracing::warn!(keys = ?added, "new keys added to the key ring");
        Refreshed::Added(added)
    })
}

/// Downloads the published key file (for a new machine, or one that missed
/// a rotation); the caller unlocks it.
pub async fn fetch(dr: &mut Dr) -> Result<Vec<u8>, Error> {
    let r = dr
        .rpc
        .key_ring(KeyRingReq {
            have_key_id: u32::MAX,
        })
        .await
        .map_err(|s| Error::Dr {
            addr: dr.address.clone(),
            status: Box::new(s),
        })?
        .into_inner();
    if r.key_file.is_empty() {
        return Err(Error::Key(
            "no key file is published in this cluster (`soor-dr admin key-publish`)".into(),
        ));
    }
    Ok(r.key_file)
}

/// State file: the oldest key ID the file cache may reference.
pub const CACHE_KEY: &str = "cache-key";

/// Keeps the file cache to copies under accepted keys: the current key,
/// and the one before it when the current key came from a routine
/// rotation. When the cache may hold copies under an older (or, after a
/// compromise rotation, the leaked) key, it is dropped and files are read
/// and sealed again with the current key.
pub fn check_cache(state: &StateDir, db: &crate::db::StateDb) -> Result<(), Error> {
    let ring = keystore::load(state.path())?;
    let current = ring.current_key_id();
    let routine = ring
        .keys()
        .iter()
        .any(|k| k.0 == current && k.1 == soor_auth::ringfile::Reason::Routine);
    let accepted_from = if routine { current - 1 } else { current };
    let p = state.path().join(CACHE_KEY);
    let oldest = std::fs::read_to_string(&p)
        .ok()
        .and_then(|t| t.trim().parse::<u32>().ok())
        .unwrap_or(1);
    if oldest < accepted_from {
        db.clear_all_caches()?;
        tracing::warn!(
            key = current,
            "file cache dropped after a key rotation: files are read and sealed again with the current key"
        );
        std::fs::write(&p, current.to_string()).map_err(|e| Error::Io(p.clone(), e))?;
    } else if !p.exists() {
        std::fs::write(&p, oldest.to_string()).map_err(|e| Error::Io(p.clone(), e))?;
    }
    Ok(())
}
