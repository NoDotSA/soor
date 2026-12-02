//! The DR's disk list, `<data>/disks.toml`:
//!
//! ```toml
//! [[disk]]
//! path = "/srv/disk1"
//! enclosure = "shelf-a"   # optional failure domain above the disk
//! ```
//!
//! Without the file the data directory itself is the only disk. When the
//! first disk is added, a data directory already holding data stays in the
//! list, so nothing it stores is lost.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use soor_store::disk::{DiskConfig, DiskId, DiskSet, DiskState, LocalDisk};

use crate::{Error, NodeKey};

pub const FILE: &str = "disks.toml";

#[derive(Serialize, Deserialize, Default)]
struct File {
    #[serde(default)]
    disk: Vec<Entry>,
}

#[derive(Serialize, Deserialize, Clone)]
struct Entry {
    path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enclosure: Option<String>,
}

fn path(data: &Path) -> PathBuf {
    data.join(FILE)
}

/// The configured disks; empty when there is no disk list.
pub fn load(data: &Path) -> Result<Vec<DiskConfig>, Error> {
    let p = path(data);
    let text = match std::fs::read_to_string(&p) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(Error::Io(p, e)),
    };
    let f: File = toml::from_str(&text).map_err(|e| Error::Config(p.clone(), e.to_string()))?;
    Ok(f.disk
        .into_iter()
        .map(|e| DiskConfig {
            path: e.path,
            enclosure: e.enclosure,
        })
        .collect())
}

fn save(data: &Path, disks: &[DiskConfig]) -> Result<(), Error> {
    let f = File {
        disk: disks
            .iter()
            .map(|d| Entry {
                path: d.path.clone(),
                enclosure: d.enclosure.clone(),
            })
            .collect(),
    };
    let text = toml::to_string(&f).map_err(|e| Error::Config(path(data), e.to_string()))?;
    let tmp = data.join("disks.toml.tmp");
    std::fs::write(&tmp, text).map_err(|e| Error::Io(tmp.clone(), e))?;
    std::fs::rename(&tmp, path(data)).map_err(|e| Error::Io(path(data), e))
}

/// Labels a disk for this DR and adds it to the disk list.
pub fn add(
    data: &Path,
    disk: &Path,
    enclosure: Option<String>,
    force: bool,
    now_ms: u64,
) -> Result<DiskId, Error> {
    let node = NodeKey::load(data)?.node_id();
    let mut configs = load(data)?;
    if configs.is_empty() && LocalDisk::new(data).read_label()?.is_some() {
        // The data directory has been the only disk so far: keep it.
        configs.push(DiskConfig {
            path: data.to_path_buf(),
            enclosure: None,
        });
    }
    let mut set = DiskSet::open(node, &configs, &HashMap::new(), now_ms);
    let id = set.add(disk, enclosure.clone(), data, force, now_ms)?;
    if !configs.iter().any(|c| c.path == disk) {
        configs.push(DiskConfig {
            path: disk.to_path_buf(),
            enclosure,
        });
    }
    save(data, &configs)?;
    Ok(id)
}

/// Every configured disk with its ID and state.
pub fn list(
    data: &Path,
    now_ms: u64,
) -> Result<Vec<(DiskConfig, Option<DiskId>, DiskState)>, Error> {
    let node = NodeKey::load(data)?.node_id();
    let mut configs = load(data)?;
    if configs.is_empty() {
        configs.push(DiskConfig {
            path: data.to_path_buf(),
            enclosure: None,
        });
    }
    let set = DiskSet::open(node, &configs, &HashMap::new(), now_ms);
    Ok(set
        .disks()
        .iter()
        .map(|d| (d.config.clone(), d.id, d.state))
        .collect())
}
