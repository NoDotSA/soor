//! Pushed updates: release binaries kept on every DR, and whose turn it is
//! to install one. DRs go one at a time in node ID order, each after the
//! one before has run the new version for the soak period; agents follow
//! once every DR runs it.

use std::path::{Path, PathBuf};

use soor_log::cluster::{Cluster, Publication};
use soor_log::entry::types::settings;

/// Default days between one DR's update and the next.
pub const DEFAULT_SOAK_DAYS: u64 = 7;
/// Largest release binary accepted.
pub const MAX_BINARY: u64 = 512 * 1024 * 1024;
/// Parts of a binary sent at once.
pub const PART: usize = 1024 * 1024;

/// Where a data directory keeps release binaries.
pub fn dir(data: &Path) -> PathBuf {
    data.join("soor").join("updates")
}

pub fn path(data: &Path, blake3: &[u8; 32]) -> PathBuf {
    dir(data).join(hex::encode(blake3))
}

/// Checks a binary against its publication: size, hash, release signature.
pub fn check(p: &Publication, bytes: &[u8]) -> Result<(), String> {
    if bytes.len() as u64 != p.size {
        return Err(format!(
            "size {} differs from the published {}",
            bytes.len(),
            p.size
        ));
    }
    if blake3::hash(bytes).as_bytes() != &p.blake3 {
        return Err("the binary does not match the published hash".into());
    }
    let s = soor_auth::release::verify(bytes, &p.signature, &soor_auth::release::release_keys())
        .map_err(|e| format!("release signature: {e}"))?;
    let names =
        soor_auth::release::update_comment(&p.component, &p.version, &p.platform, &p.blake3);
    if s.trusted_comment != names {
        return Err("the signature names another release".into());
    }
    Ok(())
}

/// Stores a checked binary (written whole, then renamed).
pub fn store(data: &Path, p: &Publication, bytes: &[u8]) -> Result<(), String> {
    check(p, bytes)?;
    let d = dir(data);
    std::fs::create_dir_all(&d).map_err(|e| format!("{}: {e}", d.display()))?;
    let dst = path(data, &p.blake3);
    let tmp = dst.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &dst).map_err(|e| format!("{}: {e}", dst.display()))
}

/// A stored binary, checked again on the way out.
pub fn load(data: &Path, p: &Publication) -> Option<Vec<u8>> {
    let bytes = std::fs::read(path(data, &p.blake3)).ok()?;
    check(p, &bytes).ok().map(|()| bytes)
}

/// The publication with this hash.
pub fn by_hash<'a>(c: &'a Cluster, blake3: &[u8]) -> Option<&'a Publication> {
    c.updates.values().find(|p| p.blake3.as_slice() == blake3)
}

/// Releases each node runs and since when: (node, version, since ms).
pub type Seen = Vec<([u8; 32], String, u64)>;

fn soak_ms(c: &Cluster) -> u64 {
    c.settings
        .get(settings::UPDATE_SOAK_DAYS)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_SOAK_DAYS)
        .saturating_mul(86_400_000)
}

/// Whether `node` (a DR when `dr`) running `running` should install the
/// target release now: the publication for its component and platform, or
/// why not yet.
/// Who asks whether an update is due.
#[derive(Clone, Copy)]
pub struct Asker<'b> {
    pub node: &'b [u8; 32],
    /// A DR (one at a time, with soak), or an agent (after every DR).
    pub dr: bool,
    pub component: &'b str,
    pub platform: &'b str,
    /// The version it runs.
    pub running: &'b str,
}

pub fn due<'a>(
    c: &'a Cluster,
    seen: &Seen,
    who: &Asker<'_>,
    now_ms: u64,
) -> Result<&'a Publication, String> {
    let target = c
        .settings
        .get(settings::UPDATE_VERSION)
        .ok_or_else(|| "no update is pushed".to_owned())?;
    let Asker {
        node,
        dr,
        component,
        platform,
        running,
    } = *who;
    if target == running {
        return Err(format!("already on {target}"));
    }
    let p = c
        .updates
        .get(&(component.to_owned(), platform.to_owned(), target.clone()))
        .ok_or_else(|| format!("{target} is not published for {component} on {platform}"))?;
    let on_target = |n: &[u8; 32]| {
        seen.iter()
            .find(|(id, _, _)| id == n)
            .filter(|(_, v, _)| v == target)
            .map(|(_, _, since)| *since)
    };
    let mut drs: Vec<[u8; 32]> = c.current().map(|m| m.node).collect();
    drs.sort_unstable();
    if dr {
        // The DRs before this one must each have run it for the soak period.
        let soak = soak_ms(c);
        for d in drs.iter().take_while(|d| *d != node) {
            match on_target(d) {
                Some(since) if since.saturating_add(soak) <= now_ms => {}
                Some(_) => {
                    return Err(format!("DR {} is in its soak period", hex::encode(&d[..4])));
                }
                None => return Err(format!("DR {} has not updated yet", hex::encode(&d[..4]))),
            }
        }
        Ok(p)
    } else {
        // Agents after every DR.
        match drs.iter().find(|d| on_target(d).is_none()) {
            Some(d) => Err(format!("DR {} has not updated yet", hex::encode(&d[..4]))),
            None => Ok(p),
        }
    }
}

use prost::Message;
use soor_proto::v1::UpdatePart;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Status;

use crate::service::{Dr, store_status};

/// The publication an upload names, checked like the log checks it.
pub fn publication(payload: &[u8]) -> Result<Publication, String> {
    let u = soor_log::pb::UpdatePublished::decode(payload).map_err(|_| "malformed publication")?;
    let blake3: [u8; 32] = u
        .blake3
        .as_slice()
        .try_into()
        .map_err(|_| "malformed publication hash")?;
    let p = Publication {
        component: u.component,
        version: u.version,
        platform: u.platform,
        blake3,
        size: u.size,
        signature: u.signature,
    };
    if p.size == 0 || p.size > MAX_BINARY {
        return Err("the binary size is out of range".into());
    }
    Ok(p)
}

/// Streams a binary in parts.
pub fn stream(bytes: Vec<u8>) -> ReceiverStream<Result<UpdatePart, Status>> {
    let (tx, rx) = mpsc::channel(4);
    tokio::spawn(async move {
        for part in bytes.chunks(PART) {
            let msg = UpdatePart {
                publication: Vec::new(),
                data: part.to_vec(),
            };
            if tx.send(Ok(msg)).await.is_err() {
                break;
            }
        }
    });
    ReceiverStream::new(rx)
}

/// Reads a streamed binary, at most `max` bytes.
pub async fn collect(
    mut s: impl tokio_stream::Stream<Item = Result<UpdatePart, Status>> + Unpin,
    max: u64,
) -> Result<(Vec<u8>, Vec<u8>), Status> {
    use tokio_stream::StreamExt;
    let (mut publication, mut data) = (Vec::new(), Vec::new());
    while let Some(part) = s.next().await {
        let part = part?;
        if publication.is_empty() && !part.publication.is_empty() {
            publication = part.publication;
        }
        if (data.len() + part.data.len()) as u64 > max {
            return Err(Status::invalid_argument(
                "the binary is larger than published",
            ));
        }
        data.extend_from_slice(&part.data);
    }
    Ok((publication, data))
}

impl Dr {
    /// The data directory, once opened from one.
    pub(crate) fn data_dir(&self) -> Result<PathBuf, Status> {
        self.data
            .get()
            .cloned()
            .ok_or_else(|| Status::unavailable("this DR keeps no release binaries"))
    }

    /// A published binary held here, by hash.
    pub(crate) async fn update_binary(&self, blake3: &[u8]) -> Result<Vec<u8>, Status> {
        let c = self
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await?;
        let p = by_hash(&c, blake3)
            .cloned()
            .ok_or_else(|| Status::not_found("no such published release"))?;
        load(&self.data_dir()?, &p)
            .ok_or_else(|| Status::not_found("this DR does not hold that release yet"))
    }

    /// Releases each node runs (as seen here) and this DR's own.
    pub(crate) async fn seen_versions(&self) -> Result<Seen, Status> {
        let me = self.key.node_id();
        self.with_store(move |s, now| {
            let mut v: Seen = s
                .versions()
                .map_err(store_status)?
                .into_iter()
                .map(|(n, r)| (n, r.software, r.since_ms))
                .collect();
            let own = s.own_version(crate::SOFTWARE, now).map_err(store_status)?;
            v.retain(|(n, _, _)| *n != me);
            v.push((me, own.software, own.since_ms));
            Ok(v)
        })
        .await
    }

    /// Fetches published binaries this DR lacks from its peers.
    pub async fn sync_updates(&self) {
        let Ok(data) = self.data_dir() else {
            return;
        };
        let me = self.key.node_id();
        let Ok(c) = self
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await
        else {
            return;
        };
        for p in c.updates.values() {
            if load(&data, p).is_some() {
                continue;
            }
            for m in c.current().filter(|m| m.node != me) {
                let got = async {
                    let addr = tokio::net::lookup_host(m.address.as_str())
                        .await
                        .ok()?
                        .next()?;
                    let mut client = crate::peer::connect(&self.key, addr, m.node).await.ok()?;
                    let s = client
                        .get_update(soor_proto::v1::GetUpdateReq {
                            blake3: p.blake3.to_vec(),
                        })
                        .await
                        .ok()?
                        .into_inner();
                    collect(s, p.size).await.ok().map(|(_, d)| d)
                }
                .await;
                if let Some(bytes) = got {
                    match store(&data, p, &bytes) {
                        Ok(()) => {
                            tracing::info!(component = %p.component, version = %p.version, platform = %p.platform, "release binary fetched from a peer");
                            break;
                        }
                        Err(e) => tracing::warn!(error = %e, "a peer's release binary was refused"),
                    }
                }
            }
        }
    }
}

impl Dr {
    /// Installs the pushed release over `exe` when it is this DR's turn.
    /// Returns the version installed (the process should then restart).
    pub async fn self_update(&self, exe: &Path) -> Result<Option<String>, Status> {
        let seen = self.seen_versions().await?;
        let c = self
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await?;
        let me = self.key.node_id();
        let formats = c
            .settings
            .get(soor_log::entry::types::settings::FORMATS)
            .cloned()
            .unwrap_or_default();
        let staged = dir(&self.data_dir()?).join("staged");
        // Kept for `soor-dr rollback`, which may run with the DR stopped.
        if let Err(e) = soor_auth::release::note_formats(&staged, &formats) {
            tracing::warn!(error = %e, "could not note the formats setting");
        }
        let platform = soor_auth::release::platform();
        let who = Asker {
            node: &me,
            dr: true,
            component: "soor-dr",
            platform: &platform,
            running: crate::SOFTWARE,
        };
        let p = match due(&c, &seen, &who, self.now_ms()) {
            Ok(p) => p.clone(),
            Err(why) => {
                tracing::debug!(%why, "no update now");
                return Ok(None);
            }
        };
        let Some(bytes) = load(&self.data_dir()?, &p) else {
            tracing::info!(version = %p.version, "update due; waiting for the binary from a peer");
            return Ok(None);
        };
        let exe = exe.to_path_buf();
        let sig = p.signature.clone();
        tokio::task::spawn_blocking(move || {
            if soor_auth::release::can_replace(&exe) {
                soor_auth::release::install(&exe, &bytes, &formats)
            } else {
                // The service may not write its binary: installed by the
                // privileged start step (`soor-dr install-staged`).
                soor_auth::release::stage(&staged, "soor-dr", &bytes, &sig)
            }
        })
        .await
        .map_err(|_| Status::internal("install task failed"))?
        .map_err(Status::internal)?;
        tracing::warn!(from = crate::SOFTWARE, to = %p.version, "alert: update installed; restarting");
        Ok(Some(p.version))
    }
}

/// Exit code after installing an update: the service manager restarts the
/// process with the new binary.
pub const RESTART_EXIT: i32 = 75;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use soor_log::cluster::Member;
    use soor_log::hlc::Hlc;

    const DAY: u64 = 86_400_000;

    fn cluster(drs: &[u8]) -> Cluster {
        let mut c = Cluster::default();
        for n in drs {
            c.members.insert(
                [*n; 32],
                Member {
                    node: [*n; 32],
                    public_key: [0; 32],
                    address: String::new(),
                    immutable: false,
                    joined: Hlc {
                        wall_ms: 0,
                        logical: 0,
                        node: [0; 32],
                    },
                    removed: None,
                },
            );
        }
        for comp in ["soor-dr", "soor"] {
            c.updates.insert(
                (comp.into(), "linux-x86_64".into(), "2.0.0".into()),
                Publication {
                    component: comp.into(),
                    version: "2.0.0".into(),
                    platform: "linux-x86_64".into(),
                    blake3: [0; 32],
                    size: 1,
                    signature: String::new(),
                },
            );
        }
        c
    }

    fn due_for(c: &Cluster, seen: &Seen, n: u8, dr: bool, now: u64) -> Result<String, String> {
        let comp = if dr { "soor-dr" } else { "soor" };
        let who = Asker {
            node: &[n; 32],
            dr,
            component: comp,
            platform: "linux-x86_64",
            running: "1.0.0",
        };
        due(c, seen, &who, now).map(|p| p.version.clone())
    }

    #[test]
    fn drs_update_one_at_a_time_after_the_soak_then_agents() {
        let mut c = cluster(&[1, 2, 3]);
        let mut seen: Seen = vec![
            ([1; 32], "1.0.0".into(), 0),
            ([2; 32], "1.0.0".into(), 0),
            ([3; 32], "1.0.0".into(), 0),
        ];
        assert!(
            due_for(&c, &seen, 1, true, 0)
                .unwrap_err()
                .contains("no update")
        );
        c.settings
            .insert(settings::UPDATE_VERSION.into(), "2.0.0".into());
        // The lowest node ID goes first; the others wait.
        assert_eq!(due_for(&c, &seen, 1, true, 0).unwrap(), "2.0.0");
        assert!(due_for(&c, &seen, 2, true, 0).is_err());
        assert!(
            due_for(&c, &seen, 9, false, 0).is_err(),
            "agents after every DR"
        );
        seen[0] = ([1; 32], "2.0.0".into(), 10 * DAY);
        assert!(
            due_for(&c, &seen, 2, true, 16 * DAY)
                .unwrap_err()
                .contains("soak")
        );
        assert_eq!(due_for(&c, &seen, 2, true, 17 * DAY).unwrap(), "2.0.0");
        assert!(due_for(&c, &seen, 3, true, 17 * DAY).is_err());
        // A shorter soak set by the admins.
        c.settings
            .insert(settings::UPDATE_SOAK_DAYS.into(), "1".into());
        seen[1] = ([2; 32], "2.0.0".into(), 17 * DAY);
        assert_eq!(due_for(&c, &seen, 3, true, 18 * DAY).unwrap(), "2.0.0");
        seen[2] = ([3; 32], "2.0.0".into(), 18 * DAY);
        assert_eq!(due_for(&c, &seen, 9, false, 18 * DAY).unwrap(), "2.0.0");
        // Unpublished platform or already current: nothing.
        let mut who = Asker {
            node: &[9; 32],
            dr: false,
            component: "soor",
            platform: "windows-x86_64",
            running: "1.0.0",
        };
        assert!(due(&c, &seen, &who, 0).is_err());
        who.platform = "linux-x86_64";
        who.running = "2.0.0";
        assert!(due(&c, &seen, &who, 0).is_err());
    }
}
