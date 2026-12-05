//! Portable disks on a DR (admin actions): importing an agent's first
//! backup (seeding) and writing a snapshot out for a bulk restore. See
//! `soor_proto::disk` for the layout.

use std::path::Path;

use soor_core::ChunkPtr;
use soor_proto::disk;
use soor_proto::lane::STORED;
use soor_proto::v1::{CommitReq, ImportSeedResp, SnapshotInfo, SnapshotToDiskResp};
use soor_store::store::CommitInput;
use tonic::Status;

use crate::service::{Dr, store_group, store_status};

/// Chunks read and stored per step.
const STEP: usize = 64;

fn io(e: std::io::Error) -> Status {
    Status::invalid_argument(format!("seed disk: {e}"))
}

impl Dr {
    /// Imports a seed: stores every chunk whose bytes match its name for
    /// the seed's session, then commits each snapshot whose chunks are all
    /// here; the session ends once all are committed.
    pub async fn import_seed(&self, dir: &Path) -> Result<ImportSeedResp, Status> {
        let seed = disk::read_seed(dir).map_err(io)?;
        let files = disk::chunk_files(dir).map_err(io)?;
        let mut out = ImportSeedResp::default();
        for step in files.chunks(STEP) {
            let mut frames = Vec::new();
            let mut names = Vec::new();
            for f in step {
                let bytes = std::fs::read(f).map_err(io)?;
                let named = f.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if hex::encode(soor_core::storage_hash(&bytes)) != named {
                    out.damaged.push(f.display().to_string());
                    continue;
                }
                frames.push(bytes);
                names.push(f.display().to_string());
            }
            if frames.is_empty() {
                continue;
            }
            let jobs = vec![crate::service::Upload::new(
                seed.agent,
                seed.session,
                frames,
            )];
            let r = self
                .with_store(move |s, now| Ok(store_group(s, &jobs, now)))
                .await?
                .pop()
                .unwrap_or_else(|| Err(Status::internal("no result")))?;
            for (st, name) in r.into_iter().zip(names) {
                if st == STORED {
                    out.chunks_stored += 1;
                } else {
                    out.damaged.push(name);
                }
            }
        }
        let commits: Vec<CommitReq> = disk::read_messages(dir, "commits").map_err(io)?;
        let mut all_done = true;
        for c in commits {
            let id: [u8; 16] = c
                .snapshot_id
                .as_slice()
                .try_into()
                .map_err(|_| Status::invalid_argument("seed disk: bad snapshot ID"))?;
            if c.session_id != seed.session {
                out.not_committed
                    .push(format!("{}: not of this seed's session", hex::encode(id)));
                all_done = false;
                continue;
            }
            let manifest = disk::read_manifest(dir, &id).map_err(io)?;
            let ptr = |p: Option<&soor_core::catalogue::pb::ChunkPtr>| {
                p.and_then(|p| ChunkPtr::try_from(p).ok())
            };
            let (Some(record), Some(root)) =
                (ptr(c.snapshot_record.as_ref()), ptr(c.root.as_ref()))
            else {
                out.not_committed
                    .push(format!("{}: no record or root", hex::encode(id)));
                all_done = false;
                continue;
            };
            let series: [u8; 16] = c
                .series_id
                .as_slice()
                .try_into()
                .map_err(|_| Status::invalid_argument("seed disk: bad series ID"))?;
            let input = CommitInput {
                session: seed.session,
                snapshot_id: id,
                snapshot_record: record,
                root: Some(root),
                all_chunks: manifest,
                partial: c.partial,
                logical_bytes: c.logical_bytes,
                series_id: series,
                retention: c.retention.map(Into::into),
            };
            let agent = seed.agent;
            match self
                .with_store(move |s, now| s.commit(agent, input, now).map_err(store_status))
                .await
            {
                Ok(_) => out.committed.push(id.to_vec()),
                Err(st) => {
                    out.not_committed
                        .push(format!("{}: {}", hex::encode(id), st.message()));
                    all_done = false;
                }
            }
        }
        if all_done {
            let (agent, session) = (seed.agent, seed.session);
            let _ = self
                .with_store(move |s, _| s.abort_session(agent, &session).map_err(store_status))
                .await;
        }
        self.announce();
        Ok(out)
    }

    /// Writes a snapshot's chunks, manifest and description to `dir`.
    pub async fn snapshot_to_disk(
        &self,
        id: [u8; 16],
        dir: &Path,
    ) -> Result<SnapshotToDiskResp, Status> {
        let (info, manifest) = self
            .with_store(move |s, _| {
                let meta = s
                    .list_snapshots(None)
                    .map_err(store_status)?
                    .into_iter()
                    .find(|m| m.snapshot_id == id)
                    .ok_or_else(|| Status::not_found("no such snapshot here"))?;
                let manifest = s
                    .manifest(&id)
                    .map_err(store_status)?
                    .ok_or_else(|| Status::not_found("no manifest"))?;
                Ok((crate::service::snapshot_info(meta), manifest))
            })
            .await?;
        let mut out = SnapshotToDiskResp::default();
        for step in manifest.chunks(STEP) {
            let ids = step.to_vec();
            let got = self
                .with_store(move |s, _| {
                    ids.iter()
                        .map(|p| s.get(p).map_err(store_status))
                        .collect::<Result<Vec<_>, _>>()
                })
                .await?;
            for (p, g) in step.iter().zip(got) {
                let framed = g.ok_or_else(|| {
                    Status::failed_precondition(format!(
                        "chunk {} is not readable here",
                        hex::encode(p.hash)
                    ))
                })?;
                out.bytes += framed.len() as u64;
                disk::write_chunk(dir, &framed).map_err(io)?;
                out.chunks += 1;
            }
        }
        disk::write_manifest(dir, &id, &manifest).map_err(io)?;
        let info: SnapshotInfo = info;
        disk::write_message(dir, "snapshots", &id, &info).map_err(io)?;
        Ok(out)
    }
}
