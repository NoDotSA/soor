//! Re-encryption after a key leak (`soor key reencrypt`), run on a trusted
//! machine by an admin. Every snapshot of the chosen machines is read
//! under a read grant, every chunk not sealed with the current key is
//! re-sealed with it, and the catalogue (trees, chunk lists, the snapshot
//! record, or a database log segment) is rebuilt to name the new copies.
//! The new copies go up in a session of this machine, the new chunk list is
//! staged on its DR, and an admin-signed `SnapshotRekeyed` entry swaps the
//! snapshot over; its old copies are then removed by the DRs.

use std::collections::HashMap;
use std::io::Write;
use std::sync::Arc;

use soor_core::catalogue::pb::{ChunkRef, Entry};
use soor_core::seal::CompressionMode;
use soor_core::{ChunkPtr, KeyRing};
use soor_proto::MAX_HAVE_IDS;
use soor_proto::v1::{ManifestPart, OpenSessionReq, SessionRef, StageRekeyReq};

use crate::Error;
use crate::backup::Uploader;
use crate::client::Dr;
use crate::config::Config;
use crate::restore::Fetcher;
use crate::scan::Sink;
use crate::ui::Viewer;

/// What to re-encrypt.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// These machines only (empty: every approved machine).
    pub agents: Vec<[u8; 32]>,
    /// Ask for the swaps as requests (Quorum mode) instead of making them.
    pub request: bool,
}

/// What a run did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub snapshots: u64,
    /// Snapshots whose swap was submitted (or requested).
    pub submitted: u64,
    /// Snapshots already entirely under the current key.
    pub unchanged: u64,
    /// Data chunks re-sealed.
    pub resealed: u64,
    pub failed: Vec<(String, String)>,
}

/// Rebuilds one snapshot's catalogue under the current key, sending new
/// copies to the uploader.
struct Rewriter<'a> {
    ring: &'a KeyRing,
    fetch: &'a Fetcher,
    /// Old data copy -> its copy under the current key (across snapshots).
    memo: &'a mut HashMap<ChunkPtr, ChunkPtr>,
    up: &'a mut Uploader,
    resealed: u64,
}

impl Rewriter<'_> {
    fn get(&self, p: &ChunkPtr) -> Result<Vec<u8>, soor_core::Error> {
        self.fetch.one(p)
    }

    /// A data reference naming its copy under the current key.
    fn data(&mut self, r: &ChunkRef) -> Result<ChunkRef, Error> {
        let Some(old) = r.ptr()? else {
            return Ok(r.clone());
        };
        let mut fresh = false;
        let new = if let Some(n) = self.memo.get(&old) {
            *n
        } else {
            let framed = self.get(&old)?;
            if ChunkPtr::of_framed(&framed)? != old {
                return Err(Error::Core(soor_core::Error::WrongCopy));
            }
            let header = soor_core::format::parse_framed(&framed)?;
            let n = if header.key_id == self.ring.current_key_id() {
                old
            } else {
                let opened = self.ring.open(&framed)?;
                let plain_len = u32::try_from(opened.plaintext.len())
                    .map_err(|_| Error::Protocol("chunk too large"))?;
                let s = self
                    .ring
                    .seal(opened.kind, &opened.plaintext, CompressionMode::Auto)?;
                let p = s.ptr();
                self.up.data(s, plain_len)?;
                self.resealed += 1;
                fresh = true;
                p
            };
            self.memo.insert(old, n);
            n
        };
        // Already on the DR (an earlier snapshot of this run, or sealed
        // with the current key from the start): pinned to this session.
        if !fresh {
            self.up.reuse(&[new])?;
        }
        Ok(ChunkRef {
            hash: new.hash.to_vec(),
            ..r.clone()
        })
    }

    /// A file's (or stream's) content, re-laid out with the new references.
    fn content(
        &mut self,
        content: &[ChunkRef],
        lists: &[soor_core::catalogue::pb::ChunkPtr],
    ) -> Result<(Vec<ChunkRef>, Vec<soor_core::catalogue::pb::ChunkPtr>), Error> {
        if content.is_empty() && lists.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let refs = self
            .ring
            .read_content(content, lists, |p| self.fetch.one(p))?;
        let mut new = Vec::with_capacity(refs.len());
        for r in &refs {
            new.push(self.data(r)?);
        }
        let packed = self.ring.pack_content(new)?;
        for c in packed.chunks {
            self.up.catalogue(c)?;
        }
        Ok((packed.content, packed.content_lists))
    }

    fn entry(&mut self, mut e: Entry) -> Result<Entry, Error> {
        if let Some(sub) = &e.subtree {
            let sub = ChunkPtr::try_from(sub)?;
            e.subtree = Some(self.dir(&sub)?.into());
        }
        let (content, lists) = self.content(&e.content, &e.content_lists)?;
        e.content = content;
        e.content_lists = lists;
        for a in &mut e.ads {
            let (content, lists) = self.content(&a.content, &a.content_lists)?;
            a.content = content;
            a.content_lists = lists;
        }
        Ok(e)
    }

    /// A directory rebuilt under the current key; its new root.
    fn dir(&mut self, root: &ChunkPtr) -> Result<ChunkPtr, Error> {
        let entries = self.ring.read_dir(root, |p| self.fetch.one(p))?;
        let mut out = Vec::with_capacity(entries.len());
        for e in entries {
            out.push(self.entry(e)?);
        }
        let sealed = self.ring.seal_dir(out)?;
        for c in sealed.chunks {
            self.up.catalogue(c)?;
        }
        Ok(sealed.root)
    }

    /// A snapshot rebuilt: (new root, new record). A database log segment
    /// has its record as its root.
    fn snapshot(
        &mut self,
        root: &ChunkPtr,
        record: &ChunkPtr,
    ) -> Result<(ChunkPtr, ChunkPtr), Error> {
        let framed = self.get(record)?;
        if ChunkPtr::of_framed(&framed)? != *record {
            return Err(Error::Core(soor_core::Error::WrongCopy));
        }
        if root == record {
            let mut w = self.ring.open_wal_segment(&framed)?;
            let mut data = Vec::with_capacity(w.data.len());
            for r in &w.data {
                data.push(self.data(r)?);
            }
            w.data = data;
            let s = self.ring.seal_wal_segment(&w)?;
            let p = s.ptr();
            self.up.catalogue(s)?;
            return Ok((p, p));
        }
        let new_root = self.dir(root)?;
        let mut r = self.ring.open_snapshot_record(&framed)?;
        r.root = Some(new_root.into());
        r.key_id = self.ring.current_key_id();
        let s = self.ring.seal_snapshot_record(&r)?;
        let p = s.ptr();
        self.up.catalogue(s)?;
        Ok((new_root, p))
    }
}

fn ptr(p: Option<&soor_core::catalogue::pb::ChunkPtr>) -> Result<ChunkPtr, Error> {
    p.and_then(|p| ChunkPtr::try_from(p).ok())
        .ok_or(Error::Protocol("snapshot without a root or record"))
}

/// Re-encrypts the snapshots of the chosen machines.
pub fn run(
    cfg: &Config,
    id: &crate::client::Identity,
    viewer: &Arc<Viewer>,
    rt: &tokio::runtime::Runtime,
    o: &Options,
    out: &mut dyn Write,
) -> Result<Report, Error> {
    let mut report = Report::default();
    let agents: Vec<[u8; 32]> = if o.agents.is_empty() {
        rt.block_on(viewer.machines())?
            .into_iter()
            .map(|(n, _)| n)
            .collect()
    } else {
        o.agents.clone()
    };
    let mut dr = rt.block_on(Dr::connect_first(&cfg.drs, id))?;
    let mut memo: HashMap<ChunkPtr, ChunkPtr> = HashMap::new();
    for agent in agents {
        let (fetch, mut snaps) = rt.block_on(viewer.fetcher(&agent, rt.handle().clone()))?;
        snaps.sort_by_key(|s| s.committed_at.as_ref().map(|h| (h.wall_ms, h.logical)));
        for snap in &snaps {
            report.snapshots += 1;
            let name = hex::encode(&snap.snapshot_id);
            match one(
                cfg,
                &mut dr,
                viewer,
                rt,
                &fetch,
                &mut memo,
                snap,
                o,
                &mut report,
            ) {
                Ok(true) => {
                    report.submitted += 1;
                    let _ = writeln!(
                        out,
                        "snapshot {name} of {}: re-sealed and {}",
                        hex::encode(&agent[..8]),
                        if o.request {
                            "swap requested"
                        } else {
                            "swapped"
                        }
                    );
                }
                Ok(false) => report.unchanged += 1,
                Err(e) => {
                    let _ = writeln!(out, "snapshot {name}: FAILED: {e}");
                    report.failed.push((name, e.to_string()));
                }
            }
        }
    }
    Ok(report)
}

/// One snapshot: rebuilt, uploaded, staged and its swap submitted.
/// `false`: nothing to do (already under the current key).
#[allow(clippy::too_many_arguments)]
fn one(
    cfg: &Config,
    dr: &mut Dr,
    viewer: &Arc<Viewer>,
    rt: &tokio::runtime::Runtime,
    fetch: &Fetcher,
    memo: &mut HashMap<ChunkPtr, ChunkPtr>,
    snap: &soor_proto::v1::SnapshotInfo,
    o: &Options,
    report: &mut Report,
) -> Result<bool, Error> {
    let root = ptr(snap.root.as_ref())?;
    let record = ptr(snap.snapshot_record.as_ref())?;
    let session = rt
        .block_on(dr.rpc.open_session(OpenSessionReq {
            priority: snap.priority,
            resume_session_id: Vec::new(),
            kind: 0,
            database_id: Vec::new(),
        }))
        .map_err(|s| dr.status(s))?
        .into_inner()
        .session_id;
    let abort = |dr: &mut Dr| {
        let _ = rt.block_on(dr.rpc.abort_session(SessionRef {
            session_id: session.clone(),
        }));
    };
    let mut up = Uploader::limited(
        rt.handle().clone(),
        dr.rpc.clone(),
        dr.address.clone(),
        session.clone(),
        &cfg.limits,
    );
    let rebuilt = {
        let mut w = Rewriter {
            ring: &viewer.ring,
            fetch,
            memo,
            up: &mut up,
            resealed: 0,
        };
        let r = w.snapshot(&root, &record);
        report.resealed += w.resealed;
        r
    };
    let (new_root, new_record) = match rebuilt {
        Ok(x) => x,
        Err(e) => {
            abort(dr);
            return Err(e);
        }
    };
    if (new_root, new_record) == (root, record) {
        abort(dr);
        return Ok(false);
    }
    let staged = (|| -> Result<soor_proto::v1::StageRekeyResp, Error> {
        up.finish()?;
        if up.stale_cache {
            return Err(Error::Restore(
                "copies re-sealed earlier in this run are not on the DR; run it again".into(),
            ));
        }
        let parts: Vec<ManifestPart> = up
            .all
            .chunks(MAX_HAVE_IDS)
            .enumerate()
            .map(|(i, ids)| ManifestPart {
                session_id: session.clone(),
                chunks: ids.iter().map(|c| (*c).into()).collect(),
                reset: i == 0,
            })
            .collect();
        rt.block_on(dr.rpc.stage_manifest(tokio_stream::iter(parts)))
            .map_err(|s| dr.status(s))?;
        Ok(rt
            .block_on(dr.rpc.stage_rekey(StageRekeyReq {
                session_id: session.clone(),
                snapshot_id: snap.snapshot_id.clone(),
                root: Some(new_root.into()),
                snapshot_record: Some(new_record.into()),
                all_chunks: Vec::new(),
            }))
            .map_err(|s| dr.status(s))?
            .into_inner())
    })();
    let staged = match staged {
        Ok(s) => s,
        Err(e) => {
            abort(dr);
            return Err(e);
        }
    };
    let payload = prost::Message::encode_to_vec(&soor_log::pb::SnapshotRekeyed {
        snapshot_id: snap.snapshot_id.clone(),
        root: Some(new_root.into()),
        snapshot_record: Some(new_record.into()),
        manifest_hash: staged.manifest_hash,
        manifest_chunks: staged.manifest_chunks,
        key_id: viewer.ring.current_key_id(),
        staged_on: staged.staged_on,
    });
    rt.block_on(viewer.submit(
        soor_log::entry::types::SNAPSHOT_REKEYED,
        payload,
        o.request,
        "re-encryption after a key leak",
    ))?;
    Ok(true)
}
