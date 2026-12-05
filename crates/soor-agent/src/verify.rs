//! Restore tests (levels 2 and 3): a snapshot is restored into a
//! temporary folder (a random sample of its files, or all of them), every
//! chunk checked against what was recorded at backup time, an optional
//! app check run on the result, the folder wiped, and the result reported
//! to the DR, which logs it for the whole cluster.

use std::io::Write;
use std::path::PathBuf;

use soor_core::ChunkPtr;
use soor_core::catalogue::pb::entry::Type;

use crate::Error;
use crate::client::{Dr, Identity};
use crate::config::Config;
use crate::restore;
use crate::state::StateDir;

/// What to test.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// `latest` or a snapshot ID (prefix).
    pub snapshot: String,
    pub priority: Option<u32>,
    /// Level 2: this many files at random. `None`: all (level 3).
    pub sample: Option<usize>,
    /// Level 3: run on the restored folder (`SOOR_VERIFY_DIR`); must succeed.
    pub hook: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub snapshot_id: Vec<u8>,
    pub level: u32,
    pub files_checked: u64,
    pub failures: u64,
    pub ok: bool,
    /// "backup", "test machine", "app check" or empty.
    pub problem: String,
    pub details: Vec<String>,
}

/// A temporary folder, removed when dropped.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch() -> Result<Scratch, Error> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).map_err(|_| Error::Core(soor_core::Error::Random))?;
    let p = std::env::temp_dir().join(format!("soor-verify-{}", hex::encode(b)));
    std::fs::create_dir_all(&p).map_err(|e| Error::Io(p.clone(), e))?;
    Ok(Scratch(p))
}

/// Picks `n` of `items` at random (all when there are fewer).
fn sample<T>(mut items: Vec<T>, n: usize) -> Result<Vec<T>, Error> {
    for i in (1..items.len()).rev() {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).map_err(|_| Error::Core(soor_core::Error::Random))?;
        let j = usize::try_from(u64::from_le_bytes(b) % (i as u64 + 1)).unwrap_or(0);
        items.swap(i, j);
    }
    items.truncate(n);
    Ok(items)
}

/// Runs a restore test and reports it to the DR.
pub fn run(
    cfg: &Config,
    state: &StateDir,
    o: &Options,
    out: &mut dyn Write,
) -> Result<Outcome, Error> {
    let id = Identity::load(cfg, state)?;
    let ring = state.key_ring()?;
    let rt = tokio::runtime::Runtime::new().map_err(|e| Error::Io(PathBuf::from("runtime"), e))?;
    let mut dr = rt.block_on(Dr::connect_first(&cfg.drs, &id))?;
    let mut report_rpc = dr.rpc.clone();
    let snap = crate::cli::pick(
        &rt.block_on(crate::cli::list(&mut dr))?,
        &o.snapshot,
        o.priority,
    )?;
    let restoring = crate::cli::restore_sources(&rt, cfg, &id, dr, &snap.snapshot_id, out)?;
    let fetch = &restoring.fetch;
    let root = snap
        .root
        .as_ref()
        .and_then(|r| ChunkPtr::try_from(r).ok())
        .ok_or(Error::Protocol("snapshot without a root"))?;
    let record = snap
        .snapshot_record
        .as_ref()
        .and_then(|r| ChunkPtr::try_from(r).ok())
        .ok_or(Error::Protocol("snapshot without a record"))?;
    let record = ring.open_snapshot_record(&fetch.one(&record)?)?;
    let source_os = crate::meta::SourceOs::of_record(record.os, &record.folders);
    let dir = scratch()?;
    let target = restore::Target::Into(dir.0.clone());
    let items = restore::plan_from(&ring, fetch, &root, &[], &target, source_os)?;
    let (items, level) = match o.sample {
        Some(n) => {
            let files: Vec<restore::Item> = items
                .into_iter()
                .filter(|i| i.entry.r#type == Type::File as i32)
                .collect();
            (sample(files, n)?, 2)
        }
        None => (items, 3),
    };
    let r = restore::Restorer {
        ring: &ring,
        fetch,
        existing: restore::Existing::Overwrite,
        dry_run: false,
        stamp: String::new(),
        source_os,
        numeric_ids: true,
        meta_dir: None,
        security: false,
        progress: None,
        fs: &crate::restorefs::DIRECT,
    }
    .run(&items);
    restoring.finish(&rt);
    let failures = r.failed.len() as u64;
    let mut outcome = Outcome {
        snapshot_id: snap.snapshot_id.clone(),
        level,
        files_checked: r.verified,
        failures,
        ok: failures == 0,
        problem: String::new(),
        details: r
            .failed
            .iter()
            .map(|(p, e)| format!("{}: {e}", p.display()))
            .collect(),
    };
    if failures > 0 {
        // A failure of this machine is not one of the backup.
        outcome.problem = if r.failed_here == failures {
            "test machine"
        } else {
            "backup"
        }
        .into();
    } else if let Some(cmd) = &o.hook {
        let h = crate::hooks::Hook {
            command: cmd.clone(),
            timeout_ms: 30 * 60 * 1000,
            env: vec![("SOOR_VERIFY_DIR".into(), dir.0.display().to_string())],
        };
        if let Err(e) = crate::hooks::run(&h) {
            outcome.ok = false;
            outcome.problem = "app check".into();
            outcome.details.push(e);
        }
    }
    drop(dir);
    let report = soor_proto::v1::VerifiedReport {
        snapshot_id: outcome.snapshot_id.clone(),
        level,
        files_checked: outcome.files_checked,
        failures: outcome.failures,
        test_machine: crate::backup::hostname(),
        ok: outcome.ok,
        problem: outcome.problem.clone(),
    };
    if let Err(s) = rt.block_on(report_rpc.report_verified(report)) {
        tracing::warn!(error = %s.message(), "the restore test could not be reported");
    }
    Ok(outcome)
}
