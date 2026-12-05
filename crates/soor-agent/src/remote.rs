//! Restores admins request through the cluster log: picked up by the
//! machine they name, run like `soor restore`, reported back to the log.

use crate::Error;
use crate::client::Dr;
use crate::config::Config;
use crate::state::StateDir;

/// Runs every restore requested for this machine that has not finished;
/// returns how many ran.
pub fn run_once(cfg: &Config) -> Result<usize, Error> {
    let state = StateDir::open(&cfg.state_dir.value)?;
    let id = crate::client::Identity::load(cfg, &state)?;
    let rt = tokio::runtime::Runtime::new().map_err(|e| Error::Io("runtime".into(), e))?;
    let mut dr = rt.block_on(Dr::connect_first(&cfg.drs, &id))?;
    let status = |dr: &Dr, s: tonic::Status| Error::Dr {
        addr: dr.address.clone(),
        status: Box::new(s),
    };
    let pending = rt
        .block_on(
            dr.rpc
                .pending_restores(soor_proto::v1::PendingRestoresReq {}),
        )
        .map_err(|s| status(&dr, s))?
        .into_inner()
        .restores;
    for job in &pending {
        tracing::warn!(request = %hex::encode(&job.request_id), snapshot = %hex::encode(&job.snapshot_id), target = %job.target, "alert: restore requested by an admin: starting");
        if !job.started {
            rt.block_on(dr.rpc.report_restore(soor_proto::v1::RestoreReport {
                request_id: job.request_id.clone(),
                finished: false,
                ..Default::default()
            }))
            .map_err(|s| status(&dr, s))?;
        }
        let report = match crate::cli::remote_restore(cfg, job) {
            Ok((ok, restored, failed, text)) => soor_proto::v1::RestoreReport {
                request_id: job.request_id.clone(),
                finished: true,
                ok,
                restored,
                failed,
                message: text,
            },
            Err(e) => soor_proto::v1::RestoreReport {
                request_id: job.request_id.clone(),
                finished: true,
                ok: false,
                message: e.to_string(),
                ..Default::default()
            },
        };
        rt.block_on(dr.rpc.report_restore(report))
            .map_err(|s| status(&dr, s))?;
    }
    Ok(pending.len())
}
