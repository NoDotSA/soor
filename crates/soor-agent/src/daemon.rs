//! `soor run`: the long-running agent with its internal scheduler.
//!
//! Each priority group has its own loop, so a long low-priority run never
//! delays a high-priority one. When no DR is reachable (offline `track`
//! mode) the run is retried with backoff; the next successful run backs up
//! the current state of everything that changed meanwhile.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use jiff::tz::TimeZone;
use soor_core::KeyRing;

use crate::Error;
use crate::backup::Run;
use crate::client;
use crate::config::{Config, OfflineMode, Priority, Schedule};
use crate::db::StateDb;
use crate::schedule::{self, SKIP_ALERT};
use crate::state::StateDir;

#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// First retry delay when no DR is reachable; doubles up to 15 min.
    pub retry_base_ms: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            retry_base_ms: 60_000,
        }
    }
}

struct Shared {
    cfg: Config,
    state: StateDir,
    db: StateDb,
    ring: KeyRing,
    node: [u8; 32],
    opts: Options,
}

/// Runs the scheduler until `shutdown` resolves.
pub async fn run(
    cfg: Config,
    state: StateDir,
    opts: Options,
    shutdown: impl Future<Output = ()>,
) -> Result<(), Error> {
    let node = state.node_key()?.node_id();
    let ring = state.key_ring()?;
    let db = StateDb::open(state.path())?;
    // One loop per priority; it runs that priority's snapshot groups one
    // after another whenever any of their folders is due.
    let mut groups: Vec<(Priority, Vec<Schedule>)> = Vec::new();
    for g in cfg.groups() {
        let schedules = g.folders.iter().map(|f| f.schedule.value.clone());
        match groups.iter_mut().find(|(p, _)| *p == g.priority) {
            Some((_, s)) => s.extend(schedules),
            None => groups.push((g.priority, schedules.collect())),
        }
    }
    let shared = Arc::new(Shared {
        cfg,
        state,
        db,
        ring,
        node,
        opts,
    });
    let mut tasks = tokio::task::JoinSet::new();
    for (priority, schedules) in groups {
        tasks.spawn(group_loop(Arc::clone(&shared), priority, schedules));
    }
    tracing::info!(node = %hex::encode(node), groups = tasks.len(), "agent running");
    tokio::select! {
        () = shutdown => {}
        Some(r) = tasks.join_next() => {
            if let Ok(Err(e)) = r {
                tracing::error!(error = %e, "scheduler stopped");
                return Err(e);
            }
        }
    }
    tasks.abort_all();
    Ok(())
}

async fn sleep_until(ms: u64) {
    let now = client::now_ms();
    if ms > now {
        tokio::time::sleep(Duration::from_millis(ms - now)).await;
    }
}

async fn group_loop(
    sh: Arc<Shared>,
    priority: Priority,
    schedules: Vec<Schedule>,
) -> Result<(), Error> {
    let tz = TimeZone::system();
    let refs: Vec<&Schedule> = schedules.iter().collect();
    loop {
        let (last, mut skips) = sh.db.last_run(priority)?;
        let next = schedule::group_next(&refs, last, client::now_ms(), &tz);
        sleep_until(next).await;

        let start = client::now_ms();
        let mut failures = 0u32;
        loop {
            let run = Run {
                cfg: &sh.cfg,
                state: &sh.state,
                db: &sh.db,
                ring: &sh.ring,
                node: sh.node,
                only: vec![priority],
            };
            match run.run().await {
                Ok(reports) => {
                    for r in reports {
                        tracing::info!(
                            priority = r.priority.name(),
                            snapshot = %hex::encode(r.snapshot_id),
                            files = r.stats.files,
                            unchanged = r.stats.unchanged,
                            uploaded_bytes = r.uploaded_bytes,
                            partial = r.partial,
                            kept_offline = r.cached,
                            "snapshot committed"
                        );
                        if r.partial {
                            tracing::error!(
                                priority = r.priority.name(),
                                skipped = r.stats.skipped,
                                "alert: snapshot is partial, more than 1% of entries could not be read"
                            );
                        }
                    }
                    break;
                }
                Err(Error::Unreachable(why)) if sh.cfg.offline.value == OfflineMode::Alert => {
                    tracing::error!(
                        priority = priority.name(),
                        reason = %why,
                        "alert: no DR reachable; this run is skipped (offline mode alert)"
                    );
                    break;
                }
                Err(e @ Error::CacheFull(_)) => {
                    failures += 1;
                    let wait = schedule::backoff_ms(sh.opts.retry_base_ms, failures);
                    tracing::error!(priority = priority.name(), error = %e, retry_in_s = wait / 1000, "alert: offline cache full");
                    tokio::time::sleep(Duration::from_millis(wait)).await;
                }
                Err(Error::Unreachable(why)) => {
                    failures += 1;
                    let wait = schedule::backoff_ms(sh.opts.retry_base_ms, failures);
                    tracing::warn!(
                        priority = priority.name(),
                        retry_in_s = wait / 1000,
                        reason = %why,
                        "no DR reachable; changes are picked up when one returns"
                    );
                    tokio::time::sleep(Duration::from_millis(wait)).await;
                }
                Err(e) if e.is_dr_full() => {
                    failures += 1;
                    let wait = schedule::backoff_ms(sh.opts.retry_base_ms, failures);
                    tracing::warn!(
                        priority = priority.name(),
                        retry_in_s = wait / 1000,
                        "the DR is full; changes are picked up when it has room"
                    );
                    tokio::time::sleep(Duration::from_millis(wait)).await;
                }
                Err(e) => {
                    tracing::error!(priority = priority.name(), error = %e, "backup failed");
                    break;
                }
            }
        }
        let end = client::now_ms();
        let missed = schedule::missed(&refs, start, end, &tz);
        if missed > 0 {
            skips = skips.saturating_add(missed);
            tracing::warn!(
                priority = priority.name(),
                missed,
                "run was still busy when the next was due; skipped"
            );
            if skips >= SKIP_ALERT {
                tracing::error!(
                    priority = priority.name(),
                    consecutive = skips,
                    "alert: runs keep overlapping; use a longer interval or more resources"
                );
            }
        } else {
            skips = 0;
        }
        sh.db.set_last_run(priority, start, skips)?;
    }
}
