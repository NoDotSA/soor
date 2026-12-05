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
    /// Replaced when a rotation adds a key.
    ring: std::sync::RwLock<Arc<KeyRing>>,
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
        ring: std::sync::RwLock::new(Arc::new(ring)),
        node,
        opts,
    });
    let mut tasks = tokio::task::JoinSet::new();
    for (priority, schedules) in groups {
        tasks.spawn(group_loop(Arc::clone(&shared), priority, schedules));
    }
    tasks.spawn(alert_loop(Arc::clone(&shared)));
    tasks.spawn(restore_loop(Arc::clone(&shared)));
    if shared.cfg.verify.every_ms.is_some() {
        tasks.spawn(verify_loop(Arc::clone(&shared)));
    }
    for i in 0..shared.cfg.databases.len() {
        let base_due = Arc::new(std::sync::atomic::AtomicBool::new(false));
        tasks.spawn(stream_loop(Arc::clone(&shared), i, Arc::clone(&base_due)));
        tasks.spawn(base_loop(Arc::clone(&shared), i, base_due));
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

/// Carries out restores admins requested, checking every minute (each on
/// its own thread: a restore runs its own runtime).
async fn restore_loop(sh: Arc<Shared>) -> Result<(), Error> {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let cfg = sh.cfg.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let _ = tx.send(crate::remote::run_once(&cfg));
        });
        match rx.await {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => tracing::info!(restores = n, "requested restores carried out"),
            Ok(Err(e)) => tracing::warn!(error = %e, "could not check for requested restores"),
            Err(_) => tracing::error!("requested restore stopped"),
        }
    }
}

/// Sends queued alerts every minute: to a DR, or the agent's own webhook
/// when none answers.
async fn alert_loop(sh: Arc<Shared>) -> Result<(), Error> {
    loop {
        if !crate::alerts::pending(sh.state.path()).is_empty() {
            let r = async {
                let mut dr = sh.dr().await?;
                crate::alerts::flush(&mut dr, sh.state.path()).await
            }
            .await;
            if let Err(e) = r {
                tracing::warn!(error = %e, "alerts not sent to a DR");
                if let Some(hook) = &sh.cfg.alerts
                    && let Err(e) =
                        crate::alerts::deliver_offline(hook, sh.state.path(), &sh.node).await
                {
                    tracing::warn!(error = %e, "alerts not sent to this machine's webhook");
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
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
            if sh.cfg.auto_update {
                sh.update().await?;
            }
            sh.refresh_keys().await;
            let ring = sh.ring();
            let run = Run {
                cfg: &sh.cfg,
                state: &sh.state,
                db: &sh.db,
                ring: &ring,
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

impl Shared {
    fn ring(&self) -> Arc<KeyRing> {
        self.ring
            .read()
            .map_or_else(|p| Arc::clone(&p.into_inner()), |r| Arc::clone(&r))
    }

    /// Installs a pushed update when it is due; the agent then stops so
    /// the service manager starts the new binary.
    async fn update(&self) -> Result<(), Error> {
        let r = async {
            let exe = std::env::current_exe().map_err(|e| Error::Io("soor".into(), e))?;
            let mut dr = self.dr().await?;
            crate::update::check(&mut dr, &exe, env!("CARGO_PKG_VERSION"), self.state.path()).await
        }
        .await;
        match r {
            Ok(Some(v)) => Err(Error::Updated(v)),
            Ok(None) => Ok(()),
            Err(e) => {
                tracing::warn!(error = %e, "could not check for updates");
                Ok(())
            }
        }
    }

    /// Picks up keys a rotation added; new runs use them.
    async fn refresh_keys(&self) {
        crate::cli::refresh_keys(&self.cfg, &self.state).await;
        match crate::keystore::load(self.state.path()) {
            Ok(r) => {
                let new = r.key_ring();
                if new.current_key_id() != self.ring().current_key_id()
                    && let Ok(mut w) = self.ring.write()
                {
                    *w = Arc::new(new);
                }
            }
            Err(e) => tracing::warn!(error = %e, "could not reload the key ring"),
        }
    }

    fn run<'a>(&'a self, ring: &'a KeyRing) -> Run<'a> {
        Run {
            cfg: &self.cfg,
            state: &self.state,
            db: &self.db,
            ring,
            node: self.node,
            only: Vec::new(),
        }
    }

    async fn dr(&self) -> Result<client::Dr, Error> {
        let id = client::Identity::load(&self.cfg, &self.state)?;
        let mut dr = client::Dr::connect_first(&self.cfg.drs, &id).await?;
        dr.handshake(client::now_ms()).await?;
        Ok(dr)
    }
}

/// Streams one database's log for as long as the agent runs, reconnecting
/// with backoff.
async fn stream_loop(
    sh: Arc<Shared>,
    i: usize,
    base_due: Arc<std::sync::atomic::AtomicBool>,
) -> Result<(), Error> {
    let Some(db) = sh.cfg.databases.get(i) else {
        return Ok(());
    };
    let mut failures = 0u32;
    loop {
        let r = async {
            let mut dr = sh.dr().await?;
            let ring = sh.ring();
            sh.run(&ring)
                .stream_database(&mut dr, db, || {
                    tracing::error!(database = %db.slot, "alert: the replication slot was (re)created; log before it is missing until the next base backup, taken now");
                    base_due.store(true, std::sync::atomic::Ordering::SeqCst);
                })
                .await
        }
        .await;
        if let Err(e) = r {
            failures += 1;
            let wait = schedule::backoff_ms(sh.opts.retry_base_ms, failures);
            tracing::warn!(database = %db.slot, error = %e, retry_in_s = wait / 1000, "log streaming stopped; retrying");
            tokio::time::sleep(Duration::from_millis(wait)).await;
        }
    }
}

/// Takes a database's base backups: when none is newer than its interval,
/// or at once when the log has a gap.
async fn base_loop(
    sh: Arc<Shared>,
    i: usize,
    base_due: Arc<std::sync::atomic::AtomicBool>,
) -> Result<(), Error> {
    let Some(db) = sh.cfg.databases.get(i) else {
        return Ok(());
    };
    let mut failures = 0u32;
    loop {
        let r = async {
            let mut dr = sh.dr().await?;
            let ring = sh.ring();
            let run = sh.run(&ring);
            let id = run.database_id(db)?;
            let newest = crate::cli::list_all(&mut dr)
                .await?
                .iter()
                .filter(|s| s.kind == 0 && s.series_id == id)
                .filter_map(|s| s.committed_at.as_ref().map(|h| h.wall_ms))
                .max();
            let due = base_due.swap(false, std::sync::atomic::Ordering::SeqCst)
                || newest.is_none_or(|t| client::now_ms() >= t + db.base_backup_every_ms);
            if due {
                run.base_backup(&mut dr, db).await?;
            }
            Ok::<(), Error>(())
        }
        .await;
        match r {
            Ok(()) => {
                failures = 0;
                tokio::time::sleep(Duration::from_secs(600)).await;
            }
            Err(e) => {
                failures += 1;
                let wait = schedule::backoff_ms(sh.opts.retry_base_ms, failures);
                tracing::error!(database = %db.slot, error = %e, retry_in_s = wait / 1000, "alert: base backup failed");
                tokio::time::sleep(Duration::from_millis(wait)).await;
            }
        }
    }
}

/// When the last restore test ran (state file `last-verify`, ms).
fn last_verify(sh: &Shared) -> u64 {
    std::fs::read_to_string(sh.state.path().join("last-verify"))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

/// Restore tests on the configured schedule. A test runs on its own
/// thread (it restores files) and never stops the agent.
async fn verify_loop(sh: Arc<Shared>) -> Result<(), Error> {
    let Some(every) = sh.cfg.verify.every_ms else {
        return Ok(());
    };
    // The first test comes one interval after the agent first ran.
    if last_verify(&sh) == 0 {
        let _ = std::fs::write(
            sh.state.path().join("last-verify"),
            client::now_ms().to_string(),
        );
    }
    loop {
        sleep_until(last_verify(&sh).saturating_add(every)).await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let s2 = Arc::clone(&sh);
        std::thread::spawn(move || {
            let o = crate::verify::Options {
                snapshot: "latest".into(),
                priority: None,
                sample: s2.cfg.verify.sample,
                hook: s2.cfg.verify.hook.clone(),
            };
            let _ = tx.send(crate::verify::run(
                &s2.cfg,
                &s2.state,
                &o,
                &mut std::io::sink(),
            ));
        });
        match rx.await {
            Ok(Ok(v)) if v.ok => tracing::info!(
                level = v.level,
                files = v.files_checked,
                "restore test passed"
            ),
            Ok(Ok(v)) => {
                tracing::error!(level = v.level, failures = v.failures, problem = %v.problem, "alert: restore test failed")
            }
            Ok(Err(e)) => tracing::error!(error = %e, "alert: restore test could not run"),
            Err(_) => tracing::error!("alert: restore test stopped"),
        }
        let _ = std::fs::write(
            sh.state.path().join("last-verify"),
            client::now_ms().to_string(),
        );
    }
}
