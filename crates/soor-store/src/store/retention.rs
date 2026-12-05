//! Retention: which committed snapshots of a series are kept.
//!
//! Each series (one snapshot group of one agent) is pruned with the policy
//! of its newest snapshot, after every commit to it. Buckets follow the
//! DR's configured time zone, the same on every DR:
//!
//! - the newest snapshot is always kept, partial or not;
//! - `keep_last`: the newest N complete snapshots;
//! - `hourly`, `daily`, `weekly` (ISO weeks), `monthly`, `yearly`: the
//!   newest complete snapshot in each of the N most recent periods that
//!   have one;
//! - partial snapshots never fill a slot.
//!
//! A newest policy that keeps less than the one applied so far is not
//! applied: the series keeps a policy covering both, and the shrink is
//! logged until an admin approves it.
//!
//! Database log segments in a series (its base backups' series) are not
//! judged by the policy: a segment is deleted only once the oldest base
//! backup still kept started after it was committed (with a margin for
//! clocks of different DRs), and never while the series has no base
//! backup.

use std::collections::HashSet;

use jiff::Timestamp;
use jiff::tz::TimeZone;
use prost::Message;
use redb::ReadableTable;
use soor_core::catalogue::pb::RetentionPolicy;
use soor_core::retention::Policy;

use super::{CommitKind, Error, MANIFESTS, SERIES, SNAPSHOTS, SnapshotMeta, Store, prefix_range};

/// A log segment is kept until this long after the oldest kept base backup
/// started (DR clocks may differ by up to five minutes before sessions are
/// refused).
pub const LOG_MARGIN_MS: u64 = 10 * 60 * 1000;

/// One snapshot as retention sees it.
#[derive(Clone, Copy, Debug)]
pub struct Candidate {
    pub id: [u8; 16],
    /// Commit time, ms since the Unix epoch.
    pub at_ms: u64,
    pub partial: bool,
}

/// A period's key: equal for times in the same hour, day, week...
type Bucket = fn(&jiff::ZonedDateTime) -> i64;

/// The snapshots `policy` keeps. `snaps` must be ordered newest first.
pub fn kept_snapshots(snaps: &[Candidate], policy: &Policy, tz: &TimeZone) -> HashSet<[u8; 16]> {
    if policy.keep_forever {
        return snaps.iter().map(|s| s.id).collect();
    }
    let mut keep = HashSet::new();
    if let Some(newest) = snaps.first() {
        keep.insert(newest.id);
    }
    let complete: Vec<&Candidate> = snaps.iter().filter(|s| !s.partial).collect();
    for s in complete.iter().take(policy.keep_last as usize) {
        keep.insert(s.id);
    }
    let rules: [(u32, Bucket); 5] = [
        (policy.hourly, |z| {
            i64::from(z.year()) * 1_000_000
                + i64::from(z.month()) * 10_000
                + i64::from(z.day()) * 100
                + i64::from(z.hour())
        }),
        (policy.daily, |z| {
            i64::from(z.year()) * 10_000 + i64::from(z.month()) * 100 + i64::from(z.day())
        }),
        (policy.weekly, |z| {
            let w = z.iso_week_date();
            i64::from(w.year()) * 100 + i64::from(w.week())
        }),
        (policy.monthly, |z| {
            i64::from(z.year()) * 100 + i64::from(z.month())
        }),
        (policy.yearly, |z| i64::from(z.year())),
    ];
    for (count, bucket) in rules {
        let mut last = None;
        let mut filled = 0u32;
        for s in &complete {
            if filled >= count {
                break;
            }
            let Some(key) = zoned(s.at_ms, tz).map(|z| bucket(&z)) else {
                continue;
            };
            if last != Some(key) {
                last = Some(key);
                filled += 1;
                keep.insert(s.id);
            }
        }
    }
    keep
}

fn zoned(ms: u64, tz: &TimeZone) -> Option<jiff::ZonedDateTime> {
    let ts = Timestamp::from_millisecond(i64::try_from(ms).ok()?).ok()?;
    Some(ts.to_zoned_datetime(tz.clone()))
}

/// agent || series -> a shorter policy the agent asked for, awaiting an
/// admin's approval.
pub(super) const PENDING_SHRINKS: redb::TableDefinition<[u8; 48], &[u8]> =
    redb::TableDefinition::new("pending_shrinks");

fn series_key(agent: &[u8; 32], series: &[u8; 16]) -> [u8; 48] {
    let mut k = [0u8; 48];
    k[..32].copy_from_slice(agent);
    k[32..].copy_from_slice(series);
    k
}

impl Store {
    /// The DR's time zone (retention buckets, bandwidth windows).
    pub fn time_zone(&self) -> &TimeZone {
        &self.tz
    }

    /// The policy to apply to a series whose newest snapshot asks for
    /// `newest`; records it. A shrink is refused (logged) and both kept.
    fn series_policy(
        &self,
        agent: &[u8; 32],
        series: &[u8; 16],
        newest: Policy,
    ) -> Result<Policy, Error> {
        let key = series_key(agent, series);
        let tx = self.db.begin_write()?;
        let applied = {
            let mut t = tx.open_table(SERIES)?;
            let before: Option<Policy> = t
                .get(&key)?
                .map(|v| RetentionPolicy::decode(v.value()))
                .transpose()
                .map_err(|_| Error::Corrupt("malformed series policy"))?
                .map(Policy::from);
            let approved = self
                .cluster()?
                .retention_approvals
                .get(&(*agent, *series))
                .map(|p| Policy::from(*p));
            let applied = match (approved, before) {
                // An admin let this series keep less.
                (Some(a), _) if a == newest => a,
                (_, Some(b)) if newest.keeps_less_than(&b) => {
                    tracing::warn!("retention shrink needs approval; keeping the longer policy");
                    let mut p = tx.open_table(PENDING_SHRINKS)?;
                    p.insert(
                        &key,
                        RetentionPolicy::from(newest).encode_to_vec().as_slice(),
                    )?;
                    newest.union(&b)
                }
                _ => newest,
            };
            if approved.is_some_and(|a| a == newest) {
                tx.open_table(PENDING_SHRINKS)?.remove(&key)?;
            }
            if before != Some(applied) {
                t.insert(
                    &key,
                    RetentionPolicy::from(applied).encode_to_vec().as_slice(),
                )?;
            }
            applied
        };
        tx.commit()?;
        Ok(applied)
    }

    /// Deletes the snapshots of one series that retention no longer keeps.
    /// Returns their IDs. Their chunks are freed by garbage collection.
    pub fn apply_retention(
        &mut self,
        agent: [u8; 32],
        series: [u8; 16],
        now_ms: u64,
    ) -> Result<Vec<[u8; 16]>, Error> {
        // A series belongs to the agent's lineage: a successor's snapshots
        // and its predecessors' are pruned together.
        let cluster = self.cluster()?;
        let lineage = cluster.lineage_of(&agent);
        let members = cluster.lineage_members(&lineage);
        let (mut snaps, segments): (Vec<SnapshotMeta>, Vec<SnapshotMeta>) = self
            .list_snapshots(None)?
            .into_iter()
            .filter(|m| m.series_id == series && members.contains(&m.agent))
            .partition(|m| m.kind == CommitKind::Snapshot);
        snaps.sort_by_key(|m| std::cmp::Reverse(m.committed_at));
        let Some(newest) = snaps.first() else {
            return Ok(Vec::new());
        };
        let policy = self.series_policy(&lineage, &series, newest.retention)?;
        // A retired agent whose snapshots are kept until an admin decides.
        let kept = cluster.kept_agents().contains(&newest.agent);
        if !self.cfg.cleanup
            || kept
            || self.manifests_missing()?
            || cluster.is_immutable(&self.node, now_ms)
        {
            return Ok(Vec::new());
        }
        let candidates: Vec<Candidate> = snaps
            .iter()
            .map(|m| Candidate {
                id: m.snapshot_id,
                at_ms: m.committed_at.wall_ms,
                partial: m.partial,
            })
            .collect();
        let keep = kept_snapshots(&candidates, &policy, &self.tz);
        let mut drop: Vec<[u8; 16]> = candidates
            .iter()
            .map(|c| c.id)
            .filter(|id| !keep.contains(id))
            .collect();
        // Log older than every kept base backup is no longer needed.
        if let Some(oldest) = snaps
            .iter()
            .filter(|m| keep.contains(&m.snapshot_id))
            .map(|m| m.opened_ms)
            .min()
        {
            drop.extend(
                segments
                    .iter()
                    .filter(|s| s.committed_at.wall_ms.saturating_add(LOG_MARGIN_MS) < oldest)
                    .map(|s| s.snapshot_id),
            );
        }
        // Snapshots being restored stay until their hold ends.
        let held = self.held(now_ms)?;
        drop.retain(|id| !held.contains(id));
        if drop.is_empty() {
            return Ok(drop);
        }
        let tx = self.db.begin_write()?;
        {
            let mut t = tx.open_table(SNAPSHOTS)?;
            let mut m = tx.open_table(MANIFESTS)?;
            for id in &drop {
                t.remove(id)?;
                m.retain_in(prefix_range(id), |_, _| false)?;
            }
        }
        for id in &drop {
            Self::drop_rekey_rows(&tx, id)?;
        }
        tx.commit()?;
        for id in &drop {
            let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
            tracing::info!(snapshot = %hex, "snapshot deleted by retention");
            let entry = soor_log::pb::SnapshotDeleted {
                snapshot_id: id.to_vec(),
                reason: "retention".to_owned(),
                request_id: Vec::new(),
            };
            self.append_log(
                soor_log::entry::types::SNAPSHOT_DELETED,
                prost::Message::encode_to_vec(&entry),
                now_ms,
            )?;
        }
        Ok(drop)
    }
}

/// A retention shrink waiting for an admin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingShrink {
    pub agent: [u8; 32],
    pub series: [u8; 16],
    pub policy: Policy,
}

impl Store {
    /// Shrinks agents asked for that an admin has not approved yet.
    pub fn pending_shrinks(&self) -> Result<Vec<PendingShrink>, Error> {
        use redb::ReadableDatabase;
        let tx = self.db.begin_read()?;
        let mut v = Vec::new();
        for r in tx.open_table(PENDING_SHRINKS)?.iter()? {
            let (k, val) = r?;
            let k = k.value();
            let mut agent = [0u8; 32];
            agent.copy_from_slice(&k[..32]);
            let mut series = [0u8; 16];
            series.copy_from_slice(&k[32..]);
            let policy = RetentionPolicy::decode(val.value())
                .map_err(|_| Error::Corrupt("malformed pending shrink"))?
                .into();
            v.push(PendingShrink {
                agent,
                series,
                policy,
            });
        }
        Ok(v)
    }

    /// Deletes the snapshots admins deleted that are still held here
    /// (not on an immutable DR). Returns their IDs.
    pub fn apply_admin_deletions(&mut self, now_ms: u64) -> Result<Vec<[u8; 16]>, Error> {
        let c = self.cluster()?;
        if c.is_immutable(&self.node, now_ms) || c.deletions.is_empty() {
            return Ok(Vec::new());
        }
        let held: Vec<[u8; 16]> = c
            .deletions
            .keys()
            .filter(|id| self.has_snapshot(id).unwrap_or(false))
            .copied()
            .collect();
        if held.is_empty() {
            return Ok(held);
        }
        let tx = self.db.begin_write()?;
        {
            let mut t = tx.open_table(SNAPSHOTS)?;
            let mut m = tx.open_table(MANIFESTS)?;
            for id in &held {
                t.remove(id)?;
                m.retain_in(prefix_range(id), |_, _| false)?;
            }
        }
        for id in &held {
            Self::drop_rekey_rows(&tx, id)?;
        }
        tx.commit()?;
        for id in &held {
            let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
            tracing::warn!(snapshot = %hex, "snapshot deleted by an admin");
        }
        Ok(held)
    }

    /// Applies admin-controlled settings: the time zone and the cleanup
    /// grace period. Returns what could not be applied.
    pub fn apply_settings(&mut self) -> Result<Vec<String>, Error> {
        use soor_log::entry::types::settings;
        let c = self.cluster()?;
        let mut problems = Vec::new();
        if let Some(tz) = c.settings.get(settings::TIME_ZONE) {
            match jiff::tz::TimeZone::get(tz) {
                Ok(z) => {
                    self.cfg.time_zone = tz.clone();
                    self.tz = z;
                }
                Err(_) => problems.push(format!("unknown time zone `{tz}`")),
            }
        }
        if let Some(h) = c.settings.get(settings::CLEANUP_GRACE_HOURS) {
            match h.parse::<u64>() {
                Ok(h) => self.cfg.gc_grace_ms = h.saturating_mul(3_600_000),
                Err(_) => problems.push(format!("bad cleanup grace `{h}`")),
            }
        }
        Ok(problems)
    }
}
