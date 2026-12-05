//! Alerts: raised as `AlertRaised` log entries (so none is lost) and sent
//! to the cluster's webhooks. A DR sends the alerts it raised about itself;
//! cluster-wide alerts (agents' alerts, cluster events) are sent only by the
//! lowest-ID DR among those this DR reached recently, so normally once.
//! Failed deliveries are retried with backoff for 24 hours; non-critical
//! alerts wait out a target's quiet hours.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use prost::Message;
use serde::{Deserialize, Serialize};
use soor_core::catalogue::pb::NodeId as PbNodeId;
use soor_log::cluster::{Alert, AlertTarget, Cluster};
use soor_log::entry::types;
use tonic::Status;

use crate::service::{Dr, store_status};

pub const INFO: u32 = 0;
pub const WARNING: u32 = 1;
pub const CRITICAL: u32 = 2;
/// How long a failed delivery is retried.
pub const GIVE_UP_MS: u64 = 24 * 3_600_000;
/// A peer counts as healthy when reached this recently.
pub const HEALTHY_MS: u64 = 10 * 60_000;
const FIRST_RETRY_MS: u64 = 60_000;
const MAX_RETRY_MS: u64 = 3_600_000;

/// Delivery bookkeeping, per DR (`<data>/soor/alerts.json`).
#[derive(Default, Serialize, Deserialize)]
struct Sent {
    /// "<target>/<event hex>" -> when it was delivered (or given up).
    done: BTreeMap<String, u64>,
    /// "<target>/<event hex>" -> (attempts, next try ms).
    retry: BTreeMap<String, (u32, u64)>,
}

fn sent_path(data: &Path) -> PathBuf {
    data.join("soor").join("alerts.json")
}

fn load_sent(data: &Path) -> Sent {
    std::fs::read(sent_path(data))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_sent(data: &Path, s: &Sent) {
    let p = sent_path(data);
    let tmp = p.with_extension("tmp");
    if let Ok(b) = serde_json::to_vec(s)
        && std::fs::write(&tmp, b).is_ok()
    {
        let _ = std::fs::rename(&tmp, &p);
    }
}

/// Minutes since midnight in `HH:MM`.
fn minutes(s: &str) -> Option<u32> {
    let (h, m) = s.trim().split_once(':')?;
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

/// Checks a quiet-hours value (`HH:MM-HH:MM`, or empty).
pub fn valid_quiet(q: &str) -> bool {
    q.is_empty()
        || q.split_once('-')
            .is_some_and(|(a, b)| minutes(a).is_some() && minutes(b).is_some())
}

/// Whether `now_minute` (minutes since local midnight) falls in `q`
/// (which may wrap past midnight).
pub fn in_quiet(q: &str, now_minute: u32) -> bool {
    let Some((a, b)) = q.split_once('-') else {
        return false;
    };
    let (Some(a), Some(b)) = (minutes(a), minutes(b)) else {
        return false;
    };
    if a <= b {
        (a..b).contains(&now_minute)
    } else {
        now_minute >= a || now_minute < b
    }
}

/// Which DR sends an alert: its writer for its own alerts; for
/// cluster-wide ones the lowest-ID DR among `healthy` (this DR included).
pub fn sender(a: &Alert, healthy: &[[u8; 32]]) -> Option<[u8; 32]> {
    if a.cluster_wide {
        healthy.iter().min().copied()
    } else {
        Some(a.writer)
    }
}

/// An `AlertRaised` payload about `source` (written by the caller).
pub fn payload(
    kind: &str,
    severity: u32,
    summary: &str,
    details: &serde_json::Value,
    cluster_wide: bool,
    source: [u8; 32],
    source_name: String,
) -> Vec<u8> {
    let mut event_id = [0u8; 16];
    let _ = getrandom::fill(&mut event_id);
    tracing::warn!(kind, severity, %summary, "alert raised");
    soor_log::pb::AlertRaised {
        event_id: event_id.to_vec(),
        r#type: kind.to_owned(),
        severity: severity.min(CRITICAL),
        source: Some(PbNodeId {
            id: source.to_vec(),
        }),
        source_name,
        summary: summary.to_owned(),
        details: details.to_string(),
        cluster_wide,
        delivered: false,
    }
    .encode_to_vec()
}

impl Dr {
    /// Raises an alert: logged here and kept in the cluster log for delivery.
    pub async fn raise_alert(
        &self,
        kind: &str,
        severity: u32,
        summary: &str,
        details: serde_json::Value,
        cluster_wide: bool,
        source: Option<([u8; 32], String)>,
    ) -> Result<(), Status> {
        let me = self.key.node_id();
        let (source, source_name) = source.unwrap_or_else(|| (me, "DR".to_owned()));
        let p = payload(
            kind,
            severity,
            summary,
            &details,
            cluster_wide,
            source,
            source_name,
        );
        self.with_store(move |s, now| {
            s.append_log(types::ALERT_RAISED, p, now)
                .map(drop)
                .map_err(store_status)
        })
        .await?;
        self.announce();
        Ok(())
    }

    /// Notes that a peer answered (for choosing who sends cluster alerts).
    pub(crate) fn peer_reached(&self, node: [u8; 32]) {
        if let Ok(mut r) = self.reached.lock() {
            r.insert(node, self.now_ms());
        }
    }

    /// This DR and the members reached recently.
    fn healthy(&self, c: &Cluster) -> Vec<[u8; 32]> {
        let me = self.key.node_id();
        let now = self.now_ms();
        let reached = self.reached.lock().map(|r| r.clone()).unwrap_or_default();
        c.current()
            .map(|m| m.node)
            .filter(|n| {
                *n == me
                    || reached
                        .get(n)
                        .is_some_and(|t| now.saturating_sub(*t) < HEALTHY_MS)
            })
            .collect()
    }

    /// The target's secret, opened with this DR's node key.
    fn secret(&self, t: &AlertTarget) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        let me = self.key.node_id();
        let sealed = t.secrets.get(&me)?;
        let s = soor_auth::delivery::open_with(&self.key.seed(), &me, sealed).ok()?;
        (blake3::hash(&s).as_bytes() == &t.secret_hash).then_some(s)
    }

    /// Hands secrets to members that joined after a target was set: done by
    /// the lowest-ID member holding the secret.
    async fn share_secrets(&self, c: &Cluster) {
        let me = self.key.node_id();
        for t in c.alert_targets.values() {
            let holder = c
                .current()
                .map(|m| m.node)
                .filter(|n| t.secrets.contains_key(n))
                .min();
            if holder != Some(me) {
                continue;
            }
            let Some(secret) = self.secret(t) else {
                continue;
            };
            for m in c.current().filter(|m| !t.secrets.contains_key(&m.node)) {
                let Ok(sealed) = soor_auth::delivery::seal_for(&m.public_key, &m.node, &secret)
                else {
                    continue;
                };
                let p = soor_log::pb::AlertSecretShared {
                    target_id: t.id.clone(),
                    secret: Some(soor_log::pb::SealedKey {
                        node: Some(PbNodeId {
                            id: m.node.to_vec(),
                        }),
                        sealed,
                    }),
                }
                .encode_to_vec();
                let r = self
                    .with_store(move |s, now| {
                        s.append_log(types::ALERT_SECRET_SHARED, p, now)
                            .map(drop)
                            .map_err(store_status)
                    })
                    .await;
                if r.is_ok() {
                    tracing::info!(target = %t.id, dr = %hex::encode(&m.node[..4]), "alert secret handed to a new DR");
                    self.announce();
                }
            }
        }
    }

    /// Sends due alerts to every target once (called periodically).
    pub async fn deliver_alerts(&self) {
        let Ok(data) = self.data_dir() else {
            return;
        };
        let Ok(c) = self
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await
        else {
            return;
        };
        self.share_secrets(&c).await;
        if c.alert_targets.is_empty() || c.alerts.is_empty() {
            return;
        }
        let me = self.key.node_id();
        let healthy = self.healthy(&c);
        let now = self.now_ms();
        let minute = local_minute(&c, now);
        let mut sent = load_sent(&data);
        let cluster_id = c.cluster_id.unwrap_or_default();
        for a in c
            .alerts
            .iter()
            .filter(|a| !a.delivered && now.saturating_sub(a.at.wall_ms) < GIVE_UP_MS)
        {
            if sender(a, &healthy) != Some(me) {
                continue;
            }
            for t in c
                .alert_targets
                .values()
                .filter(|t| a.severity >= t.min_severity)
            {
                let key = format!("{}/{}", t.id, hex::encode(a.event_id));
                if sent.done.contains_key(&key) {
                    continue;
                }
                if sent.retry.get(&key).is_some_and(|(_, next)| *next > now) {
                    continue;
                }
                if a.severity < CRITICAL && in_quiet(&t.quiet_hours, minute) {
                    continue;
                }
                let Some(secret) = self.secret(t) else {
                    continue;
                };
                let body = soor_auth::webhook::body(&soor_auth::webhook::Event {
                    event_id: &a.event_id,
                    kind: &a.kind,
                    severity: a.severity,
                    cluster_id: &cluster_id,
                    source: &a.source,
                    source_name: &a.source_name,
                    time_ms: a.at.wall_ms,
                    summary: &a.summary,
                    details: &a.details,
                });
                let sig = soor_auth::webhook::signature(&secret, &body);
                match soor_auth::webhook::post(&t.url, body, &sig).await {
                    Ok(_) => {
                        sent.retry.remove(&key);
                        sent.done.insert(key, now);
                    }
                    Err(e) => {
                        let attempts = sent.retry.get(&key).map_or(0, |r| r.0) + 1;
                        let wait = FIRST_RETRY_MS
                            .saturating_mul(1 << attempts.min(10).saturating_sub(1))
                            .min(MAX_RETRY_MS);
                        if now + wait >= a.at.wall_ms + GIVE_UP_MS {
                            tracing::error!(target = %t.id, error = %e, "alert delivery failed for 24 hours; it stays in the log");
                            sent.retry.remove(&key);
                            sent.done.insert(key, now);
                        } else {
                            tracing::warn!(target = %t.id, error = %e, retry_in_s = wait / 1000, "alert delivery failed");
                            sent.retry.insert(key, (attempts, now + wait));
                        }
                    }
                }
            }
        }
        // Forget what can no longer come back.
        sent.done
            .retain(|_, t| now.saturating_sub(*t) < 2 * GIVE_UP_MS);
        save_sent(&data, &sent);
    }

    /// Sends a sample alert to each target (or one) now; per target, the
    /// result.
    pub async fn test_alert(
        &self,
        only: Option<&str>,
    ) -> Result<Vec<(String, Result<u16, String>)>, Status> {
        let c = self
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await?;
        let me = self.key.node_id();
        let mut out = Vec::new();
        for t in c
            .alert_targets
            .values()
            .filter(|t| only.is_none_or(|o| o == t.id))
        {
            let Some(secret) = self.secret(t) else {
                out.push((
                    t.id.clone(),
                    Err("this DR does not hold the target's secret".to_owned()),
                ));
                continue;
            };
            let mut event_id = [0u8; 16];
            let _ = getrandom::fill(&mut event_id);
            let body = soor_auth::webhook::body(&soor_auth::webhook::Event {
                event_id: &event_id,
                kind: "test",
                severity: INFO,
                cluster_id: &c.cluster_id.unwrap_or_default(),
                source: &me,
                source_name: "DR",
                time_ms: self.now_ms(),
                summary: "test alert from soor-dr",
                details: "{}",
            });
            let sig = soor_auth::webhook::signature(&secret, &body);
            out.push((
                t.id.clone(),
                soor_auth::webhook::post(&t.url, body, &sig).await,
            ));
        }
        Ok(out)
    }
}

/// Minutes since midnight now, in the cluster's time zone.
fn local_minute(c: &Cluster, now_ms: u64) -> u32 {
    let tz = c
        .settings
        .get(types::settings::TIME_ZONE)
        .and_then(|z| jiff::tz::TimeZone::get(z).ok())
        .unwrap_or(jiff::tz::TimeZone::UTC);
    let ts = jiff::Timestamp::from_millisecond(i64::try_from(now_ms).unwrap_or(0))
        .unwrap_or(jiff::Timestamp::UNIX_EPOCH);
    let dt = ts.to_zoned_datetime(tz);
    u32::try_from(i32::from(dt.hour()) * 60 + i32::from(dt.minute())).unwrap_or(0)
}

/// Sends due alerts every 10 seconds for as long as the DR runs; checks
/// the cluster's health for alerts every hour.
pub async fn delivery(dr: Dr) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(10));
    let mut n = 0u64;
    loop {
        tick.tick().await;
        if n.is_multiple_of(360) {
            dr.health_alerts().await;
        }
        n += 1;
        dr.deliver_alerts().await;
    }
}

/// Health conditions alerted about, each at most once a day while it lasts.
pub const REPEAT_MS: u64 = 24 * 3_600_000;
/// Days before expiry a DR's certificate is alerted about.
pub const INTERMEDIATE_WARN_MS: u64 = 60 * 86_400_000;

impl Dr {
    /// Raises alerts for conditions that last: the licence overused or in
    /// its grace period (cluster-wide), this DR's certificate near expiry.
    pub async fn health_alerts(&self) {
        let Ok(c) = self
            .with_store(|s, _| s.cluster().map_err(store_status))
            .await
        else {
            return;
        };
        let now = self.now_ms();
        let me = self.key.node_id();
        let l = c.limits(now);
        let used = c.agents_in_use();
        let mut due = Vec::new();
        if used > l.max_agents {
            due.push((
                "cluster.licence_exceeded",
                WARNING,
                format!(
                    "{used} agents in use, {} allowed: new approvals are blocked",
                    l.max_agents
                ),
                true,
            ));
        }
        if l.standing == Some(soor_auth::licence::Standing::Grace) {
            due.push((
                "cluster.licence_grace",
                CRITICAL,
                "the licence expired; it keeps working for its 30-day grace period".to_owned(),
                true,
            ));
        }
        if let Some(der) = c.intermediates.get(&me)
            && let Ok(i) = soor_auth::ca::info(der)
            && i.not_after_ms.saturating_sub(now) < INTERMEDIATE_WARN_MS
        {
            due.push((
                "dr.certificate_expiring",
                if i.not_after_ms.saturating_sub(now) < 14 * 86_400_000 {
                    CRITICAL
                } else {
                    WARNING
                },
                format!(
                    "this DR's certificate expires in {} days: renew it with `soor-dr ca issue`",
                    i.not_after_ms.saturating_sub(now) / 86_400_000
                ),
                false,
            ));
        }
        // Cluster-wide conditions are raised by one DR only.
        let lowest = self.healthy(&c).into_iter().min() == Some(me);
        for (kind, severity, summary, wide) in due {
            if wide && !lowest {
                continue;
            }
            let last = self
                .health
                .lock()
                .ok()
                .and_then(|h| h.get(kind).copied())
                .unwrap_or(0);
            if now.saturating_sub(last) < REPEAT_MS {
                continue;
            }
            if self
                .raise_alert(
                    kind,
                    severity,
                    &summary,
                    serde_json::Value::Null,
                    wide,
                    None,
                )
                .await
                .is_ok()
                && let Ok(mut h) = self.health.lock()
            {
                h.insert(kind, now);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_hours_may_wrap_past_midnight() {
        assert!(in_quiet("22:00-07:00", 23 * 60));
        assert!(in_quiet("22:00-07:00", 60));
        assert!(!in_quiet("22:00-07:00", 12 * 60));
        assert!(in_quiet("12:00-13:00", 12 * 60 + 30));
        assert!(!in_quiet("12:00-13:00", 13 * 60));
        assert!(!in_quiet("", 0));
        assert!(valid_quiet("") && valid_quiet("22:00-07:30") && !valid_quiet("25:00-01:00"));
    }

    #[test]
    fn cluster_wide_alerts_go_out_from_the_lowest_healthy_dr_only() {
        let a = |wide| Alert {
            event_id: [0; 16],
            kind: String::new(),
            severity: 1,
            source: [9; 32],
            source_name: String::new(),
            summary: String::new(),
            details: String::new(),
            cluster_wide: wide,
            delivered: false,
            writer: [5; 32],
            at: soor_log::hlc::Hlc {
                wall_ms: 0,
                logical: 0,
                node: [5; 32],
            },
        };
        // DR 3 sees DRs 2 and 3 healthy: 2 sends; with 2 down, 3 does.
        assert_eq!(sender(&a(true), &[[3; 32], [2; 32]]), Some([2; 32]));
        assert_eq!(sender(&a(true), &[[3; 32]]), Some([3; 32]));
        // A DR's own alert goes out from the DR that raised it.
        assert_eq!(sender(&a(false), &[[1; 32]]), Some([5; 32]));
    }
}
