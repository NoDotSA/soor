//! `GET /metrics`: Prometheus text exposition of each cluster's view, for
//! the clusters the caller may see (scrape with a viewer API token as a
//! bearer token). Every value comes from the view a DR returns; no file
//! names, paths or keys.

use std::collections::BTreeMap;
use std::fmt::Write;

use soor_proto::v1::ViewResp;

/// Alerts counted are those of the last day.
const ALERT_WINDOW_MS: u64 = 24 * 60 * 60 * 1000;

/// A label value, escaped.
fn esc(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn hexid(n: Option<&soor_core::catalogue::pb::NodeId>) -> String {
    n.map(|n| hex::encode(&n.id)).unwrap_or_default()
}

/// One metric family: help, type and its samples.
struct Family {
    name: &'static str,
    help: &'static str,
    samples: Vec<(String, f64)>,
}

impl Family {
    fn new(name: &'static str, help: &'static str) -> Self {
        Self {
            name,
            help,
            samples: Vec::new(),
        }
    }

    fn add(&mut self, labels: &[(&str, &str)], v: f64) {
        let l: Vec<String> = labels
            .iter()
            .map(|(k, v)| format!("{k}=\"{}\"", esc(v)))
            .collect();
        self.samples.push((l.join(","), v));
    }
}

fn secs(ms: u64) -> f64 {
    ms as f64 / 1000.0
}

/// The exposition for `views` (cluster name, its view or `None` when no
/// DR answered).
pub fn render(views: &[(String, Option<ViewResp>)], now_ms: u64) -> String {
    let mut up = Family::new("soor_up", "1 when a DR of the cluster answered");
    let mut lag = Family::new(
        "soor_log_lag_entries",
        "Log entries peers hold that the answering DR lacks",
    );
    let mut dr_seq = Family::new(
        "soor_dr_log_seq",
        "Each DR's log length as known to the cluster",
    );
    let mut dr_removed = Family::new("soor_dr_removed", "1 for a DR removed from the cluster");
    let mut in_use = Family::new(
        "soor_licence_agents_in_use",
        "Approved machines (not revoked or retired)",
    );
    let mut limit = Family::new(
        "soor_licence_agent_limit",
        "Machines new approvals are held to",
    );
    let mut expires = Family::new(
        "soor_licence_expires_timestamp_seconds",
        "When the licence expires (0: none)",
    );
    let mut standing = Family::new(
        "soor_licence_standing",
        "1 for the licence's standing: valid, grace or free",
    );
    let mut key_id = Family::new("soor_key_id", "The key ring's current key");
    let mut agent_up = Family::new(
        "soor_agent_approved",
        "1 for an approved machine, 0 revoked or retired",
    );
    let mut last = Family::new(
        "soor_agent_last_snapshot_timestamp_seconds",
        "When the machine's newest snapshot was committed",
    );
    let mut count = Family::new("soor_agent_snapshots", "Snapshots the machine has");
    let mut bytes = Family::new(
        "soor_agent_last_snapshot_bytes",
        "Logical size of the machine's newest snapshot",
    );
    let mut partial = Family::new(
        "soor_agent_last_snapshot_partial",
        "1 when the newest snapshot is partial",
    );
    let mut test_ok = Family::new(
        "soor_agent_restore_test_ok",
        "1 when the latest restore test passed",
    );
    let mut test_at = Family::new(
        "soor_agent_restore_test_timestamp_seconds",
        "When the latest restore test ran",
    );
    let mut alerts = Family::new("soor_alerts_last_day", "Alerts raised in the last 24 hours");
    let mut restores = Family::new("soor_restores", "Requested restores by state");
    for (name, v) in views {
        let c = name.as_str();
        up.add(&[("cluster", c)], if v.is_some() { 1.0 } else { 0.0 });
        let Some(v) = v else { continue };
        let s = v.status.clone().unwrap_or_default();
        lag.add(&[("cluster", c)], s.log_lag as f64);
        for m in &s.members {
            let n = hexid(m.node.as_ref());
            dr_seq.add(&[("cluster", c), ("dr", &n)], m.log_seq as f64);
            dr_removed.add(
                &[("cluster", c), ("dr", &n)],
                f64::from(u8::from(m.removed)),
            );
        }
        in_use.add(&[("cluster", c)], f64::from(s.agents_in_use));
        limit.add(&[("cluster", c)], f64::from(s.agent_limit));
        expires.add(
            &[("cluster", c)],
            secs(u64::try_from(s.licence_expires_ms).unwrap_or(0)),
        );
        for st in ["valid", "grace", "free"] {
            standing.add(
                &[("cluster", c), ("standing", st)],
                f64::from(u8::from(s.licence_standing == st)),
            );
        }
        key_id.add(&[("cluster", c)], f64::from(v.key_id));
        // Per machine: its newest snapshot and how many.
        let mut newest: BTreeMap<String, (u64, &soor_proto::v1::SnapshotInfo)> = BTreeMap::new();
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        for snap in &v.snapshots {
            let a = hexid(snap.agent.as_ref());
            let at = snap.committed_at.as_ref().map_or(0, |h| h.wall_ms);
            *counts.entry(a.clone()).or_default() += 1;
            let e = newest.entry(a).or_insert((at, snap));
            if at >= e.0 {
                *e = (at, snap);
            }
        }
        for a in &v.agents {
            let n = hexid(a.node.as_ref());
            let labels = [
                ("cluster", c),
                ("agent", n.as_str()),
                ("hostname", a.hostname.as_str()),
            ];
            agent_up.add(&labels, f64::from(u8::from(!a.revoked && !a.retired)));
            count.add(&labels, counts.get(&n).copied().unwrap_or(0) as f64);
            if let Some((at, snap)) = newest.get(&n) {
                last.add(&labels, secs(*at));
                bytes.add(&labels, snap.logical_bytes as f64);
                partial.add(&labels, f64::from(u8::from(snap.partial)));
            }
            if let Some(t) = s
                .verified
                .iter()
                .filter(|t| hexid(t.agent.as_ref()) == n)
                .max_by_key(|t| t.at_ms)
            {
                test_ok.add(&labels, f64::from(u8::from(t.ok)));
                test_at.add(&labels, secs(t.at_ms));
            }
        }
        let mut by_sev: BTreeMap<&str, u64> = [("info", 0), ("warning", 0), ("critical", 0)]
            .into_iter()
            .collect();
        for a in &v.alerts {
            if now_ms.saturating_sub(a.time_ms) <= ALERT_WINDOW_MS {
                *by_sev
                    .entry(soor_auth::webhook::severity_name(a.severity))
                    .or_default() += 1;
            }
        }
        for (sev, n) in by_sev {
            alerts.add(&[("cluster", c), ("severity", sev)], n as f64);
        }
        let mut by_state: BTreeMap<&str, u64> = ["requested", "running", "done", "failed"]
            .into_iter()
            .map(|s| (s, 0))
            .collect();
        for r in &v.restores {
            if let Some(n) = by_state.get_mut(r.state.as_str()) {
                *n += 1;
            }
        }
        for (st, n) in by_state {
            restores.add(&[("cluster", c), ("state", st)], n as f64);
        }
    }
    let mut out = String::new();
    for f in [
        up, lag, dr_seq, dr_removed, in_use, limit, expires, standing, key_id, agent_up, last,
        count, bytes, partial, test_ok, test_at, alerts, restores,
    ] {
        let _ = writeln!(out, "# HELP {} {}", f.name, f.help);
        let _ = writeln!(out, "# TYPE {} gauge", f.name);
        for (l, v) in f.samples {
            let _ = writeln!(out, "{}{{{l}}} {v}", f.name);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use soor_core::catalogue::pb::NodeId;
    use soor_proto::v1::{AgentView, AlertView, ClusterStatusResp, RestoreView, SnapshotInfo};

    fn node(n: u8) -> Option<NodeId> {
        Some(NodeId { id: vec![n; 32] })
    }

    #[test]
    fn a_view_becomes_gauges_per_cluster_and_machine() {
        let now = 1_800_000_000_000;
        let snap = |at: u64, bytes: u64| SnapshotInfo {
            agent: node(1),
            committed_at: Some(soor_proto::v1::Hlc {
                wall_ms: at,
                ..Default::default()
            }),
            logical_bytes: bytes,
            ..Default::default()
        };
        let v = ViewResp {
            status: Some(ClusterStatusResp {
                agents_in_use: 1,
                agent_limit: 7,
                licence_standing: "free".into(),
                ..Default::default()
            }),
            agents: vec![AgentView {
                node: node(1),
                hostname: "web \"1\"".into(),
                ..Default::default()
            }],
            snapshots: vec![snap(now - 7_200_000, 10), snap(now - 3_600_000, 20)],
            alerts: vec![
                AlertView {
                    time_ms: now - 1000,
                    severity: 2,
                    ..Default::default()
                },
                AlertView {
                    time_ms: now - 2 * ALERT_WINDOW_MS,
                    severity: 2,
                    ..Default::default()
                },
            ],
            restores: vec![RestoreView {
                state: "running".into(),
                ..Default::default()
            }],
            key_id: 2,
            ..Default::default()
        };
        let t = render(&[("home".into(), Some(v)), ("away".into(), None)], now);
        let a = hex::encode([1u8; 32]);
        let labels = format!("cluster=\"home\",agent=\"{a}\",hostname=\"web \\\"1\\\"\"");
        assert!(t.contains("soor_up{cluster=\"home\"} 1\n"), "{t}");
        assert!(t.contains("soor_up{cluster=\"away\"} 0\n"), "{t}");
        assert!(
            t.contains(&format!("soor_agent_snapshots{{{labels}}} 2\n")),
            "{t}"
        );
        assert!(
            t.contains(&format!(
                "soor_agent_last_snapshot_timestamp_seconds{{{labels}}} {}\n",
                (now - 3_600_000) / 1000
            )),
            "{t}"
        );
        assert!(
            t.contains(&format!("soor_agent_last_snapshot_bytes{{{labels}}} 20\n")),
            "{t}"
        );
        assert!(
            t.contains("soor_alerts_last_day{cluster=\"home\",severity=\"critical\"} 1\n"),
            "{t}"
        );
        assert!(
            t.contains("soor_restores{cluster=\"home\",state=\"running\"} 1\n"),
            "{t}"
        );
        assert!(
            t.contains("soor_licence_standing{cluster=\"home\",standing=\"free\"} 1\n"),
            "{t}"
        );
        assert!(
            t.contains("# TYPE soor_key_id gauge\nsoor_key_id{cluster=\"home\"} 2\n"),
            "{t}"
        );
    }
}
