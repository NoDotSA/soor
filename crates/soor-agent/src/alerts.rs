//! The agent's alerts: every `alert:` event it logs is queued on disk and
//! sent to a DR (which keeps it in the cluster log and delivers it). When no
//! DR is reachable, the agent's own webhook (`[alerts]`) gets it directly;
//! the DR still receives it later, marked as delivered.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::client::Dr;
use crate::config::AgentWebhook;

/// Queue file in the state directory: one JSON alert per line.
pub const QUEUE: &str = "alerts.queue";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Queued {
    pub event_id: String,
    pub kind: String,
    pub severity: u32,
    pub summary: String,
    pub details: String,
    pub time_ms: u64,
    /// Already sent to the agent's own webhook.
    #[serde(default)]
    pub delivered: bool,
}

fn queue(state: &Path) -> PathBuf {
    state.join(QUEUE)
}

/// Adds an alert to the queue.
pub fn raise(state: &Path, kind: &str, severity: u32, summary: &str, details: &serde_json::Value) {
    let mut id = [0u8; 16];
    let _ = getrandom::fill(&mut id);
    let q = Queued {
        event_id: hex::encode(id),
        kind: kind.to_owned(),
        severity: severity.min(2),
        summary: summary.to_owned(),
        details: details.to_string(),
        time_ms: crate::client::now_ms(),
        delivered: false,
    };
    if let Ok(line) = serde_json::to_string(&q)
        && let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(queue(state))
    {
        let _ = writeln!(f, "{line}");
    }
}

pub fn pending(state: &Path) -> Vec<Queued> {
    std::fs::read_to_string(queue(state))
        .map(|t| {
            t.lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect()
        })
        .unwrap_or_default()
}

fn rewrite(state: &Path, left: &[Queued]) -> Result<(), Error> {
    let p = queue(state);
    if left.is_empty() {
        let _ = std::fs::remove_file(&p);
        return Ok(());
    }
    let tmp = p.with_extension("tmp");
    let text: String = left
        .iter()
        .filter_map(|q| serde_json::to_string(q).ok())
        .map(|l| l + "\n")
        .collect();
    std::fs::write(&tmp, text).map_err(|e| Error::Io(tmp.clone(), e))?;
    std::fs::rename(&tmp, &p).map_err(|e| Error::Io(p, e))
}

/// Sends queued alerts to `dr`; returns how many went.
pub async fn flush(dr: &mut Dr, state: &Path) -> Result<usize, Error> {
    let all = pending(state);
    let mut sent = 0;
    for (i, q) in all.iter().enumerate() {
        let r = dr
            .rpc
            .raise_alert(soor_proto::v1::AgentAlert {
                r#type: q.kind.clone(),
                severity: q.severity,
                summary: q.summary.clone(),
                details: q.details.clone(),
                time_ms: q.time_ms,
                delivered: q.delivered,
            })
            .await;
        if let Err(s) = r {
            rewrite(state, all.get(i..).unwrap_or_default())?;
            return Err(Error::Dr {
                addr: dr.address.clone(),
                status: Box::new(s),
            });
        }
        sent += 1;
    }
    rewrite(state, &[])?;
    Ok(sent)
}

/// With no DR reachable: sends undelivered alerts to the agent's webhook.
pub async fn deliver_offline(
    hook: &AgentWebhook,
    state: &Path,
    node: &[u8; 32],
) -> Result<usize, Error> {
    let secret =
        std::fs::read(&hook.secret_file).map_err(|e| Error::Io(hook.secret_file.clone(), e))?;
    let secret = String::from_utf8_lossy(&secret).trim().as_bytes().to_vec();
    let mut all = pending(state);
    let mut n = 0;
    for q in all.iter_mut().filter(|q| !q.delivered) {
        let mut id = [0u8; 16];
        if hex::decode_to_slice(&q.event_id, &mut id).is_err() {
            continue;
        }
        let body = soor_auth::webhook::body(&soor_auth::webhook::Event {
            event_id: &id,
            kind: &format!("agent.{}", q.kind),
            severity: q.severity,
            cluster_id: &[],
            source: node,
            source_name: &crate::backup::hostname(),
            time_ms: q.time_ms,
            summary: &q.summary,
            details: &q.details,
        });
        let sig = soor_auth::webhook::signature(&secret, &body);
        if soor_auth::webhook::post(&hook.url, body, &sig)
            .await
            .is_ok()
        {
            q.delivered = true;
            n += 1;
        }
    }
    rewrite(state, &all)?;
    Ok(n)
}

/// Turns `alert:` log events into queued alerts.
pub struct Layer {
    pub state: PathBuf,
}

#[derive(Default)]
struct Fields {
    message: String,
    kind: Option<String>,
    rest: serde_json::Map<String, serde_json::Value>,
}

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
        let s = format!("{v:?}");
        match f.name() {
            "message" => self.message = s,
            "kind" => self.kind = Some(s.trim_matches('"').to_owned()),
            name => {
                self.rest
                    .insert(name.to_owned(), serde_json::Value::String(s));
            }
        }
    }
    fn record_str(&mut self, f: &tracing::field::Field, v: &str) {
        match f.name() {
            "message" => self.message = v.to_owned(),
            "kind" => self.kind = Some(v.to_owned()),
            name => {
                self.rest
                    .insert(name.to_owned(), serde_json::Value::String(v.to_owned()));
            }
        }
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Layer {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let mut f = Fields::default();
        event.record(&mut f);
        let Some(summary) = f.message.strip_prefix("alert: ") else {
            return;
        };
        let severity = match *event.metadata().level() {
            tracing::Level::ERROR => 2,
            tracing::Level::WARN => 1,
            _ => 0,
        };
        raise(
            &self.state,
            f.kind.as_deref().unwrap_or("event"),
            severity,
            summary,
            &serde_json::Value::Object(f.rest),
        );
    }
}
