//! `soor-mgmt`: a view of one or more clusters and a forwarder of
//! admin-signed requests, over REST/JSON and a few plain HTML pages. It is
//! never the source of truth: it reads the DRs' state with its own approved
//! identity and cannot sign actions, so a compromised management can show
//! wrong data but cannot act.
//!
//! API (bearer token, or the `soor_token` cookie the login page sets):
//!
//! ```text
//! GET  /api/v1/clusters                       names and whether a DR answers
//! GET  /metrics                               Prometheus gauges per cluster and machine
//! GET  /api/v1/clusters/{name}                status, agents, snapshots
//! GET  /api/v1/clusters/{name}/requests       pending and past requests
//! POST /api/v1/clusters/{name}/submit         {entry_type, payload, admin_sigs[], setup_code?, join_code?}
//!                                             (base64) -> {seq}
//! GET  /, /clusters/{name}                    HTML views;  POST /login (form: token)
//! ```

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use soor_core::NodeKey;

mod dash;
mod html;
pub mod metrics;

pub use dash::Session;

/// The node key file in the data directory.
pub const NODE_KEY: &str = "node.key";
/// API tokens (hashes only).
pub const TOKENS: &str = "tokens.json";
/// Largest request body.
const MAX_BODY: usize = 1024 * 1024;

/// Errors.
#[derive(Debug)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn err(e: impl std::fmt::Display) -> Error {
    Error(e.to_string())
}

/// `mgmt.toml`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Where the API listens (default 127.0.0.1:8443).
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// PEM certificate chain and key; required unless `listen` is loopback.
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// The passkey relying party: the management's domain (e.g.
    /// `manage.example.com`) and the origin browsers use for it (e.g.
    /// `https://manage.example.com`). Needed for passkey sign-in.
    pub rp_id: Option<String>,
    pub origin: Option<String>,
    #[serde(default)]
    pub cluster: Vec<ClusterConfig>,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8443))
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterConfig {
    pub name: String,
    pub dr: Vec<DrConfig>,
}

/// A DR of a cluster: its peer address and node ID (hex).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrConfig {
    pub address: String,
    pub node_id: String,
}

pub fn load_config(path: &Path) -> Result<Config, Error> {
    let text =
        std::fs::read_to_string(path).map_err(|e| Error(format!("{}: {e}", path.display())))?;
    let c: Config = toml::from_str(&text).map_err(|e| Error(format!("{}: {e}", path.display())))?;
    if !c.listen.ip().is_loopback() && (c.tls_cert.is_none() || c.tls_key.is_none()) {
        return Err(Error(
            "tls_cert and tls_key are required when listening beyond loopback".into(),
        ));
    }
    for cl in &c.cluster {
        for d in &cl.dr {
            node_id(&d.node_id)?;
        }
    }
    Ok(c)
}

fn node_id(hex_id: &str) -> Result<[u8; 32], Error> {
    let mut b = [0u8; 32];
    hex::decode_to_slice(hex_id.trim(), &mut b)
        .map_err(|_| Error(format!("node ID `{hex_id}`: 64 hex characters")))?;
    Ok(b)
}

/// Creates the data directory and the management's node key.
pub fn init(data: &Path) -> Result<NodeKey, Error> {
    std::fs::create_dir_all(data).map_err(err)?;
    let p = data.join(NODE_KEY);
    if p.exists() {
        return NodeKey::load_file(&p).map_err(err);
    }
    NodeKey::create_file(&p).map_err(err)
}

/// A stored token: its name and BLAKE3 hash (the token itself is shown once).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenRecord {
    pub name: String,
    pub hash: String,
    pub created_ms: u64,
    /// viewer, auditor or admin.
    #[serde(default = "viewer")]
    pub role: String,
}

fn viewer() -> String {
    "viewer".into()
}

pub fn tokens(data: &Path) -> Result<Vec<TokenRecord>, Error> {
    let p = data.join(TOKENS);
    if !p.exists() {
        return Ok(Vec::new());
    }
    serde_json::from_slice(&std::fs::read(&p).map_err(err)?).map_err(err)
}

fn save_tokens(data: &Path, t: &[TokenRecord]) -> Result<(), Error> {
    use std::io::Write;
    let p = data.join(TOKENS);
    let tmp = data.join("tokens.json.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp).map_err(err)?;
    f.write_all(&serde_json::to_vec_pretty(t).map_err(err)?)
        .map_err(err)?;
    drop(f);
    std::fs::rename(&tmp, &p).map_err(err)
}

fn hash_token(token: &str) -> String {
    blake3::hash(token.trim().as_bytes()).to_hex().to_string()
}

/// Creates an API token named `name`; returns it (never stored).
pub fn create_token(data: &Path, name: &str, role: &str) -> Result<String, Error> {
    if !matches!(role, "viewer" | "auditor" | "admin") {
        return Err(Error("role: viewer, auditor or admin".into()));
    }
    let mut all = tokens(data)?;
    if all.iter().any(|t| t.name == name) {
        return Err(Error(format!("a token named {name} exists")));
    }
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(err)?;
    let token = format!("soor_{}", hex::encode(raw));
    all.push(TokenRecord {
        name: name.to_owned(),
        hash: hash_token(&token),
        created_ms: now_ms(),
        role: role.to_owned(),
    });
    save_tokens(data, &all)?;
    Ok(token)
}

pub fn revoke_token(data: &Path, name: &str) -> Result<bool, Error> {
    let mut all = tokens(data)?;
    let before = all.len();
    all.retain(|t| t.name != name);
    save_tokens(data, &all)?;
    Ok(all.len() != before)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A running management.
pub struct Mgmt {
    pub data: PathBuf,
    pub key: NodeKey,
    pub clusters: Vec<ClusterConfig>,
    pub rp_id: String,
    pub origin: String,
    dash: dash::State,
}

impl Mgmt {
    pub fn new(
        data: PathBuf,
        key: NodeKey,
        clusters: Vec<ClusterConfig>,
        rp_id: &str,
        origin: &str,
    ) -> Self {
        Self {
            data,
            key,
            clusters,
            rp_id: rp_id.to_owned(),
            origin: origin.to_owned(),
            dash: dash::State::default(),
        }
    }

    /// The stored token `token` is, if any (read on every request, so a
    /// revoked token stops working at once).
    fn token(&self, token: &str) -> Option<TokenRecord> {
        let h = hash_token(token);
        tokens(&self.data)
            .ok()?
            .into_iter()
            .find(|t| constant_eq(t.hash.as_bytes(), h.as_bytes()))
    }

    /// The audit log of `cluster` for a signed-in person or a token.
    pub async fn audit(
        &self,
        cluster: &str,
        proof: Option<soor_proto::v1::SessionProof>,
        token_name: &str,
        q: &std::collections::HashMap<String, String>,
    ) -> Result<Vec<soor_proto::v1::AuditEntry>, Error> {
        let num = |k: &str| q.get(k).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        let hexq = |k: &str| {
            q.get(k)
                .and_then(|v| hex::decode(v).ok())
                .unwrap_or_default()
        };
        let r = soor_proto::v1::AuditReq {
            proof,
            token_name: token_name.to_owned(),
            from_ms: num("from"),
            to_ms: num("to"),
            kind: q.get("kind").cloned().unwrap_or_default(),
            who: hexq("who"),
            agent: hexq("agent"),
        };
        self.conn(cluster).await?.audit(r).await.map_err(err)
    }

    /// Connections to every reachable DR of `cluster`, with its index.
    pub(crate) async fn conns(
        &self,
        cluster: &str,
    ) -> Result<Vec<(usize, soor_dr::admin_cli::Conn)>, Error> {
        let c = self
            .clusters
            .iter()
            .find(|c| c.name == cluster)
            .ok_or_else(|| Error(format!("no cluster named {cluster}")))?;
        let mut out = Vec::new();
        for (i, d) in c.dr.iter().enumerate() {
            let Ok(Some(addr)) = tokio::net::lookup_host(d.address.as_str())
                .await
                .map(|mut a| a.next())
            else {
                continue;
            };
            if let Ok(conn) =
                soor_dr::admin_cli::Conn::connect_as(&self.key, addr, node_id(&d.node_id)?).await
            {
                out.push((i, conn));
            }
        }
        if out.is_empty() {
            return Err(Error("no DR reachable".into()));
        }
        Ok(out)
    }

    /// A connection to the `i`-th DR of `cluster`.
    pub(crate) async fn conn_to(
        &self,
        cluster: &str,
        i: usize,
    ) -> Result<soor_dr::admin_cli::Conn, Error> {
        let d = self
            .clusters
            .iter()
            .find(|c| c.name == cluster)
            .and_then(|c| c.dr.get(i))
            .ok_or_else(|| Error("no such DR".into()))?;
        let addr = tokio::net::lookup_host(d.address.as_str())
            .await
            .map_err(err)?
            .next()
            .ok_or_else(|| Error("no address".into()))?;
        soor_dr::admin_cli::Conn::connect_as(&self.key, addr, node_id(&d.node_id)?)
            .await
            .map_err(err)
    }

    pub(crate) async fn conn(&self, cluster: &str) -> Result<soor_dr::admin_cli::Conn, Error> {
        let c = self
            .clusters
            .iter()
            .find(|c| c.name == cluster)
            .ok_or_else(|| Error(format!("no cluster named {cluster}")))?;
        let mut errs = Vec::new();
        for d in &c.dr {
            let r = async {
                let addr = tokio::net::lookup_host(d.address.as_str())
                    .await
                    .map_err(err)?
                    .next()
                    .ok_or_else(|| Error("no address".into()))?;
                soor_dr::admin_cli::Conn::connect_as(&self.key, addr, node_id(&d.node_id)?)
                    .await
                    .map_err(err)
            }
            .await;
            match r {
                Ok(c) => return Ok(c),
                Err(e) => errs.push(format!("{}: {e}", d.address)),
            }
        }
        Err(Error(format!("no DR reachable ({})", errs.join("; "))))
    }

    /// Prometheus metrics for the clusters `may_see` allows.
    pub async fn metrics(&self, may_see: impl Fn(&str) -> bool) -> String {
        let mut views = Vec::new();
        for c in self.clusters.iter().filter(|c| may_see(&c.name)) {
            let v = match self.conn(&c.name).await {
                Ok(mut conn) => conn.view().await.ok(),
                Err(_) => None,
            };
            views.push((c.name.clone(), v));
        }
        metrics::render(&views, now_ms())
    }

    /// One cluster's state, as JSON.
    pub async fn view(&self, cluster: &str) -> Result<Value, Error> {
        let v = self.conn(cluster).await?.view().await.map_err(err)?;
        Ok(view_json(cluster, &v))
    }

    pub async fn requests(&self, cluster: &str) -> Result<Value, Error> {
        let r = self.conn(cluster).await?.requests().await.map_err(err)?;
        Ok(Value::Array(
            r.iter()
                .map(|q| {
                    json!({
                        "request_id": hex::encode(&q.request_id),
                        "entry_type": q.entry_type,
                        "reason": q.reason,
                        "requester": hex::encode(&q.requester),
                        "state": q.state,
                        "approvals": q.approvals,
                        "required": q.required,
                        "deadline_ms": q.deadline_ms,
                        "objections": q.objections,
                        "payload": b64(&q.payload),
                    })
                })
                .collect(),
        ))
    }

    /// Forwards an admin-signed entry to a DR (which checks the signatures).
    pub async fn submit(&self, cluster: &str, body: &Value) -> Result<Value, Error> {
        let field = |k: &str| {
            body.get(k)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let kind = field("entry_type");
        if kind.is_empty() {
            return Err(Error("entry_type is required".into()));
        }
        let payload = unb64(&field("payload"))?;
        let sigs = body
            .get("admin_sigs")
            .and_then(Value::as_array)
            .ok_or_else(|| Error("admin_sigs is required".into()))?
            .iter()
            .map(|s| unb64(s.as_str().unwrap_or_default()))
            .collect::<Result<Vec<_>, _>>()?;
        let seq = self
            .conn(cluster)
            .await?
            .submit(
                &kind,
                payload,
                sigs,
                &field("setup_code"),
                &field("join_code"),
            )
            .await
            .map_err(err)?;
        Ok(json!({ "seq": seq }))
    }

    /// Cluster names and whether one of their DRs answers.
    pub async fn clusters(&self) -> Value {
        let mut out = Vec::new();
        for c in &self.clusters {
            let reachable = self.conn(&c.name).await.is_ok();
            out.push(json!({ "name": c.name, "reachable": reachable }));
        }
        Value::Array(out)
    }
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn unb64(s: &str) -> Result<Vec<u8>, Error> {
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|_| Error("invalid base64".into()))
}

fn hexid(n: Option<&soor_core::catalogue::pb::NodeId>) -> String {
    n.map(|n| hex::encode(&n.id)).unwrap_or_default()
}

/// The view as JSON: no file names or keys ever reach the management.
/// "3 / 10 files, 1.2 GiB / 4.0 GiB" for a running restore that reported.
fn progress_text(r: &soor_proto::v1::RestoreView) -> String {
    if r.files_total == 0 {
        return String::new();
    }
    format!(
        "{} / {} files, {} / {}",
        r.files_done,
        r.files_total,
        size_text(r.bytes_done),
        size_text(r.bytes_total)
    )
}

fn size_text(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < UNITS.len() {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS.get(u).unwrap_or(&"TiB"))
    }
}

pub fn view_json(cluster: &str, v: &soor_proto::v1::ViewResp) -> Value {
    let s = v.status.clone().unwrap_or_default();
    json!({
        "cluster": cluster,
        "cluster_id": hex::encode(&s.cluster_id),
        "software": s.software,
        "log_lag": s.log_lag,
        "licence": {
            "standing": s.licence_standing,
            "company": s.licence_company,
            "max_agents": s.licence_max_agents,
            "expires_ms": s.licence_expires_ms,
            "agents_in_use": s.agents_in_use,
            "agent_limit": s.agent_limit,
        },
        "key_id": v.key_id,
        "update_version": v.update_version,
        "drs": s.members.iter().map(|m| json!({
            "node": hexid(m.node.as_ref()),
            "address": m.address,
            "removed": m.removed,
            "immutable": m.immutable,
            "log_seq": m.log_seq,
        })).collect::<Vec<_>>(),
        "versions": s.versions.iter().map(|x| json!({
            "node": hexid(x.node.as_ref()),
            "agent": x.agent,
            "software": x.software,
            "since_ms": x.since_ms,
        })).collect::<Vec<_>>(),
        "admins": s.admins.iter().map(|a| json!({
            "admin_id": hex::encode(&a.admin_id),
            "name": a.name,
            "removed": a.removed,
        })).collect::<Vec<_>>(),
        "agents": v.agents.iter().map(|a| json!({
            "node": hexid(a.node.as_ref()),
            "hostname": a.hostname,
            "approved_ms": a.approved_ms,
            "revoked": a.revoked,
            "retired": a.retired,
            "lineage": hexid(a.lineage.as_ref()),
        })).collect::<Vec<_>>(),
        "verified": s.verified.iter().map(|x| json!({
            "agent": hexid(x.agent.as_ref()),
            "level": x.level,
            "ok": x.ok,
            "at_ms": x.at_ms,
            "problem": x.problem,
        })).collect::<Vec<_>>(),
        "alerts": v.alerts.iter().map(|a| json!({
            "time_ms": a.time_ms,
            "severity": soor_auth::webhook::severity_name(a.severity),
            "kind": a.kind,
            "source": a.source_name,
            "source_node": hexid(a.source.as_ref()),
            "summary": a.summary,
        })).collect::<Vec<_>>(),
        "restores": v.restores.iter().map(|r| json!({
            "request_id": hex::encode(&r.request_id),
            "agent": hexid(r.agent.as_ref()),
            "snapshot_id": hex::encode(&r.snapshot_id),
            "target": if r.target.is_empty() { "(original location)".to_owned() } else { r.target.clone() },
            "state": r.state,
            "restored": r.restored,
            "failed": r.failed,
            "message": r.message,
            "files_done": r.files_done,
            "files_total": r.files_total,
            "bytes_done": r.bytes_done,
            "bytes_total": r.bytes_total,
            "progress_ms": r.progress_ms,
            "progress": progress_text(r),
        })).collect::<Vec<_>>(),
        "users": v.principals.iter().map(|p| json!({
            "id": hex::encode(&p.id),
            "name": p.name,
            "role": p.role,
        })).collect::<Vec<_>>(),
        "snapshots": v.snapshots.iter().map(|x| json!({
            "snapshot_id": hex::encode(&x.snapshot_id),
            "agent": hexid(x.agent.as_ref()),
            "priority": x.priority,
            "committed_ms": x.committed_at.as_ref().map_or(0, |h| h.wall_ms),
            "partial": x.partial,
            "kind": x.kind,
        })).collect::<Vec<_>>(),
    })
}

type Body = Full<Bytes>;

fn reply(code: StatusCode, content_type: &str, body: impl Into<Bytes>) -> Response<Body> {
    let mut r = Response::new(Full::new(body.into()));
    *r.status_mut() = code;
    if let Ok(v) = content_type.parse() {
        r.headers_mut().insert(hyper::header::CONTENT_TYPE, v);
    }
    for (k, v) in [
        ("x-content-type-options", "nosniff"),
        (
            "content-security-policy",
            "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; form-action 'self'",
        ),
        ("x-frame-options", "DENY"),
        ("cache-control", "no-store"),
    ] {
        if let Ok(v) = v.parse() {
            r.headers_mut().insert(k, v);
        }
    }
    r
}

fn json_reply(code: StatusCode, v: &Value) -> Response<Body> {
    reply(code, "application/json", v.to_string())
}

fn api_error(code: StatusCode, msg: &str) -> Response<Body> {
    json_reply(code, &json!({ "error": msg }))
}

/// The token a request carries: `Authorization: Bearer`, or the cookie.
fn cookie(req: &Request<Incoming>, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    req.headers()
        .get_all(hyper::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix(prefix.as_str()).map(str::to_owned))
}

fn token_of(req: &Request<Incoming>) -> Option<String> {
    let h = req.headers();
    if let Some(t) = h
        .get(hyper::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    {
        return Some(t.trim().to_owned());
    }
    h.get_all(hyper::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix("soor_token=").map(str::to_owned))
}

async fn body_of(req: Request<Incoming>) -> Result<Bytes, Response<Body>> {
    Limited::new(req.into_body(), MAX_BODY)
        .collect()
        .await
        .map(http_body_util::Collected::to_bytes)
        .map_err(|_| api_error(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"))
}

/// Who is asking: a signed-in person or an API token, and their role.
enum Caller {
    Session(Session),
    Token(TokenRecord),
}

impl Caller {
    fn role(&self) -> &str {
        match self {
            Self::Session(s) => &s.role,
            Self::Token(t) => &t.role,
        }
    }
    fn at_least(&self, role: &str) -> bool {
        let rank = |r: &str| match r {
            "admin" => 3,
            "auditor" => 2,
            "viewer" => 1,
            _ => 0,
        };
        rank(self.role()) >= rank(role)
    }
    /// Sessions see only the cluster they signed in to.
    fn may_see(&self, cluster: &str) -> bool {
        match self {
            Self::Session(s) => s.cluster == cluster,
            Self::Token(_) => true,
        }
    }
}

fn query(req: &Request<Incoming>) -> std::collections::HashMap<String, String> {
    req.uri()
        .query()
        .unwrap_or("")
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_owned(), html::url_decode(v)))
        .collect()
}

fn csv(entries: &[soor_proto::v1::AuditEntry]) -> String {
    let q = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
    let mut out = String::from("time_ms,dr,seq,kind,summary,signers,who,agent\n");
    for e in entries {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{}\n",
            e.time_ms,
            hexid(e.dr.as_ref()),
            e.seq,
            q(&e.kind),
            q(&e.summary),
            e.signers
                .iter()
                .map(hex::encode)
                .collect::<Vec<_>>()
                .join(" "),
            q(&String::from_utf8(e.who.clone())
                .ok()
                .filter(|w| w.starts_with("token:"))
                .unwrap_or_else(|| hex::encode(&e.who))),
            hex::encode(&e.agent),
        ));
    }
    out
}

pub fn audit_json(entries: &[soor_proto::v1::AuditEntry]) -> Value {
    Value::Array(
        entries
            .iter()
            .map(|e| {
                json!({
                    "time_ms": e.time_ms,
                    "dr": hexid(e.dr.as_ref()),
                    "seq": e.seq,
                    "kind": e.kind,
                    "summary": e.summary,
                    "signers": e.signers.iter().map(hex::encode).collect::<Vec<_>>(),
                    "who": String::from_utf8(e.who.clone()).ok().filter(|w| w.starts_with("token:")).unwrap_or_else(|| hex::encode(&e.who)),
                    "agent": hex::encode(&e.agent),
                })
            })
            .collect(),
    )
}

fn set_cookie(mut r: Response<Body>, v: &str) -> Response<Body> {
    if let Ok(v) = v.parse() {
        r.headers_mut().append(hyper::header::SET_COOKIE, v);
    }
    r
}

fn redirect(to: &str) -> Response<Body> {
    let mut r = reply(StatusCode::SEE_OTHER, "text/plain", "");
    if let Ok(v) = to.parse() {
        r.headers_mut().insert(hyper::header::LOCATION, v);
    }
    r
}

const HTML: &str = "text/html; charset=utf-8";

/// Answers one request.
pub async fn handle(m: Arc<Mgmt>, req: Request<Incoming>) -> Response<Body> {
    let path = req.uri().path().to_owned();
    let method = req.method().clone();
    // Open pages and steps: static script, sign-in, passkey registration.
    match (&method, path.as_str()) {
        (&Method::GET, "/static/soor.js") => {
            return reply(
                StatusCode::OK,
                "text/javascript; charset=utf-8",
                html::SCRIPT,
            );
        }
        (&Method::GET, "/signin") => {
            let names: Vec<String> = m.clusters.iter().map(|c| c.name.clone()).collect();
            return reply(StatusCode::OK, HTML, html::sign_in(&names));
        }
        (&Method::GET, "/register") => return reply(StatusCode::OK, HTML, html::register()),
        (&Method::POST, "/api/v1/signin/start")
        | (&Method::POST, "/api/v1/signin/finish")
        | (&Method::POST, "/api/v1/passkey") => {
            if m.rp_id.is_empty() || m.origin.is_empty() {
                return api_error(
                    StatusCode::NOT_FOUND,
                    "passkeys need rp_id and origin in mgmt.toml",
                );
            }
            let finish = path.ends_with("finish");
            let register = path.ends_with("passkey");
            let body = match body_of(req).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let Ok(v) = serde_json::from_slice::<Value>(&body) else {
                return api_error(StatusCode::BAD_REQUEST, "the body must be JSON");
            };
            if register {
                return match m.register(&v) {
                    Ok(v) => json_reply(StatusCode::OK, &v),
                    Err(e) => api_error(StatusCode::BAD_REQUEST, &e.0),
                };
            }
            if !finish {
                let cluster = v.get("cluster").and_then(Value::as_str).unwrap_or_default();
                return match m.sign_in_start(cluster) {
                    Ok(v) => json_reply(StatusCode::OK, &v),
                    Err(e) => api_error(StatusCode::BAD_REQUEST, &e.0),
                };
            }
            return match m.sign_in_finish(&v).await {
                Ok((id, s)) => set_cookie(
                    json_reply(
                        StatusCode::OK,
                        &json!({ "name": s.name, "role": s.role, "cluster": s.cluster }),
                    ),
                    &format!("soor_session={id}; HttpOnly; Secure; SameSite=Strict; Path=/"),
                ),
                Err(e) => api_error(StatusCode::UNAUTHORIZED, &e.0),
            };
        }
        (&Method::POST, "/signout") => {
            if let Some(id) = cookie(&req, "soor_session") {
                m.sign_out(&id);
            }
            return set_cookie(redirect("/signin"), "soor_session=; Max-Age=0; Path=/");
        }
        _ => {}
    }
    if method == Method::POST && path == "/login" {
        let Ok(body) = body_of(req).await else {
            return reply(StatusCode::PAYLOAD_TOO_LARGE, "text/plain", "too large");
        };
        let form = String::from_utf8_lossy(&body);
        let token = form
            .split('&')
            .find_map(|kv| kv.strip_prefix("token="))
            .map(html::url_decode)
            .unwrap_or_default();
        if m.token(&token).is_none() {
            return reply(StatusCode::UNAUTHORIZED, HTML, html::login("wrong token"));
        }
        return set_cookie(
            redirect("/"),
            &format!("soor_token={token}; HttpOnly; Secure; SameSite=Strict; Path=/"),
        );
    }
    let session = match cookie(&req, "soor_session") {
        Some(id) => m.current_session(&id).await,
        None => None,
    };
    let caller = if let Some(s) = session {
        Some(Caller::Session(s))
    } else {
        token_of(&req).and_then(|t| m.token(&t)).map(Caller::Token)
    };
    let api = path.starts_with("/api/");
    let Some(caller) = caller else {
        return if api {
            api_error(
                StatusCode::UNAUTHORIZED,
                "sign in, or send a valid bearer token",
            )
        } else {
            redirect("/signin")
        };
    };
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    let cluster_of = |p: &[&str]| -> Option<String> {
        match p {
            ["api", "v1", "clusters", name, ..] | ["clusters", name, ..] => {
                Some((*name).to_owned())
            }
            _ => None,
        }
    };
    if let Some(c) = cluster_of(&parts)
        && !caller.may_see(&c)
    {
        return api_error(StatusCode::FORBIDDEN, "signed in to another cluster");
    }
    let forbidden = |api: bool| {
        if api {
            api_error(StatusCode::FORBIDDEN, "your role does not allow this")
        } else {
            reply(
                StatusCode::FORBIDDEN,
                HTML,
                html::error("your role does not allow this"),
            )
        }
    };
    match (method, parts.as_slice()) {
        (Method::GET, ["metrics"]) => {
            let text = m.metrics(|c| caller.may_see(c)).await;
            reply(StatusCode::OK, "text/plain; version=0.0.4", text)
        }
        (Method::GET, ["api", "v1", "clusters"]) => json_reply(StatusCode::OK, &m.clusters().await),
        (Method::GET, ["api", "v1", "clusters", name]) => match m.view(name).await {
            Ok(v) => json_reply(StatusCode::OK, &v),
            Err(e) => api_error(StatusCode::BAD_GATEWAY, &e.0),
        },
        (Method::GET, ["api", "v1", "clusters", name, "requests"]) => {
            if !caller.at_least("auditor") {
                return forbidden(true);
            }
            match m.requests(name).await {
                Ok(v) => json_reply(StatusCode::OK, &v),
                Err(e) => api_error(StatusCode::BAD_GATEWAY, &e.0),
            }
        }
        (Method::GET, ["api", "v1", "clusters", name, "audit"])
        | (Method::GET, ["clusters", name, "audit"]) => {
            if !caller.at_least("auditor") {
                return forbidden(api);
            }
            let q = query(&req);
            let (proof, token) = match &caller {
                Caller::Session(s) => (Some(s.proof.clone()), String::new()),
                Caller::Token(t) => (None, t.name.clone()),
            };
            match m.audit(name, proof, &token, &q).await {
                Ok(entries) if !api => reply(
                    StatusCode::OK,
                    HTML,
                    html::audit(name, &audit_json(&entries)),
                ),
                Ok(entries) if q.get("format").map(String::as_str) == Some("csv") => {
                    reply(StatusCode::OK, "text/csv; charset=utf-8", csv(&entries))
                }
                Ok(entries) => json_reply(StatusCode::OK, &audit_json(&entries)),
                Err(e) if api => api_error(StatusCode::BAD_GATEWAY, &e.0),
                Err(e) => reply(StatusCode::BAD_GATEWAY, HTML, html::error(&e.0)),
            }
        }
        (Method::POST, ["api", "v1", "clusters", name, "submit"]) => {
            if !caller.at_least("admin") {
                return forbidden(true);
            }
            let name = (*name).to_owned();
            let body = match body_of(req).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let Ok(v) = serde_json::from_slice::<Value>(&body) else {
                return api_error(StatusCode::BAD_REQUEST, "the body must be JSON");
            };
            match m.submit(&name, &v).await {
                Ok(v) => json_reply(StatusCode::OK, &v),
                Err(e) => api_error(StatusCode::BAD_REQUEST, &e.0),
            }
        }
        (Method::POST, ["api", "v1", "clusters", _, "action", step]) => {
            let Caller::Session(s) = &caller else {
                return api_error(
                    StatusCode::FORBIDDEN,
                    "actions are signed by a signed-in admin's passkey",
                );
            };
            let s = s.clone();
            let step = (*step).to_owned();
            let body = match body_of(req).await {
                Ok(b) => b,
                Err(r) => return r,
            };
            let Ok(v) = serde_json::from_slice::<Value>(&body) else {
                return api_error(StatusCode::BAD_REQUEST, "the body must be JSON");
            };
            let r = match step.as_str() {
                "prepare" => m.prepare_action(&s, &v).await,
                "finish" => m.finish_action(&s, &v).await,
                _ => Err(Error("no such step".into())),
            };
            match r {
                Ok(v) => json_reply(StatusCode::OK, &v),
                Err(e) => api_error(StatusCode::BAD_REQUEST, &e.0),
            }
        }
        (Method::GET, [""]) => {
            let v = m.clusters().await;
            reply(StatusCode::OK, HTML, html::clusters(&v))
        }
        (Method::GET, ["clusters", name]) => match m.view(name).await {
            Ok(v) => reply(StatusCode::OK, HTML, html::cluster(&v, caller.role())),
            Err(e) => reply(StatusCode::BAD_GATEWAY, HTML, html::error(&e.0)),
        },
        (Method::GET, ["clusters", name, "requests"]) => {
            if !caller.at_least("auditor") {
                return forbidden(false);
            }
            match m.requests(name).await {
                Ok(v) => reply(
                    StatusCode::OK,
                    HTML,
                    html::requests(name, &v, caller.at_least("admin")),
                ),
                Err(e) => reply(StatusCode::BAD_GATEWAY, HTML, html::error(&e.0)),
            }
        }
        _ if api => api_error(StatusCode::NOT_FOUND, "no such endpoint"),
        _ => reply(StatusCode::NOT_FOUND, HTML, html::error("not found")),
    }
}

/// The TLS acceptor for `cert`/`key` (PEM).
pub fn tls_acceptor(cert: &Path, key: &Path) -> Result<tokio_rustls::TlsAcceptor, Error> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    let certs = CertificateDer::pem_file_iter(cert)
        .map_err(|e| Error(format!("{}: {e}", cert.display())))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| Error(format!("{}: {e}", cert.display())))?;
    let key =
        PrivateKeyDer::from_pem_file(key).map_err(|e| Error(format!("{}: {e}", key.display())))?;
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(err)?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(err)?;
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)))
}

/// Serves the API on `listener` until `shutdown` resolves.
pub async fn serve(
    m: Arc<Mgmt>,
    listener: tokio::net::TcpListener,
    tls: Option<tokio_rustls::TlsAcceptor>,
    shutdown: impl std::future::Future<Output = ()>,
) {
    tokio::pin!(shutdown);
    loop {
        let (stream, _) = tokio::select! {
            () = &mut shutdown => return,
            r = listener.accept() => match r {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    continue;
                }
            },
        };
        let m = Arc::clone(&m);
        let tls = tls.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req| {
                let m = Arc::clone(&m);
                async move { Ok::<_, std::convert::Infallible>(handle(m, req).await) }
            });
            let http = hyper::server::conn::http1::Builder::new();
            let r = match tls {
                Some(a) => match a.accept(stream).await {
                    Ok(s) => {
                        http.serve_connection(hyper_util::rt::TokioIo::new(s), svc)
                            .await
                    }
                    Err(_) => return,
                },
                None => {
                    http.serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                        .await
                }
            };
            if let Err(e) = r {
                tracing::debug!(error = %e, "connection ended");
            }
        });
    }
}

#[derive(clap::Parser)]
#[command(
    name = "soor-mgmt",
    version,
    about = "SOOR management: views and request forwarding"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Subcommand)]
enum Cmd {
    /// Create the management's identity; prints the public key admins
    /// approve with `soor-dr admin management-approve`.
    Init {
        #[arg(long)]
        data: PathBuf,
    },
    /// API tokens.
    Token {
        #[command(subcommand)]
        cmd: TokenCmd,
    },
    /// Serve the API and views.
    Serve {
        #[arg(long)]
        data: PathBuf,
        /// mgmt.toml: listen address, TLS files, clusters and their DRs.
        #[arg(long)]
        config: PathBuf,
    },
}

#[derive(clap::Subcommand)]
enum TokenCmd {
    /// Create a token (printed once).
    Create {
        #[arg(long)]
        data: PathBuf,
        #[arg(long)]
        name: String,
        /// viewer, auditor or admin.
        #[arg(long, default_value = "viewer")]
        role: String,
    },
    List {
        #[arg(long)]
        data: PathBuf,
    },
    Revoke {
        #[arg(long)]
        data: PathBuf,
        #[arg(long)]
        name: String,
    },
}

/// Runs the command line; returns the exit code.
pub fn run() -> i32 {
    run_with(std::env::args_os())
}

/// Runs the command line with `args` (the first is the program name).
pub fn run_with<I, T>(args: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    use clap::Parser;
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .try_init();
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let code = e.exit_code();
            let _ = e.print();
            return code;
        }
    };
    match command(cli.cmd) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("soor-mgmt: {e}");
            1
        }
    }
}

fn command(cmd: Cmd) -> Result<(), Error> {
    match cmd {
        Cmd::Init { data } => {
            let k = init(&data)?;
            println!("node id:    {}", hex::encode(k.node_id()));
            println!("public key: {}", hex::encode(k.public_key()));
            println!(
                "approve it: soor-dr admin management-approve --public-key {} --name <name> ...",
                hex::encode(k.public_key())
            );
        }
        Cmd::Token {
            cmd: TokenCmd::Create { data, name, role },
        } => {
            let t = create_token(&data, &name, &role)?;
            println!("{t}");
            eprintln!("shown once; store it where the API client keeps secrets");
        }
        Cmd::Token {
            cmd: TokenCmd::List { data },
        } => {
            for t in tokens(&data)? {
                println!("{} (created {})", t.name, t.created_ms);
            }
        }
        Cmd::Token {
            cmd: TokenCmd::Revoke { data, name },
        } => {
            if !revoke_token(&data, &name)? {
                return Err(Error(format!("no token named {name}")));
            }
            println!("revoked {name}");
        }
        Cmd::Serve { data, config } => {
            let cfg = load_config(&config)?;
            let key = NodeKey::load_file(&data.join(NODE_KEY)).map_err(|e| {
                Error(format!(
                    "{}: {e}; run `soor-mgmt init` first",
                    data.display()
                ))
            })?;
            let tls = match (&cfg.tls_cert, &cfg.tls_key) {
                (Some(c), Some(k)) => Some(tls_acceptor(c, k)?),
                _ => None,
            };
            let rt = tokio::runtime::Runtime::new().map_err(err)?;
            rt.block_on(async {
                let listener = tokio::net::TcpListener::bind(cfg.listen).await.map_err(err)?;
                tracing::info!(listen = %cfg.listen, tls = tls.is_some(), clusters = cfg.cluster.len(), "serving");
                let m = Arc::new(Mgmt::new(
                    data,
                    key,
                    cfg.cluster,
                    cfg.rp_id.as_deref().unwrap_or(""),
                    cfg.origin.as_deref().unwrap_or(""),
                ));
                serve(m, listener, tls, async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await;
                Ok::<(), Error>(())
            })?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod progress_tests {
    use super::*;

    #[test]
    fn progress_reads_as_files_and_sizes() {
        let mut r = soor_proto::v1::RestoreView::default();
        assert_eq!(progress_text(&r), "");
        r.files_done = 3;
        r.files_total = 10;
        r.bytes_done = 512;
        r.bytes_total = 5 * 1024 * 1024 * 1024 / 2;
        assert_eq!(progress_text(&r), "3 / 10 files, 512 B / 2.5 GiB");
    }
}
