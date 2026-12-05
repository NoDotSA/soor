//! `soor ui`: a local viewer for an admin's own machine. It reads any
//! machine's backups from a DR under short-lived read grants signed with
//! the admin key file, decrypts file names and contents here with the key
//! ring from the key file, and serves pages on loopback only. Keys and
//! names never leave this process.
//!
//! Pages: `/` machines, `/m/<agent>` snapshots, `/m/<agent>/<snapshot>?p=`
//! a folder (p = catalogue names in hex, joined by `/`), `.../get?p=` a
//! file's contents, `POST .../restore` (form: p, target) a folder or file
//! restored into a local directory.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode};
use soor_core::catalogue::pb::{Entry, entry::Type};
use soor_core::{ChunkPtr, KeyRing};
use soor_proto::v1::control_client::ControlClient;
use tonic::transport::{Channel, Endpoint};

use crate::Error;
use crate::meta::{self, SourceOs};
use crate::restore::{self, Fetcher, Source, Target};

/// A grant held for one machine: its ID, expiry and the snapshots it covers.
type OpenGrant = (Vec<u8>, u64, Vec<soor_proto::v1::SnapshotInfo>);

/// Where the viewer reads from and with what.
pub struct Viewer {
    pub dr_address: String,
    pub dr: SocketAddr,
    pub dr_id: [u8; 32],
    /// The admin key signing grants; `None`: grants signed elsewhere (a
    /// passkey in the dashboard) are pasted in.
    pub admin: Option<ed25519_dalek::SigningKey>,
    /// Grants pasted in, by machine: the OpenRead request as signed.
    pasted: Mutex<HashMap<[u8; 32], soor_proto::v1::OpenReadReq>>,
    pub ring: KeyRing,
    /// Random secret in the URL: other local users cannot use the viewer.
    pub secret: String,
    grants: Mutex<HashMap<[u8; 32], OpenGrant>>,
}

/// A channel to the DR's peer port, pinned to its node key.
async fn channel(addr: SocketAddr, expected: [u8; 32]) -> Result<Channel, Error> {
    let throwaway = soor_core::NodeKey::generate()?;
    let key = ed25519_dalek::SigningKey::from_bytes(&throwaway.seed());
    let cfg = Arc::new(
        soor_auth::tls::client_config(&key, expected)
            .map_err(|e| Error::Unreachable(e.to_string()))?,
    );
    let connector = tower::service_fn(move |_uri: tonic::codegen::http::Uri| {
        let cfg = Arc::clone(&cfg);
        async move {
            let tcp = tokio::net::TcpStream::connect(addr).await?;
            let name = rustls::pki_types::ServerName::try_from("soor-dr")
                .map_err(std::io::Error::other)?;
            let tls = tokio_rustls::TlsConnector::from(cfg)
                .connect(name, tcp)
                .await?;
            Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(tls))
        }
    });
    Endpoint::from_static("http://soor-dr")
        .connect_timeout(std::time::Duration::from_secs(10))
        .connect_with_connector(connector)
        .await
        .map_err(|e| Error::Unreachable(format!("{addr}: {e}")))
}

fn status(s: tonic::Status) -> Error {
    Error::Restore(s.message().to_owned())
}

impl Viewer {
    pub fn new(
        dr_address: String,
        dr: SocketAddr,
        dr_id: [u8; 32],
        admin: Option<ed25519_dalek::SigningKey>,
        ring: KeyRing,
    ) -> Result<Self, Error> {
        let mut s = [0u8; 16];
        getrandom::fill(&mut s).map_err(|_| Error::Core(soor_core::Error::Random))?;
        Ok(Self {
            dr_address,
            dr,
            dr_id,
            admin,
            pasted: Mutex::new(HashMap::new()),
            ring,
            secret: hex::encode(s),
            grants: Mutex::new(HashMap::new()),
        })
    }

    /// Signs an entry with the admin key and submits it (as a request
    /// when `request`: Quorum mode). Returns the logged entry's sequence.
    pub async fn submit(
        &self,
        kind: &str,
        payload: Vec<u8>,
        request: bool,
        reason: &str,
    ) -> Result<u64, Error> {
        let admin = self
            .admin
            .as_ref()
            .ok_or_else(|| Error::Usage("an admin key file is needed (--admin-key)".into()))?;
        let (kind, payload) = if request {
            let mut id = [0u8; 16];
            getrandom::fill(&mut id).map_err(|_| Error::Core(soor_core::Error::Random))?;
            let p = prost::Message::encode_to_vec(&soor_log::pb::RequestCreated {
                request_id: id.to_vec(),
                entry_type: kind.to_owned(),
                payload,
                reason: reason.to_owned(),
            });
            (soor_log::entry::types::REQUEST_CREATED, p)
        } else {
            (kind, payload)
        };
        let requester = soor_auth::action::admin_id(&admin.verifying_key().to_bytes());
        let action = soor_auth::action::Action::new(
            kind,
            Vec::new(),
            &payload,
            requester,
            crate::client::now_ms(),
            5 * 60_000,
        )
        .map_err(|e| Error::Usage(e.to_string()))?;
        let sig = prost::Message::encode_to_vec(&soor_auth::action::sign(admin, &action));
        let r = self
            .client()
            .await?
            .submit(soor_proto::v1::SubmitReq {
                entry_type: kind.to_owned(),
                payload: payload.to_vec(),
                admin_sigs: vec![sig],
                setup_code: String::new(),
                join_code: String::new(),
            })
            .await
            .map_err(status)?
            .into_inner();
        Ok(r.seq)
    }

    async fn client(&self) -> Result<ControlClient<Channel>, Error> {
        Ok(ControlClient::new(channel(self.dr, self.dr_id).await?)
            .max_decoding_message_size(soor_proto::MAX_GRPC_MESSAGE))
    }

    /// Approved machines: (node, hostname).
    pub async fn machines(&self) -> Result<Vec<([u8; 32], String)>, Error> {
        let r = self
            .client()
            .await?
            .key_ring_info(soor_proto::v1::KeyRingInfoReq {})
            .await
            .map_err(status)?
            .into_inner();
        Ok(r.agents
            .iter()
            .filter_map(|a| {
                Some((
                    a.node.as_ref()?.id.as_slice().try_into().ok()?,
                    a.hostname.clone(),
                ))
            })
            .collect())
    }

    /// A read grant for `agent` (reused while it lasts): its ID and the
    /// machine's snapshots.
    pub async fn grant(
        &self,
        agent: &[u8; 32],
    ) -> Result<(Vec<u8>, Vec<soor_proto::v1::SnapshotInfo>), Error> {
        let now = crate::client::now_ms();
        if let Some((id, until, snaps)) =
            self.grants.lock().ok().and_then(|g| g.get(agent).cloned())
            && until > now + 60_000
        {
            return Ok((id, snaps));
        }
        let (grant, payload) = match &self.admin {
            Some(admin) => {
                let payload = prost::Message::encode_to_vec(&soor_proto::v1::CatalogueRead {
                    agent: Some(soor_core::catalogue::pb::NodeId { id: agent.to_vec() }),
                });
                let requester = soor_auth::action::admin_id(&admin.verifying_key().to_bytes());
                let action = soor_auth::action::Action::new(
                    "CatalogueRead",
                    Vec::new(),
                    &payload,
                    requester,
                    now,
                    10 * 60_000,
                )
                .map_err(|e| Error::Usage(e.to_string()))?;
                (
                    prost::Message::encode_to_vec(&soor_auth::action::sign(admin, &action)),
                    payload,
                )
            }
            None => {
                let p = self
                    .pasted
                    .lock()
                    .ok()
                    .and_then(|m| m.get(agent).cloned())
                    .ok_or_else(|| {
                        Error::Usage(
                            "no grant for this machine: sign one in the dashboard (Read grant) and paste it here".into(),
                        )
                    })?;
                (p.grant, p.payload)
            }
        };
        let r = self
            .client()
            .await?
            .open_read(soor_proto::v1::OpenReadReq { grant, payload })
            .await
            .map_err(status)?
            .into_inner();
        if let Ok(mut g) = self.grants.lock() {
            g.insert(
                *agent,
                (r.grant_id.clone(), r.expires_ms, r.snapshots.clone()),
            );
        }
        Ok((r.grant_id, r.snapshots))
    }

    /// A fetcher reading `agent`'s chunks under a grant.
    pub async fn fetcher(
        self: &Arc<Self>,
        agent: &[u8; 32],
        rt: tokio::runtime::Handle,
    ) -> Result<(Fetcher, Vec<soor_proto::v1::SnapshotInfo>), Error> {
        let (grant_id, snaps) = self.grant(agent).await?;
        // Only an admin key can sign a new grant by itself.
        let renew: Option<restore::Renew> = self.admin.as_ref().map(|_| {
            let (v, a) = (Arc::clone(self), *agent);
            let f: restore::Renew = Arc::new(move || {
                let (v, a) = (Arc::clone(&v), a);
                Box::pin(async move {
                    if let Ok(mut g) = v.grants.lock() {
                        g.remove(&a);
                    }
                    v.grant(&a).await.map(|g| g.0)
                })
            });
            f
        });
        Ok((
            Fetcher {
                rt,
                sources: vec![Source::Grant {
                    address: self.dr_address.clone(),
                    client: self.client().await?,
                    grant_id: Arc::new(Mutex::new(grant_id)),
                    renew,
                }],
            },
            snaps,
        ))
    }
}

impl Viewer {
    /// Takes a grant signed elsewhere (base64 of an `OpenReadReq`); returns
    /// the machine it is for.
    pub fn paste_grant(&self, blob: &str) -> Result<[u8; 32], Error> {
        use base64::Engine;
        let b = base64::engine::general_purpose::STANDARD
            .decode(blob.trim())
            .map_err(|_| Error::Usage("not a grant (base64)".into()))?;
        let req = <soor_proto::v1::OpenReadReq as prost::Message>::decode(b.as_slice())
            .map_err(|_| Error::Usage("not a grant".into()))?;
        let read =
            <soor_proto::v1::CatalogueRead as prost::Message>::decode(req.payload.as_slice())
                .map_err(|_| Error::Usage("not a grant".into()))?;
        let agent: [u8; 32] = read
            .agent
            .and_then(|n| n.id.try_into().ok())
            .ok_or_else(|| Error::Usage("not a grant".into()))?;
        if let Ok(mut m) = self.pasted.lock() {
            m.insert(agent, req);
        }
        if let Ok(mut g) = self.grants.lock() {
            g.remove(&agent);
        }
        Ok(agent)
    }
}

/// A snapshot's root and the system that wrote it.
pub fn open_snapshot(
    ring: &KeyRing,
    fetch: &Fetcher,
    s: &soor_proto::v1::SnapshotInfo,
) -> Result<(ChunkPtr, SourceOs, Vec<String>), Error> {
    let root = s
        .root
        .as_ref()
        .and_then(|r| ChunkPtr::try_from(r).ok())
        .ok_or(Error::Protocol("snapshot without a root"))?;
    let rec = s
        .snapshot_record
        .as_ref()
        .and_then(|r| ChunkPtr::try_from(r).ok())
        .ok_or(Error::Protocol("snapshot without a record"))?;
    let record = ring.open_snapshot_record(&fetch.one(&rec)?)?;
    let os = SourceOs::of_record(record.os, &record.folders);
    Ok((root, os, record.folders))
}

/// Walks `path` (raw catalogue names) from `root`: the entries of the
/// folder there, and the source path the names stand for.
pub fn list(
    ring: &KeyRing,
    fetch: &Fetcher,
    root: &ChunkPtr,
    path: &[Vec<u8>],
    os: SourceOs,
) -> Result<(Vec<Entry>, Option<PathBuf>), Error> {
    let mut tree = *root;
    let mut source: Option<PathBuf> = None;
    for name in path {
        let entries = ring.read_dir(&tree, |id| fetch.one(id))?;
        let e = entries
            .into_iter()
            .find(|e| e.name == *name)
            .ok_or_else(|| Error::Usage("no such folder in this snapshot".into()))?;
        source = Some(source_of(source.as_deref(), &e.name, os));
        tree = e
            .subtree
            .as_ref()
            .and_then(|s| ChunkPtr::try_from(s).ok())
            .ok_or_else(|| Error::Usage("not a folder".into()))?;
    }
    Ok((ring.read_dir(&tree, |id| fetch.one(id))?, source))
}

/// The source path of `name` under `parent` (as restores name it).
pub fn source_of(parent: Option<&Path>, name: &[u8], os: SourceOs) -> PathBuf {
    let n = meta::name_from(name, os).unwrap_or_default();
    match parent {
        None => restore::foreign_root(&n, os),
        Some(p) => p.join(meta::safe_component(&n, os)),
    }
}

/// Restores the subtree at `path` (or everything) into `target`; returns
/// the report and the items planned.
pub fn restore_into(
    ring: &KeyRing,
    fetch: &Fetcher,
    root: &ChunkPtr,
    path: &[Vec<u8>],
    os: SourceOs,
    target: &Path,
    security: bool,
) -> Result<(restore::Report, Vec<restore::Item>), Error> {
    let mut scope = Vec::new();
    let mut source: Option<PathBuf> = None;
    for name in path {
        source = Some(source_of(source.as_deref(), name, os));
    }
    if let Some(s) = source {
        scope.push(s);
    }
    let items = restore::plan_from(
        ring,
        fetch,
        root,
        &scope,
        &Target::Into(target.to_path_buf()),
        os,
    )?;
    let r = restore::Restorer {
        ring,
        fetch,
        existing: restore::Existing::KeepBoth,
        dry_run: false,
        stamp: crate::client::now_ms().to_string(),
        source_os: os,
        numeric_ids: true,
        meta_dir: None,
        security,
        progress: None,
        fs: &crate::restorefs::DIRECT,
    }
    .run(&items);
    Ok((r, items))
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{0}</title><style>body{{font:14px system-ui,sans-serif;margin:16px}}td,th{{padding:3px 8px;text-align:left;border-bottom:1px solid #ddd}}table{{border-collapse:collapse}}</style></head><body><h1>{0}</h1>{body}</body></html>",
        esc(title)
    )
}

type Body = Full<Bytes>;

fn reply(code: StatusCode, ty: &str, body: impl Into<Bytes>) -> Response<Body> {
    let mut r = Response::new(Full::new(body.into()));
    *r.status_mut() = code;
    for (k, v) in [
        ("content-type", ty),
        (
            "content-security-policy",
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'",
        ),
        ("x-frame-options", "DENY"),
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
    ] {
        if let Ok(v) = v.parse() {
            r.headers_mut().insert(k, v);
        }
    }
    r
}

fn query(q: &str, key: &str) -> Option<String> {
    q.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == key).then(|| url_decode(v))
    })
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b.get(i) {
            Some(b'+') => out.push(b' '),
            Some(b'%') => match b
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                Some(v) => {
                    out.push(v);
                    i += 2;
                }
                None => out.push(b'%'),
            },
            Some(c) => out.push(*c),
            None => {}
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_path(p: &str) -> Result<Vec<Vec<u8>>, Error> {
    p.split('/')
        .filter(|x| !x.is_empty())
        .map(|x| hex::decode(x).map_err(|_| Error::Usage("bad path".into())))
        .collect()
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    let mut b = [0u8; 32];
    hex::decode_to_slice(s, &mut b).ok().map(|()| b)
}

/// Answers one request (blocking work runs on the blocking pool).
pub async fn handle(v: Arc<Viewer>, req: Request<Incoming>) -> Response<Body> {
    let path = req.uri().path().to_owned();
    let q = req.uri().query().unwrap_or("").to_owned();
    // The secret comes once in the URL and is then kept in a cookie.
    let cookie_ok = req
        .headers()
        .get_all(hyper::header::COOKIE)
        .iter()
        .filter_map(|c| c.to_str().ok())
        .flat_map(|c| c.split(';'))
        .any(|c| c.trim() == format!("soor_ui={}", v.secret));
    if query(&q, "k").as_deref() == Some(v.secret.as_str()) {
        let mut r = reply(StatusCode::SEE_OTHER, "text/plain", "");
        for (k, val) in [
            ("location", "/".to_owned()),
            (
                "set-cookie",
                format!("soor_ui={}; HttpOnly; SameSite=Strict; Path=/", v.secret),
            ),
        ] {
            if let Ok(val) = val.parse() {
                r.headers_mut().insert(k, val);
            }
        }
        return r;
    }
    if !cookie_ok {
        return reply(
            StatusCode::FORBIDDEN,
            "text/plain",
            "open the address soor ui printed",
        );
    }
    let method = req.method().clone();
    let body = if method == Method::POST {
        match Limited::new(req.into_body(), 64 * 1024).collect().await {
            Ok(b) => String::from_utf8_lossy(&b.to_bytes()).into_owned(),
            Err(_) => return reply(StatusCode::PAYLOAD_TOO_LARGE, "text/plain", "too large"),
        }
    } else {
        String::new()
    };
    let rt = tokio::runtime::Handle::current();
    let r = route(&v, &method, &path, &q, &body, rt).await;
    match r {
        Ok(r) => r,
        Err(e) => reply(
            StatusCode::BAD_GATEWAY,
            "text/html; charset=utf-8",
            page(
                "Error",
                &format!(
                    "<p>{}</p><p><a href=\"/\">Back</a></p>",
                    esc(&e.to_string())
                ),
            ),
        ),
    }
}

async fn route(
    v: &Arc<Viewer>,
    method: &Method,
    path: &str,
    q: &str,
    body: &str,
    rt: tokio::runtime::Handle,
) -> Result<Response<Body>, Error> {
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    let html = "text/html; charset=utf-8";
    match (method, parts.as_slice()) {
        (&Method::GET, [""]) => {
            let rows: String = v
                .machines()
                .await?
                .iter()
                .map(|(n, h)| {
                    format!(
                        "<tr><td><a href=\"/m/{0}\">{1}</a></td><td><code>{0}</code></td></tr>",
                        hex::encode(n),
                        esc(h)
                    )
                })
                .collect();
            Ok(reply(
                StatusCode::OK,
                html,
                page("Machines", &format!("<table>{rows}</table>")),
            ))
        }
        (&Method::GET, ["m", agent]) => {
            let a = hex32(agent).ok_or(Error::Usage("bad machine".into()))?;
            let (_, snaps) = v.grant(&a).await?;
            let mut snaps = snaps;
            snaps.sort_by_key(|s| {
                std::cmp::Reverse(s.committed_at.as_ref().map_or(0, |h| h.wall_ms))
            });
            let rows: String = snaps
                .iter()
                .filter(|s| s.kind == 0)
                .map(|s| {
                    let t = s.committed_at.as_ref().map_or(0, |h| h.wall_ms);
                    let when = jiff::Timestamp::from_millisecond(i64::try_from(t).unwrap_or(0)).map(|x| x.to_string()).unwrap_or_default();
                    format!("<tr><td><a href=\"/m/{agent}/{0}\">{0}</a></td><td>{1}</td><td>{2}</td></tr>", hex::encode(&s.snapshot_id), esc(&when), if s.partial { "partial" } else { "" })
                })
                .collect();
            Ok(reply(
                StatusCode::OK,
                html,
                page(
                    "Snapshots",
                    &format!("<p><a href=\"/\">Machines</a></p><table>{rows}</table>"),
                ),
            ))
        }
        (_, ["m", agent, snap, rest @ ..]) => {
            let a = hex32(agent).ok_or(Error::Usage("bad machine".into()))?;
            let (fetch, snaps) = v.fetcher(&a, rt.clone()).await?;
            let s = snaps
                .into_iter()
                .find(|s| hex::encode(&s.snapshot_id) == *snap)
                .ok_or(Error::Usage("no such snapshot".into()))?;
            let p = parse_path(&if method == Method::POST {
                query(body, "p").unwrap_or_default()
            } else {
                query(q, "p").unwrap_or_default()
            })?;
            let v2 = Arc::clone(v);
            let (agent, snap) = ((*agent).to_owned(), (*snap).to_owned());
            let action = rest.first().map(|x| (*x).to_owned());
            let target = query(body, "target");
            let method = method.clone();
            tokio::task::spawn_blocking(move || -> Result<Response<Body>, Error> {
                let (root, os, folders) = open_snapshot(&v2.ring, &fetch, &s)?;
                match (method, action.as_deref()) {
                    (Method::GET, None) => {
                        let (entries, _) = list(&v2.ring, &fetch, &root, &p, os)?;
                        let here: String = p.iter().map(hex::encode).collect::<Vec<_>>().join("/");
                        let rows: String = entries
                            .iter()
                            .map(|e| {
                                let name = meta::name_from(&e.name, os).map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                                let sub = if here.is_empty() { hex::encode(&e.name) } else { format!("{here}/{}", hex::encode(&e.name)) };
                                if e.r#type == Type::Dir as i32 {
                                    format!("<tr><td><a href=\"/m/{agent}/{snap}?p={sub}\">{}/</a></td><td></td></tr>", esc(&name))
                                } else {
                                    format!("<tr><td><a href=\"/m/{agent}/{snap}/get?p={sub}\">{}</a></td><td>{}</td></tr>", esc(&name), e.size)
                                }
                            })
                            .collect();
                        let up = p.len().checked_sub(1).map(|n| p.iter().take(n).map(hex::encode).collect::<Vec<_>>().join("/"));
                        let nav = match up {
                            Some(u) => format!("<a href=\"/m/{agent}/{snap}?p={u}\">Up</a>"),
                            None => format!("<a href=\"/m/{agent}\">Snapshots</a> · folders: {}", esc(&folders.join(", "))),
                        };
                        let form = format!("<form method=\"post\" action=\"/m/{agent}/{snap}/restore\"><input type=\"hidden\" name=\"p\" value=\"{here}\"><label>Restore this folder into <input name=\"target\" size=\"50\" placeholder=\"a local directory\"></label> <button>Restore</button></form>");
                        Ok(reply(StatusCode::OK, html, page("Files", &format!("<p>{nav}</p>{form}<table>{rows}</table>"))))
                    }
                    (Method::GET, Some("get")) => {
                        let tmp = std::env::temp_dir().join(format!("soor-ui-{}", hex::encode(p.concat()).get(..16).unwrap_or("x")));
                        let _ = std::fs::remove_dir_all(&tmp);
                        let (r, items) = restore_into(&v2.ring, &fetch, &root, &p, os, &tmp, false)?;
                        let item = items.iter().find(|i| i.entry.r#type == Type::File as i32);
                        let out = item.and_then(|i| std::fs::read(&i.dest).ok());
                        let _ = std::fs::remove_dir_all(&tmp);
                        let (Some(bytes), true) = (out, r.failed.is_empty()) else {
                            return Err(Error::Restore("the file could not be restored".into()));
                        };
                        let name = p.last().and_then(|n| meta::name_from(n, os)).map(|n| n.to_string_lossy().replace('"', "_")).unwrap_or_default();
                        let mut resp = reply(StatusCode::OK, "application/octet-stream", bytes);
                        if let Ok(h) = format!("attachment; filename=\"{name}\"").parse() {
                            resp.headers_mut().insert("content-disposition", h);
                        }
                        Ok(resp)
                    }
                    (Method::POST, Some("restore")) => {
                        let target = PathBuf::from(target.unwrap_or_default());
                        if !target.is_absolute() {
                            return Err(Error::Usage("the target must be an absolute path".into()));
                        }
                        let (r, _) = restore_into(&v2.ring, &fetch, &root, &p, os, &target, true)?;
                        let failed: String = r.failed.iter().take(20).map(|(p, e)| format!("<li>{}: {}</li>", esc(&p.display().to_string()), esc(&e.to_string()))).collect();
                        Ok(reply(StatusCode::OK, html, page("Restored", &format!(
                            "<p>{} files restored into {} ({} verified, {} failed).</p><ul>{failed}</ul><p><a href=\"/m/{agent}/{snap}\">Back</a></p>",
                            r.restored, esc(&target.display().to_string()), r.verified, r.failed.len()
                        ))))
                    }
                    _ => Ok(reply(StatusCode::NOT_FOUND, "text/plain", "not found")),
                }
            })
            .await
            .map_err(|_| Error::Protocol("viewer task failed"))?
        }
        _ => Ok(reply(StatusCode::NOT_FOUND, "text/plain", "not found")),
    }
}

/// Serves the viewer on `listener` (loopback) until `shutdown`.
pub async fn serve(
    v: Arc<Viewer>,
    listener: tokio::net::TcpListener,
    shutdown: impl std::future::Future<Output = ()>,
) {
    tokio::pin!(shutdown);
    loop {
        let (stream, _) = tokio::select! {
            () = &mut shutdown => return,
            r = listener.accept() => match r { Ok(s) => s, Err(_) => continue },
        };
        let v = Arc::clone(&v);
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req| {
                let v = Arc::clone(&v);
                async move { Ok::<_, std::convert::Infallible>(handle(v, req).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                .await;
        });
    }
}
