//! The management against a real DR: approval, the view, REST with tokens,
//! forwarding an admin-signed action.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::sync::Arc;

use soor_dr::admin::AdminConn;
use soor_dr::admin_cli as cli;
use soor_dr::{Listeners, cluster};
use soor_log::entry::types;
use soor_mgmt::{ClusterConfig, DrConfig, Mgmt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const RP: &str = "manage.test";
const ORIGIN: &str = "https://manage.test";

/// Sends one HTTP/1.1 request; returns (status, body).
async fn http(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> (u16, String) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out).to_string();
    let status = text[9..12].parse().unwrap();
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    (status, body)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_approved_management_shows_the_cluster_and_forwards_signed_actions() {
    // One DR with an admin.
    let data = tempfile::tempdir().unwrap();
    soor_dr::init(data.path(), soor_dr::system_now()()).unwrap();
    let peers = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peers.local_addr().unwrap();
    cluster::init(data.path(), &peer_addr.to_string(), soor_dr::system_now()()).unwrap();
    let cfg = soor_store::store::StoreConfig {
        reserve: Some(0),
        cleanup: false,
        ..Default::default()
    };
    let (dr, dr_id) = soor_dr::open(data.path(), cfg, soor_dr::system_now()).unwrap();
    let backup = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let path = data.path().to_path_buf();
    let dr_task = tokio::spawn(async move {
        soor_dr::serve_all(
            dr,
            Listeners {
                backup,
                agent_tls: false,
                data: None,
                peers: Some(peers),
                admin: Some((admin, path)),
            },
            async {
                let _ = stop_rx.await;
            },
        )
        .await
        .unwrap();
    });
    let k = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let setup = AdminConn::connect(data.path(), admin_addr)
        .await
        .unwrap()
        .setup_code()
        .await
        .unwrap()
        .code;
    let control = || async { cli::Conn::connect(peer_addr, dr_id).await.unwrap() };
    let p = cli::admins_initialized(
        &k,
        "first",
        &ed25519_dalek::SigningKey::from_bytes(&[99; 32]),
    );
    let sig = cli::sign(&k, types::ADMINS_INITIALIZED, vec![], &p).unwrap();
    control()
        .await
        .submit(types::ADMINS_INITIALIZED, p, vec![sig], &setup, "")
        .await
        .unwrap();

    // The management, not yet approved: the DR refuses it.
    let mdata = tempfile::tempdir().unwrap();
    let key = soor_mgmt::init(mdata.path()).unwrap();
    let pk = key.public_key();
    let m = Arc::new(Mgmt::new(
        mdata.path().to_path_buf(),
        key,
        vec![ClusterConfig {
            name: "main".into(),
            dr: vec![DrConfig {
                address: peer_addr.to_string(),
                node_id: hex::encode(dr_id),
            }],
        }],
        RP,
        ORIGIN,
    ));
    let e = m.view("main").await.unwrap_err().0;
    assert!(e.contains("not an approved management"), "{e}");

    let p = cli::management_approved(&pk, "mgmt1");
    let sig = cli::sign(&k, types::MANAGEMENT_APPROVED, vec![], &p).unwrap();
    control()
        .await
        .submit(types::MANAGEMENT_APPROVED, p, vec![sig], "", "")
        .await
        .unwrap();
    let v = m.view("main").await.unwrap();
    assert_eq!(v["drs"].as_array().unwrap().len(), 1);
    assert_eq!(v["licence"]["standing"], "free");
    assert_eq!(v["admins"][0]["name"], "first");

    // REST.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (htx, hrx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(soor_mgmt::serve(Arc::clone(&m), listener, None, async {
        let _ = hrx.await;
    }));
    let (code, _) = http(addr, "GET", "/api/v1/clusters", None, "").await;
    assert_eq!(code, 401);
    let (code, _) = http(addr, "GET", "/api/v1/clusters", Some("soor_wrong"), "").await;
    assert_eq!(code, 401);
    let token = soor_mgmt::create_token(mdata.path(), "ci", "admin").unwrap();
    let viewer = soor_mgmt::create_token(mdata.path(), "dashboard", "viewer").unwrap();
    let stored = std::fs::read_to_string(mdata.path().join("tokens.json")).unwrap();
    assert!(!stored.contains(&token), "only the hash is stored");
    let (code, body) = http(addr, "GET", "/api/v1/clusters", Some(&token), "").await;
    assert_eq!(code, 200, "{body}");
    assert!(body.contains("\"reachable\":true"), "{body}");
    let (code, body) = http(addr, "GET", "/api/v1/clusters/main", Some(&token), "").await;
    assert_eq!(code, 200, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["cluster_id"].as_str().unwrap().len(), 32);
    let (code, _) = http(addr, "GET", "/api/v1/clusters/nope", Some(&token), "").await;
    assert_eq!(code, 502);

    // A viewer sees the cluster but cannot forward actions or read requests.
    let (code, _) = http(addr, "GET", "/api/v1/clusters/main", Some(&viewer), "").await;
    assert_eq!(code, 200);
    // Metrics for a scraper with a viewer token; none without one.
    let (code, body) = http(addr, "GET", "/metrics", Some(&viewer), "").await;
    assert_eq!(code, 200, "{body}");
    assert!(
        body.contains(
            "soor_up{cluster=\"main\"} 1
"
        ),
        "{body}"
    );
    assert!(body.contains("# TYPE soor_agent_snapshots gauge"), "{body}");
    let (code, _) = http(addr, "GET", "/metrics", None, "").await;
    assert_eq!(code, 303, "no token: off to sign in");
    let (code, _) = http(
        addr,
        "POST",
        "/api/v1/clusters/main/submit",
        Some(&viewer),
        "{}",
    )
    .await;
    assert_eq!(code, 403);
    let (code, _) = http(
        addr,
        "GET",
        "/api/v1/clusters/main/requests",
        Some(&viewer),
        "",
    )
    .await;
    assert_eq!(code, 403);

    // An admin-signed action forwarded; a tampered one refused by the DR.
    use base64::Engine;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let p = cli::setting("update.version", "9.9.9");
    let sig = cli::sign(&k, types::SETTING_CHANGED, vec![], &p).unwrap();
    let bad = cli::setting("update.version", "6.6.6");
    let req = |payload: &[u8]| {
        serde_json::json!({"entry_type": "SettingChanged", "payload": b64(payload), "admin_sigs": [b64(&sig)]}).to_string()
    };
    let (code, body) = http(
        addr,
        "POST",
        "/api/v1/clusters/main/submit",
        Some(&token),
        &req(&bad),
    )
    .await;
    assert_eq!(code, 400, "{body}");
    let (code, body) = http(
        addr,
        "POST",
        "/api/v1/clusters/main/submit",
        Some(&token),
        &req(&p),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(m.view("main").await.unwrap()["update_version"], "9.9.9");
    let (code, body) = http(
        addr,
        "GET",
        "/api/v1/clusters/main/requests",
        Some(&token),
        "",
    )
    .await;
    assert_eq!(code, 200, "{body}");

    // The HTML view, and a revoked token.
    let (code, body) = http(addr, "GET", "/clusters/main", Some(&token), "").await;
    assert_eq!(code, 200);
    assert!(body.contains("<h2>DRs</h2>"), "{body}");
    assert!(soor_mgmt::revoke_token(mdata.path(), "ci").unwrap());
    let (code, _) = http(addr, "GET", "/api/v1/clusters", Some(&token), "").await;
    assert_eq!(code, 401);

    // Revoked by an admin: the DR refuses it again.
    let node = *blake3::hash(&pk).as_bytes();
    let p = cli::management_revoked(&node, "test");
    let sig = cli::sign(&k, types::MANAGEMENT_REVOKED, vec![], &p).unwrap();
    control()
        .await
        .submit(types::MANAGEMENT_REVOKED, p, vec![sig], "", "")
        .await
        .unwrap();
    assert!(m.view("main").await.is_err());

    let _ = htx.send(());
    server.await.unwrap();
    let _ = stop_tx.send(());
    dr_task.await.unwrap();
}

/// One HTTP/1.1 request with an optional session cookie; (status, headers, body).
async fn http2(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: &str,
) -> (u16, String, String) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let c = cookie
        .map(|c| format!("Cookie: {c}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\n{c}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out).to_string();
    let status = text[9..12].parse().unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (status, head.to_owned(), body.to_owned())
}

/// A software passkey: Ed25519 key and credential ID.
struct Passkey {
    key: ed25519_dalek::SigningKey,
    id: Vec<u8>,
    /// Signature counter: goes up with every assertion, as authenticators do.
    count: std::cell::Cell<u32>,
}

fn b64url(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn cbor(major: u8, n: usize) -> Vec<u8> {
    if n < 24 {
        vec![(major << 5) | n as u8]
    } else if n < 256 {
        vec![(major << 5) | 24, n as u8]
    } else {
        let mut v = vec![(major << 5) | 25];
        v.extend((n as u16).to_be_bytes());
        v
    }
}

impl Passkey {
    fn new(seed: u8) -> Self {
        Self {
            key: ed25519_dalek::SigningKey::from_bytes(&[seed; 32]),
            id: vec![seed; 20],
            count: std::cell::Cell::new(0),
        }
    }

    /// The browser's registration result, as JSON for /api/v1/passkey.
    fn registration(&self) -> String {
        use sha2::Digest;
        let mut cose = cbor(5, 4);
        cose.extend([0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21]);
        cose.extend(cbor(2, 32));
        cose.extend(self.key.verifying_key().to_bytes());
        let mut auth = sha2::Sha256::digest(RP.as_bytes()).to_vec();
        auth.push(0x45);
        auth.extend([0u8; 4 + 16]);
        auth.extend((self.id.len() as u16).to_be_bytes());
        auth.extend(&self.id);
        auth.extend(cose);
        let mut att = cbor(5, 1);
        att.extend(cbor(3, 8));
        att.extend(b"authData");
        att.extend(cbor(2, auth.len()));
        att.extend(auth);
        let client =
            format!(r#"{{"type":"webauthn.create","challenge":"AA","origin":"{ORIGIN}"}}"#);
        serde_json::json!({"attestation_object": b64url(&att), "client_data_json": b64url(client.as_bytes())}).to_string()
    }

    /// A WebAuthn assertion over `challenge`, as the JSON fields.
    fn sign(&self, challenge: &[u8]) -> serde_json::Value {
        use ed25519_dalek::Signer;
        use sha2::Digest;
        let mut auth = sha2::Sha256::digest(RP.as_bytes()).to_vec();
        auth.push(0x05);
        self.count.set(self.count.get() + 1);
        auth.extend(self.count.get().to_be_bytes());
        let client = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{ORIGIN}"}}"#,
            b64url(challenge)
        );
        let mut signed = auth.clone();
        signed.extend(sha2::Sha256::digest(client.as_bytes()));
        serde_json::json!({
            "credential_id": b64url(&self.id),
            "authenticator_data": b64url(&auth),
            "client_data_json": b64url(client.as_bytes()),
            "signature": b64url(&self.key.sign(&signed).to_bytes()),
        })
    }
}

/// Signs in with `pk`; returns the session cookie.
async fn sign_in(addr: std::net::SocketAddr, pk: &Passkey) -> Result<String, (u16, String)> {
    use base64::Engine;
    let (code, _, body) = http2(
        addr,
        "POST",
        "/api/v1/signin/start",
        None,
        r#"{"cluster":"main"}"#,
    )
    .await;
    assert_eq!(code, 200, "{body}");
    let s: serde_json::Value = serde_json::from_str(&body).unwrap();
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s["challenge"].as_str().unwrap())
        .unwrap();
    let mut finish = pk.sign(&challenge);
    finish["nonce"] = s["nonce"].clone();
    let (code, head, body) = http2(
        addr,
        "POST",
        "/api/v1/signin/finish",
        None,
        &finish.to_string(),
    )
    .await;
    if code != 200 {
        return Err((code, body));
    }
    let c = head
        .lines()
        .find_map(|l| l.strip_prefix("set-cookie: "))
        .unwrap();
    Ok(c.split(';').next().unwrap().to_owned())
}

#[tokio::test(flavor = "multi_thread")]
async fn people_sign_in_with_passkeys_and_their_role_decides_what_they_may_do() {
    use base64::Engine;
    let data = tempfile::tempdir().unwrap();
    soor_dr::init(data.path(), soor_dr::system_now()()).unwrap();
    let peers = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_addr = peers.local_addr().unwrap();
    cluster::init(data.path(), &peer_addr.to_string(), soor_dr::system_now()()).unwrap();
    let cfg = soor_store::store::StoreConfig {
        reserve: Some(0),
        cleanup: false,
        ..Default::default()
    };
    let (dr, dr_id) = soor_dr::open(data.path(), cfg, soor_dr::system_now()).unwrap();
    let backup = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let path = data.path().to_path_buf();
    let dr_task = tokio::spawn(async move {
        soor_dr::serve_all(
            dr,
            Listeners {
                backup,
                agent_tls: false,
                data: None,
                peers: Some(peers),
                admin: Some((admin, path)),
            },
            async {
                let _ = stop_rx.await;
            },
        )
        .await
        .unwrap();
    });
    let k = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let setup = AdminConn::connect(data.path(), admin_addr)
        .await
        .unwrap()
        .setup_code()
        .await
        .unwrap()
        .code;
    let control = || async { cli::Conn::connect(peer_addr, dr_id).await.unwrap() };
    let submit = |kind: &'static str, p: Vec<u8>| {
        let sig = cli::sign(&k, kind, vec![], &p).unwrap();
        async move { control().await.submit(kind, p, vec![sig], "", "").await }
    };
    let p = cli::admins_initialized(
        &k,
        "first",
        &ed25519_dalek::SigningKey::from_bytes(&[99; 32]),
    );
    let sig = cli::sign(&k, types::ADMINS_INITIALIZED, vec![], &p).unwrap();
    control()
        .await
        .submit(types::ADMINS_INITIALIZED, p, vec![sig], &setup, "")
        .await
        .unwrap();
    let mdata = tempfile::tempdir().unwrap();
    let key = soor_mgmt::init(mdata.path()).unwrap();
    submit(
        types::MANAGEMENT_APPROVED,
        cli::management_approved(&key.public_key(), "m"),
    )
    .await
    .unwrap();
    let m = Arc::new(Mgmt::new(
        mdata.path().to_path_buf(),
        key,
        vec![ClusterConfig {
            name: "main".into(),
            dr: vec![DrConfig {
                address: peer_addr.to_string(),
                node_id: hex::encode(dr_id),
            }],
        }],
        RP,
        ORIGIN,
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (htx, hrx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(soor_mgmt::serve(Arc::clone(&m), listener, None, async {
        let _ = hrx.await;
    }));

    // Passkeys registered through the management's page.
    let register = |pk: &Passkey| {
        let body = pk.registration();
        async move {
            let (code, _, body) = http2(addr, "POST", "/api/v1/passkey", None, &body).await;
            assert_eq!(code, 200, "{body}");
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            soor_auth::passkey::decode_credential(v["passkey"].as_str().unwrap()).unwrap()
        }
    };
    let (auditor, viewer, adminpk, stranger) = (
        Passkey::new(11),
        Passkey::new(12),
        Passkey::new(13),
        Passkey::new(14),
    );
    let ca = register(&auditor).await;
    let cv = register(&viewer).await;
    let cadm = register(&adminpk).await;
    let (aud_id, p) = cli::user_added("Audrey", 2, &[ca]).unwrap();
    submit(types::USER_ADDED, p).await.unwrap();
    let (_, p) = cli::user_added("Vic", 1, &[cv]).unwrap();
    submit(types::USER_ADDED, p).await.unwrap();
    submit(
        types::ADMIN_ADDED,
        cli::admin_with_passkeys(None, &[cadm], "Ada"),
    )
    .await
    .unwrap();

    // Unknown passkeys do not sign in; pages send strangers to sign in.
    assert!(sign_in(addr, &stranger).await.is_err());
    let (code, head, _) = http2(addr, "GET", "/clusters/main", None, "").await;
    assert_eq!(code, 303);
    assert!(head.contains("location: /signin"), "{head}");

    // The auditor reads and exports the audit log; the export is logged.
    let a = sign_in(addr, &auditor).await.unwrap();
    let (code, _, body) = http2(addr, "GET", "/api/v1/clusters/main/audit", Some(&a), "").await;
    assert_eq!(code, 200, "{body}");
    let entries: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(
        entries
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "UserAdded")
    );
    let (code, _, csv) = http2(
        addr,
        "GET",
        "/api/v1/clusters/main/audit?format=csv&kind=AuditExported",
        Some(&a),
        "",
    )
    .await;
    assert_eq!(code, 200);
    assert!(csv.starts_with("time_ms,dr,seq,kind"), "{csv}");
    assert!(
        csv.contains(&hex::encode(aud_id)),
        "the first export names the auditor: {csv}"
    );
    // The auditor sees requests but signs nothing.
    let (code, _, _) = http2(addr, "GET", "/clusters/main/requests", Some(&a), "").await;
    assert_eq!(code, 200);
    let (code, _, _) = http2(
        addr,
        "POST",
        "/api/v1/clusters/main/action/prepare",
        Some(&a),
        r#"{"action":"approve","request_id":"00000000000000000000000000000000"}"#,
    )
    .await;
    assert_eq!(code, 400);

    // A viewer: views only.
    let v = sign_in(addr, &viewer).await.unwrap();
    let (code, _, body) = http2(addr, "GET", "/clusters/main", Some(&v), "").await;
    assert_eq!(code, 200);
    assert!(
        body.contains("Audrey") && !body.contains("Audit log</a>"),
        "{body}"
    );
    let (code, _, _) = http2(addr, "GET", "/api/v1/clusters/main/audit", Some(&v), "").await;
    assert_eq!(code, 403);

    // An admin approves a request with a passkey, through the dashboard.
    let (rid, p) = cli::request(
        types::SETTING_CHANGED,
        cli::setting("cluster.time_zone", "Europe/Berlin"),
        "move",
    )
    .unwrap();
    submit(types::REQUEST_CREATED, p).await.unwrap();
    let ad = sign_in(addr, &adminpk).await.unwrap();
    let body = serde_json::json!({"action": "approve", "request_id": hex::encode(rid)}).to_string();
    let (code, _, body) = http2(
        addr,
        "POST",
        "/api/v1/clusters/main/action/prepare",
        Some(&ad),
        &body,
    )
    .await;
    assert_eq!(code, 200, "{body}");
    let prep: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(prep["allow"][0], b64url(&adminpk.id));
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(prep["challenge"].as_str().unwrap())
        .unwrap();
    let mut fin = adminpk.sign(&challenge);
    fin["action"] = prep["action"].clone();
    // Signed by another passkey: the DR refuses it.
    let mut wrong = auditor.sign(&challenge);
    wrong["action"] = prep["action"].clone();
    let (code, _, _) = http2(
        addr,
        "POST",
        "/api/v1/clusters/main/action/finish",
        Some(&ad),
        &wrong.to_string(),
    )
    .await;
    assert_eq!(code, 400);
    let body = serde_json::json!({"action": "approve", "request_id": hex::encode(rid)}).to_string();
    let (_, _, body) = http2(
        addr,
        "POST",
        "/api/v1/clusters/main/action/prepare",
        Some(&ad),
        &body,
    )
    .await;
    let prep: serde_json::Value = serde_json::from_str(&body).unwrap();
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(prep["challenge"].as_str().unwrap())
        .unwrap();
    let mut fin2 = adminpk.sign(&challenge);
    fin2["action"] = prep["action"].clone();
    drop(fin);
    let (code, _, body) = http2(
        addr,
        "POST",
        "/api/v1/clusters/main/action/finish",
        Some(&ad),
        &fin2.to_string(),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    let reqs = m.requests("main").await.unwrap();
    let r = reqs
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["request_id"] == hex::encode(rid))
        .unwrap();
    assert!(
        r["approvals"].as_u64().unwrap() >= 1 || r["state"] == "executed",
        "{r}"
    );

    // More dashboard actions: a role change, a removal, a setting as a request.
    let act = |body: serde_json::Value| {
        let ad = ad.clone();
        let adminpk = &adminpk;
        async move {
            let (code, _, b) = http2(
                addr,
                "POST",
                "/api/v1/clusters/main/action/prepare",
                Some(&ad),
                &body.to_string(),
            )
            .await;
            assert_eq!(code, 200, "{b}");
            let prep: serde_json::Value = serde_json::from_str(&b).unwrap();
            let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(prep["challenge"].as_str().unwrap())
                .unwrap();
            let mut fin = adminpk.sign(&challenge);
            fin["action"] = prep["action"].clone();
            let (code, _, b) = http2(
                addr,
                "POST",
                "/api/v1/clusters/main/action/finish",
                Some(&ad),
                &fin.to_string(),
            )
            .await;
            (code, b)
        }
    };
    let vic = m.view("main").await.unwrap()["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["name"] == "Vic")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (code, b) =
        act(serde_json::json!({"action": "user-role", "user": vic, "role": "auditor"})).await;
    assert_eq!(code, 200, "{b}");
    let users = m.view("main").await.unwrap()["users"].clone();
    assert!(
        users
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["name"] == "Vic" && u["role"] == "auditor"),
        "{users}"
    );
    let (code, b) =
        act(serde_json::json!({"action": "user-remove", "user": vic, "reason": "left"})).await;
    assert_eq!(code, 200, "{b}");
    assert!(
        sign_in(addr, &viewer).await.is_err(),
        "a removed user cannot sign in"
    );
    // Their open session ends at the next lookup.
    let (code, _, _) = http2(addr, "GET", "/api/v1/clusters/main", Some(&v), "").await;
    assert_eq!(code, 200);
    m.recheck_sessions();
    let (code, _, _) = http2(addr, "GET", "/api/v1/clusters/main", Some(&v), "").await;
    assert_eq!(code, 401);
    let before = m.requests("main").await.unwrap().as_array().unwrap().len();
    let (code, b) = act(serde_json::json!({"action": "setting", "key": "update.soak_days", "value": "3", "as_request": "on", "reason": "faster"})).await;
    assert_eq!(code, 200, "{b}");
    assert_eq!(
        m.requests("main").await.unwrap().as_array().unwrap().len(),
        before + 1
    );
    // Unknown enrollment codes are refused before anything is signed.
    let (code, _, b) = http2(
        addr,
        "POST",
        "/api/v1/clusters/main/action/prepare",
        Some(&ad),
        r#"{"action":"agent-approve","code":"ABCD-1234"}"#,
    )
    .await;
    assert_eq!(code, 400);
    assert!(b.contains("no machine is waiting"), "{b}");
    // The cluster page offers the forms to admins only.
    let (_, _, page) = http2(addr, "GET", "/clusters/main", Some(&ad), "").await;
    assert!(page.contains("data-action=\"dr-approve\""), "{page}");
    let (_, _, page) = http2(addr, "GET", "/clusters/main", Some(&a), "").await;
    assert!(!page.contains("act-form"));

    // A restore requested from the dashboard, signed with the passkey.
    let agent = soor_core::NodeKey::from_seed(&[77; 32]);
    let p = prost::Message::encode_to_vec(&soor_log::pb::AgentApproved {
        node: Some(soor_core::catalogue::pb::NodeId {
            id: agent.node_id().to_vec(),
        }),
        public_key: agent.public_key().to_vec(),
        hostname: "fileserver".into(),
        ..Default::default()
    });
    submit(types::AGENT_APPROVED, p).await.unwrap();
    let body = serde_json::json!({
        "action": "restore",
        "agent": hex::encode(agent.node_id()),
        "snapshot": "00112233445566778899aabbccddeeff",
        "target": "/srv/restored",
        "paths": "/srv/data
    ",
    })
    .to_string();
    let (code, _, body) = http2(
        addr,
        "POST",
        "/api/v1/clusters/main/action/prepare",
        Some(&ad),
        &body,
    )
    .await;
    assert_eq!(code, 200, "{body}");
    let prep: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(
        prep["summary"].as_str().unwrap().contains("/srv/restored"),
        "{prep}"
    );
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(prep["challenge"].as_str().unwrap())
        .unwrap();
    let mut fin = adminpk.sign(&challenge);
    fin["action"] = prep["action"].clone();
    let (code, _, body) = http2(
        addr,
        "POST",
        "/api/v1/clusters/main/action/finish",
        Some(&ad),
        &fin.to_string(),
    )
    .await;
    assert_eq!(code, 200, "{body}");
    let v = m.view("main").await.unwrap();
    assert_eq!(v["restores"][0]["state"], "requested", "{v}");
    assert_eq!(v["restores"][0]["target"], "/srv/restored");

    // A read grant for soor ui: signed with the passkey, handed out, and
    // accepted by the DR (which logs the read).
    let body =
        serde_json::json!({"action": "grant", "agent": hex::encode(agent.node_id())}).to_string();
    let (code, _, b) = http2(
        addr,
        "POST",
        "/api/v1/clusters/main/action/prepare",
        Some(&ad),
        &body,
    )
    .await;
    assert_eq!(code, 200, "{b}");
    let prep: serde_json::Value = serde_json::from_str(&b).unwrap();
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(prep["challenge"].as_str().unwrap())
        .unwrap();
    let mut fin = adminpk.sign(&challenge);
    fin["action"] = prep["action"].clone();
    let (code, _, b) = http2(
        addr,
        "POST",
        "/api/v1/clusters/main/action/finish",
        Some(&ad),
        &fin.to_string(),
    )
    .await;
    assert_eq!(code, 200, "{b}");
    let done: serde_json::Value = serde_json::from_str(&b).unwrap();
    let blob = base64::engine::general_purpose::STANDARD
        .decode(done["grant"].as_str().unwrap())
        .unwrap();
    let req = <soor_proto::v1::OpenReadReq as prost::Message>::decode(blob.as_slice()).unwrap();
    let mut ctl = soor_proto::v1::control_client::ControlClient::new(
        soor_dr::peer::channel(&soor_core::NodeKey::from_seed(&[5; 32]), peer_addr, dr_id)
            .await
            .unwrap(),
    );
    let r = ctl.open_read(req).await.unwrap().into_inner();
    assert_eq!(r.grant_id.len(), 16);

    // Signing out ends the session.
    let (code, _, _) = http2(addr, "POST", "/signout", Some(&ad), "").await;
    assert_eq!(code, 303);
    let (code, _, _) = http2(addr, "GET", "/api/v1/clusters/main", Some(&ad), "").await;
    assert_eq!(code, 401);

    let _ = htx.send(());
    server.await.unwrap();
    let _ = stop_tx.send(());
    dr_task.await.unwrap();
}
