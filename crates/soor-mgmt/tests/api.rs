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
    let m = Arc::new(Mgmt {
        data: mdata.path().to_path_buf(),
        key,
        clusters: vec![ClusterConfig {
            name: "main".into(),
            dr: vec![DrConfig {
                address: peer_addr.to_string(),
                node_id: hex::encode(dr_id),
            }],
        }],
    });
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
    let token = soor_mgmt::create_token(mdata.path(), "ci").unwrap();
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
