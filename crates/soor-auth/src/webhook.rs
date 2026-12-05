//! Alert webhooks: an HTTP POST of a JSON body, signed with a per-target
//! shared secret.
//!
//! ```text
//! {version, event_id, type, severity (info|warning|critical), cluster_id,
//!  source {node, name}, time, summary, details}
//! X-Soor-Signature: hex(HMAC-SHA256(secret, body))
//! ```
//!
//! HTTPS is checked against the operating system's certificate store;
//! plain HTTP only to a loopback address (local relays, tests).

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use http_body_util::{BodyExt, Full};
use serde_json::json;
use sha2::Sha256;

/// One alert as webhooks receive it.
pub struct Event<'a> {
    pub event_id: &'a [u8; 16],
    pub kind: &'a str,
    pub severity: u32,
    pub cluster_id: &'a [u8],
    pub source: &'a [u8; 32],
    pub source_name: &'a str,
    pub time_ms: u64,
    pub summary: &'a str,
    /// JSON text (sent as JSON when it parses, else as a string).
    pub details: &'a str,
}

pub fn severity_name(s: u32) -> &'static str {
    match s {
        0 => "info",
        1 => "warning",
        _ => "critical",
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The request body.
pub fn body(e: &Event<'_>) -> Vec<u8> {
    let details = serde_json::from_str::<serde_json::Value>(e.details)
        .unwrap_or_else(|_| serde_json::Value::String(e.details.to_owned()));
    json!({
        "version": 1,
        "event_id": hex(e.event_id),
        "type": e.kind,
        "severity": severity_name(e.severity),
        "cluster_id": hex(e.cluster_id),
        "source": { "node": hex(e.source), "name": e.source_name },
        "time": e.time_ms,
        "summary": e.summary,
        "details": details,
    })
    .to_string()
    .into_bytes()
}

/// `X-Soor-Signature`: hex HMAC-SHA256 of the body.
pub fn signature(secret: &[u8], body: &[u8]) -> String {
    let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(secret) else {
        return String::new();
    };
    mac.update(body);
    hex(&mac.finalize().into_bytes())
}

/// Whether `signature` is right for `body` (for receivers and tests).
pub fn verify(secret: &[u8], body: &[u8], signature: &str) -> bool {
    let want = self::signature(secret, body);
    want.len() == signature.len()
        && want
            .bytes()
            .zip(signature.bytes())
            .fold(0u8, |a, (x, y)| a | (x ^ y))
            == 0
}

fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(c);
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// POSTs a signed body; Ok with the status when the receiver answered 2xx.
pub async fn post(url: &str, body: Vec<u8>, signature: &str) -> Result<u16, String> {
    tokio::time::timeout(Duration::from_secs(15), post_inner(url, body, signature))
        .await
        .map_err(|_| "timed out".to_owned())?
}

async fn post_inner(url: &str, body: Vec<u8>, signature: &str) -> Result<u16, String> {
    let uri: hyper::Uri = url.parse().map_err(|_| format!("bad URL {url}"))?;
    let host = uri.host().ok_or("URL without host")?.to_owned();
    let https = match uri.scheme_str() {
        Some("https") => true,
        Some("http") => false,
        _ => return Err("only http(s) URLs".into()),
    };
    let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let addr = tokio::net::lookup_host((bare, port))
        .await
        .map_err(|e| format!("{host}: {e}"))?
        .next()
        .ok_or_else(|| format!("{host}: no address"))?;
    if !https && !addr.ip().is_loopback() {
        return Err("plain http is allowed only to a loopback address".into());
    }
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| format!("{host}: {e}"))?;
    let path = uri.path_and_query().map_or("/", |p| p.as_str()).to_owned();
    let req = hyper::Request::post(path)
        .header(
            hyper::header::HOST,
            uri.authority().map_or(host.as_str(), |a| a.as_str()),
        )
        .header(hyper::header::CONTENT_TYPE, "application/json")
        .header(hyper::header::USER_AGENT, "soor-alerts/1")
        .header("x-soor-signature", signature)
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| e.to_string())?;
    let status = if https {
        let name =
            rustls_pki_types::ServerName::try_from(bare.to_owned()).map_err(|e| e.to_string())?;
        let tls = tokio_rustls::TlsConnector::from(tls_config()?)
            .connect(name, tcp)
            .await
            .map_err(|e| format!("TLS: {e}"))?;
        send(hyper_util::rt::TokioIo::new(tls), req).await?
    } else {
        send(hyper_util::rt::TokioIo::new(tcp), req).await?
    };
    if (200..300).contains(&status) {
        Ok(status)
    } else {
        Err(format!("the receiver answered {status}"))
    }
}

async fn send<T>(io: T, req: hyper::Request<Full<Bytes>>) -> Result<u16, String>
where
    T: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut s, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| e.to_string())?;
    let task = tokio::spawn(conn);
    let r = s.send_request(req).await.map_err(|e| e.to_string())?;
    let status = r.status().as_u16();
    let _ = r.into_body().collect().await;
    task.abort();
    Ok(status)
}
