//! `soor enroll`: asks a DR to admit this machine and fetches its
//! certificate once an admin approved it; renewal near expiry.

use std::io::Write;
use std::time::Duration;

use soor_auth::ca;
use soor_proto::v1::enroll_status_resp::State;
use soor_proto::v1::{EnrollReq, EnrollStatusReq, EnrollStatusResp};

use crate::Error;
use crate::client::{self, Dr, Identity};
use crate::config::Config;
use crate::state::StateDir;

/// How often `soor enroll` asks whether the agent was approved.
pub const POLL: Duration = Duration::from_secs(3);

/// The hostname this machine reports.
pub fn hostname() -> String {
    #[cfg(unix)]
    {
        nix::unistd::gethostname()
            .ok()
            .and_then(|h| h.into_string().ok())
            .unwrap_or_default()
    }
    #[cfg(not(unix))]
    {
        std::env::var("COMPUTERNAME").unwrap_or_default()
    }
}

/// Stores an approved enrollment: the certificate and the lineage.
fn store(resp: &EnrollStatusResp, id: &Identity, state: &StateDir) -> Result<(), Error> {
    check(resp, id)?;
    state.save_certificate(&resp.certificate, &resp.intermediate)?;
    if let Some(l) = resp
        .lineage
        .as_ref()
        .and_then(|n| <[u8; 32]>::try_from(n.id.as_slice()).ok())
        && l != id.node
    {
        state.set_lineage(&l)?;
    }
    Ok(())
}

fn check(resp: &EnrollStatusResp, id: &Identity) -> Result<(), Error> {
    let now = client::now_ms();
    let (leaf, _) = ca::check_chain(&resp.certificate, &resp.intermediate, &resp.root, now)
        .map_err(|e| Error::Enroll(format!("the DR sent a bad certificate: {e}")))?;
    if *blake3::hash(&leaf.public_key).as_bytes() != id.node {
        return Err(Error::Enroll(
            "the certificate is not for this machine".into(),
        ));
    }
    Ok(())
}

async fn status(dr: &mut Dr) -> Result<EnrollStatusResp, Error> {
    match dr.enroll.enroll_status(EnrollStatusReq {}).await {
        Ok(r) => Ok(r.into_inner()),
        Err(s) => Err(dr.status(s)),
    }
}

/// Asks the first reachable DR to enroll this machine. With an enrollment
/// `token` it is approved at once; otherwise it prints the code for the
/// admin and (with `wait`) waits for the approval. Stores the certificate
/// once approved; returns whether it did.
pub async fn enroll(
    cfg: &Config,
    state: &StateDir,
    wait: bool,
    token: Option<&str>,
    out: &mut dyn Write,
) -> Result<bool, Error> {
    let token = token
        .map(soor_auth::token::Token::decode)
        .transpose()
        .map_err(|e| Error::Enroll(e.to_string()))?;
    let mut id = Identity::load(cfg, state)?;
    if !id.is_tls() {
        return Err(Error::NoClusterFingerprint);
    }
    // Before a certificate: present the self-signed one for the node key.
    id.chain.clear();
    let mut dr = Dr::connect_first(&cfg.drs, &id).await?;
    let first = status(&mut dr).await?;
    if first.state == State::Approved as i32 {
        store(&first, &id, state)?;
        let _ = writeln!(out, "approved; certificate stored");
        return Ok(true);
    }
    if first.state == State::Revoked as i32 {
        return Err(Error::Enroll("an admin revoked this machine".into()));
    }
    let host = hostname();
    let req = EnrollReq {
        hostname: if host.is_empty() {
            "unknown".into()
        } else {
            host
        },
        token_id: token.as_ref().map(|t| t.id.to_vec()).unwrap_or_default(),
        token_signature: token
            .as_ref()
            .map(|t| t.sign(&id.public_key()).to_vec())
            .unwrap_or_default(),
    };
    let expires = match dr.enroll.enroll(req).await {
        Ok(r) => r.into_inner().expires_ms,
        Err(s) => return Err(dr.status(s)),
    };
    if token.is_some() {
        let s = status(&mut dr).await?;
        if s.state != State::Approved as i32 {
            return Err(Error::Enroll("the DR did not approve the token".into()));
        }
        store(&s, &id, state)?;
        let _ = writeln!(
            out,
            "approved with the enrollment token; certificate stored"
        );
        return Ok(true);
    }
    let dr_node = dr
        .dr_node()
        .ok_or_else(|| Error::Enroll("the DR presented no certificate".into()))?;
    let code = ca::enrollment_code(&dr_node, &id.node);
    let _ = writeln!(out, "node id: {}", hex::encode(id.node));
    let _ = writeln!(out, "enrollment code: {}-{}", &code[..4], &code[4..]);
    let _ = writeln!(
        out,
        "on DR {} run: soor-dr agent approve --code {code}",
        dr.address
    );
    let _ = out.flush();
    if !wait {
        return Ok(false);
    }
    loop {
        tokio::time::sleep(POLL).await;
        let s = status(&mut dr).await?;
        match State::try_from(s.state) {
            Ok(State::Approved) => {
                store(&s, &id, state)?;
                let _ = writeln!(out, "approved; certificate stored");
                return Ok(true);
            }
            Ok(State::Pending) if client::now_ms() < expires => {}
            Ok(State::Revoked) => {
                return Err(Error::Enroll("an admin revoked this machine".into()));
            }
            _ => {
                return Err(Error::Enroll(
                    "the request expired; run `soor enroll` again".into(),
                ));
            }
        }
    }
}

/// Fetches a new certificate when the current one expires within 30 days
/// (or was issued by a DR no longer trusted). Returns whether it renewed.
pub async fn renew_if_due(dr: &mut Dr, id: &Identity, state: &StateDir) -> Result<bool, Error> {
    if !id.is_tls() {
        return Ok(false);
    }
    let Some(expiry) = id.certificate_expiry_ms() else {
        return Ok(false);
    };
    if expiry.saturating_sub(client::now_ms()) > ca::LEAF_RENEW_MS {
        return Ok(false);
    }
    let s = status(dr).await?;
    if s.state != State::Approved as i32 {
        return Err(Error::Enroll(
            "the DR no longer approves this machine".into(),
        ));
    }
    check(&s, id)?;
    if s.certificate.as_slice() == id.chain.first().map_or(&[][..], Vec::as_slice) {
        return Ok(false);
    }
    store(&s, id, state)?;
    tracing::info!("certificate renewed");
    Ok(true)
}
