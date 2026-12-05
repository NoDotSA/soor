//! Dashboard sessions and passkey actions.
//!
//! Sign-in: the browser signs the sign-in challenge with a passkey listed in
//! the cluster log (a user's or an admin's); the management checks it and
//! keeps the proof, which DRs re-check before logging reads in a person's
//! name. Admin actions: the management builds the action, the admin's
//! passkey signs its challenge in the browser, a DR verifies the signature
//! before logging the entry. The management never holds a key.

use std::collections::HashMap;
use std::sync::Mutex;

use base64::Engine;
use prost::Message;
use serde_json::{Value, json};

use crate::{Error, Mgmt, err};

/// A signed-in person.
#[derive(Clone, Debug)]
pub struct Session {
    pub cluster: String,
    pub principal: Vec<u8>,
    pub name: String,
    pub role: String,
    pub proof: soor_proto::v1::SessionProof,
    pub not_after_ms: u64,
    /// When the person was last found in the cluster log with this role.
    pub checked_ms: u64,
}

/// How often a session's person is looked up again (removed users and
/// role changes take effect within this time).
pub const RECHECK_MS: u64 = 5 * 60_000;

/// A prepared admin action waiting for its passkey signature.
#[derive(Clone, Debug)]
struct Pending {
    cluster: String,
    kind: String,
    payload: Vec<u8>,
    principal: Vec<u8>,
    not_after_ms: u64,
    /// The DR it must go to (a join or enrollment waiting there), if any.
    dr: Option<usize>,
    join_code: String,
}

#[derive(Default)]
pub struct State {
    sessions: Mutex<HashMap<String, Session>>,
    /// Sign-in nonces handed out: nonce -> (cluster, not after).
    sign_ins: Mutex<HashMap<[u8; 16], (String, u64)>>,
    /// Prepared actions by their action bytes (hex).
    actions: Mutex<HashMap<String, Pending>>,
}

pub fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

pub fn unb64url(s: &str) -> Result<Vec<u8>, Error> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim().trim_end_matches('='))
        .map_err(|_| Error("invalid base64url".into()))
}

fn field(v: &Value, k: &str) -> String {
    v.get(k)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(err)?;
    Ok(b)
}

fn assertion(v: &Value) -> Result<soor_auth::pb::WebAuthnAssertion, Error> {
    Ok(soor_auth::pb::WebAuthnAssertion {
        credential_id: unb64url(&field(v, "credential_id"))?,
        authenticator_data: unb64url(&field(v, "authenticator_data"))?,
        client_data_json: unb64url(&field(v, "client_data_json"))?,
        signature: unb64url(&field(v, "signature"))?,
    })
}

impl Mgmt {
    fn now(&self) -> u64 {
        crate::now_ms()
    }

    /// The session a cookie names, if still valid.
    pub fn session(&self, id: &str) -> Option<Session> {
        let now = self.now();
        let mut s = self.dash.sessions.lock().ok()?;
        s.retain(|_, x| x.not_after_ms > now);
        s.get(id).cloned()
    }

    /// The session, looked up again in the cluster log when due: ended if
    /// the person was removed, with their current role otherwise.
    pub async fn current_session(&self, id: &str) -> Option<Session> {
        let mut s = self.session(id)?;
        let now = self.now();
        if now.saturating_sub(s.checked_ms) < RECHECK_MS {
            return Some(s);
        }
        let view = self.conn(&s.cluster).await.ok()?.view().await.ok()?;
        let Some(p) = view.principals.iter().find(|p| p.id == s.principal) else {
            self.sign_out(id);
            return None;
        };
        s.role = p.role.clone();
        s.checked_ms = now;
        if let Ok(mut all) = self.dash.sessions.lock() {
            all.insert(id.to_owned(), s.clone());
        }
        Some(s)
    }

    /// Makes every session due for a new lookup (tests).
    pub fn recheck_sessions(&self) {
        if let Ok(mut all) = self.dash.sessions.lock() {
            for s in all.values_mut() {
                s.checked_ms = 0;
            }
        }
    }

    pub fn sign_out(&self, id: &str) {
        if let Ok(mut s) = self.dash.sessions.lock() {
            s.remove(id);
        }
    }

    /// Starts a sign-in: the challenge the browser's passkey signs.
    pub fn sign_in_start(&self, cluster: &str) -> Result<Value, Error> {
        if !self.clusters.iter().any(|c| c.name == cluster) {
            return Err(Error(format!("no cluster named {cluster}")));
        }
        let nonce: [u8; 16] = random()?;
        let not_after = self.now() + soor_auth::passkey::SESSION_MS;
        let challenge =
            soor_auth::passkey::sign_in_challenge(&self.key.node_id(), not_after, &nonce);
        if let Ok(mut p) = self.dash.sign_ins.lock() {
            let now = self.now();
            p.retain(|_, (_, until)| *until > now);
            p.insert(nonce, (cluster.to_owned(), not_after));
        }
        Ok(json!({
            "nonce": b64url(&nonce),
            "not_after_ms": not_after,
            "challenge": b64url(&challenge),
            "rp_id": self.rp_id,
        }))
    }

    /// Finishes a sign-in; returns the new session's cookie value.
    pub async fn sign_in_finish(&self, body: &Value) -> Result<(String, Session), Error> {
        let nonce: [u8; 16] = unb64url(&field(body, "nonce"))?
            .try_into()
            .map_err(|_| Error("bad nonce".into()))?;
        let (cluster, not_after) = self
            .dash
            .sign_ins
            .lock()
            .ok()
            .and_then(|mut p| p.remove(&nonce))
            .ok_or_else(|| Error("unknown or used sign-in".into()))?;
        let a = assertion(body)?;
        let view = self.conn(&cluster).await?.view().await.map_err(err)?;
        let who = view
            .principals
            .iter()
            .find(|p| {
                p.passkeys.iter().any(|k| {
                    soor_auth::pb::WebAuthnCredential::decode(k.as_slice())
                        .is_ok_and(|c| c.credential_id == a.credential_id)
                })
            })
            .ok_or_else(|| Error("this passkey belongs to no user of the cluster".into()))?;
        let creds: Vec<soor_auth::pb::WebAuthnCredential> = who
            .passkeys
            .iter()
            .filter_map(|k| soor_auth::pb::WebAuthnCredential::decode(k.as_slice()).ok())
            .collect();
        soor_auth::passkey::verify_sign_in(
            &creds,
            &a,
            &self.key.node_id(),
            not_after,
            &nonce,
            self.now(),
        )
        .map_err(|e| Error(format!("sign-in refused: {e}")))?;
        let session = Session {
            cluster,
            principal: who.id.clone(),
            name: who.name.clone(),
            role: who.role.clone(),
            proof: soor_proto::v1::SessionProof {
                principal: who.id.clone(),
                nonce: nonce.to_vec(),
                not_after_ms: not_after,
                assertion: a.encode_to_vec(),
            },
            not_after_ms: not_after,
            checked_ms: self.now(),
        };
        let id = hex::encode(random::<32>()?);
        if let Ok(mut s) = self.dash.sessions.lock() {
            s.insert(id.clone(), session.clone());
        }
        Ok((id, session))
    }

    /// A passkey registration from the browser, as the line admins add.
    pub fn register(&self, body: &Value) -> Result<Value, Error> {
        let cred = soor_auth::passkey::from_registration(
            &unb64url(&field(body, "attestation_object"))?,
            &unb64url(&field(body, "client_data_json"))?,
            &self.rp_id,
            &self.origin,
        )
        .map_err(err)?;
        Ok(json!({ "passkey": soor_auth::passkey::encode_credential(&cred) }))
    }

    /// Builds an admin action for a signed-in admin: the entry, the action
    /// and its challenge, and the admin's passkeys to sign with.
    pub async fn prepare_action(&self, s: &Session, body: &Value) -> Result<Value, Error> {
        use soor_dr::admin_cli as cli;
        use soor_log::entry::types;
        if s.role != "admin" {
            return Err(Error("only admins sign actions".into()));
        }
        let req_id = || -> Result<[u8; 16], Error> {
            let mut id = [0u8; 16];
            hex::decode_to_slice(field(body, "request_id"), &mut id)
                .map_err(|_| Error("request_id: 32 hex characters".into()))?;
            Ok(id)
        };
        let mut at_dr = None;
        let mut join_code = String::new();
        let (kind, payload) = match field(body, "action").as_str() {
            "approve" => (types::REQUEST_APPROVED, cli::approve(&req_id()?)),
            "cancel" => (
                types::REQUEST_CANCELLED,
                cli::cancel(&req_id()?, &field(body, "reason")),
            ),
            "object" => (
                types::REQUEST_OBJECTED,
                cli::object(&req_id()?, &field(body, "reason")),
            ),
            "restore" => {
                let mut agent = [0u8; 32];
                hex::decode_to_slice(field(body, "agent"), &mut agent)
                    .map_err(|_| Error("agent: 64 hex characters".into()))?;
                let snap = hex::decode(field(body, "snapshot"))
                    .map_err(|_| Error("snapshot: hex".into()))?;
                let paths: Vec<String> = field(body, "paths")
                    .lines()
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(str::to_owned)
                    .collect();
                let existing = match field(body, "existing").as_str() {
                    "" => "skip".to_owned(),
                    e => e.to_owned(),
                };
                let (_, p) = cli::restore_requested(
                    &agent,
                    &snap,
                    &paths,
                    &field(body, "target"),
                    &existing,
                )
                .map_err(err)?;
                (types::RESTORE_REQUESTED, p)
            }
            "agent-approve" | "agent-succeed" => {
                let code = field(body, "code");
                let (dr, a) = self.pending_enrollment(&s.cluster, &code).await?;
                at_dr = Some(dr);
                if field(body, "action") == "agent-approve" {
                    (types::AGENT_APPROVED, a.encode_to_vec())
                } else {
                    let old = hex32(&field(body, "old"), "old machine")?;
                    (
                        types::AGENT_SUCCEEDED,
                        soor_log::pb::AgentSucceeded {
                            old_node: Some(node(&old)),
                            node: a.node,
                            public_key: a.public_key,
                            hostname: a.hostname,
                            reason: field(body, "reason"),
                        }
                        .encode_to_vec(),
                    )
                }
            }
            // A read grant for `soor ui`: signed here, carried there by
            // hand, never logged by the management.
            "grant" => (
                GRANT,
                soor_proto::v1::CatalogueRead {
                    agent: Some(node(&hex32(&field(body, "agent"), "machine")?)),
                }
                .encode_to_vec(),
            ),
            "agent-revoke" => (
                types::AGENT_REVOKED,
                soor_log::pb::AgentRevoked {
                    node: Some(node(&hex32(&field(body, "agent"), "machine")?)),
                    reason: field(body, "reason"),
                }
                .encode_to_vec(),
            ),
            "agent-retire" => (
                types::AGENT_RETIRED,
                soor_log::pb::AgentRetired {
                    node: Some(node(&hex32(&field(body, "agent"), "machine")?)),
                    reason: field(body, "reason"),
                    keep_snapshots: !field(body, "keep").is_empty(),
                }
                .encode_to_vec(),
            ),
            "dr-approve" => {
                let code = field(body, "code");
                let mut found = None;
                for (i, mut c) in self.conns(&s.cluster).await? {
                    if let Ok(j) = c.pending_join(&code).await {
                        found = Some((i, j));
                        break;
                    }
                }
                let (i, mut j) =
                    found.ok_or_else(|| Error("no DR is waiting to join with that code".into()))?;
                j.immutable = !field(body, "immutable").is_empty();
                at_dr = Some(i);
                join_code = code;
                (types::DR_JOINED, j.encode_to_vec())
            }
            "dr-remove" => (
                types::DR_REMOVED,
                cli::dr_removed(&hex32(&field(body, "node"), "DR")?, &field(body, "reason")),
            ),
            "token-revoke" => (
                types::ENROLLMENT_TOKEN_REVOKED,
                soor_log::pb::EnrollmentTokenRevoked {
                    token_id: hex::decode(field(body, "token"))
                        .map_err(|_| Error("token: hex".into()))?,
                    reason: field(body, "reason"),
                }
                .encode_to_vec(),
            ),
            "licence-install" => (
                types::LICENCE_INSTALLED,
                cli::licence_installed(crate::unb64(&field(body, "file"))?),
            ),
            "licence-release" => {
                let v = self.conn(&s.cluster).await?.view().await.map_err(err)?;
                let st = v.status.unwrap_or_default();
                if st.licence_id.is_empty() {
                    return Err(Error("no licence is installed".into()));
                }
                (
                    types::LICENCE_RELEASED,
                    cli::licence_released(&st.cluster_id, &st.licence_id, &field(body, "reason")),
                )
            }
            "user-add" => {
                let role = match field(body, "role").as_str() {
                    "auditor" => 2,
                    _ => 1,
                };
                let pk =
                    soor_auth::passkey::decode_credential(&field(body, "passkey")).map_err(err)?;
                let (_, p) = cli::user_added(&field(body, "name"), role, &[pk]).map_err(err)?;
                (types::USER_ADDED, p)
            }
            "user-remove" => (
                types::USER_REMOVED,
                cli::user_removed(&hex16(&field(body, "user"))?, &field(body, "reason")),
            ),
            "user-role" => (
                types::USER_ROLE_CHANGED,
                cli::user_role_changed(
                    &hex16(&field(body, "user"))?,
                    if field(body, "role") == "auditor" {
                        2
                    } else {
                        1
                    },
                ),
            ),
            "alert-target-remove" => (
                types::ALERT_TARGET_CHANGED,
                cli::alert_target_removed(&field(body, "target")),
            ),
            "setting" => (
                types::SETTING_CHANGED,
                cli::setting(&field(body, "key"), &field(body, "value")),
            ),
            "quorum" => (
                types::QUORUM_MODE_CHANGED,
                cli::quorum(
                    !field(body, "enabled").is_empty(),
                    field(body, "days").parse().unwrap_or(7),
                    0,
                ),
            ),
            "raw" => {
                let kind = field(body, "entry_type");
                let payload = crate::unb64(&field(body, "payload"))?;
                let k = match kind.as_str() {
                    types::AGENT_APPROVED => types::AGENT_APPROVED,
                    types::AGENT_REVOKED => types::AGENT_REVOKED,
                    types::AGENT_RETIRED => types::AGENT_RETIRED,
                    types::SETTING_CHANGED => types::SETTING_CHANGED,
                    types::REQUEST_CREATED => types::REQUEST_CREATED,
                    types::RESTORE_REQUESTED => types::RESTORE_REQUESTED,
                    _ => return Err(Error(format!("{kind} cannot be signed from the dashboard"))),
                };
                (k, payload)
            }
            other => return Err(Error(format!("unknown action {other}"))),
        };
        // As a request (Quorum mode, or a slow-track action): the action
        // becomes the request's payload. Quorum mode changes always are.
        let (kind, payload) = if kind != GRANT
            && (!field(body, "as_request").is_empty() || kind == types::QUORUM_MODE_CHANGED)
        {
            let (_, p) = cli::request(kind, payload, &field(body, "reason")).map_err(err)?;
            (types::REQUEST_CREATED, p)
        } else {
            (kind, payload)
        };
        let requester: [u8; 32] = s
            .principal
            .as_slice()
            .try_into()
            .map_err(|_| Error("not an admin".into()))?;
        let a = soor_auth::action::Action::new(
            kind,
            Vec::new(),
            &payload,
            requester,
            self.now(),
            10 * 60_000,
        )
        .map_err(err)?;
        let bytes = a.encode();
        let view = self.conn(&s.cluster).await?.view().await.map_err(err)?;
        let allow: Vec<String> = view
            .principals
            .iter()
            .filter(|p| p.id == s.principal)
            .flat_map(|p| p.passkeys.iter())
            .filter_map(|k| soor_auth::pb::WebAuthnCredential::decode(k.as_slice()).ok())
            .map(|c| b64url(&c.credential_id))
            .collect();
        if let Ok(mut m) = self.dash.actions.lock() {
            let now = self.now();
            m.retain(|_, p| p.not_after_ms > now);
            m.insert(
                hex::encode(&bytes),
                Pending {
                    cluster: s.cluster.clone(),
                    kind: kind.to_owned(),
                    payload,
                    principal: s.principal.clone(),
                    not_after_ms: a.not_after_ms,
                    dr: at_dr,
                    join_code: join_code.clone(),
                },
            );
        }
        Ok(json!({
            "action": b64url(&bytes),
            "challenge": b64url(&a.challenge()),
            "summary": if kind == GRANT {
                "a 10-minute read grant for soor ui".to_owned()
            } else {
                cli::describe(kind, &self.dash.actions.lock().ok().and_then(|m| m.get(&hex::encode(&bytes)).map(|p| p.payload.clone())).unwrap_or_default())
            },
            "allow": allow,
            "rp_id": self.rp_id,
        }))
    }

    /// Submits a prepared action with the passkey's assertion.
    pub async fn finish_action(&self, s: &Session, body: &Value) -> Result<Value, Error> {
        let action = unb64url(&field(body, "action"))?;
        let p = self
            .dash
            .actions
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&hex::encode(&action)))
            .ok_or_else(|| Error("unknown or expired action".into()))?;
        if p.principal != s.principal || p.cluster != s.cluster {
            return Err(Error("prepared for someone else".into()));
        }
        if p.kind == GRANT {
            use base64::Engine;
            let assertion = soor_auth::pb::AdminAssertion {
                action,
                signer: Some(soor_auth::pb::admin_assertion::Signer::Webauthn(assertion(
                    body,
                )?)),
            }
            .encode_to_vec();
            let blob = soor_proto::v1::OpenReadReq {
                grant: assertion,
                payload: p.payload,
            }
            .encode_to_vec();
            return Ok(json!({
                "grant": base64::engine::general_purpose::STANDARD.encode(blob),
                "note": "valid 10 minutes: paste it into soor ui",
            }));
        }
        let signed = soor_auth::pb::AdminAssertion {
            action,
            signer: Some(soor_auth::pb::admin_assertion::Signer::Webauthn(assertion(
                body,
            )?)),
        }
        .encode_to_vec();
        let mut conn = match p.dr {
            Some(i) => self.conn_to(&p.cluster, i).await?,
            None => self.conn(&p.cluster).await?,
        };
        let seq = conn
            .submit(&p.kind, p.payload, vec![signed], "", &p.join_code)
            .await
            .map_err(err)?;
        Ok(json!({ "seq": seq }))
    }
}

/// The action type of a read grant (not a log entry: the DR checks it when
/// `soor ui` opens the grant, and logs the read).
const GRANT: &str = "CatalogueRead";

fn node(id: &[u8; 32]) -> soor_core::catalogue::pb::NodeId {
    soor_core::catalogue::pb::NodeId { id: id.to_vec() }
}

fn hex32(s: &str, what: &str) -> Result<[u8; 32], Error> {
    let mut b = [0u8; 32];
    hex::decode_to_slice(s.trim(), &mut b)
        .map_err(|_| Error(format!("{what}: 64 hex characters")))?;
    Ok(b)
}

fn hex16(s: &str) -> Result<[u8; 16], Error> {
    let mut b = [0u8; 16];
    hex::decode_to_slice(s.trim(), &mut b).map_err(|_| Error("ID: 32 hex characters".into()))?;
    Ok(b)
}

impl Mgmt {
    /// The enrollment waiting with `code` on one of the cluster's DRs (an
    /// agent enrolls with one DR; its approval must be written there).
    async fn pending_enrollment(
        &self,
        cluster: &str,
        code: &str,
    ) -> Result<(usize, soor_log::pb::AgentApproved), Error> {
        for (i, mut c) in self.conns(cluster).await? {
            if let Ok(found) = c.pending_enroll(code, false).await
                && let [p] = found.as_slice()
            {
                let a = soor_log::pb::AgentApproved::decode(p.as_slice())
                    .map_err(|_| Error("malformed pending enrollment".into()))?;
                return Ok((i, a));
            }
        }
        Err(Error("no machine is waiting with that code".into()))
    }
}
