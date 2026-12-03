//! `soor-dr ca ...` and `soor-dr agent ...`: the cluster CA and agent
//! approval, signed with an admin key.

use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use prost::Message;
use soor_auth::{ca, keyfile};
use soor_core::catalogue::pb::NodeId as PbNodeId;
use soor_log::entry::types;
use soor_log::pb;

use crate::{Error, Target, admin_cli, hex32, kdf_cost, passphrase, send};

#[derive(clap::Subcommand)]
pub enum CaCmd {
    /// Create the cluster root CA: a new root key file (kept offline), the
    /// root certificate and an intermediate for every current DR. Prints
    /// the fingerprint agents are configured with. Replacing an existing
    /// root (`--replace`) is a quorum action in Quorum mode.
    Init {
        #[command(flatten)]
        to: Target,
        /// Admin key file.
        #[arg(long)]
        key: PathBuf,
        /// Where to write the new root key file.
        #[arg(long)]
        root_out: PathBuf,
        #[arg(long)]
        replace: bool,
    },
    /// Issue (or renew) DR intermediates with the root key file: for
    /// `--node`, or every DR without one or within 60 days of expiry.
    Issue {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        root_key: PathBuf,
        /// One DR's node ID (hex).
        #[arg(long)]
        node: Option<String>,
    },
    /// Revoke a certificate by node ID and serial (hex).
    Revoke {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        node: String,
        #[arg(long)]
        serial: String,
    },
    /// Show the root fingerprint and each DR's intermediate.
    Status {
        #[arg(long)]
        dr: String,
        #[arg(long)]
        dr_id: String,
    },
}

#[derive(clap::Subcommand)]
pub enum AgentCmd {
    /// Approve the agent showing `code` (from `soor enroll`), on the DR it
    /// enrolled with.
    Approve {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        code: String,
    },
    /// Approve every waiting agent that already has snapshots on the DR
    /// (machines that backed up before enrollment existed).
    ApproveKnown {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
    },
    /// Revoke an agent: no DR accepts it any more.
    Revoke {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        /// The agent's node ID (hex).
        #[arg(long)]
        node: String,
    },
    /// Retire an agent: revoked; its snapshots stay restorable and follow
    /// retention, or (`--keep-snapshots`) stay until an admin deletes them.
    Retire {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        node: String,
        #[arg(long)]
        keep_snapshots: bool,
    },
    /// Approve the agent showing `code` as the successor of `--old`: it
    /// takes over the old agent's snapshots and retention; the old one is
    /// revoked.
    Succeed {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        /// The replaced agent's node ID (hex).
        #[arg(long)]
        old: String,
        #[arg(long)]
        code: String,
    },
    /// Create an enrollment token for mass installs; prints it once.
    TokenCreate {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        name: String,
        /// Agents it may approve (per DR).
        #[arg(long)]
        max_uses: u32,
        #[arg(long, default_value_t = 7)]
        expires_days: u64,
    },
    /// Revoke an enrollment token (agents it approved stay approved).
    TokenRevoke {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        /// The token ID (hex), as `token-create` printed it.
        #[arg(long)]
        token_id: String,
    },
}

/// The root key passphrase: `SOOR_ROOT_PASSPHRASE`, or a line from stdin.
fn root_passphrase(prompt: &str) -> Result<String, Error> {
    if let Ok(p) = std::env::var("SOOR_ROOT_PASSPHRASE") {
        return Ok(p);
    }
    eprint!("{prompt}: ");
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| Error::Io(PathBuf::from("stdin"), e))?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

fn load_root(path: &Path) -> Result<SigningKey, Error> {
    let file = std::fs::read(path).map_err(|e| Error::Io(path.to_path_buf(), e))?;
    keyfile::unlock_root(&file, &root_passphrase("root key passphrase")?)
        .map_err(|e| Error::Admin(e.to_string()))
}

fn cert_err(e: soor_auth::Error) -> Error {
    Error::Admin(e.to_string())
}

async fn conn(to: &Target) -> Result<admin_cli::Conn, Error> {
    connect(&to.dr, &to.dr_id).await
}

async fn connect(dr: &str, dr_id: &str) -> Result<admin_cli::Conn, Error> {
    let addr = tokio::net::lookup_host(dr)
        .await
        .map_err(|e| Error::Peer(dr.to_owned(), e.to_string()))?
        .next()
        .ok_or_else(|| Error::Peer(dr.to_owned(), "no address".into()))?;
    admin_cli::Conn::connect(addr, hex32(dr_id, "--dr-id must be 64 hex characters")?).await
}

fn key32(b: &[u8]) -> Result<[u8; 32], Error> {
    b.try_into()
        .map_err(|_| Error::Cluster("malformed member key"))
}

fn issued(node: [u8; 32], cert: Vec<u8>) -> Result<Vec<u8>, Error> {
    let i = ca::info(&cert).map_err(cert_err)?;
    Ok(pb::CertificateIssued {
        node: Some(PbNodeId { id: node.to_vec() }),
        serial: i.serial,
        not_after_ms: i.not_after_ms,
        certificate: cert,
    }
    .encode_to_vec())
}

pub fn ca_command(cmd: CaCmd) -> Result<(), Error> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| Error::Io(PathBuf::from("."), e))?;
    let now = crate::system_now()();
    match cmd {
        CaCmd::Init {
            to,
            key,
            root_out,
            replace,
        } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let m = conn(&to).await?.members().await?;
            if !m.root_ca_certificate.is_empty() && !replace {
                return Err(Error::Admin(
                    "the cluster already has a root CA; pass --replace to make a new one".into(),
                ));
            }
            let cluster: [u8; 16] = m
                .cluster_id
                .as_slice()
                .try_into()
                .map_err(|_| Error::Cluster("the DR is not in a cluster"))?;
            let mut seed = zeroize::Zeroizing::new([0u8; 32]);
            getrandom::fill(seed.as_mut_slice())
                .map_err(|e| Error::Admin(format!("random source: {e}")))?;
            let root_key = SigningKey::from_bytes(&seed);
            // The key file first: never a root nobody holds the key of.
            let pass = root_passphrase("new root key passphrase")?;
            let file = keyfile::lock_root(&root_key, &pass, kdf_cost()).map_err(cert_err)?;
            keyfile::create(&root_out, &file).map_err(cert_err)?;
            let root = ca::root(&root_key, &cluster, now).map_err(cert_err)?;
            let mut intermediates = Vec::new();
            for member in &m.members {
                let serial = ca::random_serial().map_err(cert_err)?;
                intermediates.push(
                    ca::intermediate(&root_key, &root, &key32(&member.public_key)?, &serial, now)
                        .map_err(cert_err)?,
                );
            }
            let p = pb::RootCaSet {
                root_ca_certificate: root.clone(),
                intermediates,
            }
            .encode_to_vec();
            send(&to, &k, types::ROOT_CA_SET, p, "", "").await?;
            println!(
                "root key file written to {} (keep it offline)",
                root_out.display()
            );
            println!(
                "cluster_fingerprint = \"{}\"",
                hex::encode(ca::fingerprint(&root))
            );
            Ok(())
        }),
        CaCmd::Issue {
            to,
            key,
            root_key,
            node,
        } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let rk = load_root(&root_key)?;
            let m = conn(&to).await?.members().await?;
            let root = m.root_ca_certificate;
            let ri = ca::info(&root).map_err(cert_err)?;
            if ri.public_key != rk.verifying_key().to_bytes() {
                return Err(Error::Admin(
                    "this is not the cluster's root key file".into(),
                ));
            }
            let only = node
                .map(|n| hex32(&n, "--node must be 64 hex characters"))
                .transpose()?;
            let mut n = 0;
            for member in &m.members {
                let id = member
                    .node
                    .as_ref()
                    .map(|x| key32(&x.id))
                    .transpose()?
                    .ok_or(Error::Cluster("malformed member"))?;
                let due = ca::check_intermediate(&member.intermediate, &root, now)
                    .map_or(true, |i| {
                        i.not_after_ms.saturating_sub(now) <= ca::INTERMEDIATE_RENEW_MS
                    });
                if only.is_some_and(|o| o != id) || (only.is_none() && !due) {
                    continue;
                }
                let serial = ca::random_serial().map_err(cert_err)?;
                let cert = ca::intermediate(&rk, &root, &key32(&member.public_key)?, &serial, now)
                    .map_err(cert_err)?;
                send(
                    &to,
                    &k,
                    types::CERTIFICATE_ISSUED,
                    issued(id, cert)?,
                    "",
                    "",
                )
                .await?;
                n += 1;
            }
            println!("{n} intermediates issued");
            Ok(())
        }),
        CaCmd::Revoke {
            to,
            key,
            node,
            serial,
        } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            if to.reason.trim().is_empty() {
                return Err(Error::Cluster("--reason is required"));
            }
            let p = pb::CertificateRevoked {
                node: Some(PbNodeId {
                    id: hex32(&node, "--node must be 64 hex characters")?.to_vec(),
                }),
                serial: hex::decode(serial.trim())
                    .map_err(|_| Error::Cluster("--serial must be hex"))?,
                reason: to.reason.clone(),
            }
            .encode_to_vec();
            send(&to, &k, types::CERTIFICATE_REVOKED, p, "", "").await?;
            println!("certificate revoked");
            Ok(())
        }),
        CaCmd::Status { dr, dr_id } => rt.block_on(async {
            let m = connect(&dr, &dr_id).await?.members().await?;
            if m.root_ca_certificate.is_empty() {
                println!("no root CA; run `soor-dr ca init`");
                return Ok(());
            }
            println!(
                "cluster_fingerprint = \"{}\"",
                hex::encode(ca::fingerprint(&m.root_ca_certificate))
            );
            for member in &m.members {
                let id = member
                    .node
                    .as_ref()
                    .map_or_else(String::new, |n| hex::encode(&n.id));
                let state =
                    match ca::check_intermediate(&member.intermediate, &m.root_ca_certificate, now)
                    {
                        Ok(i) => format!(
                            "intermediate valid {} more days",
                            i.not_after_ms.saturating_sub(now) / 86_400_000
                        ),
                        Err(_) if member.intermediate.is_empty() => {
                            "no intermediate: run `soor-dr ca issue`".into()
                        }
                        Err(e) => format!("intermediate not valid ({e})"),
                    };
                println!("{id}  {}  {state}", member.address);
            }
            Ok(())
        }),
    }
}

pub fn agent_command(cmd: AgentCmd) -> Result<(), Error> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| Error::Io(PathBuf::from("."), e))?;
    match cmd {
        AgentCmd::Approve { to, key, code } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let found = conn(&to).await?.pending_enroll(&code, false).await?;
            let [p] = found.as_slice() else {
                return Err(Error::Admin("no agent is waiting with that code".into()));
            };
            send(&to, &k, types::AGENT_APPROVED, p.clone(), "", "").await?;
            println!("agent approved; `soor enroll` on it now finishes");
            Ok(())
        }),
        AgentCmd::ApproveKnown { to, key } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let found = conn(&to).await?.pending_enroll("", true).await?;
            for p in &found {
                send(&to, &k, types::AGENT_APPROVED, p.clone(), "", "").await?;
            }
            println!("{} agents approved", found.len());
            Ok(())
        }),
        AgentCmd::Revoke { to, key, node } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            if to.reason.trim().is_empty() {
                return Err(Error::Cluster("--reason is required"));
            }
            let p = pb::AgentRevoked {
                node: Some(PbNodeId {
                    id: hex32(&node, "--node must be 64 hex characters")?.to_vec(),
                }),
                reason: to.reason.clone(),
            }
            .encode_to_vec();
            send(&to, &k, types::AGENT_REVOKED, p, "", "").await?;
            println!("agent revoked");
            Ok(())
        }),
        AgentCmd::Retire {
            to,
            key,
            node,
            keep_snapshots,
        } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            if to.reason.trim().is_empty() {
                return Err(Error::Cluster("--reason is required"));
            }
            let p = pb::AgentRetired {
                node: Some(PbNodeId {
                    id: hex32(&node, "--node must be 64 hex characters")?.to_vec(),
                }),
                reason: to.reason.clone(),
                keep_snapshots,
            }
            .encode_to_vec();
            send(&to, &k, types::AGENT_RETIRED, p, "", "").await?;
            println!("agent retired");
            Ok(())
        }),
        AgentCmd::Succeed { to, key, old, code } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let old = hex32(&old, "--old must be 64 hex characters")?;
            let found = conn(&to).await?.pending_enroll(&code, false).await?;
            let [p] = found.as_slice() else {
                return Err(Error::Admin("no agent is waiting with that code".into()));
            };
            let a = pb::AgentApproved::decode(p.as_slice())
                .map_err(|_| Error::Cluster("malformed pending enrollment"))?;
            let s = pb::AgentSucceeded {
                old_node: Some(PbNodeId { id: old.to_vec() }),
                node: a.node,
                public_key: a.public_key,
                hostname: a.hostname,
                reason: to.reason.clone(),
            }
            .encode_to_vec();
            send(&to, &k, types::AGENT_SUCCEEDED, s, "", "").await?;
            println!("successor approved; `soor enroll` on it now finishes");
            Ok(())
        }),
        AgentCmd::TokenCreate {
            to,
            key,
            name,
            max_uses,
            expires_days,
        } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            if max_uses == 0 {
                return Err(Error::Cluster("--max-uses must be at least 1"));
            }
            let t = soor_auth::token::Token::generate().map_err(cert_err)?;
            let p = pb::EnrollmentTokenCreated {
                token_id: t.id.to_vec(),
                public_key: t.public_key().to_vec(),
                max_uses,
                expires_ms: crate::system_now()()
                    .saturating_add(expires_days.saturating_mul(86_400_000)),
                default_settings: Vec::new(),
                name,
            }
            .encode_to_vec();
            send(&to, &k, types::ENROLLMENT_TOKEN_CREATED, p, "", "").await?;
            println!("token id: {}", hex::encode(t.id));
            println!("token (shown once; anyone holding it can enroll machines):");
            println!("{}", t.encode().as_str());
            Ok(())
        }),
        AgentCmd::TokenRevoke { to, key, token_id } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let id = hex::decode(token_id.trim())
                .ok()
                .filter(|b| b.len() == 16)
                .ok_or(Error::Cluster("--token-id must be 32 hex characters"))?;
            let p = pb::EnrollmentTokenRevoked {
                token_id: id,
                reason: to.reason.clone(),
            }
            .encode_to_vec();
            send(&to, &k, types::ENROLLMENT_TOKEN_REVOKED, p, "", "").await?;
            println!("token revoked");
            Ok(())
        }),
    }
}
