//! Library half of `soor-dr`, shared with the all-in-one `soor-server` build.
//!
//! A DR data directory holds `node.key` (the node's Ed25519 key) and the
//! chunk store (`index.redb`, `shards/`).

pub mod admin;
pub mod admin_cli;
pub mod alerts;
pub mod audit;
mod ca_cli;
pub mod cluster;
pub mod control;
pub mod disks;
pub mod doctor;
pub mod enroll;
mod error;
pub mod export;
pub mod identity;
pub mod join;
pub mod lane;
pub mod links;
pub mod peer;
pub mod read;
pub mod replicate;
pub mod seed;
pub mod service;
pub mod tls;
pub mod update;

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use soor_proto::MAX_GRPC_MESSAGE;
use soor_proto::v1::backup_server::BackupServer;
use soor_store::store::{Store, StoreConfig};
use tokio::net::TcpListener;
use tonic::transport::Server;
use tonic::transport::server::TcpIncoming;

pub use error::Error;
pub use identity::NodeKey;
pub use service::{Dr, Now, system_now};

/// This DR's release.
pub const SOFTWARE: &str = env!("CARGO_PKG_VERSION");

/// Default control-lane address in development mode.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:7443";
/// Where the data lane listens by default.
pub const DEFAULT_DATA_LISTEN: &str = "127.0.0.1:7444";
/// How often open segments are checked for sealing.
pub const SEAL_TICK: Duration = Duration::from_secs(1);
/// How often expired sessions are dropped.
pub const EXPIRE_TICK: Duration = Duration::from_secs(60);

/// Creates a DR data directory: a new node key and an empty store.
/// Returns the node ID.
pub fn init(data: &Path, now_ms: u64) -> Result<[u8; 32], Error> {
    std::fs::create_dir_all(data).map_err(|e| Error::Io(data.to_path_buf(), e))?;
    if NodeKey::path(data).exists() {
        return Err(Error::AlreadyInitialized(data.to_path_buf()));
    }
    let key = NodeKey::generate(data)?;
    Store::open(data, key.node_id(), StoreConfig::default(), now_ms)?;
    Ok(key.node_id())
}

/// Opens an initialized data directory. Disks come from `cfg`, or else
/// from the data directory's disk list.
pub fn open(data: &Path, mut cfg: StoreConfig, now: Now) -> Result<(Dr, [u8; 32]), Error> {
    if !NodeKey::path(data).exists() {
        return Err(Error::NotInitialized(data.to_path_buf()));
    }
    let key = NodeKey::load(data)?;
    // Created now, before any service runs, so the CLI never races to make it.
    admin::secret(data)?;
    if cfg.disks.is_empty() {
        cfg.disks = disks::load(data)?;
    }
    let id = key.node_id();
    let key = std::sync::Arc::new(key.into_inner());
    let mut store = Store::open(data, id, cfg, now())?;
    store.set_signer(std::sync::Arc::clone(&key));
    store.own_version(SOFTWARE, now())?;
    let links = links::Links::load(data)?;
    let dr = Dr::new(store, key, now);
    dr.set_links(links);
    let _ = dr.data.set(data.to_path_buf());
    Ok((dr, id))
}

/// Serves the Backup service on `listener` until `shutdown` resolves, and
/// runs segment sealing and session expiry in the background.
pub async fn serve(
    dr: Dr,
    listener: TcpListener,
    shutdown: impl Future<Output = ()> + Send,
) -> Result<(), Error> {
    serve_all(
        dr,
        Listeners {
            backup: listener,
            agent_tls: false,
            data: None,
            peers: None,
            admin: None,
        },
        shutdown,
    )
    .await
}

/// Where a DR listens: agents (`backup`; over TLS when `agent_tls`, else
/// plaintext with callers named by a header, for development), peers over
/// TLS (`peers`) and the local admin service (`admin`, loopback only, with
/// the data directory whose admin secret it checks).
pub struct Listeners {
    pub backup: TcpListener,
    pub agent_tls: bool,
    /// The data lane (TLS like the agent port, plaintext in development).
    pub data: Option<TcpListener>,
    pub peers: Option<TcpListener>,
    pub admin: Option<(TcpListener, PathBuf)>,
}

/// Serves agents, peers and the admin service until `shutdown`, with
/// maintenance running in the background.
pub async fn serve_all(
    dr: Dr,
    l: Listeners,
    shutdown: impl Future<Output = ()> + Send,
) -> Result<(), Error> {
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let stopped = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|v| *v).await;
    };
    let maint = tokio::spawn(maintenance(dr.clone()));
    let pull = l
        .peers
        .is_some()
        .then(|| tokio::spawn(replicate::replication(dr.clone())));
    let export = tokio::spawn(daily_export(dr.clone()));
    let alerting = tokio::spawn(alerts::delivery(dr.clone()));
    let peers = l.peers.map(|p| {
        let (dr, rx) = (dr.clone(), stop_rx.clone());
        tokio::spawn(async move { peer::serve_peers(dr, p, stopped(rx)).await })
    });
    let admin = l.admin.map(|(a, data)| {
        let (dr, rx) = (dr.clone(), stop_rx.clone());
        tokio::spawn(async move { admin::serve_admin(dr, &data, a, stopped(rx)).await })
    });
    let svc = BackupServer::new(dr.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE)
        .max_encoding_message_size(MAX_GRPC_MESSAGE);
    let done = async {
        shutdown.await;
        let _ = stop_tx.send(true);
    };
    let slot = if l.agent_tls {
        let chain = dr.agent_chain().await.unwrap_or_default();
        Some(Arc::new(
            tls::CertSlot::new(&tls::signing_key(&dr.key), chain)
                .map_err(|e| Error::Tls(e.to_string()))?,
        ))
    } else {
        None
    };
    let lane = match l.data {
        Some(data) => {
            let port = data.local_addr().map(|a| a.port()).unwrap_or(0);
            let sec = match &slot {
                Some(slot) => lane::Security::Tls(Arc::new(
                    soor_auth::tls::lane_server_config(Arc::clone(slot))
                        .map_err(|e| Error::Tls(e.to_string()))?,
                )),
                None => lane::Security::InsecureDev,
            };
            // QUIC on the same port (UDP), with TLS only.
            let mut transports = soor_proto::lane::TRANSPORT_TCP;
            let quic = match (&slot, data.local_addr()) {
                (Some(slot), Ok(addr)) => soor_auth::tls::lane_server_config(Arc::clone(slot))
                    .map_err(|e| e.to_string())
                    .and_then(|c| lane::quic_endpoint(c, addr)),
                _ => Err("no TLS".to_owned()),
            };
            let quic = match quic {
                Ok(ep) => {
                    transports |= soor_proto::lane::TRANSPORT_QUIC;
                    Some(tokio::spawn(lane::serve_quic(dr.clone(), ep)))
                }
                Err(e) => {
                    if slot.is_some() {
                        tracing::warn!(error = %e, "data lane: no QUIC");
                    }
                    None
                }
            };
            let _ = dr.lane.set((port, transports));
            let tcp = tokio::spawn(lane::serve(dr.clone(), data, sec));
            Some((tcp, quic))
        }
        None => None,
    };
    let res = if let Some(slot) = slot {
        let _ = dr.agent_cert.set(Arc::clone(&slot));
        let cfg =
            soor_auth::tls::server_config_from(slot).map_err(|e| Error::Tls(e.to_string()))?;
        let (incoming, accept) = peer::tls_incoming(l.backup, cfg);
        let r = Server::builder()
            .add_service(svc)
            .add_service(soor_proto::v1::enrollment_server::EnrollmentServer::new(
                dr.clone(),
            ))
            .serve_with_incoming_shutdown(incoming, done)
            .await;
        accept.abort();
        r
    } else {
        Server::builder()
            .add_service(svc)
            .serve_with_incoming_shutdown(TcpIncoming::from(l.backup), done)
            .await
    };
    let _ = stop_tx.send(true);
    if let Some((tcp, quic)) = lane {
        for t in std::iter::once(tcp).chain(quic) {
            t.abort();
            let _ = t.await;
        }
    }
    for task in [peers, admin].into_iter().flatten() {
        match task.await {
            Ok(Err(e)) => tracing::error!(error = %e, "server stopped with an error"),
            Err(e) => tracing::error!(error = %e, "server task failed"),
            Ok(Ok(())) => {}
        }
    }
    maint.abort();
    alerting.abort();
    // Wait until the task is gone so it no longer holds the store.
    let _ = maint.await;
    let _ = alerting.await;
    if let Some(p) = pull {
        p.abort();
        let _ = p.await;
    }
    export.abort();
    let _ = export.await;
    dr.close();
    Ok(res?)
}

/// How often the cold export runs, when one is set.
pub const EXPORT_PERIOD: Duration = Duration::from_secs(24 * 60 * 60);

async fn daily_export(dr: Dr) {
    loop {
        tokio::time::sleep(EXPORT_PERIOD).await;
        let dir = dr.export_dir.lock().ok().and_then(|d| d.clone());
        let Some(dir) = dir else { continue };
        match dr.export_to(&dir).await {
            Ok(r) => tracing::info!(
                chunks_added = r.chunks_added,
                entries_added = r.log_entries_added,
                "cold export completed"
            ),
            Err(e) => {
                let _ = dr
                    .raise_alert(
                        "dr.export_failed",
                        alerts::CRITICAL,
                        "the daily cold export failed",
                        serde_json::json!({ "error": e.to_string() }),
                        false,
                        None,
                    )
                    .await;
            }
        }
    }
}

async fn maintenance(dr: Dr) {
    let mut tick = tokio::time::interval(SEAL_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let every = (EXPIRE_TICK.as_secs() / SEAL_TICK.as_secs()).max(1);
    let mut n = 0u64;
    loop {
        tick.tick().await;
        n += 1;
        // Pick up an intermediate issued or replaced since the last tick.
        dr.refresh_agent_cert().await;
        if let Err(e) = dr.maintain(n.is_multiple_of(every)).await {
            tracing::error!(error = %e.message(), "maintenance failed");
        }
    }
}

#[derive(Parser)]
#[command(name = "soor-dr", version, about = "SOOR DR node")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a data directory with a new node key and an empty store.
    Init {
        #[arg(long)]
        data: PathBuf,
    },
    /// Serve agents.
    Serve {
        #[arg(long)]
        data: PathBuf,
        #[arg(long, default_value = DEFAULT_LISTEN)]
        listen: SocketAddr,
        /// Serve agents in plaintext, naming themselves by a header, for
        /// development only: anyone who can reach the port can act as any
        /// agent. Without it the agent port serves TLS and agents enroll.
        #[arg(long)]
        insecure_dev: bool,
        /// IANA time zone for retention day boundaries; must be the same
        /// on every DR of the cluster.
        #[arg(long, default_value = "UTC")]
        time_zone: String,
        /// Never delete snapshots or chunks (retention and cleanup off).
        #[arg(long)]
        no_cleanup: bool,
        /// Unreferenced chunks younger than this many hours are never
        /// deleted; must exceed twice the longest backup.
        #[arg(long, default_value_t = 48)]
        cleanup_grace_hours: u64,
        /// Where peers connect (TLS, pinned to node keys).
        #[arg(long, default_value = peer::DEFAULT_PEER_LISTEN)]
        peer_listen: SocketAddr,
        /// The data lane: bulk chunk transfer for agents (TLS, kernel TLS
        /// where available).
        #[arg(long, default_value = DEFAULT_DATA_LISTEN)]
        data_listen: SocketAddr,
        /// The local admin service (loopback only).
        #[arg(long, default_value = admin::DEFAULT_ADMIN_LISTEN)]
        admin_listen: SocketAddr,
        /// Export every chunk and log here once a day (cold export).
        #[arg(long)]
        export_to: Option<PathBuf>,
        /// Never install pushed updates (for sites that update with their
        /// own tools).
        #[arg(long)]
        no_auto_update: bool,
    },
    /// Install an update the service left for its privileged start step
    /// (run as root by the unit's ExecStartPre); then the old binary is
    /// kept for `rollback`.
    InstallStaged {
        #[arg(long)]
        data: PathBuf,
    },
    /// Put the previous binary back (before new formats are switched on).
    Rollback {
        #[arg(long)]
        data: PathBuf,
    },
    /// Add to a cold export now (DR stopped).
    Export {
        #[arg(long)]
        data: PathBuf,
        #[arg(long)]
        to: PathBuf,
    },
    /// Rebuild a freshly initialized DR from a cold export (DR stopped).
    Recover {
        #[arg(long)]
        data: PathBuf,
        #[arg(long)]
        from: PathBuf,
    },
    /// Manage data disks.
    Disk {
        #[command(subcommand)]
        cmd: DiskCmd,
    },
    /// Cluster membership (run while the DR is stopped).
    Cluster {
        #[command(subcommand)]
        cmd: ClusterCmd,
    },
    /// Admins and admin-signed actions.
    Admin {
        #[command(subcommand)]
        cmd: AdminCmd,
    },
    /// The cluster certificate authority.
    Ca {
        #[command(subcommand)]
        cmd: ca_cli::CaCmd,
    },
    /// Agents: approve enrollments, revoke.
    Agent {
        #[command(subcommand)]
        cmd: ca_cli::AgentCmd,
    },
    /// Check this DR host and the running DR (disks, service, cluster,
    /// replication, versions, licence) and print a fix for each problem.
    Doctor {
        #[arg(long)]
        data: PathBuf,
        #[arg(long, default_value = admin::DEFAULT_ADMIN_LISTEN)]
        admin: SocketAddr,
        #[arg(long)]
        json: bool,
    },
    /// Alerts: send a sample to the webhook targets now.
    Alert {
        #[command(subcommand)]
        cmd: AlertCmd,
    },
    /// Seeding: an agent's first backup brought on a portable disk.
    Seed {
        #[command(subcommand)]
        cmd: SeedCmd,
    },
    /// Bulk restore: write a snapshot to a portable disk for an agent to
    /// restore from (`soor restore --from-disk`).
    Restore {
        #[arg(long)]
        data: PathBuf,
        /// Snapshot ID (hex).
        #[arg(long)]
        snapshot: String,
        /// The disk's directory (on this DR).
        #[arg(long)]
        to_disk: PathBuf,
        #[arg(long, default_value = admin::DEFAULT_ADMIN_LISTEN)]
        admin: SocketAddr,
    },
}

#[derive(Subcommand)]
enum AlertCmd {
    /// Send a test alert to every target (or one) from this DR.
    Test {
        #[arg(long)]
        data: PathBuf,
        #[arg(long)]
        target: Option<String>,
        #[arg(long, default_value = admin::DEFAULT_ADMIN_LISTEN)]
        admin: SocketAddr,
    },
}

#[derive(Subcommand)]
enum SeedCmd {
    /// Import a seed disk mounted on this DR: every chunk is checked;
    /// damaged ones are listed; snapshots are committed when complete.
    Import {
        #[arg(long)]
        data: PathBuf,
        /// The disk's directory.
        #[arg(long)]
        from: PathBuf,
        #[arg(long, default_value = admin::DEFAULT_ADMIN_LISTEN)]
        admin: SocketAddr,
    },
}

/// The reason given with `--reason`, or `default` when it was left out.
fn or_default(reason: &str, default: &str) -> String {
    if reason.trim().is_empty() {
        default.to_owned()
    } else {
        reason.to_owned()
    }
}

/// Where an admin action is sent: a DR's peer port and its node ID.
#[derive(clap::Args)]
pub(crate) struct Target {
    /// The DR's peer address (host:port).
    #[arg(long)]
    pub(crate) dr: String,
    /// The DR's node ID (hex), as `soor-dr cluster status` shows it.
    #[arg(long)]
    pub(crate) dr_id: String,
    /// Sign without asking.
    #[arg(long)]
    pub(crate) yes: bool,
    /// Submit as a request (Quorum mode: approved by other admins, or
    /// carried out after the slow track).
    #[arg(long)]
    pub(crate) request: bool,
    /// Why (shown to the other admins with the request).
    #[arg(long, default_value = "")]
    pub(crate) reason: String,
}

#[derive(Subcommand)]
enum AdminCmd {
    /// Create an admin key file locked by a passphrase.
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Show an admin key file's admin ID and public key.
    ShowKey {
        #[arg(long)]
        key: PathBuf,
    },
    /// On a member DR: a one-time code for setting up the first admin.
    Setup {
        #[arg(long)]
        data: PathBuf,
        #[arg(long, default_value = admin::DEFAULT_ADMIN_LISTEN)]
        admin: SocketAddr,
    },
    /// Set up the first admin with the DR's setup code; prints the
    /// recovery admin key once.
    Init {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        setup: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long, default_value = "admin")]
        name: String,
    },
    /// Add an admin by its public key (hex).
    Add {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        /// Its admin key (64 hex); may be left out for a passkey-only admin.
        #[arg(long)]
        public_key: Option<String>,
        #[arg(long)]
        name: String,
        /// A passkey registered on the management (its `/register` page
        /// prints this line); repeat for several.
        #[arg(long)]
        passkey: Vec<String>,
    },
    /// Ask a machine to restore one of its snapshots; it picks the request
    /// up within a minute and reports the result to the log.
    RestoreRequest {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        /// The machine's node ID (64 hex).
        #[arg(long)]
        agent: String,
        /// Snapshot ID (32 hex).
        #[arg(long)]
        snapshot: String,
        /// Backed-up paths to restore (repeat); all when left out.
        #[arg(long)]
        path: Vec<String>,
        /// An absolute directory on that machine; the original location when
        /// left out (only where its agent allows it).
        #[arg(long)]
        target: Option<String>,
        /// skip, overwrite, keep-both or overwrite-if-newer.
        #[arg(long, default_value = "skip")]
        existing: String,
    },
    /// Add a dashboard user (viewer or auditor) with their passkeys.
    UserAdd {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        name: String,
        /// viewer or auditor.
        #[arg(long, default_value = "viewer")]
        role: String,
        #[arg(long, required = true)]
        passkey: Vec<String>,
    },
    /// Remove a dashboard user.
    UserRemove {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        /// The user ID (32 hex).
        #[arg(long)]
        id: String,
    },
    /// Change a dashboard user's role.
    UserRole {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        role: String,
    },
    /// Remove an admin.
    Remove {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        admin_id: String,
    },
    /// Admit a joining DR by the code it shows.
    ApproveDr {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        code: String,
        #[arg(long)]
        immutable: bool,
    },
    /// Remove a DR from the cluster.
    RemoveDr {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        node: String,
    },
    /// Add an admin with the recovery admin key (alerts every admin).
    Recover {
        #[command(flatten)]
        to: Target,
        /// The printed recovery code.
        #[arg(long)]
        recovery_code: String,
        #[arg(long)]
        public_key: String,
        #[arg(long)]
        name: String,
    },
    /// Replace the recovery admin key; prints the new one once.
    RotateRecovery {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
    },
    /// Change a cluster setting (cluster.time_zone,
    /// cluster.cleanup_grace_hours, cluster.links, cluster.formats,
    /// dr.<node>.immutable = false).
    Set {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long)]
        value: String,
    },
    /// Record where peers now reach a DR (it moved host or port).
    SetAddress {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        /// The DR's node ID (hex).
        #[arg(long)]
        node: String,
        /// Its new peer address, host:port.
        #[arg(long)]
        address: String,
    },
    /// Delete a snapshot on every DR (immutable DRs keep theirs).
    DeleteSnapshot {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        /// The snapshot ID (hex).
        #[arg(long)]
        id: String,
    },
    /// Delete snapshots by law (every DR, immutable ones too, after 24
    /// hours; at most 10 a day). In Quorum mode add --request.
    LegalDelete {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        /// Snapshot IDs (hex), comma separated.
        #[arg(long, value_delimiter = ',')]
        id: Vec<String>,
        /// The case or request number.
        #[arg(long)]
        reference: String,
    },
    /// Publish the repository's key file (made by `soor key init`) so new
    /// agents can fetch it; again after a passphrase change. Asks for the
    /// key file passphrase (`SOOR_KEY_PASSPHRASE`) to check it.
    KeyPublish {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        /// The key file.
        #[arg(long)]
        key_file: PathBuf,
    },
    /// Add a new key to the key ring: new data is encrypted with it; each
    /// approved agent receives it encrypted to its own node key. The key
    /// file is rewritten in place. After a suspected leak, revoke the
    /// leaking agent first and pass --compromise.
    KeyRotate {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        key_file: PathBuf,
        /// Old keys no longer count for dedup matching.
        #[arg(long)]
        compromise: bool,
    },
    /// Make a signed release binary available for pushed updates: stored on
    /// the DR, copied to the others, then published. Nodes install it once
    /// `admin set update.version <version>` names it (DRs one at a time,
    /// then agents).
    UpdatePublish {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        /// The binary.
        #[arg(long)]
        file: PathBuf,
        /// Its minisign signature by the release key (default: <file>.minisig).
        #[arg(long)]
        sig: Option<PathBuf>,
    },
    /// Send alerts to a webhook. The shared secret signing each body comes
    /// from the environment variable `--secret-env`, or is generated and
    /// printed once; DRs receive it encrypted to their node keys.
    AlertTargetAdd {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        /// A name for the target.
        #[arg(long)]
        id: String,
        /// https:// URL (http:// only to a loopback address).
        #[arg(long)]
        url: String,
        #[arg(long)]
        secret_env: Option<String>,
        /// Hold non-critical alerts, e.g. "22:00-07:00" (cluster time zone).
        #[arg(long, default_value = "")]
        quiet: String,
        /// info, warning or critical.
        #[arg(long, default_value = "warning")]
        min_severity: String,
    },
    /// Stop sending alerts to a webhook.
    AlertTargetRemove {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        id: String,
    },
    /// Approve a management server (`soor-mgmt init` prints its public key):
    /// it may then read the cluster's state and forward signed requests.
    ManagementApprove {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        /// Its public key (64 hex characters).
        #[arg(long)]
        public_key: String,
        #[arg(long)]
        name: String,
    },
    /// Revoke a management server.
    ManagementRevoke {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        /// Its node ID (64 hex characters).
        #[arg(long)]
        node: String,
    },
    /// Install a licence file (replaces an older one).
    LicenceInstall {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        file: PathBuf,
    },
    /// Release this cluster's licence to move it; writes the release
    /// certificate (the signed log entry) to send to the vendor.
    LicenceRelease {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        /// The cluster ID (hex), as `cluster status` shows it.
        #[arg(long)]
        cluster: String,
        /// The licence ID (hex).
        #[arg(long)]
        licence: String,
        /// Where to write the certificate.
        #[arg(long)]
        out: PathBuf,
    },
    /// List requests.
    Requests {
        #[command(flatten)]
        to: Target,
    },
    /// Approve another admin's request.
    Approve {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        /// The request ID (hex).
        #[arg(long)]
        id: String,
    },
    /// Cancel a pending request (before its slow-track deadline).
    Cancel {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        id: String,
    },
    /// Object to a request (the admin a removal targets may only do this).
    Object {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        id: String,
        #[arg(long)]
        note: String,
    },
    /// Ask to turn Quorum mode on (needs 3 admins and approval) or off.
    Quorum {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        off: bool,
        /// Slow-track period, 7 to 30 days.
        #[arg(long, default_value_t = 7)]
        slow_track_days: u32,
        /// Approvals needed (0: the default formula; never below it).
        #[arg(long, default_value_t = 0)]
        approvals: u32,
    },
    /// List retention shrinks waiting for approval, or approve one.
    ApproveRetention {
        #[command(flatten)]
        to: Target,
        #[arg(long)]
        key: PathBuf,
        /// The series to approve (hex); without it, list the pending ones.
        #[arg(long)]
        series: Option<String>,
    },
}

#[derive(Subcommand)]
enum ClusterCmd {
    /// Found a new cluster with this DR as its first member (DR stopped).
    Init {
        #[arg(long)]
        data: PathBuf,
        /// host:port where the other DRs reach this one (its peer port).
        #[arg(long)]
        address: String,
        /// This DR never deletes backups (but by legal deletion).
        #[arg(long)]
        immutable: bool,
    },
    /// Show the cluster and its members.
    Status {
        #[arg(long)]
        data: PathBuf,
        /// Ask the running DR at this admin address instead of reading
        /// the stopped DR's data directory.
        #[arg(long)]
        admin: Option<SocketAddr>,
    },
    /// Create a one-time join token on a running member.
    Token {
        #[arg(long)]
        data: PathBuf,
        #[arg(long, default_value = admin::DEFAULT_ADMIN_LISTEN)]
        admin: SocketAddr,
    },
    /// Join this (stopped) DR to a cluster with a token from a member.
    Join {
        #[arg(long)]
        data: PathBuf,
        #[arg(long)]
        token: String,
        /// host:port where the other DRs reach this one (its peer port).
        #[arg(long)]
        address: String,
    },
    /// Admit a joining DR on a running member by the code it shows.
    Approve {
        #[arg(long)]
        data: PathBuf,
        #[arg(long)]
        code: String,
        /// The new DR keeps every backup (never deletes).
        #[arg(long)]
        immutable: bool,
        #[arg(long, default_value = admin::DEFAULT_ADMIN_LISTEN)]
        admin: SocketAddr,
    },
    /// Remove a DR from the cluster, from a running member.
    Remove {
        #[arg(long)]
        data: PathBuf,
        /// Node ID (hex) of the DR to remove.
        #[arg(long)]
        node: String,
        #[arg(long, default_value = "removed by admin")]
        reason: String,
        #[arg(long, default_value = admin::DEFAULT_ADMIN_LISTEN)]
        admin: SocketAddr,
    },
}

#[derive(Subcommand)]
enum DiskCmd {
    /// Label a new or wiped disk for this DR and start using it.
    Add {
        #[arg(long)]
        data: PathBuf,
        /// The disk's mount point (or directory).
        path: PathBuf,
        /// Failure domain above the disk (shelf, enclosure).
        #[arg(long)]
        enclosure: Option<String>,
        /// Allow a path on the same filesystem as the data directory or `/`.
        #[arg(long)]
        force: bool,
    },
    /// List the configured disks and their state.
    List {
        #[arg(long)]
        data: PathBuf,
    },
}

/// Runs the `soor-dr` command line.
pub fn run() -> i32 {
    // The command dispatcher's frame is large in unoptimised builds; give
    // it room beyond the 1 MiB main thread stack some systems have.
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    std::thread::Builder::new()
        .name("soor-dr".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(move || run_with(args))
        .map_or(1, |t| t.join().unwrap_or(101))
}

pub fn run_with<I, T>(args: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let code = e.exit_code();
            let _ = e.print();
            return code;
        }
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();
    match exec(cli) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("soor-dr: {e}");
            1
        }
    }
}

fn exec(cli: Cli) -> Result<(), Error> {
    let now = system_now();
    match cli.cmd {
        Cmd::Init { data } => {
            let id = init(&data, now())?;
            println!("initialized {}", data.display());
            println!("node id {}", hex::encode(id));
            Ok(())
        }
        Cmd::Disk {
            cmd:
                DiskCmd::Add {
                    data,
                    path,
                    enclosure,
                    force,
                },
        } => {
            let id = disks::add(&data, &path, enclosure, force, now())?;
            println!("added disk {} at {}", id.hex(), path.display());
            Ok(())
        }
        Cmd::Admin { cmd } => admin_command(cmd),
        Cmd::Ca { cmd } => ca_cli::ca_command(cmd),
        Cmd::Agent { cmd } => ca_cli::agent_command(cmd),
        Cmd::InstallStaged { data } => {
            let exe = std::env::current_exe().map_err(|e| Error::Io(PathBuf::from("soor-dr"), e))?;
            match soor_auth::release::install_staged(
                &update::dir(&data).join("staged"),
                "soor-dr",
                &exe,
                SOFTWARE,
            ) {
                Ok(Some(v)) => println!("installed soor-dr {v}"),
                Ok(None) => {}
                // A refused update must not keep the DR from starting.
                Err(e) => tracing::error!(error = %e, "alert: staged update refused"),
            }
            Ok(())
        }
        Cmd::Rollback { data } => {
            let exe = std::env::current_exe().map_err(|e| Error::Io(PathBuf::from("soor-dr"), e))?;
            let staged = update::dir(&data).join("staged");
            // From the log when the DR is stopped; else as it last saw it.
            let formats = match cluster::open_store(&data, now()) {
                Ok((store, _)) => store
                    .cluster()
                    .map_err(|e| Error::Admin(e.to_string()))?
                    .settings
                    .get(soor_log::entry::types::settings::FORMATS)
                    .cloned()
                    .unwrap_or_default(),
                Err(_) => soor_auth::release::seen_formats(&staged),
            };
            soor_auth::release::rollback(&exe, &formats).map_err(Error::Admin)?;
            println!("the previous binary is back at {}; restart the service", exe.display());
            Ok(())
        }
        Cmd::Export { data, to } => runtime(&data)?.block_on(async {
            let (store, key) = cluster::open_store(&data, now())?;
            let dr = Dr::new(store, key, now);
            let r = dr.export_to(&to).await?;
            dr.close();
            println!(
                "exported to {}: {} new chunk copies ({} in all), {} new log entries ({} in all), {} new manifests",
                to.display(),
                r.chunks_added,
                r.chunks_total,
                r.log_entries_added,
                r.log_entries_total,
                r.manifests_added
            );
            Ok(())
        }),
        Cmd::Recover { data, from } => runtime(&data)?.block_on(async {
            let (store, key) = cluster::open_store(&data, now())?;
            if !store.list_snapshots(None)?.is_empty() || store.cluster()?.cluster_id.is_some() {
                return Err(Error::Cluster(
                    "recover into a freshly initialized data directory",
                ));
            }
            let dr = Dr::new(store, key, now);
            let r = dr.recover_from(&from).await?;
            let c = dr
                .with_store(|s, _| s.cluster().map_err(service::store_status))
                .await
                .map_err(|s| Error::Peer("store".into(), s.message().to_owned()))?;
            dr.close();
            println!(
                "recovered {} snapshots, {} chunk copies, {} log entries ({} files rejected)",
                r.snapshots, r.chunks, r.log_entries, r.rejected
            );
            if let Some(id) = c.cluster_id {
                println!(
                    "cluster {} kept; this DR is not a member until an admin readmits it",
                    hex::encode(id)
                );
            }
            Ok(())
        }),
        Cmd::Cluster {
            cmd:
                ClusterCmd::Init {
                    data,
                    address,
                    immutable,
                },
        } => {
            let id = cluster::init_with(&data, &address, immutable, now())?;
            println!("founded cluster {}", hex::encode(id));
            Ok(())
        }
        Cmd::Cluster {
            cmd:
                ClusterCmd::Status {
                    data,
                    admin: Some(admin),
                },
        } => runtime(&data)?.block_on(async {
            let s = admin::AdminConn::connect(&data, admin)
                .await?
                .status()
                .await?;
            if s.cluster_id.is_empty() {
                println!("not in a cluster");
                return Ok(());
            }
            println!("cluster {}", hex::encode(&s.cluster_id));
            for m in &s.members {
                println!(
                    "{} {} {} log {}{}",
                    hex::encode(m.node.as_ref().map(|n| n.id.clone()).unwrap_or_default()),
                    m.address,
                    if m.removed { "removed" } else { "member" },
                    m.log_seq,
                    if m.immutable { " immutable" } else { "" }
                );
            }
            if s.pending_joins > 0 {
                println!("{} join request(s) waiting for a code", s.pending_joins);
            }
            if s.licence_company.is_empty() {
                println!("licence: free tier");
            } else {
                println!(
                    "licence {} for {}: {} agents, expires {}{}",
                    hex::encode(&s.licence_id),
                    s.licence_company,
                    s.licence_max_agents,
                    s.licence_expires_ms,
                    if s.licence_released { " (released)" } else { "" }
                );
            }
            if s.licence_standing == "grace" {
                println!("licence EXPIRED: within the 30-day grace period; install a new licence");
            }
            if s.licence_standing == "free" && !s.licence_company.is_empty() {
                println!("licence not in force (released or past its grace period): free-tier limits apply");
            }
            println!(
                "agents: {} in use, {} allows {}{}",
                s.agents_in_use,
                if s.licence_standing == "free" { "the free tier" } else { "the licence" },
                s.agent_limit,
                if s.agents_in_use > s.agent_limit {
                    ": new approvals are blocked until agents are retired or the licence grows"
                } else {
                    ""
                }
            );
            for a in &s.admins {
                println!(
                    "admin {} {}{}",
                    hex::encode(&a.admin_id),
                    a.name,
                    if a.removed { " (removed)" } else { "" }
                );
            }
            for v in &s.verified {
                println!(
                    "agent {} last verified at {} ms: level {}, {} ({} files, {} failures) on {}{}",
                    hex::encode(v.agent.as_ref().map(|n| n.id.clone()).unwrap_or_default()),
                    v.at_ms,
                    v.level,
                    if v.ok { "ok" } else { "FAILED" },
                    v.files_checked,
                    v.failures,
                    v.test_machine,
                    if v.problem.is_empty() { String::new() } else { format!(" ({})", v.problem) }
                );
            }
            println!("software {}", s.software);
            for v in &s.versions {
                println!(
                    "  {} {} runs {}",
                    if v.agent { "agent" } else { "DR" },
                    hex::encode(v.node.as_ref().map(|n| n.id.clone()).unwrap_or_default()),
                    v.software
                );
            }
            if s.log_lag > 0 {
                println!("behind peers by {} log entries", s.log_lag);
            }
            if s.refusing_agents {
                println!("catching up: agent sessions are refused");
            }
            for w in admin::version_warnings(&s, now()) {
                println!("warning: {w}");
            }
            Ok(())
        }),
        Cmd::Cluster {
            cmd: ClusterCmd::Token { data, admin },
        } => runtime(&data)?.block_on(async {
            let t = admin::AdminConn::connect(&data, admin)
                .await?
                .create_token()
                .await?;
            println!("{}", t.token);
            println!("valid for 15 minutes; enter it on the new DR with `soor-dr cluster join`");
            Ok(())
        }),
        Cmd::Cluster {
            cmd:
                ClusterCmd::Join {
                    data,
                    token,
                    address,
                },
        } => runtime(&data)?.block_on(async {
            let id = cluster::join(&data, &token, &address, now, |code| {
                println!(
                    "join code {} {} - type it on the member with `soor-dr cluster approve --code`",
                    &code[..4],
                    &code[4..]
                );
            })
            .await?;
            println!("joined cluster {}", hex::encode(id));
            Ok(())
        }),
        Cmd::Cluster {
            cmd:
                ClusterCmd::Approve {
                    data,
                    code,
                    immutable,
                    admin,
                },
        } => runtime(&data)?.block_on(async {
            let r = admin::AdminConn::connect(&data, admin)
                .await?
                .approve(&code, immutable)
                .await?;
            println!(
                "admitted {} at {}",
                hex::encode(r.node.map(|n| n.id).unwrap_or_default()),
                r.address
            );
            Ok(())
        }),
        Cmd::Cluster {
            cmd:
                ClusterCmd::Remove {
                    data,
                    node,
                    reason,
                    admin,
                },
        } => runtime(&data)?.block_on(async {
            let mut id = [0u8; 32];
            hex::decode_to_slice(&node, &mut id)
                .map_err(|_| Error::Cluster("--node must be 64 hex characters"))?;
            admin::AdminConn::connect(&data, admin)
                .await?
                .remove(id, &reason)
                .await?;
            println!("removed {node}");
            Ok(())
        }),
        Cmd::Doctor { data, admin, json } => runtime(&data)?.block_on(async {
            let checks = doctor::run(&data, admin).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&checks).unwrap_or_default());
            } else {
                print!("{}", doctor::render(&checks));
            }
            if checks.iter().any(|c| c.status == doctor::Status::Fail) {
                Err(Error::Cluster("a check failed"))
            } else {
                Ok(())
            }
        }),
        Cmd::Alert {
            cmd: AlertCmd::Test { data, target, admin },
        } => runtime(&data)?.block_on(async {
            let r = admin::AdminConn::connect(&data, admin)
                .await?
                .test_alert(target.as_deref().unwrap_or(""))
                .await?;
            if r.results.is_empty() {
                println!("no alert targets");
            }
            let mut ok = true;
            for t in &r.results {
                println!("{}: {}", t.target_id, t.detail);
                ok &= t.ok;
            }
            if ok { Ok(()) } else { Err(Error::Cluster("a test alert was not delivered")) }
        }),
        Cmd::Seed {
            cmd: SeedCmd::Import { data, from, admin },
        } => runtime(&data)?.block_on(async {
            let r = admin::AdminConn::connect(&data, admin)
                .await?
                .import_seed(&from)
                .await?;
            println!(
                "{} chunks stored; {} snapshots committed",
                r.chunks_stored,
                r.committed.len()
            );
            for d in &r.damaged {
                println!("  damaged, not imported: {d}");
            }
            for n in &r.not_committed {
                println!("  not committed: {n}");
            }
            if r.damaged.is_empty() && r.not_committed.is_empty() {
                Ok(())
            } else {
                Err(Error::Cluster("the seed was not imported completely"))
            }
        }),
        Cmd::Restore {
            data,
            snapshot,
            to_disk,
            admin,
        } => runtime(&data)?.block_on(async {
            let mut id = [0u8; 16];
            hex::decode_to_slice(&snapshot, &mut id)
                .map_err(|_| Error::Cluster("--snapshot must be 32 hex characters"))?;
            let r = admin::AdminConn::connect(&data, admin)
                .await?
                .snapshot_to_disk(id, &to_disk)
                .await?;
            println!(
                "wrote {} chunks ({} bytes) to {}",
                r.chunks,
                r.bytes,
                to_disk.display()
            );
            Ok(())
        }),
        Cmd::Cluster {
            cmd: ClusterCmd::Status { data, admin: None },
        } => {
            let c = cluster::status(&data, now())?;
            match c.cluster_id {
                None => println!("not in a cluster"),
                Some(id) => {
                    println!("cluster {}", hex::encode(id));
                    for m in c.members.values() {
                        println!(
                            "{} {} {}{}",
                            hex::encode(m.node),
                            m.address,
                            if m.removed.is_some() {
                                "removed"
                            } else {
                                "member"
                            },
                            if m.immutable { " immutable" } else { "" }
                        );
                    }
                }
            }
            Ok(())
        }
        Cmd::Disk {
            cmd: DiskCmd::List { data },
        } => {
            for (c, id, state) in disks::list(&data, now())? {
                println!(
                    "{}  {}  {:?}{}",
                    id.map_or_else(|| "-".repeat(32), |i| i.hex()),
                    c.path.display(),
                    state,
                    c.enclosure
                        .map(|e| format!("  enclosure {e}"))
                        .unwrap_or_default()
                );
            }
            Ok(())
        }
        Cmd::Serve {
            data,
            listen,
            insecure_dev,
            time_zone,
            no_cleanup,
            cleanup_grace_hours,
            peer_listen,
            data_listen,
            admin_listen,
            export_to,
            no_auto_update,
        } => {
            let rt = tokio::runtime::Runtime::new().map_err(|e| Error::Io(data.clone(), e))?;
            rt.block_on(async {
                let cfg = StoreConfig {
                    time_zone,
                    cleanup: !no_cleanup,
                    gc_grace_ms: cleanup_grace_hours.saturating_mul(3_600_000),
                    ..StoreConfig::default()
                };
                let (dr, id) = open(&data, cfg, now)?;
                dr.set_export(export_to);
                let listener = TcpListener::bind(listen)
                    .await
                    .map_err(|e| Error::Io(data.clone(), e))?;
                let peers = TcpListener::bind(peer_listen)
                    .await
                    .map_err(|e| Error::Io(data.clone(), e))?;
                let data_lane = TcpListener::bind(data_listen)
                    .await
                    .map_err(|e| Error::Io(data.clone(), e))?;
                if !admin_listen.ip().is_loopback() {
                    return Err(Error::Cluster("the admin service only listens on loopback"));
                }
                let admin = TcpListener::bind(admin_listen)
                    .await
                    .map_err(|e| Error::Io(data.clone(), e))?;
                if insecure_dev {
                    tracing::warn!(
                        %listen,
                        "insecure development mode: plaintext gRPC, caller identities are not verified"
                    );
                }
                tracing::info!(node = %hex::encode(id), %listen, "serving");
                let restart = std::sync::Arc::new(tokio::sync::Notify::new());
                if !no_auto_update {
                    let (dr, restart) = (dr.clone(), std::sync::Arc::clone(&restart));
                    tokio::spawn(async move {
                        let Ok(exe) = std::env::current_exe() else {
                            return;
                        };
                        loop {
                            tokio::time::sleep(std::time::Duration::from_secs(600)).await;
                            match dr.self_update(&exe).await {
                                Ok(Some(_)) => {
                                    restart.notify_one();
                                    return;
                                }
                                Ok(None) => {}
                                Err(e) => tracing::warn!(error = %e, "update check failed"),
                            }
                        }
                    });
                }
                let updated = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let flag = std::sync::Arc::clone(&updated);
                let r = serve_all(
                    dr,
                    Listeners {
                        backup: listener,
                        agent_tls: !insecure_dev,
                        data: Some(data_lane),
                        peers: Some(peers),
                        admin: Some((admin, data.clone())),
                    },
                    async move {
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => {}
                            () = restart.notified() => flag.store(true, std::sync::atomic::Ordering::SeqCst),
                        }
                    },
                )
                .await;
                if r.is_ok() && updated.load(std::sync::atomic::Ordering::SeqCst) {
                    std::process::exit(update::RESTART_EXIT);
                }
                r
            })
        }
    }
}

fn runtime(data: &Path) -> Result<tokio::runtime::Runtime, Error> {
    tokio::runtime::Runtime::new().map_err(|e| Error::Io(data.to_path_buf(), e))
}

pub(crate) fn hex32(s: &str, what: &'static str) -> Result<[u8; 32], Error> {
    let mut b = [0u8; 32];
    hex::decode_to_slice(s.trim(), &mut b).map_err(|_| Error::Cluster(what))?;
    Ok(b)
}

/// The admin passphrase: `SOOR_ADMIN_PASSPHRASE`, or a line from stdin.
pub(crate) fn passphrase(prompt: &str) -> Result<String, Error> {
    if let Ok(p) = std::env::var("SOOR_ADMIN_PASSPHRASE") {
        return Ok(p);
    }
    eprint!("{prompt}: ");
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| Error::Io(PathBuf::from("stdin"), e))?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

fn passkeys(lines: &[String]) -> Result<Vec<soor_auth::pb::WebAuthnCredential>, Error> {
    lines
        .iter()
        .map(|l| soor_auth::passkey::decode_credential(l).map_err(|e| Error::Admin(e.to_string())))
        .collect()
}

fn user_role(r: &str) -> Result<u32, Error> {
    match r {
        "viewer" => Ok(1),
        "auditor" => Ok(2),
        _ => Err(Error::Admin(
            "--role: viewer or auditor (admins are added with `admin add`)".into(),
        )),
    }
}

/// Opens a key file with `SOOR_KEY_PASSPHRASE` or a passphrase from stdin.
fn open_key_file(file: &[u8]) -> Result<soor_auth::ringfile::Opened, Error> {
    let p = match std::env::var("SOOR_KEY_PASSPHRASE") {
        Ok(p) => p,
        Err(_) => {
            eprint!("key file passphrase: ");
            let mut line = String::new();
            std::io::stdin()
                .read_line(&mut line)
                .map_err(|e| Error::Io(PathBuf::from("stdin"), e))?;
            line.trim_end_matches(['\r', '\n']).to_owned()
        }
    };
    soor_auth::ringfile::open(file, soor_auth::ringfile::Unlock::Passphrase(&p))
        .map_err(|e| Error::Admin(format!("key file: {e}")))
}

/// A control connection to the DR named by `to`.
async fn conn(to: &Target) -> Result<admin_cli::Conn, Error> {
    let addr = tokio::net::lookup_host(to.dr.as_str())
        .await
        .map_err(|e| Error::Peer(to.dr.clone(), e.to_string()))?
        .next()
        .ok_or_else(|| Error::Peer(to.dr.clone(), "no address".into()))?;
    admin_cli::Conn::connect(addr, hex32(&to.dr_id, "--dr-id must be 64 hex characters")?).await
}

/// The key file cost: the real one, or (debug builds, tests only) a cheap
/// one when `SOOR_TEST_CHEAP_KDF` is set.
pub(crate) fn kdf_cost() -> soor_auth::keyfile::Cost {
    if cfg!(debug_assertions) && std::env::var_os("SOOR_TEST_CHEAP_KDF").is_some() {
        soor_auth::keyfile::Cost {
            m_cost_kib: 64,
            t_cost: 1,
            p: 1,
        }
    } else {
        soor_auth::keyfile::Cost::default()
    }
}

/// Shows what is about to be signed; asks unless `yes`.
pub(crate) fn confirm(kind: &str, payload: &[u8], yes: bool) -> Result<(), Error> {
    println!("signing: {}", admin_cli::describe(kind, payload));
    if yes {
        return Ok(());
    }
    eprint!("sign this? [y/N] ");
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| Error::Io(PathBuf::from("stdin"), e))?;
    if line.trim().eq_ignore_ascii_case("y") {
        Ok(())
    } else {
        Err(Error::Admin("not signed".into()))
    }
}

/// Signs and submits one entry to `to`.
pub(crate) async fn send(
    to: &Target,
    key: &ed25519_dalek::SigningKey,
    kind: &str,
    payload: Vec<u8>,
    setup: &str,
    join: &str,
) -> Result<u64, Error> {
    // As a request, the action becomes its payload.
    let (kind, payload) = if to.request && !soor_log::entry::types::is_request(kind) {
        let (id, p) = admin_cli::request(kind, payload, &to.reason)?;
        println!("request {}", hex::encode(id));
        (soor_log::entry::types::REQUEST_CREATED, p)
    } else {
        (kind, payload)
    };
    confirm(kind, &payload, to.yes)?;
    let addr = tokio::net::lookup_host(to.dr.as_str())
        .await
        .map_err(|e| Error::Peer(to.dr.clone(), e.to_string()))?
        .next()
        .ok_or_else(|| Error::Peer(to.dr.clone(), "no address".into()))?;
    let sig = admin_cli::sign(key, kind, Vec::new(), &payload)?;
    let mut c =
        admin_cli::Conn::connect(addr, hex32(&to.dr_id, "--dr-id must be 64 hex characters")?)
            .await?;
    c.submit(kind, payload, vec![sig], setup, join).await
}

fn admin_command(cmd: AdminCmd) -> Result<(), Error> {
    use soor_log::entry::types;
    let rt = tokio::runtime::Runtime::new().map_err(|e| Error::Io(PathBuf::from("."), e))?;
    match cmd {
        AdminCmd::Keygen { out } => {
            let p = passphrase("new admin key passphrase")?;
            let id = admin_cli::keygen(&out, &p, kdf_cost())?;
            println!("admin key {} written to {}", hex::encode(id), out.display());
            Ok(())
        }
        AdminCmd::ShowKey { key } => {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let pk = k.verifying_key().to_bytes();
            println!("admin id {}", hex::encode(soor_auth::action::admin_id(&pk)));
            println!("public key {}", hex::encode(pk));
            Ok(())
        }
        AdminCmd::Setup { data, admin } => rt.block_on(async {
            let c = admin::AdminConn::connect(&data, admin)
                .await?
                .setup_code()
                .await?;
            println!("{}", c.code);
            println!("valid for 15 minutes; use it with `soor-dr admin init --setup`");
            Ok(())
        }),
        AdminCmd::Init {
            to,
            setup,
            key,
            name,
        } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let recovery = admin_cli::new_recovery_key()?;
            let payload = admin_cli::admins_initialized(&k, &name, &recovery);
            send(&to, &k, types::ADMINS_INITIALIZED, payload, &setup, "").await?;
            println!("first admin set up");
            println!("recovery admin key (store it offline; it is not shown again):");
            println!("{}", soor_auth::recovery::encode(&recovery).as_str());
            Ok(())
        }),
        AdminCmd::Add {
            to,
            key,
            public_key,
            name,
            passkey,
        } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let pk = public_key
                .map(|p| hex32(&p, "--public-key must be 64 hex characters"))
                .transpose()?;
            let passkeys = passkeys(&passkey)?;
            if pk.is_none() && passkeys.is_empty() {
                return Err(Error::Admin("give --public-key, --passkey, or both".into()));
            }
            send(
                &to,
                &k,
                types::ADMIN_ADDED,
                admin_cli::admin_with_passkeys(pk.as_ref(), &passkeys, &name),
                "",
                "",
            )
            .await?;
            println!("admin added");
            Ok(())
        }),
        AdminCmd::RestoreRequest {
            to,
            key,
            agent,
            snapshot,
            path,
            target,
            existing,
        } => rt.block_on(async {
            let agent = hex32(&agent, "--agent must be 64 hex characters")?;
            let snap = hex16(&snapshot)?;
            let (id, p) = admin_cli::restore_requested(
                &agent,
                &snap,
                &path,
                target.as_deref().unwrap_or(""),
                &existing,
            )?;
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            send(&to, &k, types::RESTORE_REQUESTED, p, "", "").await?;
            println!("restore {} requested", hex::encode(id));
            Ok(())
        }),
        AdminCmd::UserAdd {
            to,
            key,
            name,
            role,
            passkey,
        } => rt.block_on(async {
            let role = user_role(&role)?;
            let (id, p) = admin_cli::user_added(&name, role, &passkeys(&passkey)?)?;
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            send(&to, &k, types::USER_ADDED, p, "", "").await?;
            println!("user {} added ({name})", hex::encode(id));
            Ok(())
        }),
        AdminCmd::UserRemove { to, key, id } => rt.block_on(async {
            let id = hex16(&id)?;
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            send(&to, &k, types::USER_REMOVED, admin_cli::user_removed(&id, &to.reason), "", "").await?;
            println!("user removed");
            Ok(())
        }),
        AdminCmd::UserRole { to, key, id, role } => rt.block_on(async {
            let id = hex16(&id)?;
            let role = user_role(&role)?;
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            send(&to, &k, types::USER_ROLE_CHANGED, admin_cli::user_role_changed(&id, role), "", "").await?;
            println!("role changed");
            Ok(())
        }),
        AdminCmd::Remove { to, key, admin_id } => rt.block_on(async {
            let reason = or_default(&to.reason, "removed");
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let id = hex32(&admin_id, "--admin-id must be 64 hex characters")?;
            send(
                &to,
                &k,
                types::ADMIN_REMOVED,
                admin_cli::admin_removed(&id, &reason),
                "",
                "",
            )
            .await?;
            println!("admin removed");
            Ok(())
        }),
        AdminCmd::ApproveDr {
            to,
            key,
            code,
            immutable,
        } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let addr = tokio::net::lookup_host(to.dr.as_str())
                .await
                .map_err(|e| Error::Peer(to.dr.clone(), e.to_string()))?
                .next()
                .ok_or_else(|| Error::Peer(to.dr.clone(), "no address".into()))?;
            let dr_id = hex32(&to.dr_id, "--dr-id must be 64 hex characters")?;
            let mut j = admin_cli::Conn::connect(addr, dr_id)
                .await?
                .pending_join(&code)
                .await?;
            j.immutable = immutable;
            send(
                &to,
                &k,
                types::DR_JOINED,
                prost::Message::encode_to_vec(&j),
                "",
                &code,
            )
            .await?;
            println!("DR admitted");
            Ok(())
        }),
        AdminCmd::RemoveDr { to, key, node } => rt.block_on(async {
            let reason = or_default(&to.reason, "removed by admin");
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let id = hex32(&node, "--node must be 64 hex characters")?;
            send(
                &to,
                &k,
                types::DR_REMOVED,
                admin_cli::dr_removed(&id, &reason),
                "",
                "",
            )
            .await?;
            println!("DR removed");
            Ok(())
        }),
        AdminCmd::Recover {
            to,
            recovery_code,
            public_key,
            name,
        } => rt.block_on(async {
            let rk = soor_auth::recovery::decode(&recovery_code)
                .map_err(|e| Error::Admin(e.to_string()))?;
            let pk = hex32(&public_key, "--public-key must be 64 hex characters")?;
            send(
                &to,
                &rk,
                types::RECOVERY_KEY_USED,
                admin_cli::admin_added(&pk, &name),
                "",
                "",
            )
            .await?;
            println!("admin added with the recovery key; every admin is alerted");
            Ok(())
        }),
        AdminCmd::Set {
            to,
            key,
            name,
            value,
        } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            send(
                &to,
                &k,
                types::SETTING_CHANGED,
                admin_cli::setting(&name, &value),
                "",
                "",
            )
            .await?;
            println!("setting changed");
            Ok(())
        }),
        AdminCmd::SetAddress {
            to,
            key,
            node,
            address,
        } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let id = hex32(&node, "--node must be 64 hex characters")?;
            let name = format!(
                "dr.{}{}",
                hex::encode(id),
                soor_log::entry::types::settings::ADDRESS_SUFFIX
            );
            send(
                &to,
                &k,
                types::SETTING_CHANGED,
                admin_cli::setting(&name, &address),
                "",
                "",
            )
            .await?;
            println!("peers now reach {node} at {address}");
            Ok(())
        }),
        AdminCmd::DeleteSnapshot { to, key, id } => rt.block_on(async {
            if to.reason.trim().is_empty() {
                return Err(Error::Cluster("--reason is required"));
            }
            let reason = to.reason.clone();
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let mut sid = [0u8; 16];
            hex::decode_to_slice(id.trim(), &mut sid)
                .map_err(|_| Error::Cluster("--id must be 32 hex characters"))?;
            send(
                &to,
                &k,
                types::SNAPSHOT_DELETED,
                admin_cli::snapshot_deleted(&sid, &reason),
                "",
                "",
            )
            .await?;
            println!("snapshot deleted");
            Ok(())
        }),
        AdminCmd::LegalDelete {
            to,
            key,
            id,
            reference,
        } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let ids = id.iter().map(|i| hex16(i)).collect::<Result<Vec<_>, _>>()?;
            if to.reason.trim().is_empty() {
                return Err(Error::Cluster("--reason is required for a legal deletion"));
            }
            let p = admin_cli::legal_deletion(&ids, &reference, &to.reason);
            send(&to, &k, types::LEGAL_DELETION, p, "", "").await?;
            println!("legal deletion recorded; every DR carries it out in 24 hours");
            Ok(())
        }),
        AdminCmd::KeyPublish { to, key, key_file } => rt.block_on(async {
            let file = std::fs::read(&key_file).map_err(|e| Error::Io(key_file.clone(), e))?;
            let opened = open_key_file(&file)?;
            let repo = opened.ring.master_key_id();
            let info = conn(&to).await?.key_ring_info().await?;
            let key_id = if info.repository.is_empty() {
                if opened.ring.current_key_id() != 1 {
                    return Err(Error::Admin(
                        "this key file already has rotated keys; publish needs the first key file".into(),
                    ));
                }
                1
            } else if info.repository == repo {
                if opened.ring.current_key_id() != info.current_key_id {
                    return Err(Error::Admin(format!(
                        "the cluster's key ring is at key {}, this key file at key {}: use the current key file",
                        info.current_key_id,
                        opened.ring.current_key_id()
                    )));
                }
                info.current_key_id
            } else {
                return Err(Error::Admin(
                    "the cluster already has another repository's key file".into(),
                ));
            };
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            send(
                &to,
                &k,
                types::KEY_RING_UPDATED,
                admin_cli::key_file_published(&repo, key_id, file),
                "",
                "",
            )
            .await?;
            println!(
                "key file of repository {} published (key {key_id})",
                hex::encode(repo)
            );
            Ok(())
        }),
        AdminCmd::KeyRotate {
            to,
            key,
            key_file,
            compromise,
        } => rt.block_on(async {
            let file = std::fs::read(&key_file).map_err(|e| Error::Io(key_file.clone(), e))?;
            let mut opened = open_key_file(&file)?;
            let info = conn(&to).await?.key_ring_info().await?;
            if info.repository != opened.ring.master_key_id() {
                return Err(Error::Admin(
                    "publish this key file first (`soor-dr admin key-publish`)".into(),
                ));
            }
            if info.current_key_id != opened.ring.current_key_id() {
                return Err(Error::Admin(format!(
                    "the cluster's key ring is at key {}, this key file at key {}: use the current key file",
                    info.current_key_id,
                    opened.ring.current_key_id()
                )));
            }
            let reason = if compromise {
                soor_auth::ringfile::Reason::Compromise
            } else {
                soor_auth::ringfile::Reason::Routine
            };
            let (new_file, payload) =
                admin_cli::rotation(&mut opened, &file, reason, &info.agents)?;
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            // Written next to the old file first; it replaces it once the
            // cluster accepted the new key.
            let tmp = key_file.with_extension("new");
            std::fs::write(&tmp, &new_file).map_err(|e| Error::Io(tmp.clone(), e))?;
            send(&to, &k, types::KEY_RING_UPDATED, payload, "", "").await?;
            if to.request {
                println!(
                    "the new key file is {} until the request executes; then replace {} with it",
                    tmp.display(),
                    key_file.display()
                );
            } else {
                std::fs::rename(&tmp, &key_file).map_err(|e| Error::Io(key_file.clone(), e))?;
                println!(
                    "key {} added and sent to {} agent(s); {} updated (copies elsewhere are now out of date)",
                    opened.ring.current_key_id(),
                    info.agents.len(),
                    key_file.display()
                );
            }
            Ok(())
        }),
        AdminCmd::AlertTargetAdd {
            to,
            key,
            id,
            url,
            secret_env,
            quiet,
            min_severity,
        } => rt.block_on(async {
            let min = match min_severity.as_str() {
                "info" => alerts::INFO,
                "warning" => alerts::WARNING,
                "critical" => alerts::CRITICAL,
                _ => return Err(Error::Admin("--min-severity: info, warning or critical".into())),
            };
            if !alerts::valid_quiet(&quiet) {
                return Err(Error::Admin("--quiet: HH:MM-HH:MM".into()));
            }
            let secret = match secret_env {
                Some(v) => std::env::var(&v)
                    .map_err(|_| Error::Admin(format!("{v} is not set")))?
                    .into_bytes(),
                None => {
                    let mut b = [0u8; 32];
                    getrandom::fill(&mut b).map_err(|_| Error::Cluster("random source failed"))?;
                    let s = hex::encode(b);
                    println!("webhook secret (shown once; configure the receiver with it): {s}");
                    s.into_bytes()
                }
            };
            let members: Vec<([u8; 32], [u8; 32])> = conn(&to)
                .await?
                .members()
                .await?
                .members
                .iter()
                .filter_map(|m| {
                    Some((
                        m.node.as_ref()?.id.as_slice().try_into().ok()?,
                        m.public_key.as_slice().try_into().ok()?,
                    ))
                })
                .collect();
            let p = admin_cli::alert_target(&id, &url, &secret, &quiet, min, &members)?;
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            send(&to, &k, types::ALERT_TARGET_CHANGED, p, "", "").await?;
            println!("alerts go to {id}; check with `soor-dr alert test`");
            Ok(())
        }),
        AdminCmd::AlertTargetRemove { to, key, id } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            send(&to, &k, types::ALERT_TARGET_CHANGED, admin_cli::alert_target_removed(&id), "", "").await?;
            println!("alert target {id} removed");
            Ok(())
        }),
        AdminCmd::ManagementApprove {
            to,
            key,
            public_key,
            name,
        } => rt.block_on(async {
            let pk = hex32(&public_key, "--public-key must be 64 hex characters")?;
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            send(&to, &k, types::MANAGEMENT_APPROVED, admin_cli::management_approved(&pk, &name), "", "").await?;
            println!("management server {name} approved");
            Ok(())
        }),
        AdminCmd::ManagementRevoke { to, key, node } => rt.block_on(async {
            let id = hex32(&node, "--node must be 64 hex characters")?;
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            send(&to, &k, types::MANAGEMENT_REVOKED, admin_cli::management_revoked(&id, &to.reason), "", "").await?;
            println!("management server revoked");
            Ok(())
        }),
        AdminCmd::UpdatePublish { to, key, file, sig } => rt.block_on(async {
            let binary = std::fs::read(&file).map_err(|e| Error::Io(file.clone(), e))?;
            let sig = sig.unwrap_or_else(|| {
                let mut s = file.as_os_str().to_owned();
                s.push(".minisig");
                PathBuf::from(s)
            });
            let minisig = std::fs::read_to_string(&sig).map_err(|e| Error::Io(sig.clone(), e))?;
            let p = admin_cli::update_published(&binary, &minisig)?;
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            conn(&to).await?.put_update(p.clone(), &binary).await?;
            send(&to, &k, types::UPDATE_PUBLISHED, p, "", "").await?;
            println!("update published; push it with `soor-dr admin set update.version <version>`");
            Ok(())
        }),
        AdminCmd::LicenceInstall { to, key, file } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let f = std::fs::read(&file).map_err(|e| Error::Io(file.clone(), e))?;
            send(
                &to,
                &k,
                types::LICENCE_INSTALLED,
                admin_cli::licence_installed(f),
                "",
                "",
            )
            .await?;
            println!("licence installed");
            Ok(())
        }),
        AdminCmd::LicenceRelease {
            to,
            key,
            cluster,
            licence,
            out,
        } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let c = hex16(&cluster)?;
            let l = hex16(&licence)?;
            if to.reason.trim().is_empty() {
                return Err(Error::Cluster("--reason is required"));
            }
            let p = admin_cli::licence_released(&c, &l, &to.reason);
            if to.request {
                send(&to, &k, types::LICENCE_RELEASED, p, "", "").await?;
                println!(
                    "release requested; the certificate is the LicenceReleased entry once it runs"
                );
                return Ok(());
            }
            confirm(types::LICENCE_RELEASED, &p, to.yes)?;
            let addr = tokio::net::lookup_host(to.dr.as_str())
                .await
                .map_err(|e| Error::Peer(to.dr.clone(), e.to_string()))?
                .next()
                .ok_or_else(|| Error::Peer(to.dr.clone(), "no address".into()))?;
            let sig = admin_cli::sign(&k, types::LICENCE_RELEASED, Vec::new(), &p)?;
            let dr_id = hex32(&to.dr_id, "--dr-id must be 64 hex characters")?;
            let (_, entry) = admin_cli::Conn::connect(addr, dr_id)
                .await?
                .submit_entry(types::LICENCE_RELEASED, p, vec![sig], "", "")
                .await?;
            std::fs::write(&out, &entry).map_err(|e| Error::Io(out.clone(), e))?;
            println!("licence released; send {} to the vendor", out.display());
            Ok(())
        }),
        AdminCmd::Requests { to } => rt.block_on(async {
            let addr = tokio::net::lookup_host(to.dr.as_str())
                .await
                .map_err(|e| Error::Peer(to.dr.clone(), e.to_string()))?
                .next()
                .ok_or_else(|| Error::Peer(to.dr.clone(), "no address".into()))?;
            let dr_id = hex32(&to.dr_id, "--dr-id must be 64 hex characters")?;
            let list = admin_cli::Conn::connect(addr, dr_id)
                .await?
                .requests()
                .await?;
            if list.is_empty() {
                println!("no requests");
            }
            for r in list {
                println!(
                    "{} {} - {} (approvals {}/{}{}; reason: {})",
                    hex::encode(&r.request_id),
                    r.state,
                    admin_cli::describe(&r.entry_type, &r.payload),
                    r.approvals,
                    r.required,
                    if r.slow_only { ", slow track only" } else { "" },
                    r.reason
                );
                for o in r.objections {
                    println!("    objection: {o}");
                }
            }
            Ok(())
        }),
        AdminCmd::Approve { to, key, id } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let rid = hex16(&id)?;
            send(
                &to,
                &k,
                types::REQUEST_APPROVED,
                admin_cli::approve(&rid),
                "",
                "",
            )
            .await?;
            println!("approved");
            Ok(())
        }),
        AdminCmd::Cancel { to, key, id } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let rid = hex16(&id)?;
            let reason = to.reason.clone();
            send(
                &to,
                &k,
                types::REQUEST_CANCELLED,
                admin_cli::cancel(&rid, &reason),
                "",
                "",
            )
            .await?;
            println!("cancelled");
            Ok(())
        }),
        AdminCmd::Object { to, key, id, note } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let rid = hex16(&id)?;
            send(
                &to,
                &k,
                types::REQUEST_OBJECTED,
                admin_cli::object(&rid, &note),
                "",
                "",
            )
            .await?;
            println!("objection recorded");
            Ok(())
        }),
        AdminCmd::Quorum {
            mut to,
            key,
            off,
            slow_track_days,
            approvals,
        } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            to.request = true; // always through a request
            let p = admin_cli::quorum(!off, slow_track_days, approvals);
            send(&to, &k, types::QUORUM_MODE_CHANGED, p, "", "").await?;
            println!("requested; other admins approve it with `soor-dr admin approve`");
            Ok(())
        }),
        AdminCmd::ApproveRetention { to, key, series } => rt.block_on(async {
            let addr = tokio::net::lookup_host(to.dr.as_str())
                .await
                .map_err(|e| Error::Peer(to.dr.clone(), e.to_string()))?
                .next()
                .ok_or_else(|| Error::Peer(to.dr.clone(), "no address".into()))?;
            let dr_id = hex32(&to.dr_id, "--dr-id must be 64 hex characters")?;
            let pending = admin_cli::Conn::connect(addr, dr_id)
                .await?
                .pending_shrinks()
                .await?;
            let Some(series) = series else {
                if pending.is_empty() {
                    println!("no retention shrinks are waiting");
                }
                for p in &pending {
                    println!(
                        "series {} of agent {}",
                        hex::encode(&p.series),
                        hex::encode(&p.agent)
                    );
                }
                return Ok(());
            };
            let p = pending
                .iter()
                .find(|p| hex::encode(&p.series) == series.trim().to_ascii_lowercase())
                .ok_or(Error::Cluster("no shrink is waiting for that series"))?;
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            send(
                &to,
                &k,
                types::RETENTION_SHRINK_APPROVED,
                admin_cli::retention_approved(p),
                "",
                "",
            )
            .await?;
            println!("retention shrink approved");
            Ok(())
        }),
        AdminCmd::RotateRecovery { to, key } => rt.block_on(async {
            let k = admin_cli::load_key(&key, &passphrase("admin key passphrase")?)?;
            let new = admin_cli::new_recovery_key()?;
            let payload = admin_cli::recovery_rotated(&new.verifying_key().to_bytes());
            send(&to, &k, types::RECOVERY_KEY_ROTATED, payload, "", "").await?;
            println!("new recovery admin key (store it offline; it is not shown again):");
            println!("{}", soor_auth::recovery::encode(&new).as_str());
            Ok(())
        }),
    }
}

fn hex16(s: &str) -> Result<[u8; 16], Error> {
    let mut b = [0u8; 16];
    hex::decode_to_slice(s.trim(), &mut b)
        .map_err(|_| Error::Cluster("--id must be 32 hex characters"))?;
    Ok(b)
}

#[cfg(test)]
mod cli_tests {
    use clap::CommandFactory;

    /// clap checks a command definition only when that command runs; this
    /// checks every subcommand at once (duplicate names, bad defaults).
    #[test]
    fn command_line_definition_is_valid() {
        super::Cli::command().debug_assert();
    }
}
