//! Library half of `soor-dr`, shared with the all-in-one `soor-server` build.
//!
//! A DR data directory holds `node.key` (the node's Ed25519 key) and the
//! chunk store (`index.redb`, `shards/`).

pub mod admin;
pub mod cluster;
pub mod disks;
mod error;
pub mod export;
pub mod identity;
pub mod join;
pub mod links;
pub mod peer;
pub mod replicate;
pub mod service;
pub mod tls;

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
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
    Ok((dr, id))
}

/// Refuses non-loopback addresses unless `insecure_dev` is set.
pub fn check_listen(addr: SocketAddr, insecure_dev: bool) -> Result<(), Error> {
    if addr.ip().is_loopback() || insecure_dev {
        Ok(())
    } else {
        Err(Error::NotLoopback(addr))
    }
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
            peers: None,
            admin: None,
        },
        shutdown,
    )
    .await
}

/// Where a DR listens: agents (`backup`), peers over TLS (`peers`) and the
/// local admin service (`admin`, loopback only, with the data directory
/// whose admin secret it checks).
pub struct Listeners {
    pub backup: TcpListener,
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
    let res = Server::builder()
        .add_service(svc)
        .serve_with_incoming_shutdown(TcpIncoming::from(l.backup), async {
            shutdown.await;
            let _ = stop_tx.send(true);
        })
        .await;
    let _ = stop_tx.send(true);
    for task in [peers, admin].into_iter().flatten() {
        match task.await {
            Ok(Err(e)) => tracing::error!(error = %e, "server stopped with an error"),
            Err(e) => tracing::error!(error = %e, "server task failed"),
            Ok(Ok(())) => {}
        }
    }
    maint.abort();
    // Wait until the task is gone so it no longer holds the store.
    let _ = maint.await;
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
            Err(e) => tracing::error!(error = %e, "alert: cold export failed"),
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
        /// Allow listening on non-loopback addresses without certificates.
        /// Anyone who can reach the port can act as any agent.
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
        /// The local admin service (loopback only).
        #[arg(long, default_value = admin::DEFAULT_ADMIN_LISTEN)]
        admin_listen: SocketAddr,
        /// Export every chunk and log here once a day (cold export).
        #[arg(long)]
        export_to: Option<PathBuf>,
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
    run_with(std::env::args_os())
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
            cmd: ClusterCmd::Init { data, address },
        } => {
            let id = cluster::init(&data, &address, now())?;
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
            admin_listen,
            export_to,
        } => {
            check_listen(listen, insecure_dev)?;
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
                if !admin_listen.ip().is_loopback() {
                    return Err(Error::Cluster("the admin service only listens on loopback"));
                }
                let admin = TcpListener::bind(admin_listen)
                    .await
                    .map_err(|e| Error::Io(data.clone(), e))?;
                if !listen.ip().is_loopback() {
                    tracing::warn!(
                        %listen,
                        "insecure development mode: plaintext gRPC, caller identities are not verified"
                    );
                }
                tracing::info!(node = %hex::encode(id), %listen, "serving");
                serve_all(
                    dr,
                    Listeners {
                        backup: listener,
                        peers: Some(peers),
                        admin: Some((admin, data.clone())),
                    },
                    async {
                        let _ = tokio::signal::ctrl_c().await;
                    },
                )
                .await
            })
        }
    }
}

fn runtime(data: &Path) -> Result<tokio::runtime::Runtime, Error> {
    tokio::runtime::Runtime::new().map_err(|e| Error::Io(data.to_path_buf(), e))
}
