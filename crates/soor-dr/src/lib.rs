//! Library half of `soor-dr`, shared with the all-in-one `soor-server` build.
//!
//! A DR data directory holds `node.key` (the node's Ed25519 key) and the
//! chunk store (`index.redb`, `shards/`).

pub mod cluster;
pub mod disks;
mod error;
pub mod identity;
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
    Ok((Dr::new(store, key, now), id))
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
    let maint = tokio::spawn(maintenance(dr.clone()));
    let svc = BackupServer::new(dr.clone())
        .max_decoding_message_size(MAX_GRPC_MESSAGE)
        .max_encoding_message_size(MAX_GRPC_MESSAGE);
    let res = Server::builder()
        .add_service(svc)
        .serve_with_incoming_shutdown(TcpIncoming::from(listener), shutdown)
        .await;
    maint.abort();
    // Wait until the task is gone so it no longer holds the store.
    let _ = maint.await;
    dr.close();
    Ok(res?)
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
    /// Found a new cluster with this DR as its first member.
    Init {
        #[arg(long)]
        data: PathBuf,
        /// host:port where the other DRs reach this one.
        #[arg(long)]
        address: String,
    },
    /// Show the cluster and its members.
    Status {
        #[arg(long)]
        data: PathBuf,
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
        Cmd::Cluster {
            cmd: ClusterCmd::Init { data, address },
        } => {
            let id = cluster::init(&data, &address, now())?;
            println!("founded cluster {}", hex::encode(id));
            Ok(())
        }
        Cmd::Cluster {
            cmd: ClusterCmd::Status { data },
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
                let listener = TcpListener::bind(listen)
                    .await
                    .map_err(|e| Error::Io(data.clone(), e))?;
                if !listen.ip().is_loopback() {
                    tracing::warn!(
                        %listen,
                        "insecure development mode: plaintext gRPC, caller identities are not verified"
                    );
                }
                tracing::info!(node = %hex::encode(id), %listen, "serving");
                serve(dr, listener, async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await
            })
        }
    }
}
