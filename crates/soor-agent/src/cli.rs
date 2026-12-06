//! The `soor` command line.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

use soor_core::ChunkPtr;
use soor_proto::v1::{ListSnapshotsReq, SnapshotInfo};

use crate::Error;
use crate::backup;
use crate::client::Dr;
use crate::config::{self, Config, Options, Priority, Report, Severity, Source};
use crate::daemon;
use crate::db::StateDb;
use crate::keystore;
use crate::restore;
use crate::setup;
use crate::state::StateDir;

#[derive(Parser)]
#[command(name = "soor", version, about = "SOOR backup agent")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

// Parsed once per command line; its size does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Cmd {
    /// Inspect the configuration.
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// Set up this machine: state directory, node key, clock check.
    Init {
        /// Config file (default: the system location).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Do not ask for confirmation; fail only if the clocks are too far apart.
        #[arg(long)]
        silent: bool,
    },
    /// Ask the cluster to admit this machine: prints a code for an admin
    /// to approve on the DR, then waits and stores the certificate.
    Enroll {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Print the code and return without waiting; run again to fetch
        /// the certificate after approval.
        #[arg(long)]
        no_wait: bool,
        /// An enrollment token from an admin: approved at once, no code.
        #[arg(long)]
        token: Option<String>,
    },
    /// Started by the agent around hooks: runs the pending post hooks if
    /// the agent dies before saying it is done.
    #[command(hide = true)]
    Limits {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    #[command(hide = true)]
    HookWatchdog {
        #[arg(long)]
        state: PathBuf,
    },
    /// Back up now: one snapshot per priority group, high first.
    Backup {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Only these priority groups (high, normal, low).
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
        /// Machine-readable output.
        #[arg(long)]
        json: bool,
    },
    /// List this machine's snapshots on the home DR.
    Snapshots {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Restore a snapshot, a folder or single files.
    Restore {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Snapshot ID (or a unique prefix), or `latest`.
        #[arg(long, required_unless_present = "database")]
        snapshot: Option<String>,
        /// Restore a database (by its replication slot name) to a point in
        /// time: its newest base backup before the target into `--target`,
        /// and the log to replay up to the target.
        #[arg(long, conflicts_with_all = ["snapshot", "path", "original"])]
        database: Option<String>,
        /// Database: replay up to this time (RFC 3339, e.g.
        /// 2026-12-04T10:00:00Z). Without a target everything is replayed.
        #[arg(long, requires = "database", conflicts_with_all = ["lsn", "xid", "restore_point"])]
        time: Option<String>,
        /// Database: replay up to this log position (e.g. 0/5000028).
        #[arg(long, requires = "database", conflicts_with_all = ["xid", "restore_point"])]
        lsn: Option<String>,
        /// Database: replay up to this transaction ID.
        #[arg(long, requires = "database", conflicts_with = "restore_point")]
        xid: Option<u64>,
        /// Database: replay up to this named restore point.
        #[arg(long, requires = "database")]
        restore_point: Option<String>,
        /// Database: where the log to replay is written (default
        /// `<target>.wal`); delete it once Postgres has recovered.
        #[arg(long, requires = "database")]
        wal_dir: Option<PathBuf>,
        /// With `latest`: the newest snapshot of this priority group.
        #[arg(long)]
        priority: Option<String>,
        /// Restore only these paths (as backed up); repeatable.
        #[arg(long)]
        path: Vec<PathBuf>,
        /// Restore under this directory, keeping the original paths below it.
        #[arg(
            long,
            conflicts_with = "original",
            required_unless_present = "original"
        )]
        target: Option<PathBuf>,
        /// Restore to the original location.
        #[arg(long)]
        original: bool,
        /// Existing files: skip, overwrite, keep-both or overwrite-if-newer.
        #[arg(long, default_value = "skip")]
        existing: String,
        /// Show what would happen without writing anything.
        #[arg(long)]
        dry_run: bool,
        /// Do not ask before replacing files in the original location.
        #[arg(long)]
        yes: bool,
        /// Owners by numeric user and group IDs, not by name.
        #[arg(long)]
        numeric_ids: bool,
        /// Read from a portable disk a DR wrote (`soor-dr restore
        /// --to-disk`) instead of from a DR.
        #[arg(long, conflicts_with = "database")]
        from_disk: Option<PathBuf>,
        /// The report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run the agent: back up on schedule until stopped.
    Run {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Run as the Windows service (started by the service manager).
    #[command(hide = true)]
    Service {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// The Windows restore helper (the `soor-restore` service; `--pipe`
    /// serves in a console, for tests).
    #[command(hide = true)]
    RestoreHelper {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        pipe: Option<String>,
        /// The client account's SID (default: the agent service's).
        #[arg(long)]
        allow_sid: Option<String>,
    },
    /// Install the agent as a system service (systemd, or a Windows
    /// service).
    Install {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Print the service definition instead of installing it.
        #[arg(long)]
        print: bool,
    },
    /// Manage the key ring.
    Key {
        #[command(subcommand)]
        cmd: KeyCmd,
    },
    /// Browse and restore any machine's backups on this computer: a local
    /// viewer (loopback only) reading from a DR under read grants signed
    /// with your admin key file, decrypting here with the key file.
    Ui {
        /// A DR's peer address (host:port).
        #[arg(long)]
        dr: String,
        /// Its node ID (64 hex).
        #[arg(long)]
        dr_id: String,
        /// Your admin key file (passphrase: `SOOR_ADMIN_PASSPHRASE` or asked).
        /// Without it, paste grants signed with a passkey in the dashboard.
        #[arg(long)]
        admin_key: Option<PathBuf>,
        /// The cluster's key file (passphrase: `SOOR_KEY_PASSPHRASE` or asked).
        #[arg(long)]
        key_file: PathBuf,
        /// Unlock the key file with its recovery code instead.
        #[arg(long)]
        recovery: bool,
        #[arg(long, default_value = "127.0.0.1:0")]
        listen: std::net::SocketAddr,
    },
    /// Check this machine's setup (configuration, keys, certificate, DRs,
    /// clocks, disk space, permissions, helpers) and print a fix for each
    /// problem. Exits 1 when something fails.
    Doctor {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Support files.
    Diag {
        #[command(subcommand)]
        cmd: DiagCmd,
    },
    /// This program's own binary: pushed updates and rollback.
    #[command(name = "self")]
    Binary {
        #[command(subcommand)]
        cmd: SelfCmd,
    },
    /// Test that a snapshot restores: a random sample of files (or all,
    /// `--full`) restored into a temporary folder and checked, then wiped.
    /// The result is logged by the DR.
    Verify {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Snapshot ID (or a unique prefix), or `latest`.
        #[arg(long, default_value = "latest")]
        snapshot: String,
        /// With `latest`: the newest snapshot of this priority group.
        #[arg(long)]
        priority: Option<String>,
        /// How many files to restore, chosen at random.
        #[arg(long, default_value_t = crate::config::DEFAULT_VERIFY_SAMPLE)]
        sample: usize,
        /// Restore everything (a restore drill).
        #[arg(long)]
        full: bool,
        /// With `--full`: run this on the restored folder (in
        /// `SOOR_VERIFY_DIR`); it must succeed, e.g. start a database and
        /// query it.
        #[arg(long, requires = "full")]
        hook: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Seeding: write the first backup to a portable disk to carry to a DR.
    Seed {
        #[command(subcommand)]
        cmd: SeedCmd,
    },
}

#[derive(Subcommand)]
enum SeedCmd {
    /// Write every group's first backup to `--to` (encrypted). An admin
    /// imports it on the DR with `soor-dr seed import`, within 30 days.
    Export {
        #[arg(long)]
        config: Option<PathBuf>,
        /// The portable disk's directory.
        #[arg(long)]
        to: PathBuf,
    },
}

#[derive(Subcommand)]
enum DiagCmd {
    /// Write one file for support: version, the checks of `soor doctor`,
    /// the configuration (secrets left out), state file names, queued
    /// alerts. Paths are replaced by placeholders unless --include-paths.
    Bundle {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Where to write it (default: the current directory).
        #[arg(long, default_value = ".")]
        out: PathBuf,
        #[arg(long)]
        include_paths: bool,
    },
}

#[derive(Subcommand)]
enum SelfCmd {
    /// Install a pushed update now, if it is this machine's turn.
    Update {
        #[arg(long)]
        config: Option<PathBuf>,
        /// The binary to replace (default: this one).
        #[arg(long, hide = true)]
        exe: Option<PathBuf>,
        /// The version to report as running (default: this one's).
        #[arg(long, hide = true)]
        as_version: Option<String>,
    },
    /// Install updates the service left for its privileged start step
    /// (run as root by the unit's ExecStartPre).
    InstallStaged {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Put the previous binary back (before new formats are switched on).
    Rollback {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, hide = true)]
        exe: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum KeyCmd {
    /// Create the cluster's key ring (first machine only): a key file locked
    /// by a passphrase (`SOOR_KEY_PASSPHRASE` or asked) and a recovery code,
    /// printed once.
    Init {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Install the key file copied from another machine (asks for its
    /// passphrase, or its recovery code with `--recovery`). A raw 32-byte
    /// master key from before key files is turned into a new key file.
    Import {
        #[arg(long)]
        config: Option<PathBuf>,
        /// The key file to import.
        #[arg(long)]
        from: PathBuf,
        /// Unlock with the recovery code (`SOOR_KEY_RECOVERY` or asked).
        #[arg(long)]
        recovery: bool,
    },
    /// Download the key file published in the cluster and unlock it (a new
    /// machine after enrolling, or one that missed a rotation).
    Fetch {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Unlock with the recovery code (`SOOR_KEY_RECOVERY` or asked).
        #[arg(long)]
        recovery: bool,
    },
    /// Show the key ring: repository ID, key IDs, how it is stored here.
    Show {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// After a key leak (and a rotation with `--compromise`): re-seal every
    /// snapshot's chunks with the current key and swap the snapshots over,
    /// so the leaked key no longer opens what the DRs keep. Run by an admin
    /// on a trusted machine; reads under read grants signed with the admin
    /// key file. Long: every chunk is read and written once.
    Reencrypt {
        #[arg(long)]
        config: Option<PathBuf>,
        /// A DR's peer address (host:port).
        #[arg(long)]
        dr: String,
        /// Its node ID (64 hex).
        #[arg(long)]
        dr_id: String,
        /// Your admin key file (passphrase: `SOOR_ADMIN_PASSPHRASE` or asked).
        #[arg(long)]
        admin_key: PathBuf,
        /// Only these machines (node ID, 64 hex; repeatable). Default: all.
        #[arg(long = "agent")]
        agents: Vec<String>,
        /// Ask for each swap as a request (Quorum mode).
        #[arg(long)]
        request: bool,
    },
    /// Change the key file's passphrase (the recovery code stays).
    Passphrase {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Unlock with the recovery code instead of the old passphrase.
        #[arg(long)]
        recovery: bool,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Validate the config file and print what the agent understood.
    Check {
        /// Config file (default: the system location).
        #[arg(long)]
        file: Option<PathBuf>,
        /// Machine-readable output.
        #[arg(long)]
        json: bool,
        /// Report unknown fields as warnings instead of errors.
        #[arg(long)]
        allow_unknown: bool,
    },
}

/// Runs the CLI with the process's stdin and stdout; returns the exit code.
pub fn run<I, T>(args: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    // Only the real binary limits its own process: an embedding program
    // (a test) calling `run_io` keeps its own CPU and memory.
    let _ = OWN_PROCESS.set(());
    run_io(args, &mut std::io::stdin().lock(), &mut std::io::stdout())
}

static OWN_PROCESS: std::sync::OnceLock<()> = std::sync::OnceLock::new();

/// Applies the configured OS-level limits when this is the `soor` process.
fn limit_process(cfg: &Config) {
    if OWN_PROCESS.get().is_none() {
        return;
    }
    let done = crate::limits::apply_process(&cfg.limits);
    if !done.is_empty() {
        tracing::info!(limits = %done.join(", "), "resource limits applied");
    }
}

/// Runs the CLI with the given input and output.
pub fn run_io<I, T>(args: I, input: &mut dyn BufRead, out: &mut dyn Write) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let code = e.exit_code();
            let _ = e.print();
            return code;
        }
    };
    match cli.cmd {
        Cmd::Config {
            cmd:
                ConfigCmd::Check {
                    file,
                    json,
                    allow_unknown,
                },
        } => {
            let path = file.unwrap_or_else(config::default_config_path);
            let report = config::load(
                &path,
                Options {
                    allow_unknown,
                    skip_fs_checks: false,
                },
            );
            if json {
                match serde_json::to_string_pretty(&report) {
                    Ok(s) => {
                        let _ = writeln!(out, "{s}");
                    }
                    Err(e) => {
                        eprintln!("soor: {e}");
                        return 2;
                    }
                }
            } else {
                let _ = write!(out, "{}", render(&report));
                #[cfg(windows)]
                if report.config.as_ref().is_some_and(|c| {
                    c.folders
                        .iter()
                        .any(|f| f.snapshot.value == config::SnapshotMode::Required)
                }) && !crate::vss::is_admin()
                {
                    let _ = writeln!(
                        out,
                        "note: folders need VSS snapshots (snapshot = \"required\"): run the agent as an administrator or in Backup Operators, or set snapshot = \"auto\""
                    );
                }
            }
            report.exit_code()
        }
        Cmd::Init { config, silent } => finish(init(config.as_deref(), silent, input, out)),
        Cmd::Key { cmd } => finish(key(cmd, input, out)),
        Cmd::Binary { cmd } => finish(self_cmd(cmd, out)),
        Cmd::Doctor { config, json } => {
            let path = config.unwrap_or_else(config::default_config_path);
            let checks = crate::doctor::run(&path);
            if json {
                let _ = writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&checks).unwrap_or_default()
                );
            } else {
                let _ = write!(out, "{}", crate::doctor::render(&checks));
            }
            i32::from(
                checks
                    .iter()
                    .any(|c| c.status == crate::doctor::Status::Fail),
            )
        }
        Cmd::Diag {
            cmd:
                DiagCmd::Bundle {
                    config,
                    out: dir,
                    include_paths,
                },
        } => {
            let path = config.unwrap_or_else(config::default_config_path);
            finish(crate::doctor::bundle(&path, &dir, include_paths).map(|f| {
                let _ = writeln!(out, "wrote {}", f.display());
            }))
        }
        Cmd::Ui {
            dr,
            dr_id,
            admin_key,
            key_file,
            recovery,
            listen,
        } => finish(ui(
            &dr,
            &dr_id,
            admin_key.as_deref(),
            &key_file,
            recovery,
            listen,
            input,
            out,
        )),
        Cmd::Verify {
            config,
            snapshot,
            priority,
            sample,
            full,
            hook,
            json,
        } => {
            let r = (|| {
                let m = machine(config.as_deref())?;
                let o = crate::verify::Options {
                    snapshot,
                    priority: priority.as_deref().map(parse_priority).transpose()?,
                    sample: (!full).then_some(sample),
                    hook,
                };
                crate::verify::run(&m.cfg, &m.state, &o, out)
            })();
            match r {
                Ok(v) if json => {
                    let j = serde_json::json!({
                        "level": v.level,
                        "snapshot_id": hex::encode(&v.snapshot_id),
                        "ok": v.ok,
                        "files_checked": v.files_checked,
                        "failures": v.failures,
                        "problem": v.problem,
                        "details": v.details,
                    });
                    let _ = writeln!(out, "{j}");
                    i32::from(!v.ok)
                }
                Ok(v) => {
                    let _ = writeln!(
                        out,
                        "level {} restore test of snapshot {}: {} ({} files checked, {} failed){}",
                        v.level,
                        hex::encode(&v.snapshot_id),
                        if v.ok { "ok" } else { "FAILED" },
                        v.files_checked,
                        v.failures,
                        if v.problem.is_empty() {
                            String::new()
                        } else {
                            format!("; problem: {}", v.problem)
                        }
                    );
                    for d in v.details.iter().take(20) {
                        let _ = writeln!(out, "  {d}");
                    }
                    i32::from(!v.ok)
                }
                Err(e) => {
                    eprintln!("soor: {e}");
                    1
                }
            }
        }
        Cmd::Seed {
            cmd: SeedCmd::Export { config, to },
        } => finish(seed_export(config.as_deref(), &to, out)),
        Cmd::Enroll {
            config,
            no_wait,
            token,
        } => finish(enroll(config.as_deref(), !no_wait, token.as_deref(), out)),
        Cmd::Limits { config } => finish((|| {
            let cfg = load_config(config.as_deref())?;
            if OWN_PROCESS.get().is_some() {
                for d in crate::limits::apply_process(&cfg.limits) {
                    let _ = writeln!(out, "{d}");
                }
            }
            Ok(())
        })()),
        Cmd::HookWatchdog { state } => crate::hooks::watchdog(&state, input),
        Cmd::Backup { config, only, json } => finish(backup(config.as_deref(), &only, json, out)),
        Cmd::Snapshots { config, json } => finish(snapshots(config.as_deref(), json, out)),
        Cmd::Run { config } => match run_daemon(config.as_deref()) {
            Err(Error::Updated(v)) => {
                eprintln!("soor: updated to {v}; restarting");
                crate::update::RESTART_EXIT
            }
            r => finish(r),
        },
        Cmd::Service { config } => service(config),
        Cmd::RestoreHelper {
            config,
            pipe,
            allow_sid,
        } => restore_helper(config, pipe.as_deref(), allow_sid.as_deref()),
        Cmd::Install { config, print } => finish(install(config.as_deref(), print, out)),
        Cmd::Restore {
            config,
            snapshot,
            database: Some(database),
            time,
            lsn,
            xid,
            restore_point,
            wal_dir,
            target,
            ..
        } => {
            let stop = match (time, lsn, xid, restore_point) {
                (Some(t), _, _, _) => match t.parse::<jiff::Timestamp>() {
                    Ok(t) => crate::pg::restore::Stop::Time(t.as_millisecond()),
                    Err(e) => {
                        eprintln!("soor: --time `{t}`: {e}");
                        return 2;
                    }
                },
                (_, Some(l), _, _) => match crate::pg::wire::parse_lsn(&l) {
                    Some(l) => crate::pg::restore::Stop::Lsn(l),
                    None => {
                        eprintln!("soor: --lsn `{l}` is not a log position like 0/5000028");
                        return 2;
                    }
                },
                (_, _, Some(x), _) => crate::pg::restore::Stop::Xid(x),
                (_, _, _, Some(n)) => crate::pg::restore::Stop::Name(n),
                _ => crate::pg::restore::Stop::Latest,
            };
            let _ = snapshot;
            let Some(target) = target else {
                eprintln!("soor: a database restore needs --target (the new data directory)");
                return 2;
            };
            finish(restore_database(
                config.as_deref(),
                &database,
                &stop,
                &target,
                wal_dir,
                out,
            ))
        }
        Cmd::Restore {
            config,
            snapshot,
            priority,
            path,
            target,
            original,
            existing,
            dry_run,
            yes,
            numeric_ids,
            from_disk,
            json,
            ..
        } => {
            let args = RestoreArgs {
                snapshot: snapshot.unwrap_or_default(),
                priority,
                paths: path,
                target: match target {
                    Some(t) if !original => restore::Target::Into(t),
                    _ => restore::Target::Original,
                },
                existing,
                dry_run,
                yes,
                numeric_ids,
                from_disk,
            };
            if json {
                // The report as one object; the text log inside it.
                let mut text = Vec::new();
                let r = machine(config.as_deref()).and_then(|m| {
                    restore_on(&m, &args, input, &mut text, None, &crate::restorefs::DIRECT)
                });
                let log = String::from_utf8_lossy(&text).into_owned();
                let v = match &r {
                    Ok((ok, restored, failed)) => {
                        serde_json::json!({"ok": ok, "restored": restored, "failed": failed, "log": log})
                    }
                    Err(e) => serde_json::json!({"ok": false, "error": e.to_string(), "log": log}),
                };
                let _ = writeln!(out, "{v}");
                return i32::from(!matches!(r, Ok((true, _, _))));
            }
            match restore_cmd(config.as_deref(), &args, input, out) {
                Ok(true) => 0,
                Ok(false) => 1,
                Err(e) => {
                    eprintln!("soor: {e}");
                    1
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn ui(
    dr: &str,
    dr_id: &str,
    admin_key: Option<&Path>,
    key_file: &Path,
    recovery: bool,
    listen: std::net::SocketAddr,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<(), Error> {
    if !listen.ip().is_loopback() {
        return Err(Error::Usage("the viewer listens on loopback only".into()));
    }
    let mut id = [0u8; 32];
    hex::decode_to_slice(dr_id.trim(), &mut id)
        .map_err(|_| Error::Usage("--dr-id must be 64 hex characters".into()))?;
    let admin = match admin_key {
        Some(path) => {
            let pass = secret_line("SOOR_ADMIN_PASSPHRASE", "admin key passphrase", input)?;
            let adm = std::fs::read(path).map_err(|e| Error::Io(path.to_path_buf(), e))?;
            Some(soor_auth::keyfile::unlock(&adm, &pass).map_err(|e| Error::Key(e.to_string()))?)
        }
        None => None,
    };
    let file = std::fs::read(key_file).map_err(|e| Error::Io(key_file.to_path_buf(), e))?;
    let ring = unlock(&file, recovery, input)?.ring.key_ring();
    let rt = runtime()?;
    rt.block_on(async {
        let addr = tokio::net::lookup_host(dr)
            .await
            .map_err(|e| Error::Unreachable(format!("{dr}: {e}")))?
            .next()
            .ok_or_else(|| Error::Unreachable(format!("{dr}: no address")))?;
        let v = std::sync::Arc::new(crate::ui::Viewer::new(
            dr.to_owned(),
            addr,
            id,
            admin,
            ring,
        )?);
        let l = tokio::net::TcpListener::bind(listen)
            .await
            .map_err(|e| Error::Io(PathBuf::from(listen.to_string()), e))?;
        let at = l
            .local_addr()
            .map_err(|e| Error::Io(PathBuf::from("listener"), e))?;
        let _ = writeln!(out, "open http://{at}/?k={} (Ctrl-C to stop)", v.secret);
        let _ = out.flush();
        crate::ui::serve(v, l, async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;
        Ok(())
    })
}

fn self_cmd(cmd: SelfCmd, out: &mut dyn Write) -> Result<(), Error> {
    let current = || std::env::current_exe().map_err(|e| Error::Io(PathBuf::from("soor"), e));
    match cmd {
        SelfCmd::Update {
            config,
            exe,
            as_version,
        } => {
            let cfg = load_config(config.as_deref())?;
            let state = StateDir::open(&cfg.state_dir.value)?;
            let exe = exe.map_or_else(current, Ok)?;
            let running = as_version.unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
            let id = crate::client::Identity::load(&cfg, &state)?;
            let r = runtime()?.block_on(async {
                let mut dr = Dr::connect_first(&cfg.drs, &id).await?;
                crate::update::check(&mut dr, &exe, &running, state.path()).await
            })?;
            let _ = match r {
                Some(v) => writeln!(
                    out,
                    "updated {} to {v}; restart it to run the new version",
                    exe.display()
                ),
                None => writeln!(out, "no update due"),
            };
        }
        SelfCmd::InstallStaged { config } => {
            let cfg = load_config(config.as_deref())?;
            for done in crate::update::install_staged(&cfg.state_dir.value, &current()?)? {
                let _ = writeln!(out, "installed {done}");
            }
        }
        SelfCmd::Rollback { config, exe } => {
            let exe = exe.map_or_else(current, Ok)?;
            let cfg = load_config(config.as_deref())?;
            let (formats, asked) = crate::update::current_formats(&cfg);
            if !asked {
                let _ = writeln!(
                    out,
                    "no DR answered: going by the formats setting as last seen"
                );
            }
            crate::update::rollback(&exe, &formats)?;
            let _ = writeln!(
                out,
                "the previous binary is back at {}; restart it",
                exe.display()
            );
        }
    }
    Ok(())
}

fn finish(r: Result<(), Error>) -> i32 {
    match r {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("soor: {e}");
            1
        }
    }
}

/// Loads a valid config, printing its problems if it is not.
fn load_config(path: Option<&Path>) -> Result<Config, Error> {
    let path = path.map_or_else(config::default_config_path, Path::to_path_buf);
    let report = config::load(&path, Options::default());
    for d in report.errors() {
        match d.line {
            Some(l) => eprintln!("error: {}: line {l}: {}", path.display(), d.message),
            None => eprintln!("error: {}: {}", path.display(), d.message),
        }
    }
    report.config.ok_or(Error::InvalidConfig)
}

fn runtime() -> Result<tokio::runtime::Runtime, Error> {
    tokio::runtime::Runtime::new().map_err(|e| Error::Io(PathBuf::from("<runtime>"), e))
}

fn init(
    path: Option<&Path>,
    silent: bool,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let cfg = load_config(path)?;
    let (state, init) = setup::init_state(&cfg)?;
    let _ = writeln!(out, "state directory: {}", state.path().display());
    let _ = writeln!(
        out,
        "node id: {} ({})",
        hex::encode(init.node_id),
        if init.created { "new" } else { "existing" }
    );
    let id = crate::client::Identity::load(&cfg, &state)?;
    let check = runtime()?.block_on(setup::clock_check(&cfg, &id))?;
    setup::judge_clock(&check, silent, input, out)?;
    if init.master_key {
        let _ = writeln!(out, "key ring: present");
    } else {
        let _ = writeln!(
            out,
            "key ring: missing; run `soor key init` on the first machine, then `soor key import --from <key file>` here"
        );
    }
    Ok(())
}

fn enroll(
    path: Option<&Path>,
    wait: bool,
    token: Option<&str>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let cfg = load_config(path)?;
    let state = StateDir::open(&cfg.state_dir.value)?;
    runtime()?.block_on(crate::enroll::enroll(&cfg, &state, wait, token, out))?;
    Ok(())
}

/// Picks up keys added by a rotation, if a DR is reachable (a failure is
/// only logged: the run goes on with the keys it has).
pub(crate) async fn refresh_keys(cfg: &Config, state: &StateDir) {
    let r = async {
        let id = crate::client::Identity::load(cfg, state)?;
        let mut dr = Dr::connect_first(&cfg.drs, &id).await?;
        crate::keys::refresh(&mut dr, state).await
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(error = %e, "could not check the cluster for new keys");
    }
}

fn seed_export(path: Option<&Path>, to: &Path, out: &mut dyn Write) -> Result<(), Error> {
    let cfg = load_config(path)?;
    let state = StateDir::open(&cfg.state_dir.value)?;
    limit_process(&cfg);
    let node = state.node_key()?.node_id();
    let ring = state.key_ring()?;
    let db = StateDb::open(state.path())?;
    let run = backup::Run {
        cfg: &cfg,
        state: &state,
        db: &db,
        ring: &ring,
        node,
        only: Vec::new(),
    };
    let reports = runtime()?.block_on(run.seed(to))?;
    for r in &reports {
        let _ = writeln!(
            out,
            "{} priority: snapshot {}: {} files, {} bytes; {} chunks ({} bytes) written to the disk",
            r.priority.name(),
            hex::encode(r.snapshot_id),
            r.stats.files,
            r.stats.logical_bytes,
            r.uploaded_chunks,
            r.uploaded_bytes
        );
    }
    let _ = writeln!(
        out,
        "seed written to {}; an admin imports it on the DR with `soor-dr seed import --from <disk>` within 30 days",
        to.display()
    );
    Ok(())
}

fn backup(
    path: Option<&Path>,
    only: &[String],
    json: bool,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let cfg = load_config(path)?;
    let mut groups = Vec::new();
    for o in only {
        groups.push(match o.as_str() {
            "high" => Priority::High,
            "normal" => Priority::Normal,
            "low" => Priority::Low,
            _ => return Err(Error::Usage(format!("unknown priority `{o}`"))),
        });
    }
    let state = StateDir::open(&cfg.state_dir.value)?;
    limit_process(&cfg);
    let node = state.node_key()?.node_id();
    let rt = runtime()?;
    rt.block_on(refresh_keys(&cfg, &state));
    let ring = state.key_ring()?;
    let db = StateDb::open(state.path())?;
    let run = backup::Run {
        cfg: &cfg,
        state: &state,
        db: &db,
        ring: &ring,
        node,
        only: groups,
    };
    let reports = rt.block_on(run.run())?;
    if json {
        let v: Vec<serde_json::Value> = reports
            .iter()
            .map(|r| {
                serde_json::json!({
                    "priority": r.priority.name(),
                    "snapshot_id": hex::encode(r.snapshot_id),
                    "partial": r.partial,
                    "cached": r.cached,
                    "files": r.stats.files,
                    "bytes": r.stats.logical_bytes,
                    "unchanged": r.stats.unchanged,
                    "uploaded_chunks": r.uploaded_chunks,
                    "uploaded_bytes": r.uploaded_bytes,
                    "uploaded_catalogue_chunks": r.uploaded_catalogue,
                    "inconsistent": r.stats.inconsistent,
                    "skipped": r.problems.iter().map(|(p, why)| serde_json::json!({"path": p.display().to_string(), "why": why})).collect::<Vec<_>>(),
                })
            })
            .collect();
        let _ = writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&v).unwrap_or_default()
        );
        return Ok(());
    }
    for r in &reports {
        let _ = writeln!(
            out,
            "{} priority: snapshot {}{}{}",
            r.priority.name(),
            hex::encode(r.snapshot_id),
            if r.partial { " (partial)" } else { "" },
            if r.cached {
                " (no DR reachable: kept in the offline cache, uploaded when one returns)"
            } else {
                ""
            }
        );
        let _ = writeln!(
            out,
            "  {} files, {} bytes; {} unchanged; uploaded {} chunks ({} bytes) and {} catalogue chunks",
            r.stats.files,
            r.stats.logical_bytes,
            r.stats.unchanged,
            r.uploaded_chunks,
            r.uploaded_bytes,
            r.uploaded_catalogue
        );
        for (p, why) in &r.problems {
            let _ = writeln!(out, "  skipped {}: {why}", p.display());
        }
        if r.stats.inconsistent > 0 {
            let _ = writeln!(
                out,
                "  {} files changed while being read",
                r.stats.inconsistent
            );
        }
    }
    Ok(())
}

struct Machine {
    cfg: Config,
    state: StateDir,
    id: crate::client::Identity,
}

fn machine(path: Option<&Path>) -> Result<Machine, Error> {
    let cfg = load_config(path)?;
    let state = StateDir::open(&cfg.state_dir.value)?;
    let id = crate::client::Identity::load(&cfg, &state)?;
    Ok(Machine { cfg, state, id })
}

/// The machine's snapshots (database log segments are restored with their
/// database, not listed here).
pub(crate) async fn list(dr: &mut Dr) -> Result<Vec<SnapshotInfo>, Error> {
    list_all(dr)
        .await
        .map(|v| v.into_iter().filter(|s| s.kind == 0).collect())
}

/// Snapshots and database log segments.
pub async fn list_all(dr: &mut Dr) -> Result<Vec<SnapshotInfo>, Error> {
    match dr
        .rpc
        .list_snapshots(ListSnapshotsReq { agent: None })
        .await
    {
        Ok(r) => Ok(r.into_inner().snapshots),
        Err(s) => Err(dr.status(s)),
    }
}

fn priority_name(p: u32) -> &'static str {
    match p {
        0 => "high",
        1 => "normal",
        _ => "low",
    }
}

fn snapshots(path: Option<&Path>, json: bool, out: &mut dyn Write) -> Result<(), Error> {
    let m = machine(path)?;
    let list = runtime()?.block_on(async {
        let mut dr = Dr::connect_first(&m.cfg.drs, &m.id).await?;
        list(&mut dr).await
    })?;
    if json {
        let v: Vec<serde_json::Value> = list
            .iter()
            .map(|s| {
                serde_json::json!({
                    "snapshot_id": hex::encode(&s.snapshot_id),
                    "priority": priority_name(s.priority),
                    "committed_ms": s.committed_at.as_ref().map_or(0, |h| h.wall_ms),
                    "bytes": s.logical_bytes,
                    "partial": s.partial,
                })
            })
            .collect();
        let _ = writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&v).unwrap_or_default()
        );
        return Ok(());
    }
    if list.is_empty() {
        let _ = writeln!(out, "no snapshots");
    }
    for s in &list {
        let at = s.committed_at.as_ref().map_or(0, |h| h.wall_ms);
        let _ = writeln!(
            out,
            "{}  {:<6}  {}  {} bytes{}",
            hex::encode(&s.snapshot_id),
            priority_name(s.priority),
            setup::local_time(at),
            s.logical_bytes,
            if s.partial { "  partial" } else { "" }
        );
    }
    Ok(())
}

struct RestoreArgs {
    snapshot: String,
    priority: Option<String>,
    paths: Vec<PathBuf>,
    target: restore::Target,
    existing: String,
    dry_run: bool,
    yes: bool,
    numeric_ids: bool,
    from_disk: Option<PathBuf>,
}

fn parse_priority(s: &str) -> Result<u32, Error> {
    match s {
        "high" => Ok(0),
        "normal" => Ok(1),
        "low" => Ok(2),
        _ => Err(Error::Usage(format!("unknown priority `{s}`"))),
    }
}

pub(crate) fn pick(
    list: &[SnapshotInfo],
    which: &str,
    priority: Option<u32>,
) -> Result<SnapshotInfo, Error> {
    if which == "latest" {
        return list
            .iter()
            .rev()
            .find(|s| priority.is_none_or(|p| s.priority == p))
            .cloned()
            .ok_or_else(|| Error::Usage("no snapshot to restore".into()));
    }
    let want = which.to_ascii_lowercase();
    let hits: Vec<&SnapshotInfo> = list
        .iter()
        .filter(|s| hex::encode(&s.snapshot_id).starts_with(&want))
        .collect();
    match hits.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(Error::Usage(format!("no snapshot {which}"))),
        _ => Err(Error::Usage(format!("{which} matches several snapshots"))),
    }
}

/// Returns `Ok(false)` when some files failed or the user declined.
/// The DRs a restore reads from, holding the snapshot.
pub(crate) struct Restoring {
    pub(crate) fetch: restore::Fetcher,
    held: Vec<crate::client::Backup>,
    snapshot: Vec<u8>,
    renew: tokio::task::JoinHandle<()>,
}

impl Restoring {
    /// No DR: nothing is held.
    fn local(fetch: restore::Fetcher, rt: &tokio::runtime::Runtime) -> Self {
        Self {
            fetch,
            held: Vec::new(),
            snapshot: Vec::new(),
            renew: rt.spawn(async {}),
        }
    }

    /// Ends the holds.
    pub(crate) fn finish(self, rt: &tokio::runtime::Runtime) {
        self.renew.abort();
        for mut rpc in self.held {
            let req = soor_proto::v1::RestorePrepareReq {
                snapshot_id: self.snapshot.clone(),
                release: true,
            };
            let _ = rt.block_on(rpc.restore_prepare(req));
        }
    }
}

/// Puts a DR in restore mode for a snapshot and waits until it is ready.
async fn prepare_on(
    rpc: &mut crate::client::Backup,
    address: &str,
    snapshot: &[u8],
    out: &std::sync::Mutex<&mut dyn Write>,
) -> bool {
    let req = soor_proto::v1::RestorePrepareReq {
        snapshot_id: snapshot.to_vec(),
        release: false,
    };
    let mut s = match rpc.restore_prepare(req).await {
        Ok(s) => s.into_inner(),
        Err(e) => {
            tracing::warn!(dr = %address, error = %e.message(), "restore mode refused");
            return false;
        }
    };
    let mut said = None;
    loop {
        match s.message().await {
            Ok(Some(st)) if st.ready => return true,
            Ok(Some(st)) if st.unavailable => {
                if let Ok(mut o) = out.lock() {
                    let _ = writeln!(
                        o,
                        "  {address}: not all of the snapshot is there ({}%); not used",
                        st.percent_ready
                    );
                }
                return false;
            }
            Ok(Some(st)) => {
                if said != Some(st.percent_ready)
                    && let Ok(mut o) = out.lock()
                {
                    let eta = if st.eta_s > 0 {
                        format!(", about {} s", st.eta_s)
                    } else {
                        String::new()
                    };
                    let _ = writeln!(o, "  {address}: {}% ready{eta}", st.percent_ready);
                    said = Some(st.percent_ready);
                }
            }
            Ok(None) | Err(_) => return false,
        }
    }
}

/// Connects to every reachable DR (`first` is connected already), puts each
/// in restore mode for the snapshot, and reads from those that have it.
pub(crate) fn restore_sources(
    rt: &tokio::runtime::Runtime,
    cfg: &Config,
    id: &crate::client::Identity,
    first: Dr,
    snapshot: &[u8],
    out: &mut dyn Write,
) -> Result<Restoring, Error> {
    let out = std::sync::Mutex::new(out);
    let mut drs = vec![first];
    for a in &cfg.drs {
        if drs.iter().any(|d| &d.address == a) {
            continue;
        }
        if let Ok(d) = rt.block_on(Dr::connect(a, id)) {
            drs.push(d);
        }
    }
    let mut sources = Vec::new();
    let mut held = Vec::new();
    for mut d in drs {
        let address = d.address.clone();
        if !rt.block_on(prepare_on(&mut d.rpc, &address, snapshot, &out)) {
            continue;
        }
        held.push(d.rpc.clone());
        let lane = restore_lane(rt, &mut d, cfg);
        sources.push(restore::Source::new(address, d.rpc.clone(), lane));
    }
    if sources.is_empty() {
        return Err(Error::Restore("no DR has this snapshot ready".into()));
    }
    // Renew the holds while the restore runs.
    let renew_rpcs = held.clone();
    let snap = snapshot.to_vec();
    let renew = rt.spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            for mut rpc in renew_rpcs.clone() {
                let req = soor_proto::v1::RestorePrepareReq {
                    snapshot_id: snap.clone(),
                    release: false,
                };
                if let Ok(s) = rpc.restore_prepare(req).await {
                    let _ = s.into_inner().message().await;
                }
            }
        }
    });
    Ok(Restoring {
        fetch: restore::Fetcher {
            rt: rt.handle().clone(),
            sources,
        },
        held,
        snapshot: snapshot.to_vec(),
        renew,
    })
}

/// The data lane for a restore, when the DR offers one and the
/// configuration allows it (a handshake tells its port).
pub(crate) fn restore_lane(
    rt: &tokio::runtime::Runtime,
    dr: &mut Dr,
    cfg: &config::Config,
) -> Option<crate::lane::Lane> {
    if cfg.transport.value == config::Transport::Grpc {
        return None;
    }
    rt.block_on(async {
        dr.handshake(crate::client::now_ms()).await.ok()?;
        dr.open_lane(cfg.lane_streams, cfg.transport.value).await
    })
}

/// `soor restore --database`: a base backup plus the log to replay.
fn restore_database(
    path: Option<&Path>,
    slot: &str,
    stop: &crate::pg::restore::Stop,
    target: &Path,
    wal_dir: Option<PathBuf>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let m = machine(path)?;
    let db = m
        .cfg
        .databases
        .iter()
        .find(|d| d.slot == slot)
        .ok_or_else(|| {
            Error::Usage(format!(
                "no [[database]] with slot `{slot}` in the configuration"
            ))
        })?;
    let ring = m.state.key_ring()?;
    let lineage = m
        .state
        .lineage()?
        .unwrap_or_else(|| m.state.node_key().map(|k| k.node_id()).unwrap_or([0; 32]));
    let database_id = ring.database_id(&lineage, &db.slot);
    let wal_dir = wal_dir.unwrap_or_else(|| {
        let mut p = target.as_os_str().to_owned();
        p.push(".wal");
        PathBuf::from(p)
    });
    let rt = runtime()?;
    let mut dr = rt.block_on(Dr::connect_first(&m.cfg.drs, &m.id))?;
    let list = rt.block_on(list_all(&mut dr))?;
    // Every DR that has the base backup ready serves part of it, holding it
    // (and so the log after it) until the restore is done.
    let base = crate::pg::restore::base(&list, &database_id, stop)?
        .snapshot_id
        .clone();
    let restoring = restore_sources(&rt, &m.cfg, &m.id, dr, &base, out)?;
    let s = crate::pg::restore::restore(
        &ring,
        &restoring.fetch,
        &list,
        &database_id,
        stop,
        target,
        &wal_dir,
    );
    restoring.finish(&rt);
    let s = s?;
    let _ = writeln!(
        out,
        "restored base backup {} ({} files) into {}; {} WAL files from {} into {}",
        s.base_snapshot,
        s.files,
        target.display(),
        s.wal_files,
        crate::pg::wire::format_lsn(s.start_lsn),
        wal_dir.display()
    );
    let _ = writeln!(
        out,
        "start Postgres on {}: it replays the log and stops at the target; then delete {}",
        target.display(),
        wal_dir.display()
    );
    Ok(())
}

fn restore_cmd(
    path: Option<&Path>,
    a: &RestoreArgs,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<bool, Error> {
    let m = machine(path)?;
    restore_on(&m, a, input, out, None, &crate::restorefs::DIRECT).map(|(ok, _, _)| ok)
}

/// A restore admins requested through the cluster log, run here:
/// (ok, files restored, files failed, the report text).
pub(crate) fn remote_restore(
    cfg: &Config,
    job: &soor_proto::v1::RequestedRestore,
    progress: &restore::Progress,
) -> Result<(bool, u64, u64, String), Error> {
    let target = if job.target.is_empty() {
        if !cfg.allow_remote_original {
            return Err(Error::Usage(
                "this machine does not allow remote restores to the original location (`allow_remote_original`)".into(),
            ));
        }
        restore::Target::Original
    } else {
        let t = PathBuf::from(&job.target);
        if !t.is_absolute() || t.components().any(|c| c == std::path::Component::ParentDir) {
            return Err(Error::Usage(
                "the target must be an absolute directory".into(),
            ));
        }
        let t: PathBuf = t.components().collect();
        if !cfg.remote_restore_targets.iter().any(|r| t.starts_with(r)) {
            return Err(Error::Usage(format!(
                "this machine does not allow remote restores into {} (`remote_restore_targets`)",
                t.display()
            )));
        }
        restore::Target::Into(t)
    };
    let state = StateDir::open(&cfg.state_dir.value)?;
    let id = crate::client::Identity::load(cfg, &state)?;
    let m = Machine {
        cfg: cfg.clone(),
        state,
        id,
    };
    let a = RestoreArgs {
        snapshot: hex::encode(&job.snapshot_id),
        priority: None,
        paths: job.paths.iter().map(PathBuf::from).collect(),
        target,
        existing: if job.existing.is_empty() {
            "skip".into()
        } else {
            job.existing.clone()
        },
        dry_run: false,
        yes: true,
        numeric_ids: false,
        from_disk: None,
    };
    let fs = remote_restore_fs(cfg, &a.target)?;
    let mut out = Vec::new();
    let (ok, restored, failed) = restore_on(
        &m,
        &a,
        &mut std::io::empty(),
        &mut out,
        Some(progress),
        fs.as_ref(),
    )?;
    Ok((
        ok,
        restored,
        failed,
        String::from_utf8_lossy(&out).into_owned(),
    ))
}

/// Where a remote restore changes files: through the restore helper when
/// the agent runs as its own unprivileged service account (Linux: not
/// root, with the helper installed; Windows: `NT SERVICE\soor`), else
/// directly.
fn remote_restore_fs(
    cfg: &Config,
    target: &restore::Target,
) -> Result<Box<dyn crate::restorefs::Fs>, Error> {
    let roots = || match target {
        restore::Target::Into(t) => vec![t.clone()],
        restore::Target::Original => cfg.folders.iter().map(|f| f.path.clone()).collect(),
    };
    #[cfg(target_os = "linux")]
    if !nix::unistd::geteuid().is_root() && cfg.restore_socket.value.exists() {
        return Ok(Box::new(crate::restorefs::Helper::new(
            cfg.restore_socket.value.clone(),
            roots(),
        )));
    }
    #[cfg(windows)]
    if crate::winrestore::is_service_account() {
        return Ok(Box::new(crate::restorefs::Helper::new(
            PathBuf::from(crate::winrestore::PIPE),
            roots(),
        )));
    }
    let _ = roots;
    Ok(Box::new(crate::restorefs::Direct))
}

#[cfg(windows)]
fn restore_helper(config: Option<PathBuf>, pipe: Option<&str>, allow: Option<&str>) -> i32 {
    let config = config.unwrap_or_else(config::default_config_path);
    crate::winrestore::run(&config, pipe, allow)
}

#[cfg(not(windows))]
fn restore_helper(_config: Option<PathBuf>, _pipe: Option<&str>, _allow: Option<&str>) -> i32 {
    eprintln!("soor: the restore helper is `soor-helper restore` on Linux");
    2
}

fn restore_on(
    m: &Machine,
    a: &RestoreArgs,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
    progress: Option<&restore::Progress>,
    fs: &dyn crate::restorefs::Fs,
) -> Result<(bool, u64, u64), Error> {
    let ring = m.state.key_ring()?;
    let existing: restore::Existing = a.existing.parse().map_err(Error::Usage)?;
    let priority = a.priority.as_deref().map(parse_priority).transpose()?;
    let scope: Vec<PathBuf> = a.paths.iter().map(|p| p.components().collect()).collect();
    let rt = runtime()?;
    // From a portable disk, or from the DRs (restore mode on each).
    let (snap, restoring) = match &a.from_disk {
        Some(dir) => {
            let list: Vec<SnapshotInfo> = soor_proto::disk::read_messages(dir, "snapshots")
                .map_err(|e| Error::Io(dir.clone(), e))?;
            let snap = pick(&list, &a.snapshot, priority)?;
            let fetch = restore::Fetcher {
                rt: rt.handle().clone(),
                sources: vec![restore::Source::Disk(dir.clone())],
            };
            (snap, Restoring::local(fetch, &rt))
        }
        None => {
            let mut dr = rt.block_on(Dr::connect_first(&m.cfg.drs, &m.id))?;
            let snap = pick(&rt.block_on(list(&mut dr))?, &a.snapshot, priority)?;
            // Every reachable DR that has the snapshot ready serves part of
            // it, each holding it until the restore is done.
            let restoring = restore_sources(&rt, &m.cfg, &m.id, dr, &snap.snapshot_id, out)?;
            (snap, restoring)
        }
    };
    let root = snap
        .root
        .as_ref()
        .and_then(|r| ChunkPtr::try_from(r).ok())
        .ok_or(Error::Protocol("snapshot without a root"))?;
    let fetch = &restoring.fetch;
    let stamp = jiff::Timestamp::now()
        .strftime("%Y%m%dT%H%M%SZ")
        .to_string();
    // The system it was taken on decides how names and permissions read.
    let record = snap
        .snapshot_record
        .as_ref()
        .and_then(|r| ChunkPtr::try_from(r).ok())
        .ok_or(Error::Protocol("snapshot without a record"))?;
    let record = ring.open_snapshot_record(&fetch.one(&record)?)?;
    let source_os = crate::meta::SourceOs::of_record(record.os, &record.folders);
    let foreign = source_os != crate::meta::SourceOs::local();
    if foreign && a.target == restore::Target::Original {
        return Err(Error::Usage(
            "this snapshot was taken on another kind of system; restore it with --target".into(),
        ));
    }
    let items = restore::plan_from(&ring, fetch, &root, &scope, &a.target, source_os)?;
    if items.is_empty() {
        return Err(Error::Usage("nothing in the snapshot matches".into()));
    }
    let meta_dir = match &a.target {
        restore::Target::Into(d) => Some(d.clone()),
        restore::Target::Original => None,
    };
    let restorer = |dry_run| restore::Restorer {
        ring: &ring,
        fetch,
        existing,
        dry_run,
        stamp: stamp.clone(),
        source_os,
        numeric_ids: a.numeric_ids,
        meta_dir: meta_dir.clone(),
        security: true,
        progress,
        fs,
    };
    let risky = a.target == restore::Target::Original
        && matches!(
            existing,
            restore::Existing::Overwrite | restore::Existing::OverwriteIfNewer
        );
    if a.dry_run || (risky && !a.yes) {
        let plan = restorer(true).run(&items);
        let _ = writeln!(
            out,
            "{} files would be restored, {} of them replacing existing files; {} existing files skipped",
            plan.restored,
            plan.replaced,
            plan.skipped.len()
        );
        for o in &plan.owners {
            let _ = writeln!(out, "  owner {o}");
        }
        if !plan.untranslated.is_empty() {
            let _ = writeln!(
                out,
                "  {} entries carry permissions this system cannot apply; their originals go to .soor-meta/",
                plan.untranslated.len()
            );
        }
        if a.dry_run {
            return Ok((plan.failed.is_empty(), 0, plan.failed.len() as u64));
        }
        if plan.replaced > 0 {
            let _ = write!(out, "Replace {} files? [y/N] ", plan.replaced);
            let _ = out.flush();
            let mut answer = String::new();
            let _ = input.read_line(&mut answer);
            if !matches!(answer.trim(), "y" | "Y" | "yes") {
                let _ = writeln!(out, "nothing restored");
                return Ok((false, 0, 0));
            }
        }
    }
    let r = restorer(false).run(&items);
    restoring.finish(&rt);
    let _ = writeln!(
        out,
        "restored {} files ({} verified) and {} directories; {} replaced; {} skipped; {} failed",
        r.restored,
        r.verified,
        r.dirs,
        r.replaced,
        r.skipped.len(),
        r.failed.len()
    );
    for p in &r.skipped {
        let _ = writeln!(out, "  skipped (exists) {}", p.display());
    }
    for (p, why) in &r.failed {
        let _ = writeln!(out, "  failed {}: {why}", p.display());
    }
    if r.inconsistent > 0 {
        let _ = writeln!(
            out,
            "  {} files had changed while they were backed up",
            r.inconsistent
        );
    }
    if !r.untranslated.is_empty() {
        let _ = writeln!(
            out,
            "  warning: {} entries keep their original permissions in .soor-meta/ (not applicable on this system), e.g.:",
            r.untranslated.len()
        );
        for p in r.untranslated.iter().take(10) {
            let _ = writeln!(out, "    {}", p.display());
        }
    }
    Ok((r.failed.is_empty(), r.restored, r.failed.len() as u64))
}

fn run_daemon(path: Option<&Path>) -> Result<(), Error> {
    run_daemon_until(path, false, async {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("stopping");
    })
}

#[cfg(windows)]
fn service(config: Option<PathBuf>) -> i32 {
    let config = config.unwrap_or_else(config::default_config_path);
    crate::winsvc::run_service(config)
}

#[cfg(not(windows))]
fn service(_config: Option<PathBuf>) -> i32 {
    eprintln!("soor: `soor service` is for Windows; use `soor run`");
    2
}

/// Runs the scheduler until `shutdown`; logs to the console, or with
/// `to_file` (no console: a Windows service) to `<state>/logs/soor.log`.
pub(crate) fn run_daemon_until(
    path: Option<&Path>,
    to_file: bool,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<(), Error> {
    use tracing_subscriber::Layer as _;
    use tracing_subscriber::fmt::writer::BoxMakeWriter;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    let m = machine(path)?;
    let writer = if to_file {
        BoxMakeWriter::new(crate::winsvc::LogFile::new(
            m.state.path().join("logs").join("soor.log"),
            crate::winsvc::LOG_MAX,
        ))
    } else {
        BoxMakeWriter::new(std::io::stdout)
    };
    let _ = tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(writer)
                .with_ansi(!to_file)
                .with_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
                ),
        )
        .with(crate::alerts::Layer {
            state: m.state.path().to_path_buf(),
        })
        .try_init();
    limit_process(&m.cfg);
    runtime()?.block_on(daemon::run(
        m.cfg,
        m.state,
        daemon::Options::default(),
        shutdown,
    ))
}

/// The service user the agent runs as.
pub const SERVICE_USER: &str = "soor";

/// The systemd units: the agent as an unprivileged user that can read
/// every file, and the helpers that do what needs more (change journal,
/// snapshots, hooks). (file name, contents).
pub fn systemd_units(
    exe: &Path,
    helper: &Path,
    config: &Path,
    cfg: &crate::config::Config,
) -> Vec<(String, String)> {
    let (exe, helper, config) = (exe.display(), helper.display(), config.display());
    let user = SERVICE_USER;
    // The sealed key ring, decrypted by systemd into the service's memory.
    let cred = cfg.state_dir.value.join(keystore::SEALED_CRED);
    let credential = if cred.exists() {
        format!(
            "LoadCredentialEncrypted={}:{}\n",
            keystore::CREDENTIAL,
            cred.display()
        )
    } else {
        String::new()
    };
    let socket = |name: &str, path: &Path, accept: bool| {
        format!(
            "[Unit]
Description=SOOR {name} helper socket

[Socket]
ListenStream={}
SocketUser=root
SocketGroup={user}
SocketMode=0660
Accept={}

[Install]
WantedBy=sockets.target
",
            path.display(),
            if accept { "yes" } else { "no" }
        )
    };
    let per_connection = |name: &str, role: &str, caps: Option<&str>| {
        format!(
            "[Unit]
Description=SOOR {name} helper (one agent connection)

[Service]
ExecStart={helper} {role} --config {config} --allow-user {user}
StandardInput=socket
StandardOutput=socket
StandardError=journal
{}",
            caps.map(|c| format!("CapabilityBoundingSet={c}\nNoNewPrivileges=yes\n"))
                .unwrap_or_default()
        )
    };
    vec![
        (
            "soor.service".into(),
            format!(
                "[Unit]
Description=SOOR backup agent
After=network-online.target soor-journal.socket soor-snapshot.socket soor-hook.socket soor-restore.socket
Wants=network-online.target soor-journal.socket soor-snapshot.socket soor-hook.socket soor-restore.socket

[Service]
ExecStartPre=+{exe} self install-staged --config {config}
ExecStart={exe} run --config {config}
{credential}User={user}
Group={user}
AmbientCapabilities=CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
NoNewPrivileges=yes
Restart=on-failure
RestartSec=30
{}
[Install]
WantedBy=multi-user.target
",
                crate::limits::systemd_lines(&cfg.limits)
            ),
        ),
        (
            "soor-journal.socket".into(),
            socket("change journal", &cfg.journal_socket.value, false),
        ),
        (
            "soor-journal.service".into(),
            format!(
                "[Unit]
Description=SOOR change journal helper
Requires=soor-journal.socket

[Service]
ExecStart={helper} journal --config {config} --allow-user {user}
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_READ_SEARCH
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
Restart=on-failure
RestartSec=10
"
            ),
        ),
        (
            "soor-snapshot.socket".into(),
            socket("snapshot", &cfg.snapshot_socket.value, true),
        ),
        (
            "soor-snapshot@.service".into(),
            per_connection(
                "snapshot",
                "snapshot",
                Some(
                    "CAP_SYS_ADMIN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_CHOWN CAP_MKNOD CAP_IPC_LOCK CAP_SYS_RESOURCE CAP_SYS_RAWIO",
                ),
            ),
        ),
        (
            "soor-hook.socket".into(),
            socket("hook", &cfg.hook_socket.value, true),
        ),
        // Hooks are the administrator's own commands, run as root.
        (
            "soor-hook@.service".into(),
            per_connection("hook", "hook", None),
        ),
        (
            "soor-restore.socket".into(),
            socket("restore", &cfg.restore_socket.value, true),
        ),
        // Restores admins request: only under `remote_restore_targets` (or
        // the folders, with `allow_remote_original`).
        (
            "soor-restore@.service".into(),
            per_connection(
                "restore",
                "restore",
                Some("CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_SETFCAP"),
            ),
        ),
    ]
}

/// Where unit files go.
pub const UNIT_DIR: &str = "/etc/systemd/system";

fn command(program: &str, args: &[&str]) -> Result<bool, Error> {
    std::process::Command::new(program)
        .args(args)
        .status()
        .map(|st| st.success())
        .map_err(|e| Error::Io(PathBuf::from(program), e))
}

/// The directories the agent service writes (Windows grants them to its
/// account).
fn service_dirs(cfg: &Config) -> Vec<PathBuf> {
    vec![cfg.state_dir.value.clone(), cfg.cache_dir.value.clone()]
}

fn install(path: Option<&Path>, print: bool, out: &mut dyn Write) -> Result<(), Error> {
    let config = path.map_or_else(config::default_config_path, Path::to_path_buf);
    let cfg = load_config(Some(&config))?;
    let config = std::path::absolute(&config).map_err(|e| Error::Io(config.clone(), e))?;
    let exe = std::env::current_exe().map_err(|e| Error::Io(PathBuf::from("soor"), e))?;
    let helper = exe.with_file_name("soor-helper");
    if cfg!(windows) {
        if print {
            let _ = write!(
                out,
                "{}",
                crate::winsvc::sc_commands(&exe, &config, &service_dirs(&cfg))
            );
            return Ok(());
        }
        #[cfg(windows)]
        {
            crate::winsvc::install(&exe, &config, &service_dirs(&cfg)).map_err(Error::Usage)?;
            let _ = writeln!(
                out,
                "installed and started the {} service; it starts with Windows and restarts after failures and updates; logs in {}",
                crate::winsvc::NAME,
                cfg.state_dir.value.join("logs").display()
            );
        }
        return Ok(());
    }
    let units = systemd_units(&exe, &helper, &config, &cfg);
    if print {
        for (name, text) in &units {
            let _ = write!(out, "# {UNIT_DIR}/{name}\n{text}\n");
        }
        return Ok(());
    }
    if !cfg!(target_os = "linux") {
        return Err(Error::Usage(
            "installing as a service is only supported with systemd on Linux so far; use --print or run `soor run` from your service manager".into(),
        ));
    }
    if !helper.is_file() {
        return Err(Error::Usage(format!(
            "{} is missing: the agent runs unprivileged and needs its helpers",
            helper.display()
        )));
    }
    // The helpers trust only a configuration the agent cannot change.
    #[cfg(target_os = "linux")]
    soor_helper::scope::trusted(&config).map_err(Error::Usage)?;
    if !command("id", &["-u", SERVICE_USER])? {
        let home = cfg.state_dir.value.display().to_string();
        if !command(
            "useradd",
            &[
                "--system",
                "--user-group",
                "--no-create-home",
                "--home-dir",
                &home,
                "--shell",
                "/usr/sbin/nologin",
                SERVICE_USER,
            ],
        )? {
            return Err(Error::Usage(format!(
                "could not create the user {SERVICE_USER}"
            )));
        }
    }
    // The agent's own directories belong to it.
    let owner = format!("{SERVICE_USER}:{SERVICE_USER}");
    for dir in [&cfg.state_dir.value, &cfg.cache_dir.value] {
        std::fs::create_dir_all(dir).map_err(|e| Error::Io(dir.clone(), e))?;
        let d = dir.display().to_string();
        if !command("chown", &["-R", &owner, &d])? {
            return Err(Error::Usage(format!(
                "could not give {d} to {SERVICE_USER}"
            )));
        }
    }
    for (name, text) in &units {
        let p = Path::new(UNIT_DIR).join(name);
        std::fs::write(&p, text).map_err(|e| Error::Io(p, e))?;
    }
    for args in [
        &["daemon-reload"][..],
        &[
            "enable",
            "--now",
            "soor-journal.socket",
            "soor-snapshot.socket",
            "soor-hook.socket",
            "soor-restore.socket",
        ][..],
        &["enable", "--now", "soor-journal.service", "soor.service"][..],
    ] {
        if !command("systemctl", args)? {
            return Err(Error::Usage(format!("systemctl {} failed", args.join(" "))));
        }
    }
    let _ = writeln!(
        out,
        "installed and started soor.service (as user {SERVICE_USER}) and its helpers"
    );
    Ok(())
}

/// A secret from `env`, or a line of `input` (prompted on stderr).
fn secret_line(
    env: &str,
    prompt: &str,
    input: &mut dyn BufRead,
) -> Result<Zeroizing<String>, Error> {
    if let Ok(v) = std::env::var(env) {
        return Ok(Zeroizing::new(v));
    }
    eprint!("{prompt}: ");
    let mut line = Zeroizing::new(String::new());
    input
        .read_line(&mut line)
        .map_err(|e| Error::Io(PathBuf::from("stdin"), e))?;
    Ok(Zeroizing::new(
        line.trim_end_matches(['\r', '\n']).to_owned(),
    ))
}

/// A new passphrase: from `SOOR_KEY_PASSPHRASE`, or asked twice.
fn new_passphrase(input: &mut dyn BufRead) -> Result<Zeroizing<String>, Error> {
    if let Ok(v) = std::env::var(PASSPHRASE_ENV) {
        return Ok(Zeroizing::new(v));
    }
    let a = secret_line(
        PASSPHRASE_ENV,
        "new key file passphrase (12 to 1,024 characters)",
        input,
    )?;
    let b = secret_line(PASSPHRASE_ENV, "again", input)?;
    if *a != *b {
        return Err(Error::Key("the passphrases differ".into()));
    }
    Ok(a)
}

const PASSPHRASE_ENV: &str = "SOOR_KEY_PASSPHRASE";
const RECOVERY_ENV: &str = "SOOR_KEY_RECOVERY";

/// Key file cost: the real one, or (debug builds, tests only) a cheap one
/// when `SOOR_TEST_CHEAP_KDF` is set.
fn kdf_cost() -> soor_auth::keyfile::Cost {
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

/// Opens a key file with its passphrase or recovery code.
fn unlock(
    file: &[u8],
    recovery: bool,
    input: &mut dyn BufRead,
) -> Result<soor_auth::ringfile::Opened, Error> {
    use soor_auth::ringfile::Unlock;
    if recovery {
        let code = secret_line(RECOVERY_ENV, "recovery code", input)?;
        keystore::open(file, Unlock::Recovery(&code))
    } else {
        let pass = secret_line(PASSPHRASE_ENV, "key file passphrase", input)?;
        keystore::open(file, Unlock::Passphrase(&pass))
    }
}

fn print_recovery(code: &str, out: &mut dyn Write) {
    let _ = writeln!(
        out,
        "RECOVERY CODE (shown once; print it and keep it offline, it unlocks the key file without the passphrase):\n\n    {code}\n"
    );
}

fn print_stored(state: &StateDir, sealing: keystore::Sealing, out: &mut dyn Write) {
    let _ = writeln!(
        out,
        "key file: {} (locked; copy it to the other machines and run `soor key import` there)\nkey ring on this machine: {}",
        state.key_file_path().display(),
        sealing.describe()
    );
    if sealing == keystore::Sealing::SystemdCredential {
        let _ = writeln!(
            out,
            "run `soor install` again so the service receives the credential"
        );
    }
    if sealing == keystore::Sealing::File {
        let _ = writeln!(
            out,
            "warning: this system offers no sealing (systemd 250+ as root, or DPAPI); the ring is only as safe as this account"
        );
    }
}

fn key(cmd: KeyCmd, input: &mut dyn BufRead, out: &mut dyn Write) -> Result<(), Error> {
    use soor_auth::ringfile::{self, Ring};
    match cmd {
        KeyCmd::Init { config } => {
            let cfg = load_config(config.as_deref())?;
            let state = StateDir::prepare(&cfg.state_dir.value)?;
            if state.has_key_ring() || state.key_file_path().exists() {
                return Err(Error::Exists(state.key_file_path()));
            }
            let pass = new_passphrase(input)?;
            let ring = Ring::generate().map_err(|e| Error::Key(e.to_string()))?;
            let (file, code) = ringfile::create(&ring, &pass, kdf_cost())
                .map_err(|e| Error::Key(e.to_string()))?;
            let sealing = keystore::store(state.path(), &file, &ring)?;
            let _ = writeln!(
                out,
                "created the key ring {}",
                hex::encode(ring.master_key_id())
            );
            print_recovery(&code, out);
            print_stored(&state, sealing, out);
        }
        KeyCmd::Import {
            config,
            from,
            recovery,
        } => {
            let cfg = load_config(config.as_deref())?;
            let state = StateDir::prepare(&cfg.state_dir.value)?;
            if state.has_key_ring() {
                return Err(Error::Exists(state.key_file_path()));
            }
            let bytes =
                Zeroizing::new(std::fs::read(&from).map_err(|e| Error::Io(from.clone(), e))?);
            let (file, ring) = if bytes.len() == 32 {
                // A raw master key from before key files: becomes key 1.
                let mut k = Zeroizing::new([0u8; 32]);
                k.copy_from_slice(&bytes);
                let ring = Ring::from_key1(k);
                let pass = new_passphrase(input)?;
                let (file, code) = ringfile::create(&ring, &pass, kdf_cost())
                    .map_err(|e| Error::Key(e.to_string()))?;
                let _ = writeln!(out, "turned the raw master key into a key file");
                print_recovery(&code, out);
                (file, ring)
            } else {
                let opened = unlock(&bytes, recovery, input)?;
                (bytes.to_vec(), opened.ring)
            };
            let sealing = keystore::store(state.path(), &file, &ring)?;
            let _ = writeln!(
                out,
                "imported the key ring {} (keys {})",
                hex::encode(ring.master_key_id()),
                ring.keys()
                    .iter()
                    .map(|k| k.0.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            print_stored(&state, sealing, out);
        }
        KeyCmd::Fetch { config, recovery } => {
            let cfg = load_config(config.as_deref())?;
            let state = StateDir::open(&cfg.state_dir.value)?;
            let id = crate::client::Identity::load(&cfg, &state)?;
            let file = runtime()?.block_on(async {
                let mut dr = Dr::connect_first(&cfg.drs, &id).await?;
                crate::keys::fetch(&mut dr).await
            })?;
            if state.has_key_ring() {
                let have = keystore::load(state.path())?;
                if ringfile::master_key_id_of(&file).ok() != Some(have.master_key_id()) {
                    return Err(Error::Key(
                        "the cluster's key file belongs to another repository than this machine's key ring".into(),
                    ));
                }
            }
            let opened = unlock(&file, recovery, input)?;
            let sealing = keystore::store(state.path(), &file, &opened.ring)?;
            let _ = writeln!(
                out,
                "fetched the key ring {} (keys {})",
                hex::encode(opened.ring.master_key_id()),
                opened
                    .ring
                    .keys()
                    .iter()
                    .map(|k| k.0.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            print_stored(&state, sealing, out);
        }
        KeyCmd::Show { config, json } => {
            let cfg = load_config(config.as_deref())?;
            let state = StateDir::open(&cfg.state_dir.value)?;
            let ring = keystore::load(state.path())?;
            let sealing = keystore::sealing(state.path());
            if json {
                let v = serde_json::json!({
                    "repository": hex::encode(ring.master_key_id()),
                    "current_key_id": ring.current_key_id(),
                    "keys": ring.keys().iter().map(|(id, r)| serde_json::json!({"key_id": id, "reason": r.name()})).collect::<Vec<_>>(),
                    "stored": sealing.map(|s| s.describe()),
                    "key_file": state.key_file_path().exists().then(|| state.key_file_path().display().to_string()),
                });
                let _ = writeln!(out, "{v}");
            } else {
                let _ = writeln!(out, "repository: {}", hex::encode(ring.master_key_id()));
                for (id, r) in ring.keys() {
                    let mark = if id == ring.current_key_id() {
                        " (current)"
                    } else {
                        ""
                    };
                    let _ = writeln!(out, "key {id}: {}{mark}", r.name());
                }
                if let Some(s) = sealing {
                    let _ = writeln!(out, "stored: {}", s.describe());
                }
            }
        }
        KeyCmd::Reencrypt {
            config,
            dr,
            dr_id,
            admin_key,
            agents,
            request,
        } => {
            let m = machine(config.as_deref())?;
            let hex32 = |s: &str, what: &str| -> Result<[u8; 32], Error> {
                let mut b = [0u8; 32];
                hex::decode_to_slice(s.trim(), &mut b)
                    .map_err(|_| Error::Usage(format!("{what} must be 64 hex characters")))?;
                Ok(b)
            };
            let dr_id = hex32(&dr_id, "--dr-id")?;
            let agents = agents
                .iter()
                .map(|a| hex32(a, "--agent"))
                .collect::<Result<Vec<_>, _>>()?;
            let pass = secret_line("SOOR_ADMIN_PASSPHRASE", "admin key passphrase", input)?;
            let adm = std::fs::read(&admin_key).map_err(|e| Error::Io(admin_key.clone(), e))?;
            let admin =
                soor_auth::keyfile::unlock(&adm, &pass).map_err(|e| Error::Key(e.to_string()))?;
            let ring = m.state.key_ring()?;
            let rt = runtime()?;
            let addr = rt
                .block_on(tokio::net::lookup_host(dr.as_str()))
                .map_err(|e| Error::Unreachable(format!("{dr}: {e}")))?
                .next()
                .ok_or_else(|| Error::Unreachable(format!("{dr}: no address")))?;
            let viewer = std::sync::Arc::new(crate::ui::Viewer::new(
                dr.clone(),
                addr,
                dr_id,
                Some(admin),
                ring,
            )?);
            let r = crate::rekey::run(
                &m.cfg,
                &m.id,
                &viewer,
                &rt,
                &crate::rekey::Options { agents, request },
                out,
            )?;
            let _ = writeln!(
                out,
                "{} snapshots: {} {}, {} already under key {}, {} failed; {} chunks re-sealed",
                r.snapshots,
                r.submitted,
                if request {
                    "swaps requested"
                } else {
                    "swapped"
                },
                r.unchanged,
                viewer.ring.current_key_id(),
                r.failed.len(),
                r.resealed
            );
            if !r.failed.is_empty() {
                return Err(Error::Restore(format!(
                    "{} snapshots could not be re-encrypted; run it again",
                    r.failed.len()
                )));
            }
        }
        KeyCmd::Passphrase { config, recovery } => {
            let cfg = load_config(config.as_deref())?;
            let state = StateDir::open(&cfg.state_dir.value)?;
            let path = state.key_file_path();
            let file = std::fs::read(&path).map_err(|e| Error::Io(path.clone(), e))?;
            let opened = unlock(&file, recovery, input)?;
            let pass = new_passphrase(input)?;
            let new = opened
                .with_passphrase(&file, &pass, kdf_cost())
                .map_err(|e| Error::Key(e.to_string()))?;
            keystore::store(state.path(), &new, &opened.ring)?;
            let _ = writeln!(
                out,
                "passphrase changed; copies of the old key file elsewhere still open with the old one"
            );
        }
    }
    Ok(())
}

fn src(s: Source) -> &'static str {
    match s {
        Source::File => "file",
        Source::Default => "default",
    }
}

/// Human-readable checker output.
pub fn render(r: &Report) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "file: {}", r.file.display());
    let v = r
        .config_version
        .map_or_else(|| "missing".to_owned(), |v| v.to_string());
    let _ = writeln!(
        o,
        "config_version: {v} (this agent supports {}–{})",
        r.supported_versions[0], r.supported_versions[1]
    );
    if let Some(c) = &r.config {
        let _ = writeln!(
            o,
            "state_dir: {} [{}]",
            c.state_dir.value.display(),
            src(c.state_dir.source)
        );
        let _ = writeln!(o, "DRs (home first): {}", c.drs.join(", "));
        let mode = match c.offline.value {
            crate::config::OfflineMode::Track => "track".to_owned(),
            crate::config::OfflineMode::Alert => "alert".to_owned(),
            crate::config::OfflineMode::Cache => format!(
                "cache in {} (up to {} GB)",
                c.cache_dir.value.display(),
                c.cache_max_bytes / 1_000_000_000
            ),
        };
        let _ = writeln!(o, "offline mode: {mode} [{}]", src(c.offline.source));
        let _ = writeln!(
            o,
            "default exclusions: {} [{}]",
            if c.default_exclusions.value {
                "on"
            } else {
                "off"
            },
            src(c.default_exclusions.source)
        );
        for f in &c.folders {
            let _ = writeln!(o, "folder {}", f.path.display());
            let _ = writeln!(
                o,
                "  priority {} [{}], chunking {} [{}], schedule {} [{}]",
                f.priority.value.name(),
                src(f.priority.source),
                f.chunking.value.name(),
                src(f.chunking.source),
                f.schedule.value,
                src(f.schedule.source)
            );
            let _ = writeln!(
                o,
                "  retention {} [{}]",
                retention_text(&f.retention.value),
                src(f.retention.source)
            );
            if !f.exclude.is_empty() {
                let _ = writeln!(o, "  exclude {}", f.exclude.join(" "));
            }
            if let Some(m) = f.max_file_size {
                let _ = writeln!(o, "  max file size {m} bytes");
            }
            if let Some(p) = &f.parent {
                let parent = c.folders.iter().find(|x| &x.path == p);
                let mut diff = Vec::new();
                if let Some(pf) = parent {
                    if pf.priority.value != f.priority.value {
                        diff.push(format!("priority {}", f.priority.value.name()));
                    }
                    if pf.chunking.value != f.chunking.value {
                        diff.push(format!("chunking {}", f.chunking.value.name()));
                    }
                    if pf.schedule.value != f.schedule.value {
                        diff.push(format!("schedule {}", f.schedule.value));
                    }
                    if pf.retention.value != f.retention.value
                        && f.retention.source == crate::config::Source::File
                    {
                        diff.push(format!("retention {}", retention_text(&f.retention.value)));
                    }
                }
                let what = if diff.is_empty() {
                    "same settings".to_owned()
                } else {
                    diff.join(", ")
                };
                let _ = writeln!(o, "  overrides {}: {what}", p.display());
            }
            for n in &f.nested {
                let _ = writeln!(o, "  skips {} (configured separately)", n.display());
            }
        }
    }
    for d in &r.diagnostics {
        let sev = match d.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        match d.line {
            Some(l) => {
                let _ = writeln!(o, "{sev}: line {l}: {}", d.message);
            }
            None => {
                let _ = writeln!(o, "{sev}: {}", d.message);
            }
        }
    }
    let verdict = match r.exit_code() {
        0 => "valid",
        1 => "valid with warnings",
        3 => "unsupported config_version",
        _ => "invalid",
    };
    let _ = writeln!(o, "result: {verdict}");
    o
}

/// `last 1, daily 14, weekly 8, monthly 12` (zero counts left out).
fn retention_text(r: &crate::config::Retention) -> String {
    if r.keep_forever {
        return "forever".to_owned();
    }
    let parts: Vec<String> = [
        ("last", r.keep_last),
        ("hourly", r.hourly),
        ("daily", r.daily),
        ("weekly", r.weekly),
        ("monthly", r.monthly),
        ("yearly", r.yearly),
    ]
    .iter()
    .filter(|(_, n)| *n > 0)
    .map(|(k, n)| format!("{k} {n}"))
    .collect();
    if parts.is_empty() {
        "newest only".to_owned()
    } else {
        parts.join(", ")
    }
}

#[cfg(test)]
mod cli_tests {
    use clap::CommandFactory;

    /// clap checks a command definition only when that command runs; this
    /// checks every subcommand at once.
    #[test]
    fn command_line_definition_is_valid() {
        super::Cli::command().debug_assert();
    }
}
