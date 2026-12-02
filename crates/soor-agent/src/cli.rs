//! The `soor` command line.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};

use crate::Error;
use crate::backup;
use crate::config::{self, Config, Options, Priority, Report, Severity, Source};
use crate::db::StateDb;
use crate::setup;
use crate::state::StateDir;

#[derive(Parser)]
#[command(name = "soor", version, about = "SOOR backup agent")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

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
    /// Back up now: one snapshot per priority group, high first.
    Backup {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Only these priority groups (high, normal, low).
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
    },
    /// Manage the master key.
    Key {
        #[command(subcommand)]
        cmd: KeyCmd,
    },
}

#[derive(Subcommand)]
enum KeyCmd {
    /// Generate the cluster master key (first machine only).
    Init {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Install a master key file copied from another machine.
    Import {
        #[arg(long)]
        config: Option<PathBuf>,
        /// The master.key file to import.
        #[arg(long)]
        from: PathBuf,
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
    run_io(args, &mut std::io::stdin().lock(), &mut std::io::stdout())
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
            }
            report.exit_code()
        }
        Cmd::Init { config, silent } => finish(init(config.as_deref(), silent, input, out)),
        Cmd::Key { cmd } => finish(key(cmd, out)),
        Cmd::Backup { config, only } => finish(backup(config.as_deref(), &only, out)),
    }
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
    let check = runtime()?.block_on(setup::clock_check(&cfg, init.node_id))?;
    setup::judge_clock(&check, silent, input, out)?;
    if init.master_key {
        let _ = writeln!(out, "master key: present");
    } else {
        let _ = writeln!(
            out,
            "master key: missing; run `soor key init` on the first machine, then `soor key import --from <file>` here"
        );
    }
    Ok(())
}

fn backup(path: Option<&Path>, only: &[String], out: &mut dyn Write) -> Result<(), Error> {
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
    let node = state.node_key()?.node_id();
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
    let reports = runtime()?.block_on(run.run())?;
    for r in &reports {
        let _ = writeln!(
            out,
            "{} priority: snapshot {}{}",
            r.priority.name(),
            hex::encode(r.snapshot_id),
            if r.partial { " (partial)" } else { "" }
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

fn key(cmd: KeyCmd, out: &mut dyn Write) -> Result<(), Error> {
    match cmd {
        KeyCmd::Init { config } => {
            let cfg = load_config(config.as_deref())?;
            let state = StateDir::prepare(&cfg.state_dir.value)?;
            state.create_master_key()?;
            let _ = writeln!(
                out,
                "created {}
copy this file to every other machine of the cluster (`soor key import`); anyone holding it can read all backups",
                state.master_key_path().display()
            );
        }
        KeyCmd::Import { config, from } => {
            let cfg = load_config(config.as_deref())?;
            let state = StateDir::prepare(&cfg.state_dir.value)?;
            state.import_master_key(&from)?;
            let _ = writeln!(out, "imported {}", state.master_key_path().display());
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
        let _ = writeln!(o, "offline mode: track [{}]", src(c.offline.source));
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
