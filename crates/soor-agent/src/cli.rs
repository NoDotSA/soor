//! The `soor` command line.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::config::{self, Options, Report, Severity, Source};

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

/// Runs the CLI; returns the process exit code.
pub fn run<I, T>(args: I) -> i32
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
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("soor: {e}");
                        return 2;
                    }
                }
            } else {
                print!("{}", render(&report));
            }
            report.exit_code()
        }
    }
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
