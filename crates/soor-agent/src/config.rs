//! The agent configuration file (`agent.toml`) and its checker.
//!
//! Parsing never stops at the first problem: every error and warning is
//! collected with its line, so `soor config check` can list them all.

use std::collections::BTreeSet;
use std::ops::Range;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use soor_core::retention::Policy;
use toml::Spanned;

/// Config versions this agent understands.
pub const CONFIG_VERSION_MIN: u32 = 1;
pub const CONFIG_VERSION_MAX: u32 = 1;
/// Memory caps below this are refused.
pub const MIN_MEMORY_MB: u64 = 256;
/// Schedule used when a folder sets none.
pub const DEFAULT_SCHEDULE: &str = "daily 02:00";

pub fn default_config_path() -> PathBuf {
    program_data().map_or_else(
        || PathBuf::from("/etc/soor/agent.toml"),
        |d| d.join("soor").join("agent.toml"),
    )
}

pub fn default_state_dir() -> PathBuf {
    program_data().map_or_else(
        || PathBuf::from("/var/lib/soor"),
        |d| d.join("soor").join("state"),
    )
}

fn program_data() -> Option<PathBuf> {
    if cfg!(windows) {
        Some(
            std::env::var_os("ProgramData")
                .map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from),
        )
    } else {
        None
    }
}

// ---- effective configuration ---------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    High = 0,
    Normal = 1,
    Low = 2,
}

impl Priority {
    pub fn wire(self) -> u32 {
        self as u32
    }
    pub fn byte(self) -> u8 {
        self as u8
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Normal => "normal",
            Self::Low => "low",
        }
    }
}

/// How long a folder's snapshots are kept: the priority's default, with
/// any field set in the folder's `retention` table replacing it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Retention {
    pub keep_last: u32,
    pub hourly: u32,
    pub daily: u32,
    pub weekly: u32,
    pub monthly: u32,
    pub yearly: u32,
    pub keep_forever: bool,
}

impl Retention {
    pub fn default_for(p: Priority) -> Self {
        Policy::default_for(p.byte()).into()
    }
    pub fn policy(&self) -> Policy {
        Policy {
            keep_last: self.keep_last,
            hourly: self.hourly,
            daily: self.daily,
            weekly: self.weekly,
            monthly: self.monthly,
            yearly: self.yearly,
            keep_forever: self.keep_forever,
        }
    }
}

impl From<Policy> for Retention {
    fn from(p: Policy) -> Self {
        Self {
            keep_last: p.keep_last,
            hourly: p.hourly,
            daily: p.daily,
            weekly: p.weekly,
            monthly: p.monthly,
            yearly: p.yearly,
            keep_forever: p.keep_forever,
        }
    }
}

/// Whether a folder is read from a filesystem snapshot (VSS on Windows).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SnapshotMode {
    /// No snapshot fails the group's run.
    Required,
    /// A snapshot when possible, else live reads (checked) and an alert.
    Auto,
    /// Never.
    Off,
}

impl SnapshotMode {
    /// Required on Windows (VSS); elsewhere, until LVM/ZFS/Btrfs exist, auto.
    pub fn platform_default() -> Self {
        if cfg!(windows) {
            Self::Required
        } else {
            Self::Auto
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "required" => Some(Self::Required),
            "auto" => Some(Self::Auto),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Chunking {
    /// Content-defined chunking (FastCDC).
    Cdc,
    /// Fixed 1 MiB blocks, for databases and disk images.
    Fixed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OfflineMode {
    /// Retry with backoff; the next run backs up what changed.
    Track,
    /// Keep the encrypted backup in `cache_dir`; upload it when a DR returns.
    Cache,
    /// Do nothing but alert; wait for the next scheduled run.
    Alert,
}

/// Resource limits of the agent process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Limits {
    /// CPU cap in thousandths of a core.
    pub cpu_millicores: Option<u32>,
    pub memory_mb: Option<u64>,
    /// Idle I/O (and background CPU) priority; on by default.
    pub io_idle: bool,
    /// Upload cap; `None` = unlimited.
    pub bandwidth_bytes_per_s: Option<u64>,
    /// Pause uploads while the host's CPU use is above this.
    pub backoff_cpu_percent: Option<u8>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            cpu_millicores: None,
            memory_mb: None,
            io_idle: true,
            bandwidth_bytes_per_s: None,
            backoff_cpu_percent: None,
        }
    }
}

/// `500Mbit`, `1Gbit`, `200Kbit` (bits per second), `50MB`, `1GB`, `200KB`
/// (bytes per second, decimal), or `unlimited`. `Some(None)` = unlimited.
pub fn parse_rate(s: &str) -> Option<Option<u64>> {
    let s = s.trim();
    if s.eq_ignore_ascii_case("unlimited") {
        return Some(None);
    }
    let split = s.find(|c: char| !c.is_ascii_digit())?;
    let (n, unit) = s.split_at(split);
    let n: u64 = n.parse().ok()?;
    let bytes = match unit.trim().to_ascii_lowercase().trim_end_matches("/s") {
        "kbit" => n.checked_mul(1_000)? / 8,
        "mbit" => n.checked_mul(1_000_000)? / 8,
        "gbit" => n.checked_mul(1_000_000_000)? / 8,
        "kb" => n.checked_mul(1_000)?,
        "mb" => n.checked_mul(1_000_000)?,
        "gb" => n.checked_mul(1_000_000_000)?,
        _ => return None,
    };
    (bytes > 0).then_some(Some(bytes))
}

/// Default sockets of the Linux helpers.
pub const DEFAULT_JOURNAL_SOCKET: &str = "/run/soor/journal.sock";
pub const DEFAULT_SNAPSHOT_SOCKET: &str = "/run/soor/snapshot.sock";
pub const DEFAULT_HOOK_SOCKET: &str = "/run/soor/hook.sock";
pub const DEFAULT_RESTORE_SOCKET: &str = "/run/soor/restore.sock";

/// Default size cap of the offline cache.
pub const DEFAULT_CACHE_MAX_GB: u64 = 50;

/// Default offline cache directory.
pub fn default_cache_dir() -> PathBuf {
    program_data().map_or_else(
        || PathBuf::from("/var/cache/soor"),
        |d| d.join("soor").join("cache"),
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Schedule {
    /// Every `seconds`, counted from the previous start.
    Every { seconds: u64 },
    /// Once a day at local time.
    Daily { hour: u8, minute: u8 },
    /// Standard 5-field cron expression.
    Cron { expr: String },
}

impl FromStr for Schedule {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let t = s.trim();
        if let Some(rest) = t.strip_prefix("every ") {
            let rest = rest.trim();
            let (num, unit) = rest.split_at(
                rest.find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(rest.len()),
            );
            let n: u64 = num
                .parse()
                .map_err(|_| format!("`{t}`: expected e.g. `every 4h`"))?;
            let mult = match unit.trim() {
                "m" | "min" => 60,
                "h" => 3_600,
                "d" => 86_400,
                _ => return Err(format!("`{t}`: unit must be m, h or d")),
            };
            if n == 0 {
                return Err(format!("`{t}`: interval must be positive"));
            }
            let seconds = n
                .checked_mul(mult)
                .ok_or_else(|| format!("`{t}`: interval too long"))?;
            return Ok(Self::Every { seconds });
        }
        if let Some(rest) = t.strip_prefix("daily ") {
            let (h, m) = rest
                .trim()
                .split_once(':')
                .ok_or_else(|| format!("`{t}`: expected `daily HH:MM`"))?;
            let hour: u8 = h.parse().map_err(|_| format!("`{t}`: bad hour"))?;
            let minute: u8 = m.parse().map_err(|_| format!("`{t}`: bad minute"))?;
            if hour > 23 || minute > 59 || m.len() != 2 {
                return Err(format!("`{t}`: expected `daily HH:MM` in 24-hour time"));
            }
            return Ok(Self::Daily { hour, minute });
        }
        if t.split_whitespace().count() != 5 {
            return Err(format!(
                "`{t}`: expected 5 cron fields, `every <n><m|h|d>` or `daily HH:MM`"
            ));
        }
        croner::Cron::from_str(t).map_err(|e| format!("`{t}`: {e}"))?;
        Ok(Self::Cron { expr: t.to_owned() })
    }
}

impl std::fmt::Display for Schedule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Every { seconds } if seconds % 86_400 == 0 => {
                write!(f, "every {}d", seconds / 86_400)
            }
            Self::Every { seconds } if seconds % 3_600 == 0 => {
                write!(f, "every {}h", seconds / 3_600)
            }
            Self::Every { seconds } => write!(f, "every {}m", seconds / 60),
            Self::Daily { hour, minute } => write!(f, "daily {hour:02}:{minute:02}"),
            Self::Cron { expr } => write!(f, "cron {expr}"),
        }
    }
}

impl Chunking {
    pub fn name(self) -> &'static str {
        match self {
            Self::Cdc => "cdc",
            Self::Fixed => "fixed",
        }
    }
}

/// Where a setting's value came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    File,
    Default,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Setting<T> {
    pub value: T,
    pub source: Source,
}

impl<T> Setting<T> {
    fn new(value: Option<T>, default: T) -> Self {
        match value {
            Some(value) => Self {
                value,
                source: Source::File,
            },
            None => Self {
                value: default,
                source: Source::Default,
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Folder {
    pub path: PathBuf,
    pub priority: Setting<Priority>,
    pub chunking: Setting<Chunking>,
    pub schedule: Setting<Schedule>,
    /// Gitignore-style patterns, relative to the folder.
    pub exclude: Vec<String>,
    pub max_file_size: Option<u64>,
    pub retention: Setting<Retention>,
    /// Configured folders inside this one; each is backed up by its own entry.
    pub nested: Vec<PathBuf>,
    /// The configured folder this one sits in, if any.
    pub parent: Option<PathBuf>,
    /// Commands run before and after the folder's group is backed up.
    pub hooks: Option<Hooks>,
    /// Read from a filesystem snapshot.
    pub snapshot: Setting<SnapshotMode>,
}

/// A folder's application hooks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Hooks {
    /// Run before the group is read; a failure fails the group's run.
    pub pre: Option<String>,
    /// Run after the group (always, also when the backup failed or the
    /// agent died: then the watchdog runs it).
    pub post: Option<String>,
    /// Longest each hook may run.
    pub timeout_ms: u64,
}

/// Longest a hook runs unless `hooks.timeout` says otherwise.
pub const DEFAULT_HOOK_TIMEOUT_MS: u64 = 10 * 60 * 1000;

/// `30s`, `10m`, `2h`.
pub fn parse_duration_ms(s: &str) -> Option<u64> {
    let s = s.trim();
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit())?);
    let n: u64 = n.parse().ok()?;
    let mul = match unit.trim() {
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return None,
    };
    n.checked_mul(mul).filter(|&v| v > 0)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Config {
    pub config_version: u32,
    pub state_dir: Setting<PathBuf>,
    pub drs: Vec<String>,
    /// BLAKE3 of the cluster's root certificate: DRs are trusted through it.
    pub cluster_fingerprint: Option<[u8; 32]>,
    /// Plaintext to DRs serving `--insecure-dev`, for development only.
    pub insecure_dev: bool,
    /// Install updates admins push through the DRs (default true).
    pub auto_update: bool,
    /// Restores admins request may write to the original location
    /// (default false: only into a directory they name).
    pub allow_remote_original: bool,
    /// Directories restores admins request may write into (Linux: the
    /// restore helper writes only there).
    pub remote_restore_targets: Vec<PathBuf>,
    pub offline: Setting<OfflineMode>,
    /// Where `cache` mode keeps encrypted chunks (excluded from backups).
    pub cache_dir: Setting<PathBuf>,
    pub cache_max_bytes: u64,
    /// Socket of the change-journal helper (Linux).
    pub journal_socket: Setting<PathBuf>,
    /// Socket of the snapshot helper (Linux).
    pub snapshot_socket: Setting<PathBuf>,
    /// Socket of the hook helper (Linux).
    pub hook_socket: Setting<PathBuf>,
    /// Socket of the restore helper (Linux).
    pub restore_socket: Setting<PathBuf>,
    /// How chunks travel: the data lane where the DR offers it, or gRPC.
    pub transport: Setting<Transport>,
    /// Parallel data lane streams per DR.
    pub lane_streams: usize,
    pub limits: Limits,
    pub default_exclusions: Setting<bool>,
    pub folders: Vec<Folder>,
    /// Databases whose log is streamed.
    pub databases: Vec<Database>,
    /// Scheduled restore tests.
    pub verify: Verify,
    /// This machine's own webhook, used when no DR is reachable.
    pub alerts: Option<AgentWebhook>,
}

/// `[alerts]`: a webhook the agent calls itself when it cannot reach a DR.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AgentWebhook {
    pub url: String,
    /// File holding the shared secret (never in this config).
    pub secret_file: PathBuf,
}

/// Restore tests run on a schedule (`[verify]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Verify {
    /// How often; `None` = never.
    pub every_ms: Option<u64>,
    /// Files restored at random (level 2); `None` = all of them (level 3).
    pub sample: Option<usize>,
    /// App check run on a full restore.
    pub hook: Option<String>,
}

/// By default a weekly sample of 100 files.
pub const DEFAULT_VERIFY_EVERY_MS: u64 = 7 * 86_400_000;
pub const DEFAULT_VERIFY_SAMPLE: usize = 100;

/// How chunks travel to and from DRs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    /// The best the DR offers: QUIC or TLS/TCP data lane, else gRPC.
    Auto,
    /// The data lane over TLS on TCP (kernel TLS where available).
    Tcp,
    /// The data lane over QUIC.
    Quic,
    /// Only gRPC on the control connection.
    Grpc,
}

/// Default and largest number of data lane streams.
pub const DEFAULT_LANE_STREAMS: usize = 4;
pub const MAX_LANE_STREAMS: usize = 16;

/// A database whose transaction log is streamed continuously, with
/// periodic base backups (`[[database]]`).
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Database {
    /// `postgres` (the only engine so far).
    pub engine: String,
    /// libpq connection string; may hold a password, so never shown.
    #[serde(serialize_with = "hidden")]
    pub connection: String,
    /// A file holding the password (instead of putting it in the config).
    pub password_file: Option<PathBuf>,
    /// The physical replication slot (also names the database here).
    pub slot: String,
    pub base_backup_every_ms: u64,
    pub wal_flush_ms: u64,
    pub slot_lag_alert_bytes: u64,
    /// Drop the slot (and take a fresh base backup) when the server keeps
    /// more WAL for it than this; off unless set.
    pub slot_lag_drop_bytes: Option<u64>,
    /// How long base backups are kept (the log follows them).
    pub retention: Retention,
}

impl std::fmt::Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Database")
            .field("engine", &self.engine)
            .field("slot", &self.slot)
            .finish_non_exhaustive()
    }
}

fn hidden<S: serde::Serializer>(_: &str, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str("(not shown)")
}

/// Database defaults.
pub const DEFAULT_BASE_BACKUP_EVERY_MS: u64 = 7 * 86_400_000;
pub const DEFAULT_WAL_FLUSH_MS: u64 = 5_000;
pub const DEFAULT_SLOT_LAG_ALERT: u64 = 20_000_000_000;

/// Folders sharing a priority and a retention policy: each run of a group
/// commits one snapshot.
#[derive(Clone, Debug)]
pub struct Group<'a> {
    pub priority: Priority,
    pub retention: Retention,
    pub folders: Vec<&'a Folder>,
}

impl Config {
    /// The snapshot groups, high priority first.
    pub fn groups(&self) -> Vec<Group<'_>> {
        let mut out: Vec<Group<'_>> = Vec::new();
        for f in &self.folders {
            let (p, r) = (f.priority.value, f.retention.value);
            match out.iter_mut().find(|g| g.priority == p && g.retention == r) {
                Some(g) => g.folders.push(f),
                None => out.push(Group {
                    priority: p,
                    retention: r,
                    folders: vec![f],
                }),
            }
        }
        out.sort_by_key(|g| (g.priority, g.retention));
        out
    }
}

// ---- diagnostics ---------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Warning,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Diagnostic {
    pub severity: Severity,
    /// 1-based; absent for problems not tied to one place.
    pub line: Option<usize>,
    pub message: String,
}

/// Result of reading a config file.
#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub file: PathBuf,
    pub config_version: Option<i64>,
    pub supported_versions: [u32; 2],
    pub unsupported_version: bool,
    /// Present only when the file is valid (warnings allowed).
    pub config: Option<Config>,
    pub diagnostics: Vec<Diagnostic>,
}

impl Report {
    pub fn errors(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
    }
    pub fn warnings(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning)
    }
    /// `0` valid, `1` valid with warnings, `2` invalid, `3` unsupported version.
    pub fn exit_code(&self) -> i32 {
        if self.unsupported_version {
            3
        } else if self.errors().next().is_some() {
            2
        } else if self.warnings().next().is_some() {
            1
        } else {
            0
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    /// Report unknown fields as warnings instead of errors.
    pub allow_unknown: bool,
    /// Skip checks against the local filesystem (folder exists, ...).
    pub skip_fs_checks: bool,
}

struct Diags<'a> {
    src: &'a str,
    list: Vec<Diagnostic>,
}

impl Diags<'_> {
    fn line_of(&self, span: &Range<usize>) -> usize {
        let end = span.start.min(self.src.len());
        self.src
            .as_bytes()
            .get(..end)
            .map_or(0, |b| b.iter().filter(|c| **c == b'\n').count())
            + 1
    }
    fn at(&mut self, severity: Severity, span: Option<&Range<usize>>, msg: impl Into<String>) {
        let line = span.map(|s| self.line_of(s));
        self.list.push(Diagnostic {
            severity,
            line,
            message: msg.into(),
        });
    }
    fn err(&mut self, span: &Range<usize>, msg: impl Into<String>) {
        self.at(Severity::Error, Some(span), msg);
    }
    fn warn(&mut self, span: &Range<usize>, msg: impl Into<String>) {
        self.at(Severity::Warning, Some(span), msg);
    }
}

// ---- raw file shape ------------------------------------------------------------

#[derive(Deserialize)]
struct RawConfig {
    config_version: Option<Spanned<i64>>,
    state_dir: Option<Spanned<String>>,
    default_exclusions: Option<Spanned<bool>>,
    cluster_fingerprint: Option<Spanned<String>>,
    insecure_dev: Option<Spanned<bool>>,
    auto_update: Option<Spanned<bool>>,
    allow_remote_original: Option<Spanned<bool>>,
    remote_restore_targets: Option<Vec<Spanned<String>>>,
    snapshot: Option<Spanned<String>>,
    transport: Option<Spanned<String>>,
    lane_streams: Option<Spanned<i64>>,
    #[serde(default)]
    dr: Vec<Spanned<RawDr>>,
    limits: Option<Spanned<RawLimits>>,
    offline: Option<Spanned<RawOffline>>,
    helpers: Option<Spanned<RawHelpers>>,
    #[serde(default)]
    folder: Vec<Spanned<RawFolder>>,
    #[serde(default)]
    database: Vec<Spanned<RawDatabase>>,
    verify: Option<Spanned<RawVerify>>,
    alerts: Option<Spanned<RawAlerts>>,
}

#[derive(Deserialize)]
struct RawAlerts {
    webhook: Option<Spanned<String>>,
    secret_file: Option<Spanned<String>>,
}

#[derive(Deserialize)]
struct RawDr {
    address: Option<Spanned<String>>,
}

#[derive(Deserialize)]
struct RawLimits {
    cpu_cores: Option<Spanned<toml::Value>>,
    memory_mb: Option<Spanned<i64>>,
    io_priority: Option<Spanned<String>>,
    bandwidth: Option<Spanned<String>>,
    backoff_cpu_percent: Option<Spanned<i64>>,
}

#[derive(Deserialize)]
struct RawOffline {
    mode: Option<Spanned<String>>,
    cache_dir: Option<Spanned<String>>,
    cache_max_gb: Option<Spanned<i64>>,
}

#[derive(Deserialize)]
struct RawHelpers {
    journal_socket: Option<Spanned<String>>,
    snapshot_socket: Option<Spanned<String>>,
    hook_socket: Option<Spanned<String>>,
    restore_socket: Option<Spanned<String>>,
}

#[derive(Deserialize)]
struct RawFolder {
    path: Option<Spanned<String>>,
    priority: Option<Spanned<String>>,
    chunking: Option<Spanned<String>>,
    schedule: Option<Spanned<String>>,
    exclude: Option<Spanned<Vec<Spanned<String>>>>,
    max_file_size: Option<Spanned<String>>,
    retention: Option<Spanned<toml::Value>>,
    hooks: Option<Spanned<toml::Value>>,
    snapshot: Option<Spanned<String>>,
}

#[derive(Deserialize)]
struct RawVerify {
    every: Option<Spanned<String>>,
    sample: Option<Spanned<i64>>,
    full: Option<Spanned<bool>>,
    hook: Option<Spanned<String>>,
}

#[derive(Deserialize)]
struct RawDatabase {
    engine: Option<Spanned<String>>,
    connection: Option<Spanned<String>>,
    password_file: Option<Spanned<String>>,
    slot: Option<Spanned<String>>,
    base_backup_every: Option<Spanned<String>>,
    wal_flush_seconds: Option<Spanned<i64>>,
    slot_lag_alert: Option<Spanned<String>>,
    slot_lag_drop: Option<Spanned<String>>,
    retention: Option<Spanned<toml::Value>>,
}

/// Known keys: name, and the schema of its value.
enum Schema {
    Leaf,
    Table(&'static [(&'static str, Schema)]),
    TableArray(&'static [(&'static str, Schema)]),
}

const HOOKS: &[(&str, Schema)] = &[
    ("pre", Schema::Leaf),
    ("post", Schema::Leaf),
    ("timeout", Schema::Leaf),
];
const RETENTION_COUNTS: [&str; 6] = [
    "keep_last",
    "hourly",
    "daily",
    "weekly",
    "monthly",
    "yearly",
];
const RETENTION: &[(&str, Schema)] = &[
    ("keep_last", Schema::Leaf),
    ("hourly", Schema::Leaf),
    ("daily", Schema::Leaf),
    ("weekly", Schema::Leaf),
    ("monthly", Schema::Leaf),
    ("yearly", Schema::Leaf),
    ("keep_forever", Schema::Leaf),
];
const FOLDER: &[(&str, Schema)] = &[
    ("path", Schema::Leaf),
    ("snapshot", Schema::Leaf),
    ("priority", Schema::Leaf),
    ("chunking", Schema::Leaf),
    ("schedule", Schema::Leaf),
    ("exclude", Schema::Leaf),
    ("max_file_size", Schema::Leaf),
    ("retention", Schema::Table(RETENTION)),
    ("hooks", Schema::Table(HOOKS)),
];
const TOP: &[(&str, Schema)] = &[
    ("config_version", Schema::Leaf),
    ("state_dir", Schema::Leaf),
    ("default_exclusions", Schema::Leaf),
    ("cluster_fingerprint", Schema::Leaf),
    ("snapshot", Schema::Leaf),
    ("insecure_dev", Schema::Leaf),
    ("auto_update", Schema::Leaf),
    ("allow_remote_original", Schema::Leaf),
    ("remote_restore_targets", Schema::Leaf),
    ("transport", Schema::Leaf),
    ("lane_streams", Schema::Leaf),
    ("dr", Schema::TableArray(&[("address", Schema::Leaf)])),
    (
        "limits",
        Schema::Table(&[
            ("cpu_cores", Schema::Leaf),
            ("memory_mb", Schema::Leaf),
            ("io_priority", Schema::Leaf),
            ("bandwidth", Schema::Leaf),
            ("backoff_cpu_percent", Schema::Leaf),
        ]),
    ),
    (
        "offline",
        Schema::Table(&[
            ("mode", Schema::Leaf),
            ("cache_dir", Schema::Leaf),
            ("cache_max_gb", Schema::Leaf),
        ]),
    ),
    (
        "helpers",
        Schema::Table(&[
            ("journal_socket", Schema::Leaf),
            ("snapshot_socket", Schema::Leaf),
            ("hook_socket", Schema::Leaf),
            ("restore_socket", Schema::Leaf),
        ]),
    ),
    ("folder", Schema::TableArray(FOLDER)),
    (
        "alerts",
        Schema::Table(&[("webhook", Schema::Leaf), ("secret_file", Schema::Leaf)]),
    ),
    (
        "verify",
        Schema::Table(&[
            ("every", Schema::Leaf),
            ("sample", Schema::Leaf),
            ("full", Schema::Leaf),
            ("hook", Schema::Leaf),
        ]),
    ),
    (
        "database",
        Schema::TableArray(&[
            ("engine", Schema::Leaf),
            ("connection", Schema::Leaf),
            ("password_file", Schema::Leaf),
            ("slot", Schema::Leaf),
            ("base_backup_every", Schema::Leaf),
            ("wal_flush_seconds", Schema::Leaf),
            ("slot_lag_alert", Schema::Leaf),
            ("slot_lag_drop", Schema::Leaf),
            ("retention", Schema::Table(RETENTION)),
        ]),
    ),
];

fn check_unknown(
    table: &toml::de::DeTable<'_>,
    schema: &[(&str, Schema)],
    prefix: &str,
    sev: Severity,
    d: &mut Diags<'_>,
) {
    use toml::de::DeValue;
    for (k, v) in table {
        let name = k.get_ref().as_ref();
        let path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}.{name}")
        };
        let Some((_, s)) = schema.iter().find(|(n, _)| *n == name) else {
            d.at(sev, Some(&k.span()), format!("unknown field `{path}`"));
            continue;
        };
        match (s, v.get_ref()) {
            (Schema::Table(inner), DeValue::Table(t)) => check_unknown(t, inner, &path, sev, d),
            (Schema::TableArray(inner), DeValue::Array(items)) => {
                for item in items {
                    if let DeValue::Table(t) = item.get_ref() {
                        check_unknown(t, inner, &path, sev, d);
                    }
                }
            }
            _ => {}
        }
    }
}

// ---- parsing -------------------------------------------------------------------

/// Reads and checks a config file.
pub fn load(path: &Path, opts: Options) -> Report {
    match std::fs::read_to_string(path) {
        Ok(src) => parse(path, &src, opts),
        Err(e) => Report {
            file: path.to_path_buf(),
            config_version: None,
            supported_versions: [CONFIG_VERSION_MIN, CONFIG_VERSION_MAX],
            unsupported_version: false,
            config: None,
            diagnostics: vec![Diagnostic {
                severity: Severity::Error,
                line: None,
                message: format!("cannot read {}: {e}", path.display()),
            }],
        },
    }
}

/// Checks config text; `file` is only used in the report.
pub fn parse(file: &Path, src: &str, opts: Options) -> Report {
    let mut d = Diags {
        src,
        list: Vec::new(),
    };
    let mut report = Report {
        file: file.to_path_buf(),
        config_version: None,
        supported_versions: [CONFIG_VERSION_MIN, CONFIG_VERSION_MAX],
        unsupported_version: false,
        config: None,
        diagnostics: Vec::new(),
    };

    let raw: RawConfig = match toml::from_str(src) {
        Ok(r) => r,
        Err(e) => {
            let msg = e.message().to_owned();
            match e.span() {
                Some(s) => d.err(&s, msg),
                None => d.at(Severity::Error, None, msg),
            }
            report.diagnostics = d.list;
            return report;
        }
    };
    if let Ok(doc) = toml::de::DeTable::parse(src) {
        let sev = if opts.allow_unknown {
            Severity::Warning
        } else {
            Severity::Error
        };
        check_unknown(doc.get_ref(), TOP, "", sev, &mut d);
    }

    // config_version
    let version = match &raw.config_version {
        None => {
            d.at(
                Severity::Error,
                None,
                "missing `config_version` (this agent supports 1)",
            );
            None
        }
        Some(v) => {
            report.config_version = Some(*v.get_ref());
            let n = *v.get_ref();
            if n > i64::from(CONFIG_VERSION_MAX) {
                report.unsupported_version = true;
                d.err(
                    &v.span(),
                    format!(
                        "config_version {n} is newer than this agent supports ({CONFIG_VERSION_MIN}–{CONFIG_VERSION_MAX})"
                    ),
                );
                None
            } else if n < i64::from(CONFIG_VERSION_MIN) {
                d.err(&v.span(), format!("config_version {n} does not exist"));
                None
            } else {
                u32::try_from(n).ok()
            }
        }
    };

    let state_dir = Setting::new(
        raw.state_dir
            .as_ref()
            .and_then(|s| absolute(s, "state_dir", &mut d)),
        default_state_dir(),
    );

    // DRs
    let mut drs = Vec::new();
    if raw.dr.is_empty() {
        d.at(Severity::Error, None, "no `[[dr]]` address configured");
    }
    for dr in &raw.dr {
        match &dr.get_ref().address {
            None => d.err(&dr.span(), "`[[dr]]` needs an `address`"),
            Some(a) => {
                if valid_address(a.get_ref()) {
                    if drs.contains(a.get_ref()) {
                        d.warn(
                            &a.span(),
                            format!("DR address {} listed twice", a.get_ref()),
                        );
                    } else {
                        drs.push(a.get_ref().clone());
                    }
                } else {
                    d.err(
                        &a.span(),
                        format!("`{}` is not a host:port address", a.get_ref()),
                    );
                }
            }
        }
    }

    // trust
    let mut cluster_fingerprint = None;
    if let Some(f) = &raw.cluster_fingerprint {
        let mut b = [0u8; 32];
        if hex::decode_to_slice(f.get_ref().trim(), &mut b).is_ok() {
            cluster_fingerprint = Some(b);
        } else {
            d.err(
                &f.span(),
                "cluster_fingerprint must be 64 hex characters (as `soor-dr admin ca-init` prints it)",
            );
        }
    }
    let insecure_dev = raw.insecure_dev.as_ref().is_some_and(|v| *v.get_ref());
    let auto_update = raw.auto_update.as_ref().is_none_or(|v| *v.get_ref());
    let allow_remote_original = raw
        .allow_remote_original
        .as_ref()
        .is_some_and(|v| *v.get_ref());
    if let Some(v) = &raw.insecure_dev
        && *v.get_ref()
    {
        d.warn(
            &v.span(),
            "insecure_dev: plaintext to DRs, which are not authenticated; development only",
        );
    }

    // limits
    let mut limits = Limits::default();
    if let Some(l) = &raw.limits {
        let l = l.get_ref();
        if let Some(c) = &l.cpu_cores {
            let v = match c.get_ref() {
                toml::Value::Integer(i) => Some(*i as f64),
                toml::Value::Float(f) => Some(*f),
                _ => None,
            };
            match v {
                Some(v) if (0.1..=4096.0).contains(&v) => {
                    limits.cpu_millicores = Some((v * 1000.0).round() as u32);
                }
                _ => d.err(
                    &c.span(),
                    "cpu_cores must be a number of cores, at least 0.1",
                ),
            }
        }
        if let Some(m) = &l.memory_mb {
            match u64::try_from(*m.get_ref()) {
                Ok(v) if v >= MIN_MEMORY_MB => limits.memory_mb = Some(v),
                _ => d.err(
                    &m.span(),
                    format!("memory_mb must be at least {MIN_MEMORY_MB}"),
                ),
            }
        }
        if let Some(p) = &l.io_priority {
            match p.get_ref().as_str() {
                "idle" => limits.io_idle = true,
                "normal" => limits.io_idle = false,
                other => d.err(
                    &p.span(),
                    format!("io_priority must be idle or normal, not `{other}`"),
                ),
            }
        }
        if let Some(b) = &l.bandwidth {
            match parse_rate(b.get_ref()) {
                Some(r) => limits.bandwidth_bytes_per_s = r,
                None => d.err(
                    &b.span(),
                    format!(
                        "`{}` is not a rate like 500Mbit, 50MB or unlimited",
                        b.get_ref()
                    ),
                ),
            }
        }
        if let Some(p) = &l.backoff_cpu_percent {
            match u8::try_from(*p.get_ref()) {
                Ok(v) if (1..=100).contains(&v) => limits.backoff_cpu_percent = Some(v),
                _ => d.err(&p.span(), "backoff_cpu_percent must be 1 to 100"),
            }
        }
    }

    // offline
    let mut cache_dir: Option<(PathBuf, Range<usize>)> = None;
    let offline = match &raw.offline {
        None => Setting::new(None, OfflineMode::Track),
        Some(o) => {
            if let Some(c) = &o.get_ref().cache_dir
                && let Some(p) = absolute(c, "cache_dir", &mut d)
            {
                cache_dir = Some((p, c.span()));
            }
            match &o.get_ref().mode {
                None => Setting::new(None, OfflineMode::Track),
                Some(m) => match m.get_ref().as_str() {
                    "track" => Setting::new(Some(OfflineMode::Track), OfflineMode::Track),
                    "cache" => Setting::new(Some(OfflineMode::Cache), OfflineMode::Track),
                    "alert" => Setting::new(Some(OfflineMode::Alert), OfflineMode::Track),
                    other => {
                        d.err(
                            &m.span(),
                            format!("offline mode must be track, cache or alert, not `{other}`"),
                        );
                        Setting::new(None, OfflineMode::Track)
                    }
                },
            }
        }
    };

    let mut cache_max_bytes = DEFAULT_CACHE_MAX_GB * 1_000_000_000;
    if let Some(g) = raw
        .offline
        .as_ref()
        .and_then(|o| o.get_ref().cache_max_gb.as_ref())
    {
        match u64::try_from(*g.get_ref()) {
            Ok(n) if n >= 1 => cache_max_bytes = n.saturating_mul(1_000_000_000),
            _ => d.err(&g.span(), "cache_max_gb must be at least 1"),
        }
    }
    let cache_dir_setting = Setting::new(
        cache_dir.as_ref().map(|(p, _)| p.clone()),
        default_cache_dir(),
    );
    let helpers = raw.helpers.as_ref().map(Spanned::get_ref);
    let journal_socket = Setting::new(
        helpers
            .and_then(|h| h.journal_socket.as_ref())
            .and_then(|s| absolute(s, "journal_socket", &mut d)),
        PathBuf::from(DEFAULT_JOURNAL_SOCKET),
    );
    let snapshot_socket = Setting::new(
        helpers
            .and_then(|h| h.snapshot_socket.as_ref())
            .and_then(|s| absolute(s, "snapshot_socket", &mut d)),
        PathBuf::from(DEFAULT_SNAPSHOT_SOCKET),
    );
    let hook_socket = Setting::new(
        helpers
            .and_then(|h| h.hook_socket.as_ref())
            .and_then(|s| absolute(s, "hook_socket", &mut d)),
        PathBuf::from(DEFAULT_HOOK_SOCKET),
    );
    let restore_socket = Setting::new(
        helpers
            .and_then(|h| h.restore_socket.as_ref())
            .and_then(|s| absolute(s, "restore_socket", &mut d)),
        PathBuf::from(DEFAULT_RESTORE_SOCKET),
    );
    let remote_restore_targets: Vec<PathBuf> = raw
        .remote_restore_targets
        .iter()
        .flatten()
        .filter_map(|s| absolute(s, "remote_restore_targets", &mut d))
        .collect();

    let default_exclusions = Setting::new(raw.default_exclusions.map(|s| s.into_inner()), true);
    let snapshot_default = Setting::new(
        raw.snapshot.as_ref().and_then(|v| snapshot_mode(v, &mut d)),
        SnapshotMode::platform_default(),
    );

    // folders
    let mut folders: Vec<(Folder, Range<usize>)> = Vec::new();
    if raw.folder.is_empty() {
        d.at(
            Severity::Warning,
            None,
            "no `[[folder]]` configured; nothing will be backed up",
        );
    }
    let mut seen = BTreeSet::new();
    for f in &raw.folder {
        if let Some(folder) = parse_folder(f, &mut d, opts, snapshot_default.clone()) {
            if !seen.insert(folder.path.clone()) {
                d.err(
                    &f.span(),
                    format!("folder {} is configured twice", folder.path.display()),
                );
                continue;
            }
            folders.push((folder, f.span()));
        }
    }

    // nesting: most specific path wins
    let paths: Vec<PathBuf> = folders.iter().map(|(f, _)| f.path.clone()).collect();
    for (f, span) in &mut folders {
        f.parent = paths
            .iter()
            .filter(|p| **p != f.path && f.path.starts_with(p))
            .max_by_key(|p| p.components().count())
            .cloned();
        f.nested = paths
            .iter()
            .filter(|p| **p != f.path && p.starts_with(&f.path))
            .cloned()
            .collect();
        if let Some((c, cspan)) = &cache_dir
            && c.starts_with(&f.path)
        {
            d.err(
                cspan,
                format!(
                    "cache_dir {} is inside backup folder {}",
                    c.display(),
                    f.path.display()
                ),
            );
        }
        if state_dir.source == Source::File && state_dir.value.starts_with(&f.path) {
            d.warn(
                span,
                format!(
                    "state_dir {} is inside this folder; it is excluded from backups",
                    state_dir.value.display()
                ),
            );
        }
    }
    // a priority group runs whenever any of its folders is due
    for p in [Priority::High, Priority::Normal, Priority::Low] {
        let in_group: Vec<&(Folder, Range<usize>)> = folders
            .iter()
            .filter(|(f, _)| f.priority.value == p)
            .collect();
        if let Some(((first, _), rest)) = in_group.split_first().map(|(a, b)| (*a, b))
            && let Some((_, span)) = rest
                .iter()
                .find(|(f, _)| f.schedule.value != first.schedule.value)
        {
            d.warn(
                span,
                format!(
                    "folders with priority {} have different schedules; they are one snapshot group, which runs on each of them",
                    p.name()
                ),
            );
        }
    }
    // explicit folders beat parent exclusions
    for (f, span) in &folders {
        let Some(parent) = &f.parent else { continue };
        let Some((pf, _)) = folders.iter().find(|(p, _)| &p.path == parent) else {
            continue;
        };
        if let Ok(rel) = f.path.strip_prefix(&pf.path)
            && let Ok(m) = matcher(&pf.path, &pf.exclude)
            && m.matched_path_or_any_parents(rel, true).is_ignore()
        {
            d.warn(
                span,
                format!(
                    "{} is excluded by {}'s patterns but configured explicitly; it is backed up",
                    f.path.display(),
                    pf.path.display()
                ),
            );
        }
    }

    let databases = parse_databases(&raw.database, &mut d);
    let mut verify = Verify {
        every_ms: Some(DEFAULT_VERIFY_EVERY_MS),
        sample: Some(DEFAULT_VERIFY_SAMPLE),
        hook: None,
    };
    if let Some(v) = &raw.verify {
        let v = v.get_ref();
        if let Some(e) = &v.every {
            verify.every_ms = match e.get_ref().as_str() {
                "off" => None,
                other => match parse_duration_ms(other) {
                    Some(ms) => Some(ms),
                    None => {
                        d.err(&e.span(), "verify.every looks like 7d or 24h, or \"off\"");
                        None
                    }
                },
            };
        }
        if let Some(n) = &v.sample {
            match usize::try_from(*n.get_ref()) {
                Ok(n) if n >= 1 => verify.sample = Some(n),
                _ => d.err(&n.span(), "verify.sample must be at least 1"),
            }
        }
        if v.full.as_ref().is_some_and(|f| *f.get_ref()) {
            verify.sample = None;
        }
        if let Some(h) = &v.hook {
            if verify.sample.is_some() {
                d.err(
                    &h.span(),
                    "verify.hook runs on a full restore: set `full = true`",
                );
            }
            verify.hook = Some(h.get_ref().clone());
        }
    }
    let mut alerts = None;
    if let Some(a) = &raw.alerts {
        let a = a.get_ref();
        match (&a.webhook, &a.secret_file) {
            (Some(u), Some(f)) => {
                if u.get_ref().starts_with("https://") || u.get_ref().starts_with("http://") {
                    alerts = Some(AgentWebhook {
                        url: u.get_ref().clone(),
                        secret_file: PathBuf::from(f.get_ref()),
                    });
                } else {
                    d.err(&u.span(), "alerts.webhook must be an https:// URL");
                }
            }
            (Some(u), None) => d.err(&u.span(), "alerts.webhook needs alerts.secret_file"),
            (None, Some(f)) => d.err(&f.span(), "alerts.secret_file needs alerts.webhook"),
            (None, None) => {}
        }
    }
    let transport = match &raw.transport {
        None => Setting::new(None, Transport::Auto),
        Some(t) => {
            let v = match t.get_ref().as_str() {
                "auto" => Some(Transport::Auto),
                "tcp" => Some(Transport::Tcp),
                "quic" => Some(Transport::Quic),
                "grpc" => Some(Transport::Grpc),
                other => {
                    d.err(
                        &t.span(),
                        format!("transport must be auto, tcp, quic or grpc, not `{other}`"),
                    );
                    None
                }
            };
            Setting::new(v, Transport::Auto)
        }
    };
    let lane_streams = match &raw.lane_streams {
        None => DEFAULT_LANE_STREAMS,
        Some(n) => match usize::try_from(*n.get_ref()) {
            Ok(v) if (1..=MAX_LANE_STREAMS).contains(&v) => v,
            _ => {
                d.err(
                    &n.span(),
                    format!("lane_streams must be 1 to {MAX_LANE_STREAMS}"),
                );
                DEFAULT_LANE_STREAMS
            }
        },
    };

    report.diagnostics = d.list;
    report.diagnostics.sort_by_key(|x| x.line.unwrap_or(0));
    if let Some(config_version) = version
        && report.errors().next().is_none()
    {
        report.config = Some(Config {
            config_version,
            state_dir,
            drs,
            cluster_fingerprint,
            insecure_dev,
            auto_update,
            allow_remote_original,
            remote_restore_targets,
            offline,
            cache_dir: cache_dir_setting,
            cache_max_bytes,
            journal_socket,
            snapshot_socket,
            hook_socket,
            restore_socket,
            transport,
            lane_streams,
            limits,
            default_exclusions,
            folders: folders.into_iter().map(|(f, _)| f).collect(),
            databases,
            verify,
            alerts,
        });
    }
    report
}

fn parse_databases(raw: &[Spanned<RawDatabase>], d: &mut Diags<'_>) -> Vec<Database> {
    let mut out: Vec<Database> = Vec::new();
    for r in raw {
        let span = r.span();
        let r = r.get_ref();
        let engine = r.engine.as_ref().map_or("", |e| e.get_ref().as_str());
        if engine != "postgres" {
            d.err(
                &span,
                "`engine` must be \"postgres\" (the only database supported so far)",
            );
            continue;
        }
        let Some(connection) = r.connection.as_ref() else {
            d.err(&span, "a database needs a `connection` string");
            continue;
        };
        if let Err(e) = crate::pg::conninfo::parse(connection.get_ref()) {
            d.err(&connection.span(), format!("connection: {e}"));
            continue;
        }
        let Some(slot) = r.slot.as_ref() else {
            d.err(&span, "a database needs a replication `slot` name");
            continue;
        };
        if !crate::pg::stream::valid_slot(slot.get_ref()) {
            d.err(
                &slot.span(),
                "slot names use lowercase letters, digits and `_` (at most 63)",
            );
            continue;
        }
        if out.iter().any(|o| &o.slot == slot.get_ref()) {
            d.err(&slot.span(), "two databases use the same slot");
            continue;
        }
        let mut ok = true;
        let base_backup_every_ms = match &r.base_backup_every {
            None => DEFAULT_BASE_BACKUP_EVERY_MS,
            Some(v) => parse_duration_ms(v.get_ref()).unwrap_or_else(|| {
                d.err(&v.span(), "base_backup_every looks like 7d, 24h or 90m");
                ok = false;
                0
            }),
        };
        let wal_flush_ms = match &r.wal_flush_seconds {
            None => DEFAULT_WAL_FLUSH_MS,
            Some(v) => match u64::try_from(*v.get_ref()) {
                Ok(n) if (1..=3600).contains(&n) => n * 1000,
                _ => {
                    d.err(&v.span(), "wal_flush_seconds must be 1 to 3600");
                    ok = false;
                    0
                }
            },
        };
        let mut size = |v: &Option<Spanned<String>>, what: &str| match v {
            None => None,
            Some(v) => match parse_size(v.get_ref()) {
                Some(n) if n > 0 => Some(n),
                _ => {
                    d.err(&v.span(), format!("{what} looks like 20GB"));
                    ok = false;
                    None
                }
            },
        };
        let slot_lag_alert_bytes =
            size(&r.slot_lag_alert, "slot_lag_alert").unwrap_or(DEFAULT_SLOT_LAG_ALERT);
        let slot_lag_drop_bytes = size(&r.slot_lag_drop, "slot_lag_drop");
        let retention = match &r.retention {
            None => Some(Retention::default_for(Priority::High)),
            Some(v) => parse_retention(v, Retention::default_for(Priority::High), d),
        };
        let password_file = r
            .password_file
            .as_ref()
            .and_then(|p| absolute(p, "password_file", d));
        let (true, Some(retention)) = (ok, retention) else {
            continue;
        };
        out.push(Database {
            engine: engine.to_owned(),
            connection: connection.get_ref().clone(),
            password_file,
            slot: slot.get_ref().clone(),
            base_backup_every_ms,
            wal_flush_ms,
            slot_lag_alert_bytes,
            slot_lag_drop_bytes,
            retention,
        });
    }
    out
}

/// A folder's `retention = { daily = 30, ... }`: fields replace the
/// priority's defaults.
fn parse_retention(
    v: &Spanned<toml::Value>,
    mut out: Retention,
    d: &mut Diags<'_>,
) -> Option<Retention> {
    let Some(t) = v.get_ref().as_table() else {
        d.err(
            &v.span(),
            "`retention` must be a table like `{ daily = 30, weekly = 8 }`",
        );
        return None;
    };
    let mut ok = true;
    for (k, val) in t {
        if k == "keep_forever" {
            match val.as_bool() {
                Some(b) => out.keep_forever = b,
                None => {
                    d.err(&v.span(), "`retention.keep_forever` must be true or false");
                    ok = false;
                }
            }
            continue;
        }
        if !RETENTION_COUNTS.contains(&k.as_str()) {
            continue; // reported as an unknown field
        }
        let Some(n) = val.as_integer().and_then(|n| u32::try_from(n).ok()) else {
            d.err(
                &v.span(),
                format!("`retention.{k}` must be a whole number of snapshots"),
            );
            ok = false;
            continue;
        };
        match k.as_str() {
            "keep_last" => out.keep_last = n,
            "hourly" => out.hourly = n,
            "daily" => out.daily = n,
            "weekly" => out.weekly = n,
            "monthly" => out.monthly = n,
            _ => out.yearly = n,
        }
    }
    ok.then_some(out)
}

fn snapshot_mode(v: &Spanned<String>, d: &mut Diags<'_>) -> Option<SnapshotMode> {
    let m = SnapshotMode::parse(v.get_ref());
    if m.is_none() {
        d.err(
            &v.span(),
            format!(
                "snapshot must be required, auto or off, not `{}`",
                v.get_ref()
            ),
        );
    }
    m
}

fn parse_folder(
    f: &Spanned<RawFolder>,
    d: &mut Diags<'_>,
    opts: Options,
    snapshot_default: Setting<SnapshotMode>,
) -> Option<Folder> {
    let r = f.get_ref();
    let Some(p) = &r.path else {
        d.err(&f.span(), "`[[folder]]` needs a `path`");
        return None;
    };
    let path = absolute(p, "folder path", d)?;
    if !opts.skip_fs_checks {
        match std::fs::metadata(&path) {
            Ok(m) if m.is_dir() => {
                if std::fs::read_dir(&path).is_err() {
                    d.warn(&p.span(), format!("{} is not readable", path.display()));
                }
            }
            Ok(_) => d.err(&p.span(), format!("{} is not a directory", path.display())),
            Err(_) => d.warn(&p.span(), format!("{} does not exist", path.display())),
        }
    }

    let priority = match &r.priority {
        None => Some(None),
        Some(s) => match s.get_ref().as_str() {
            "high" => Some(Some(Priority::High)),
            "normal" => Some(Some(Priority::Normal)),
            "low" => Some(Some(Priority::Low)),
            other => {
                d.err(
                    &s.span(),
                    format!("priority must be high, normal or low, not `{other}`"),
                );
                None
            }
        },
    };
    let chunking = match &r.chunking {
        None => Some(None),
        Some(s) => match s.get_ref().as_str() {
            "cdc" => Some(Some(Chunking::Cdc)),
            "fixed" => {
                if !looks_fixed_friendly(&path) {
                    d.warn(
                        &s.span(),
                        format!(
                            "chunking `fixed` suits databases and disk images; {} does not look like one",
                            path.display()
                        ),
                    );
                }
                Some(Some(Chunking::Fixed))
            }
            other => {
                d.err(
                    &s.span(),
                    format!("chunking must be cdc or fixed, not `{other}`"),
                );
                None
            }
        },
    };
    let schedule = match &r.schedule {
        None => Some(None),
        Some(s) => match s.get_ref().parse::<Schedule>() {
            Ok(v) => Some(Some(v)),
            Err(e) => {
                d.err(&s.span(), format!("bad schedule {e}"));
                None
            }
        },
    };
    let mut exclude = Vec::new();
    if let Some(list) = &r.exclude {
        for pat in list.get_ref() {
            match matcher(&path, std::slice::from_ref(pat.get_ref())) {
                Ok(_) => exclude.push(pat.get_ref().clone()),
                Err(e) => d.err(&pat.span(), format!("bad exclude pattern: {e}")),
            }
        }
    }
    let max_file_size = match &r.max_file_size {
        None => Some(None),
        Some(s) => match parse_size(s.get_ref()) {
            Some(n) => Some(Some(n)),
            None => {
                d.err(
                    &s.span(),
                    format!("`{}` is not a size like 50GB or 512MiB", s.get_ref()),
                );
                None
            }
        },
    };
    let retention = match (&r.retention, priority) {
        (None, _) => Some(None),
        (Some(v), Some(p)) => {
            parse_retention(v, Retention::default_for(p.unwrap_or(Priority::Normal)), d).map(Some)
        }
        (Some(_), None) => None,
    };
    let hooks = match &r.hooks {
        None => Some(None),
        Some(v) => parse_hooks(v, d).map(Some),
    };
    let priority = priority?;
    let default_retention = Retention::default_for(priority.unwrap_or(Priority::Normal));
    Some(Folder {
        path,
        retention: Setting::new(retention?, default_retention),
        priority: Setting::new(priority, Priority::Normal),
        chunking: Setting::new(chunking?, Chunking::Cdc),
        schedule: Setting::new(
            schedule?,
            DEFAULT_SCHEDULE
                .parse()
                .unwrap_or(Schedule::Every { seconds: 86_400 }),
        ),
        exclude,
        max_file_size: max_file_size?,
        nested: Vec::new(),
        parent: None,
        hooks: hooks?,
        snapshot: match &r.snapshot {
            None => snapshot_default,
            Some(v) => Setting::new(Some(snapshot_mode(v, d)?), SnapshotMode::platform_default()),
        },
    })
}

/// `hooks = { pre = "...", post = "...", timeout = "10m" }`.
fn parse_hooks(v: &Spanned<toml::Value>, d: &mut Diags<'_>) -> Option<Hooks> {
    let Some(t) = v.get_ref().as_table() else {
        d.err(
            &v.span(),
            "`hooks` must be a table like { pre = \"...\", post = \"...\" }",
        );
        return None;
    };
    let text = |k: &str, d: &mut Diags<'_>| match t.get(k) {
        None => Some(None),
        Some(toml::Value::String(s)) if !s.trim().is_empty() => Some(Some(s.clone())),
        Some(_) => {
            d.err(
                &v.span(),
                format!("`hooks.{k}` must be a non-empty command string"),
            );
            None
        }
    };
    let pre = text("pre", d);
    let post = text("post", d);
    let timeout_ms = match t.get("timeout") {
        None => Some(DEFAULT_HOOK_TIMEOUT_MS),
        Some(toml::Value::String(s)) => {
            let ms = parse_duration_ms(s);
            if ms.is_none() {
                d.err(
                    &v.span(),
                    format!("`hooks.timeout` `{s}` is not a duration like 30s, 10m or 2h"),
                );
            }
            ms
        }
        Some(_) => {
            d.err(&v.span(), "`hooks.timeout` must be a string like \"10m\"");
            None
        }
    };
    let (pre, post, timeout_ms) = (pre?, post?, timeout_ms?);
    if pre.is_none() && post.is_none() {
        d.warn(&v.span(), "`hooks` has neither `pre` nor `post`");
    }
    Some(Hooks {
        pre,
        post,
        timeout_ms,
    })
}

/// Builds a gitignore matcher for a folder's patterns.
pub fn matcher(root: &Path, patterns: &[String]) -> Result<ignore::gitignore::Gitignore, String> {
    let mut b = ignore::gitignore::GitignoreBuilder::new(root);
    for p in patterns {
        b.add_line(None, p).map_err(|e| e.to_string())?;
    }
    b.build().map_err(|e| e.to_string())
}

fn absolute(s: &Spanned<String>, what: &str, d: &mut Diags<'_>) -> Option<PathBuf> {
    let raw = s.get_ref();
    let p = PathBuf::from(raw);
    if !p.is_absolute() {
        d.err(
            &s.span(),
            format!("{what} `{raw}` must be an absolute path"),
        );
        return None;
    }
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        d.err(&s.span(), format!("{what} `{raw}` must not contain `..`"));
        return None;
    }
    // Normalises separators and drops trailing ones and `.` parts.
    Some(p.components().collect())
}

fn valid_address(a: &str) -> bool {
    let Some((host, port)) = a.rsplit_once(':') else {
        return false;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    !host.is_empty()
        && !host.contains(char::is_whitespace)
        && port.parse::<u16>().is_ok_and(|p| p != 0)
}

fn looks_fixed_friendly(p: &Path) -> bool {
    let s = p.to_string_lossy().to_ascii_lowercase();
    [
        "postgres", "pgsql", "mysql", "mariadb", "mongo", "sqlite", "oracle", "mssql", "sql", "db",
        "libvirt", "images", "vm", "qemu", "hyper-v", "disk",
    ]
    .iter()
    .any(|k| s.contains(k))
}

/// Parses `50GB`, `512MiB`, `1024` (bytes). Decimal and binary units.
pub fn parse_size(s: &str) -> Option<u64> {
    let t = s.trim();
    let split = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len());
    let (num, unit) = t.split_at(split);
    let n: u64 = num.parse().ok()?;
    let mult: u64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "kb" => 1_000,
        "mb" => 1_000_000,
        "gb" => 1_000_000_000,
        "tb" => 1_000_000_000_000,
        "kib" => 1 << 10,
        "mib" => 1 << 20,
        "gib" => 1 << 30,
        "tib" => 1 << 40,
        _ => return None,
    };
    n.checked_mul(mult)
}
