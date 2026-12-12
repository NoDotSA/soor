# Agent configuration (`agent.toml`)

The agent reads one TOML file: `/etc/soor/agent.toml` on Linux,
`C:\ProgramData\soor\agent.toml` on Windows. Most commands accept
`--config <file>` for another location.

Check a file before you use it:

```sh
soor config check                 # the system file
soor config check --file new.toml # another file
soor config check --json          # for scripts
```

`config check` prints every value as the agent understood it, marks which
ones come from the file and which are defaults, and reports errors with
their line numbers. Unknown fields are errors (a typo must not silently
turn a setting off); `--allow-unknown` reports them as warnings instead.

All paths must be absolute and must not contain `..`. On Windows, write
paths in single quotes (`'C:\Data'`) so backslashes need no escaping.

## A complete example

```toml
config_version = 1
cluster_fingerprint = "3f1c...64 hex characters...9a2b"

[[dr]]
address = "dr1.example.com:7443"

[[dr]]
address = "dr2.example.com:7443"

[limits]
bandwidth = "200Mbit"
io_priority = "idle"

[offline]
mode = "cache"
cache_max_gb = 100

[verify]
every = "7d"
sample = 200

[[folder]]
path = "/etc"
priority = "high"
schedule = "every 4h"

[[folder]]
path = "/home"
exclude = ["**/.cache/", "**/node_modules/", "*.tmp"]
max_file_size = "20GB"
retention = { daily = 30, weekly = 12 }

[[folder]]
path = "/var/lib/libvirt/images"
priority = "low"
chunking = "fixed"
schedule = "daily 03:30"

[[database]]
engine = "postgres"
connection = "host=127.0.0.1 port=5432 user=soor_backup dbname=postgres"
password_file = "/etc/soor/pg-password"
slot = "soor_main"
```

## Top level

| Field | Default | Meaning |
|---|---|---|
| `config_version` | (required) | The file format. This version supports `1`. |
| `cluster_fingerprint` | (none) | The root CA fingerprint that `soor-dr ca init` prints (64 hex). The agent trusts only DRs whose certificate chains to it. Required for TLS. |
| `state_dir` | `/var/lib/soor`, `C:\ProgramData\soor\state` | Node key, key ring, file cache, logs. It is never backed up. |
| `snapshot` | `required` on Windows, `auto` on Linux | Default for every folder's `snapshot` (see below). |
| `default_exclusions` | `true` | Skip what is never useful to back up: on Linux `/proc`, `/sys`, `/dev`, `/run`, `/tmp`, `/swapfile`, `/swap.img`; on Windows `pagefile.sys`, `hiberfil.sys`, `swapfile.sys`. |
| `transport` | `auto` | How data travels: `auto` (the data lane over TCP, then QUIC, else gRPC), `tcp`, `quic` or `grpc` (only the control connection, port 7443). |
| `lane_streams` | `4` | Parallel streams on the data lane, 1 to 16. |
| `auto_update` | `true` | Install updates that admins push. Set `false` if you update with your own tools. |
| `allow_remote_original` | `false` | Allow an admin's restore request (`soor-dr admin restore-request`) to write to the original location on this machine. |
| `remote_restore_targets` | `[]` | Folders where admin restore requests may write, for example `["/srv/restore"]`. Without these two settings, remote restore requests are refused. |
| `insecure_dev` | `false` | Plaintext to a DR started with `--insecure-dev`. **Development only**: nothing is authenticated. |

## `[[dr]]` (one or more)

```toml
[[dr]]
address = "dr1.example.com:7443"
```

| Field | Meaning |
|---|---|
| `address` | `host:port` of a DR's agent port (7443). IPv6: `[2001:db8::1]:7443`. |

The agent uses the first DR it can reach, in the order listed. List every
DR of the cluster, so backups and restores go on when one is down.

## `[[folder]]` (one or more)

| Field | Default | Meaning |
|---|---|---|
| `path` | (required) | The folder to back up. |
| `priority` | `normal` | `high`, `normal` or `low`. Folders of one priority form one snapshot group. |
| `schedule` | `daily 02:00` | When the service backs up: `every <n>m`, `every <n>h`, `every <n>d`, `daily HH:MM` (local time, 24 hours), or a 5-field cron expression such as `"30 1 * * 1-5"`. |
| `exclude` | `[]` | Patterns to skip, in `.gitignore` syntax, relative to `path`: `"*.iso"`, `"build/"`, `"**/.cache/"`, `"!keep.iso"`. |
| `max_file_size` | (none) | Skip files larger than this: `20GB`, `512MiB`, `1000000` (bytes). Decimal (`KB`, `MB`, `GB`, `TB`) and binary (`KiB`, `MiB`, `GiB`, `TiB`) units. |
| `chunking` | `cdc` | `cdc` (content-defined chunks: small changes send little, good for most files) or `fixed` (1 MiB blocks: for database files and disk images that change in place). |
| `snapshot` | the top-level `snapshot` | `required` (no filesystem snapshot: the group's run fails), `auto` (a snapshot when possible, else read live, check, and alert) or `off`. On Windows the snapshot is VSS. |
| `retention` | by priority (below) | Which snapshots to keep, for example `{ daily = 30, weekly = 12 }`. Fields you leave out keep the priority's default. |
| `hooks` | (none) | Commands to run before and after the folder is read: `{ pre = "...", post = "...", timeout = "10m" }`. |

**Folders inside folders.** A folder can be inside another folder of the
file; the most specific one wins for its files. A folder listed explicitly
is backed up even if the parent's `exclude` patterns match it
(`config check` warns about that).

**Schedules in a group.** All folders of one priority are one snapshot
group. If their schedules differ, the group runs on each of them, and
`config check` warns.

### Retention

`retention` fields are counts of snapshots:

| Field | Keeps |
|---|---|
| `keep_last` | the newest N snapshots |
| `hourly` | the newest snapshot of each of the last N hours |
| `daily` | ... of each of the last N days |
| `weekly` | ... of each of the last N weeks |
| `monthly` | ... of each of the last N months |
| `yearly` | ... of each of the last N years |
| `keep_forever` | `true`: never delete this group's snapshots |

A snapshot is kept if any rule keeps it. Days are counted in the cluster's
time zone. The defaults:

| Priority | keep_last | hourly | daily | weekly | monthly | yearly |
|---|---|---|---|---|---|---|
| `high` | 1 | 48 | 30 | 12 | 24 | 7 |
| `normal` | 1 | 0 | 14 | 8 | 12 | 0 |
| `low` | 1 | 0 | 7 | 4 | 3 | 0 |

A change that keeps **fewer** snapshots than before waits for an admin's
approval (`soor-dr admin approve-retention`), so a changed file on one
machine cannot delete history by itself.

### Hooks

```toml
[[folder]]
path = "/var/lib/app"
hooks = { pre = "systemctl stop app", post = "systemctl start app", timeout = "5m" }
```

Hooks work per snapshot group: the `pre` hooks of all folders in the
group run before the group's filesystem snapshot is taken (for example to
freeze or stop an application), and the `post` hooks run when the group is
done. `post` hooks always run: when the backup fails, and also when the
agent stops in the middle (a watchdog process runs them, or the agent runs
them at its next backup run). `timeout` (default `10m`; units `s`, `m`, `h`,
`d`) stops a hook that runs too long. On Linux, hooks run through the hook
helper (`soor-helper hook`), as root.

## `[limits]`

| Field | Default | Meaning |
|---|---|---|
| `cpu_cores` | (no cap) | CPU cap in cores, for example `0.5` or `2`; at least `0.1`. |
| `memory_mb` | (no cap) | Memory cap in MB; at least 256. |
| `io_priority` | `idle` | `idle` (disk and CPU at background priority, so the machine stays fast) or `normal`. |
| `bandwidth` | `unlimited` | Upload cap: `500Mbit`, `1Gbit`, `200Kbit` (bits per second) or `50MB`, `1GB`, `200KB` (bytes per second), or `unlimited`. |
| `backoff_cpu_percent` | (off) | Pause uploads while the machine's CPU use is above this percent (1 to 100). |

## `[offline]`

What the agent does when no DR can be reached at backup time.

| Field | Default | Meaning |
|---|---|---|
| `mode` | `track` | `track` (retry with backoff; the next run backs up what changed), `cache` (write the encrypted backup to `cache_dir` and upload it when a DR is back) or `alert` (only alert; wait for the next run). |
| `cache_dir` | `/var/cache/soor`, `C:\ProgramData\soor\cache` | Where `cache` mode writes. It must not be inside a backed-up folder. |
| `cache_max_gb` | `50` | Size cap of the cache, in GB (at least 1). |

## `[verify]`

The agent tests its own backups: it restores a sample into a temporary
folder, checks every file, and deletes it. The result is logged by the DR.

| Field | Default | Meaning |
|---|---|---|
| `every` | `7d` | How often: `24h`, `7d`, ... or `"off"`. |
| `sample` | `100` | How many files, chosen at random. |
| `full` | `false` | `true`: restore everything (a restore drill). |
| `hook` | (none) | With `full = true`: a command run on the restored folder (its path is in `SOOR_VERIFY_DIR`). It must succeed, for example start a database copy and query it. |

## `[alerts]`

The agent sends its own alerts (for example "no DR reachable") to a
webhook, in addition to the alerts the DRs send.

| Field | Meaning |
|---|---|
| `webhook` | `https://` URL. |
| `secret_file` | A file with the shared secret that signs each request body. |

Both fields are required together.

## `[helpers]` (Linux)

Sockets of the privileged helpers. `soor install` sets them up; change
them only if you run the helpers yourself.

| Field | Default |
|---|---|
| `journal_socket` | `/run/soor/journal.sock` (fanotify change journal) |
| `snapshot_socket` | `/run/soor/snapshot.sock` (filesystem snapshots) |
| `hook_socket` | `/run/soor/hook.sock` (hooks as root) |
| `restore_socket` | `/run/soor/restore.sock` (restores with owners and permissions) |

## `[[database]]` (PostgreSQL)

Streams a PostgreSQL server's write-ahead log continuously and takes base
backups, so you can restore it to any moment (`soor restore --database`).

| Field | Default | Meaning |
|---|---|---|
| `engine` | (required) | `postgres` (the only engine so far). |
| `connection` | (required) | A libpq connection string, for example `host=127.0.0.1 port=5432 user=soor_backup dbname=postgres`. |
| `password_file` | (none) | A file with the password, so it is not in `agent.toml`. |
| `slot` | (required) | The replication slot the agent creates and uses: lowercase letters, digits and `_`, at most 63. One per server. |
| `base_backup_every` | `7d` | How often a new base backup is taken (`24h`, `7d`, `90m`). |
| `wal_flush_seconds` | `5` | How often streamed log is sent (1 to 3600): the most data you can lose. |
| `slot_lag_alert` | `20GB` | Alert when the slot holds back this much log on the server. |
| `slot_lag_drop` | (never) | Drop the slot when it holds back this much, so the server's disk does not fill up. The stream then needs a new base backup. |
| `retention` | `high` defaults | Which base backups (and the log after them) to keep. |

The PostgreSQL role needs the `REPLICATION` attribute, and `pg_hba.conf`
must allow it a `replication` connection:

```sql
CREATE ROLE soor_backup WITH LOGIN REPLICATION PASSWORD '<password>';
```

```text
# pg_hba.conf
host  replication  soor_backup  127.0.0.1/32  scram-sha-256
host  all          soor_backup  127.0.0.1/32  scram-sha-256
```
