# The DR process, the cluster and updates

This document describes how one DR process runs, how several DRs form a
cluster and copy data between them, how alerts leave the cluster, what
`doctor` checks, how pushed updates install themselves, what `soor-server`
adds, and how the cold export and `recover` work.

The source of truth is the code. Each section names the source files.
Terms are as in [Concepts](../concepts.md). User steps are in
[Operations](../operations.md), [Cluster setup](../setup-cluster.md) and
[`soor-dr` commands](../commands-soor-dr.md).

Related internals documents:
[architecture.md](architecture.md), [crypto.md](crypto.md),
[backup-pipeline.md](backup-pipeline.md), [storage.md](storage.md),
[signed-log.md](signed-log.md), [network.md](network.md),
[agent-platform.md](agent-platform.md), [dashboard.md](dashboard.md).

## Contents

1. [The DR process](#1-the-dr-process)
2. [Cluster membership](#2-cluster-membership)
3. [Replication between DRs](#3-replication-between-drs)
4. [Agents and several DRs](#4-agents-and-several-drs)
5. [Alerts](#5-alerts)
6. [Doctor checks](#6-doctor-checks)
7. [Updates](#7-updates)
8. [soor-server](#8-soor-server)
9. [Cold export and recover](#9-cold-export-and-recover)
10. [Constants](#10-constants)
11. [Edge cases and failure behaviour](#11-edge-cases-and-failure-behaviour)

---

## 1. The DR process

Source: `crates/soor-dr/src/main.rs`, `crates/soor-dr/src/lib.rs`,
`crates/soor-dr/src/identity.rs`, `crates/soor-dr/src/service.rs`,
`crates/soor-dr/src/admin.rs`, `crates/soor-store/src/store.rs`.

`main.rs` only calls `soor_dr::run()`. `run()` starts the command line on
a thread with a 16 MiB stack, because the command dispatcher frame is
large in unoptimised builds. A thread that panics gives exit code 101. A
command that fails prints `soor-dr: <error>` and exits with code 1.

### 1.1 The data directory

`soor-dr init --data DIR` does this, in order:

1. It creates `DIR` (and its parents).
2. If `DIR/node.key` exists, it stops with `<DIR> is already initialized`.
3. It creates `node.key`: a new Ed25519 seed of 32 bytes. The file is
   created new (never overwritten), mode `0600` on Unix, and synced.
4. It opens the store once (`Store::open`), which creates `index.redb`,
   the placement seed `placement.seed`, and labels `DIR` as the only disk.
5. It prints `initialized <DIR>` and `node id <hex>`.

The node ID is the BLAKE3 hash of the Ed25519 public key (32 bytes, 64
hex characters). The same key is the DR's TLS identity and signs its log
entries and index snapshots.

Files in a DR data directory:

| File | Made by | Content |
|---|---|---|
| `node.key` | `init` | The node key seed (32 bytes, owner only). |
| `admin.secret` | first `open` (before any service runs) | 32 random bytes. The local CLI sends it as hex in the `soor-admin-secret` header to the admin service. |
| `index.redb` | store | The index database (see [storage.md](storage.md)). |
| `placement.seed` | store | Seed for shard placement. Its hash is sent when the DR joins a cluster. |
| `disks.toml` | `disk add` | The data disks. Empty or absent: `DIR` is the only disk. |
| `links.toml` | the operator | Pull rate limits between DRs (section 3.6). Optional. |
| `soor/alerts.json` | alert delivery | Which alerts went to which target (section 5.6). |
| `soor/updates/<blake3 hex>` | update upload or peer fetch | Release binaries (section 7). |
| `soor/updates/staged/` | DR self-update | A staged binary, its `.minisig`, and `formats.seen`. |

`open()` (used by `serve`) checks in this order: `node.key` exists (else
`<DIR> is not initialized; run `soor-dr init` first`), the key loads (else
`<path> is not a valid node key file`), `admin.secret` exists or is made,
the disk list loads, the store opens, the DR records its own release
(`own_version`), and `links.toml` parses.

Commands that open the store directly (`cluster init`, `cluster join`,
`cluster status` without `--admin`, `export`, `recover`, `rollback`) need
the DR to be stopped. `index.redb` is locked by the running DR, and these
commands then fail with an `index database error`.

### 1.2 Start-up order of `soor-dr serve`

`Cmd::Serve` in `lib.rs`:

1. It makes a multi-thread Tokio runtime.
2. It builds the store configuration: `--time-zone` (default `UTC`),
   cleanup on unless `--no-cleanup`, and the cleanup grace from
   `--cleanup-grace-hours` (default 48 hours).
3. It calls `open()` (section 1.1).
4. It records the `--export-to` directory, if given.
5. It binds, in order: the agent port (`--listen`), the peer port
   (`--peer-listen`), the data lane (`--data-listen`).
6. It refuses a non-loopback `--admin-listen` with
   `cluster: the admin service only listens on loopback`. Then it binds
   the admin port.
7. With `--insecure-dev` it logs a warning: plaintext gRPC, caller
   identities are not checked.
8. Unless `--no-auto-update`, it starts the update task (section 7.4).
9. It calls `serve_all()`.

`serve_all()` then starts these tasks, in this order:

1. The maintenance task (section 1.4).
2. The replication task, when a peer listener exists.
3. The daily export task.
4. The alert delivery task.
5. The peer service (`Cluster` and `Control` gRPC services over TLS).
6. The admin service (loopback only).
7. Unless `--insecure-dev`: the TLS certificate slot for the agent port.
   It presents the chain `[this DR's intermediate, root CA]` when the log
   holds both; else only the DR's own certificate.
8. The data lane over TCP, and over QUIC on the same port number (UDP)
   when TLS is on. If QUIC does not start, the DR logs
   `data lane: no QUIC` and serves TCP only.
9. The agent gRPC server (`Backup`, and `Enrollment` when TLS is on).

### 1.3 Listeners

| Listener | Flag | Default | Security |
|---|---|---|---|
| Agents (gRPC) | `--listen` | `127.0.0.1:7443` | TLS (agents enroll). Plaintext with `--insecure-dev`. |
| Data lane | `--data-listen` | `127.0.0.1:7444` | TLS over TCP, and QUIC (UDP) on the same port. Plaintext in development. |
| Peers and admin actions | `--peer-listen` | `0.0.0.0:7445` | TLS pinned to node keys. |
| Local admin | `--admin-listen` | `127.0.0.1:7446` | Loopback only, plus the `admin.secret` header. |

The packaged systemd unit (`packaging/systemd/soor-dr.service`) sets
`--listen 0.0.0.0:7443 --data-listen 0.0.0.0:7444 --peer-listen
0.0.0.0:7445`. TLS handshakes on the peer and agent ports time out after
10 s. Outgoing peer connections time out after 10 s. The largest gRPC
message is 8 MiB. See [network.md](network.md) for the wire formats.

### 1.4 Background tasks

| Task | Source | First run | Interval |
|---|---|---|---|
| Maintenance | `lib.rs` `maintenance` | at once | every 1 s (`SEAL_TICK`); delayed ticks are not made up |
| Session expiry | inside maintenance | 60th tick | every 60 s (`EXPIRE_TICK`) |
| Agent certificate refresh | inside maintenance | every tick | every 1 s |
| Rebuild check | inside maintenance | first tick | at once when a disk changed or a rebuild made progress; else every 5 min (`REBUILD_CHECK_MS`) |
| Garbage collection | inside maintenance | first tick | every 24 h (`GC_INTERVAL_MS`) |
| Compaction step | inside maintenance | every tick | paced; looks for a segment every 10 min when none needs it |
| Scrub step | inside maintenance | every tick | paced to finish a pass in time |
| Index snapshot | inside maintenance | 1 h after start | every 1 h (`INDEX_SNAPSHOT_MS`) |
| Pull from peers | `replicate.rs` `replication` | 120 s after start, or at a hint | every 120 s (`PULL_PERIOD`), or at once on a hint |
| Alert delivery | `alerts.rs` `delivery` | at once | every 10 s |
| Health alerts | inside alert delivery | at once | every 360 delivery ticks (1 h) |
| Cold export | `lib.rs` `daily_export` | 24 h after start | every 24 h (`EXPORT_PERIOD`), only with `--export-to` |
| Update check | `lib.rs` (serve) | 600 s after start | every 600 s; stops after one install |

Retention is not a timer. The store applies retention to a series each
time a snapshot of that series is committed here or replicated here (see
[storage.md](storage.md)).

### 1.5 One maintenance tick

`Dr::maintain` (`service.rs`) runs on a blocking thread and holds the
store lock for the whole tick. The steps, in order:

1. Refresh the disk states. Log each change.
2. On the first tick, or when a disk came back healthy, sweep orphan shard
   files.
3. Run the rebuild when a disk changed or the rebuild time came. Log
   segments that wait (too few disks or no space) and unreadable segments.
4. Measure fill. When the alert level rises (70 % warning, 85 %
   critical), append a `dr.fill` alert. When the append fails, log
   `alert: the DR is N % full` instead. The last level is kept in memory
   only.
5. Apply admin settings (`cluster.time_zone`, `cluster.cleanup_grace_hours`).
   Log each one that cannot apply.
6. Apply admin snapshot deletions.
7. Apply legal deletions whose delay passed (also on immutable DRs).
8. Apply rekeys this DR can do alone, and tidy rekey state.
9. Unless the DR refuses agents (section 3.7): for each pending Quorum
   request whose deadline passed on this DR's clock, and that this DR did
   not mark yet, append `RequestExecuted`.
10. When the `cluster.links` setting exists, parse it and replace the pull
    rates. A parse error logs `the admin link setting is invalid`.
11. Collect garbage when due. A refusal (for example the grace period is
    too short, or manifests were lost) logs `garbage collection refused`.
12. Run one compaction step.
13. Write an index snapshot when due.
14. Run one scrub step. Segments the scrubber cannot read go to the
    repair set, and the replication task is woken (section 3.5).
15. Seal open segments that are due.
16. Every 60th tick: drop expired sessions.

An error in a tick is logged (`maintenance failed`). The next tick runs
again.

### 1.6 Shutdown and restart

`serve` waits for Ctrl-C (SIGINT) or for the update task's restart signal.
Then:

1. The agent server stops accepting and finishes.
2. The stop signal goes to the peer and admin servers.
3. The data lane tasks (TCP and QUIC) are aborted.
4. The peer and admin servers are awaited. Their errors are logged.
5. The maintenance, alert, replication and export tasks are aborted and
   awaited, so none holds the store.
6. The store is closed. Late requests get `UNAVAILABLE`.

After an update install, the process exits with code 75
(`RESTART_EXIT`). The packaged unit has `Restart=on-failure` and
`RestartSec=5`, so systemd starts it again. Its `ExecStartPre` runs
`soor-dr install-staged` as root first (section 7.4).

The code listens for Ctrl-C only (`tokio::signal::ctrl_c`). SIGTERM, which
`systemctl stop` sends, ends the process without the steps above. The next
start then recovers open segments as after a crash (see
[storage.md](storage.md)).

---

## 2. Cluster membership

Source: `crates/soor-dr/src/cluster.rs`, `crates/soor-dr/src/join.rs`,
`crates/soor-dr/src/admin.rs`, `crates/soor-dr/src/control.rs`,
`crates/soor-dr/src/peer.rs`, `crates/soor-log/src/cluster.rs`.

Membership is a fold of signed log entries (see
[signed-log.md](signed-log.md)). Every DR computes the member list from
the log by itself. A member has a node ID, a public key, a peer address,
an `immutable` flag, a join time (HLC) and, once removed, a removal time.

### 2.1 Founding a cluster

`soor-dr cluster init --data DIR --address host:port [--immutable]` (DR
stopped):

1. It refuses a DR that is in a cluster: `this DR is already in a cluster`.
2. It draws a random 16-byte cluster ID.
3. It appends `ClusterGenesis` to the DR's own log: cluster ID, founder
   node ID, founder public key, founder address, founder `immutable`.

### 2.2 Joining a DR

The join binds an admin-typed code to both DR keys (`join.rs`):

1. On a running member (DR1), `soor-dr cluster token` asks the admin
   service for a token. DR1 keeps only the BLAKE3 hash of a 16-byte random
   secret. The token lasts 15 minutes (`TOKEN_LIFETIME_MS`). It is base32
   (no padding) of:

   ```text
   version 1 (1 byte) | cluster ID (16) | DR1 node ID (32) | secret (16) | expiry ms (u64 LE) | DR1 address (UTF-8)
   ```

   Decoding ignores spaces, `-` and letter case.
2. On the new DR (DR2, stopped), `soor-dr cluster join --token ...
   --address host:port`:
   - refuses an expired token (`the join token has expired`), a bad token
     (`not a join token`) and a DR already in a cluster;
   - connects to DR1 over TLS pinned to DR1's node ID, with DR2's node key
     as the client certificate;
   - sends `Join` with the secret, DR2's peer address and the hash of DR2's
     placement seed;
   - prints the 8-digit code. Both sides derive it as
     `BLAKE3-derive-key("soor v1 join code", secret | DR1 ID | DR2 ID)`,
     first 8 bytes as u64 LE, modulo 10^8.
3. DR2 polls `JoinStatus` every 500 ms until it is a member, or until it is
   refused or the token expires (`the join was refused or the token
   expired`).
4. The admin types the code on DR1:
   - No admins yet: `soor-dr cluster approve --code ... [--immutable]`.
     DR1 checks the DR licence limit, takes the matching request, and
     appends `DrJoined` itself.
   - With admins: `soor-dr admin approve-dr --code ...`. The CLI fetches
     the pending `DrJoined` payload from DR1 (`PendingJoin`), sets
     `immutable`, signs it, and submits it with the code. DR1 checks that
     the signed payload matches the pending request (node, key, address,
     placement seed hash) before it logs it.
5. A correct code burns the token. A wrong code counts against every live
   token that has a waiting request. Three wrong codes (`MAX_FAILURES`)
   burn the token.
6. When DR2 is a member, it pulls all logs from DR1 (section 3.3), and
   checks that the log admits it (`the member's log does not admit this
   DR` otherwise).

A new join request from the same DR replaces its earlier request.
Tokens, requests and the setup code live in DR1's memory only. A DR1
restart drops them.

### 2.3 Removing a DR

- No admins: `soor-dr cluster remove --data DIR --node <hex> [--reason
  ...]` on a running member. The member refuses to remove itself
  (`remove this DR from another member`) and refuses a node that is not a
  current member (`not a current member`). It appends `DrRemoved`.
- With admins: `soor-dr admin remove-dr ... --node <hex>`. The reason
  defaults to `removed by admin`. In Quorum mode, `DrRemoved` is a
  sensitive action and needs a request.

When the fold applies `DrRemoved`, the member gets a removal time, and its
intermediate certificate is removed with it. Effects:

- Other DRs stop pulling from it (`current()` skips removed members).
- Its peer calls are refused (`not a member of this cluster`).
- Its log entries with an HLC later than the removal are not acted on for
  replication.
- Agents learn the removed node IDs in every handshake (`removed_drs`),
  store them, and refuse that DR from then on.
- The removed DR, when it next shakes hands with a member, gets
  `removed = true` and the signed `DrRemoved` entry. It stores the entry
  (`set_removed`) and stops pulling. It logs
  `alert: this DR was removed from the cluster; it stops serving peers`.
- Its agent port loses the intermediate, so enrolled agents no longer
  accept its certificate.

A removed DR cannot join again with the same data directory: `cluster
join` refuses a DR that holds a cluster ID. Initialise a new data
directory.

### 2.4 A DR moves

`soor-dr admin set-address --node <hex> --address host:port` writes the
setting `dr.<node hex>.address`. The fold checks that the value is
`host:port` with a non-empty host and a port from 1 to 65535, and that the
node is a known member. Then peers use the new address at their next pull.
Agents and dashboards keep their own address lists (see
[Operations](../operations.md#a-dr-moves-to-a-new-address)).

### 2.5 Immutable DRs

A DR is immutable when it is founded or admitted with `--immutable`. The
only change is `dr.<node hex>.immutable = false`. Any other value is
refused as malformed. The change takes effect one slow-track period
after the entry (7 days by default). An immutable DR never deletes
snapshots, except by legal deletion.

### 2.6 Licence limit on DRs

Without a valid licence (none, released, or expired past its grace) the
cluster may have 2 current DRs (`FREE_DRS`). A `DrJoined` for a new member
beyond that is refused with
`N DRs in the cluster, the free tier allows 2: install a licence`.
A valid licence has no DR limit.

### 2.7 A lost DR, and the last DR

- A lost DR stays a member until an admin removes it. While it stays a
  member, other DRs try to pull from it at each pull and log `pull
  failed`. It also blocks pushed updates for DRs after it and for all
  agents (section 7.3).
- No code stops removal of the last current member. After that, no DR is
  a member, so every admin submission fails with
  `this DR is not a cluster member`.
- With every DR lost, rebuild from a cold export (section 9). The
  recovered DR is not a member.

---

## 3. Replication between DRs

Source: `crates/soor-dr/src/replicate.rs`, `crates/soor-dr/src/peer.rs`,
`crates/soor-dr/src/links.rs`, `crates/soor-store/src/store/replica.rs`,
`crates/soor-store/src/store/log.rs`.

### 3.1 Pull model

Each DR pulls. No DR pushes data. A DR that appends to its own log sends a
`Notify` hint to every current peer (`announce`). A hint only wakes the
receiver's replication task: "a hint is never a command". Hints are
coalesced: many hints cause one pull.

`pull_all` runs when the timer (120 s) or a hint fires:

1. It reads the cluster from the log. It stops when there is no cluster,
   when this DR is not a member, or when a removal was stored.
2. For each current member except itself, in member order, one at a time:
   resolve its address, connect (TLS pinned to its node ID), sync logs,
   open a data lane, replicate snapshots, repair. A failure logs
   `pull failed` and goes on with the next peer.
3. When at least one peer answered: it updates the lag counters
   (section 3.7) and fetches missing release binaries (section 7.2).

### 3.2 Peer handshake

The puller sends `Hello` (role DR, protocol 1 to 1, wall clock, cluster
ID, software release). The peer:

- checks that the caller certificate is Ed25519 and that its node ID
  matches `Hello.node`;
- negotiates the protocol version (`no common protocol version`, code
  `VERSION_MISMATCH`, when the ranges do not overlap);
- refuses another cluster ID (`not the same cluster`) and a non-member
  (`not a member of this cluster`);
- records the caller's release;
- returns its log heads (one per member), clock, skew verdict, data lane
  port and transports, and, for a removed caller, the removal entry and no
  heads.

The skew verdict: under 1 s OK, up to 300 s warning, above 300 s refuse.
On refuse the puller logs `clocks differ too much: not pulling` and stops
with `the clocks differ too much to pull`.

### 3.3 Log sync

For each head the peer sent, the puller fetches entries after its own head
for that log, 1,000 per call (the server allows up to 10,000), until it
reaches the peer's head. Each entry goes through `store_peer_entry`:

| Outcome | Meaning | What the puller does |
|---|---|---|
| `Stored` | Next entry, valid signature, clock not too far ahead | Counts it. |
| `Known` | Same entry already held | Nothing. |
| `Gap` | Not the next sequence number | Stops this log for this pull. |
| `Deferred` | HLC more than 300 s ahead of this DR's clock | Logs `log entry ahead of our clock; retrying later`; stops this log. |
| `Conflict` | Another entry under a held sequence number | Raises `dr.log_conflict` (critical); stops this log. |
| `Backdated` | HLC not later than the previous entry of that log | Same as `Conflict`. |

Logs are synced before snapshots, so membership changes apply before
anything else is pulled. At the end the puller counts `remaining`: the
entries the peer holds that this DR still lacks.

### 3.4 Snapshot replication

`replicate_snapshots` copies the snapshots that peers' logs announce:

1. For each other member (removed ones too), it reads up to 1,000 log
   entries after that log's replication cursor.
2. Each `SnapshotCommitted` entry names a snapshot, its metadata, the hash
   of its sorted chunk-key list and the number of keys. It skips entries
   of a removed member written after its removal, snapshots with an admin
   deletion, and snapshots with a legal deletion. For a rekeyed snapshot
   it uses the rekeyed root, record and manifest hash.
3. Order: the snapshots go into three queues by priority (0 high,
   1 normal, 2 low), oldest commit first. The queues take turns by weight:
   high 6, normal 3, low 1 (`links::WEIGHTS`).
4. For each snapshot not held here:
   - fetch the manifest from the peer (10,000 pointers per message);
   - check the sorted, de-duplicated keys against the count and hash in
     the signed entry. A mismatch on a non-rekeyed snapshot raises
     `dr.bad_manifest` (critical) and counts as rejected;
   - pull the missing chunk copies: the snapshot record and the root tree
     first, then the rest, 1,000 per call (16 per call when the link has a
     rate limit);
   - check each copy: the copy's storage hash must be the pointer asked
     for. Otherwise raise `dr.bad_chunk` (critical) and stop this
     snapshot;
   - store copies in batches of 64 with the snapshot's priority;
   - record the snapshot (`import_snapshot`). This checks the manifest
     again and that no chunk is missing. It writes no log entry of its
     own. Then this DR applies its own retention to that series.
5. A snapshot the peer cannot supply yet (no manifest, a missing chunk, a
   mismatch) is "not there". It is tried again at the next pull, from any
   peer.
6. The cursor of each log moves only past entries fully acted on. It stops
   before the first entry whose snapshot is not there.
7. Then it applies rekeys whose re-sealed copies the peer already has.

There is no conflict between snapshots: each DR writes only its own log,
and a snapshot ID is announced once. A log conflict (two entries under one
number) is never merged; it raises `dr.log_conflict` and that log stops
there.

### 3.5 Repair from peers

When the scrubber finds a segment it cannot read beyond its parity, the
segment goes to an in-memory repair set and the replication task wakes.
During each pull, for each segment in the set, the DR fetches every chunk
of the segment from the peer (1,000 per call), keeps the copies whose hash
matches, stores them again, and retires the segment when nothing points at
it any more. The segment leaves the set only when it is retired. The set is
lost on restart; the next scrub pass finds the segment again.

### 3.6 Transport and bandwidth

Chunks between DRs go over the peer's data lane when the peer offers TCP
lane transport and the lane opens (4 streams, `PEER_LANE_STREAMS`), with
TLS when the DR serves TLS. After a lane failure the puller logs
`data lane to a peer failed; gRPC from now on` and uses gRPC `GetChunks`
for the rest of that pull. Logs and manifests always use gRPC.

Rate limits come from `<data>/links.toml` at start. When the
`cluster.links` setting exists, every maintenance tick replaces them with
it. Format:

```toml
[[link]]
peer = "*"              # or a peer's node ID (hex); the first match wins
rate = "unlimited"      # outside every window
[[link.window]]
days = "mon-fri"        # mon..sun; ranges and lists ("sat,sun")
from = "08:00"
to = "18:00"            # may wrap past midnight
rate = "2Gbit"          # Kbit, Mbit, Gbit, KB, MB, GB per second, or "unlimited"
```

Times use the DR's time zone. A window that wraps midnight counts its
evening part for its own day and its morning part for the day before. The
rate is fixed when a snapshot's chunk pull starts. The pacer sleeps when
the bytes pulled are ahead of the rate. A rate below 1 byte per second is
refused. A bad `links.toml` stops `serve` at start; a bad `cluster.links`
is logged at each tick and the old rates stay.

### 3.7 Catching up: when a DR refuses agents

After a pull that reached at least one peer, the DR stores:

- `lag`: the highest `remaining` over the peers reached;
- `unsynced_since`: the time when lag first became non-zero (0 when lag
  is 0).

The DR refuses new agent sessions when `lag > 1000` (`MAX_LAG`), or when
lag stayed above 0 for more than 15 minutes (`MAX_UNSYNCED_MS`). The
agent gets `UNAVAILABLE`:
`this DR is catching up with its peers; try another DR or later`.
While it refuses, the DR also does not append `RequestExecuted` for
slow-track deadlines.

A DR that reaches no peer keeps the last values and keeps serving agents.

### 3.8 Downtime and partitions

- A DR that was down: at its first pull it fetches all missing log
  entries, then all announced snapshots from the cursors. Agent sessions
  are refused only if the counters above say so.
- A DR that is behind: its counters show in `cluster status --admin`
  (`behind peers by N log entries`, `catching up: agent sessions are
  refused`) and in `doctor`.
- A partition: each side keeps working and accepts backups, since a DR
  that reaches no peer does not change its counters. Each DR writes only
  its own log, so the logs merge without conflict when the partition
  heals. Cluster-wide alerts can go out from both sides (section 5.4).

---

## 4. Agents and several DRs

Source: `crates/soor-agent/src/client.rs`, `crates/soor-agent/src/backup.rs`,
`crates/soor-agent/src/daemon.rs`.

- The agent has a list of DR addresses (`[[dr]]` in `agent.toml`, see
  [agent configuration](../agent-config.md)). It connects to the first one
  that answers, in list order ("the home DR first"). There is no load
  balancing.
- Failover happens only when a DR does not answer the connection. Then the
  next address is tried. A DR that answers but refuses (for example it is
  catching up, or the clock is refused) ends the run with that error; the
  next scheduled run tries again from the start of the list.
- With no DR reachable, the agent either backs up into its offline cache
  (`offline = cache`), skips the run with an alert (`offline = alert`), or
  retries with backoff. See [backup-pipeline.md](backup-pipeline.md).
- Every snapshot reaches every DR by replication (section 3.4), so a
  restore can use any DR.
- The handshake reply lists removed DRs. The agent stores them and refuses
  them from then on.
- The agent's certificate is issued by one DR's intermediate under the
  cluster root, so every member accepts it (see [crypto.md](crypto.md)).

---

## 5. Alerts

Source: `crates/soor-dr/src/alerts.rs`, `crates/soor-agent/src/alerts.rs`,
`crates/soor-auth/src/webhook.rs`, `crates/soor-log/src/cluster.rs`.

### 5.1 How an alert is raised

An alert is an `AlertRaised` entry in the log of the DR that raises it.
So no alert is lost when a DR stops, and every DR sees every alert. The
payload holds: a random 16-byte event ID, a type, a severity (0 info,
1 warning, 2 critical; higher values become 2), the source node and name,
a summary, details as JSON text, `cluster_wide`, and `delivered`.

The fold keeps the latest 2,000 alerts (`RECENT_ALERTS`). Only current
members may write `AlertRaised`.

### 5.2 Alert types

| Type | Severity | Raised by | Cluster-wide | When |
|---|---|---|---|---|
| `dr.fill` | warning at 70 %, critical at 85 % | the DR | no | The fill level rises past a level (section 1.5). |
| `dr.log_conflict` | critical | the puller | no | A peer holds a different or backdated entry under a sequence number. |
| `dr.bad_manifest` | critical | the puller | no | A peer's manifest does not match its signed entry. |
| `dr.bad_chunk` | critical | the puller | no | A peer sent a chunk copy other than the one asked for. |
| `dr.export_failed` | critical | the daily export | no | The daily cold export failed. Details: the error. |
| `dr.certificate_expiring` | warning; critical under 14 days | health check | no | This DR's intermediate expires within 60 days. |
| `cluster.licence_exceeded` | warning | health check | yes | More agents in use than allowed. |
| `cluster.licence_grace` | critical | health check | yes | The licence expired and is in its 30-day grace. |
| `agent.<type>` | as the agent sent it | a DR, for an agent | yes | An agent reported an alert (section 5.7). |
| `test` | info | `soor-dr alert test` | not logged | A sample sent straight to the targets. |

Health conditions (the `health check` rows) are checked every hour. Each
type is raised at most once every 24 hours (`REPEAT_MS`) while it lasts.
That memory is in the process only, so a restart can raise it again.
Cluster-wide health alerts are raised only by the lowest-ID healthy DR.

### 5.3 Targets

`soor-dr admin alert-target-add --id ID --url URL [--secret-env VAR]
[--quiet HH:MM-HH:MM] [--min-severity info|warning|critical]` writes
`AlertTargetChanged`:

- The shared secret comes from the variable `VAR` (error `VAR is not set`)
  or is 32 random bytes, printed once as hex.
- The secret is sealed to each current DR's node key. The entry holds only
  the BLAKE3 hash of the secret and the sealed copies.
- The fold refuses an empty ID, an ID over 64 bytes, a kind other than
  `webhook`, a URL that does not start with `http`, and a minimum severity
  above 2.
- `--min-severity` defaults to `warning`. `--quiet` must be
  `HH:MM-HH:MM` or empty.

A DR that joins later has no sealed copy. The lowest-ID current member that
holds the secret opens it and appends `AlertSecretShared` for each member
that lacks it. A DR opens its copy and checks it against the hash before it
uses it.

### 5.4 Who delivers

- A DR's own alerts (`cluster_wide = false`) go out only from the DR that
  wrote them.
- Cluster-wide alerts go out only from the lowest node ID among the
  "healthy" DRs: this DR, plus the members it reached in a pull in the
  last 10 minutes (`HEALTHY_MS`). Each DR decides this from its own view.
  Two DRs that cannot reach each other both see themselves as lowest, and
  both send.
- Alerts with `delivered = true` (an agent already sent them to its own
  webhook) are not sent to cluster targets.

### 5.5 Delivery, quiet hours and retries

Every 10 s, each DR, for each alert in the fold that is not delivered and
whose entry time is less than 24 hours old (`GIVE_UP_MS`), and that it must
send:

1. For each target whose minimum severity the alert reaches:
2. Skip it when already done or when its next retry is not due.
3. Skip it when the alert is not critical and the current minute is in the
   target's quiet hours. Quiet hours use the cluster's `cluster.time_zone`
   setting (UTC when unset or unknown) and may wrap past midnight
   (`22:00-07:00`). The alert is held, not dropped.
4. Skip it when this DR does not hold the target's secret.
5. POST the body. A 2xx answer marks it done.
6. On failure, retry after 60 s, doubling each time, at most 1 hour:
   1, 2, 4, 8, 16, 32, 60, 60, ... minutes. When the next try would fall
   after 24 hours from the alert, the DR logs
   `alert delivery failed for 24 hours; it stays in the log` and marks it
   done.

### 5.6 Delivery bookkeeping

`<data>/soor/alerts.json` holds, per `<target>/<event hex>`, when it was
done, or the attempts and the next try. It is written to a `.tmp` file and
renamed. "Done" records older than 48 hours are dropped. A missing or
unreadable file counts as empty, so alerts younger than 24 hours can be
sent again. Each DR has its own file: when the sending DR changes, a
receiver can get one alert twice. Receivers must de-duplicate by
`event_id`.

### 5.7 Webhook format

```text
POST <url>
Content-Type: application/json
User-Agent: soor-alerts/1
X-Soor-Signature: hex(HMAC-SHA256(secret, body))

{"version":1,"event_id":"<32 hex>","type":"<type>",
 "severity":"info|warning|critical","cluster_id":"<32 hex>",
 "source":{"node":"<64 hex>","name":"<name>"},"time":<ms>,
 "summary":"<text>","details":<JSON, or a string when not JSON>}
```

- HTTPS is checked against the operating system's certificate store.
- Plain HTTP is allowed only to a loopback address.
- Each POST times out after 15 s. HTTP/1.1, one request per connection.
- `time` is the alert entry's HLC wall time in milliseconds.
- Receivers check the signature in constant time over the raw body
  (`webhook::verify`).

### 5.8 Agent alerts

The agent turns every log event whose message starts with `alert: ` into
a queued alert. The level gives the severity: error is critical, warning
is warning, others are info. The other event fields become the details.
The queue is `<state>/alerts.queue`, one JSON object per line.

Every 60 s, when the queue is not empty, the agent sends each queued alert
to a DR (`RaiseAlert`), in order. The DR checks the sizes (type at most
64 bytes, summary at most 1,024, details at most 16 KiB; else `alert too
large`), names it `agent.<type>`, marks it cluster-wide, adds `raised_ms`,
and appends it to its log. When a send fails, the rest stays in the queue.

When no DR takes the alerts and `[alerts]` is set in `agent.toml`
(`webhook` must be `https://`, with `secret_file`), the agent posts the
undelivered alerts to that webhook itself (same body; `cluster_id` empty;
type `agent.<type>`) and marks them `delivered`. They still go to a DR
later, with `delivered = true`, so they are logged but not sent again.

The agent code sets no `kind` field on its alert events, so every agent
alert has the type `agent.event`.

### 5.9 Test alerts

`soor-dr alert test --data DIR [--target ID]` asks the running DR to send
a `test` body (severity info, summary `test alert from soor-dr`) to each
target now. It prints `<target>: <result>` per target, or
`no alert targets`. It fails with `a test alert was not delivered` when
any target failed. A DR without the secret reports
`this DR does not hold the target's secret`.

---

## 6. Doctor checks

### 6.1 `soor-dr doctor`

Source: `crates/soor-dr/src/doctor.rs`. It runs on the DR host and asks
the running DR through the admin service. Output: one line per check
(`ok`, `WARN`, `FAIL`) and a `fix:` line for each problem. `--json` prints
the same as JSON. The command fails (`cluster: a check failed`) when any
check is `FAIL`.

| Check | Result | Condition | Fix shown |
|---|---|---|---|
| data directory | FAIL (stops) | no `node.key` | run `soor-dr init --data DIR` |
| data directory | WARN | Unix: group or others have any permission | `chmod 700 <dir>` |
| disk `<path>` (each disk, or the data directory when no disks) | FAIL | free space cannot be read | check that the disk is mounted |
| disk `<path>` | WARN | under 1 GiB free | add a disk or free space |
| disk `<path>` | ok | 1 GiB or more | |
| disks | FAIL | the disk list does not load | fix the disk list |
| DR service | FAIL (stops) | the admin service does not answer | start it (`systemctl start soor-dr`) and check its log |
| DR service | ok | shows the running release | |
| cluster | WARN | in no cluster | `cluster init` on the first DR, `cluster join` on the others |
| cluster | ok | shows the number of current DRs | |
| redundancy | WARN | one current DR | join a second DR |
| replication | WARN | refusing agents (shows lag) | check the network to the other DRs |
| replication | WARN | lag above 0 | it catches up at the next pull |
| versions | WARN | any node runs another release than this DR | update them (DRs first, then agents) |
| licence | WARN | in the grace period | install a new licence |
| licence | WARN | more agents in use than allowed | retire agents or install a larger licence |
| licence | ok | otherwise (standing, agents in use and limit) | |
| restore tests | WARN | any machine failed its latest restore test | see `soor-dr cluster status --admin` |

### 6.2 `soor doctor` (agent)

Source: `crates/soor-agent/src/doctor.rs`.

| Check | Result | Condition |
|---|---|---|
| config | FAIL (stops) | the configuration does not load (first error shown) |
| config | WARN | warnings (first shown, and a count) |
| state | FAIL (stops) | no state directory |
| disk space (state) | FAIL / WARN / ok | under 100 MiB / under 1 GiB / else |
| disk space (offline cache) | FAIL / WARN / ok | as above, only with `offline = cache` |
| key ring | FAIL | missing |
| key ring | WARN | kept in an owner-only file (no sealing) |
| identity | FAIL (stops) | the node identity does not load |
| certificate | FAIL | not enrolled (only with a cluster fingerprint) |
| certificate | FAIL / WARN / ok | expires in under 14 days / under 30 days / else |
| permissions | WARN / ok | Linux: cannot read every file (no root, no `CAP_DAC_READ_SEARCH`) |
| change journal helper, snapshot helper | WARN / ok | Linux: the helper socket is missing |
| time sync | WARN / ok | `timedatectl` (Linux) or `w32tm /query /status` (Windows) says not synchronised |
| DR `<address>` (each) | FAIL | no connection or handshake |
| DR `<address>` | FAIL | clock skew above 300 s |
| DR `<address>` | WARN | clock skew above 5 s |
| DR `<address>` | ok | shows the round trip and the DR's release |
| alerts | WARN | alerts wait in the queue |
| update | WARN | the staged directory is not empty |

`soor diag bundle` writes these checks, the configuration (paths replaced
by `<path N>` unless asked), state file names and sizes, last runs and
queued alerts into `soor-diag-<ms>.json`.

---

## 7. Updates

Source: `crates/soor-auth/src/release.rs`, `crates/soor-dr/src/update.rs`,
`crates/soor-agent/src/update.rs`, `crates/soor-dr/src/control.rs`,
`crates/soor-log/src/cluster.rs`.

### 7.1 Release signatures

Releases are signed in the minisign format with Ed25519:

```text
untrusted comment: <anything>
base64("ED" | key_id (8) | Ed25519(BLAKE2b-512(file)) (64))     ("Ed": over the file itself)
trusted comment: <text>
base64(Ed25519(signature (64) || trusted comment text) (64))
```

For updates the trusted comment must be exactly:

```text
soor-update component=<c> version=<v> platform=<os>-<arch> blake3=<64 hex>
```

So a signature cannot move to another component, version, platform or
file. The trusted public keys are built into each binary from
`crates/soor-auth/release-key.pub`. Debug builds also trust a fixed test
key. The key ID is the first 8 bytes of BLAKE3 of the public key. The
platform is `std::env::consts::OS-ARCH`, for example `linux-x86_64`.

### 7.2 Publishing

`soor-dr admin update-publish ... --file BIN [--sig BIN.minisig]`:

1. The CLI checks the signature against the built-in keys and reads
   component, version and platform from the trusted comment. It checks
   that the comment names this file's BLAKE3.
2. It uploads the binary to the DR (`PutUpdate`, 1 MiB parts). The DR
   reads at most 512 MiB (`MAX_BINARY`), checks size, hash and signature,
   and stores it as `<data>/soor/updates/<blake3 hex>` (temporary file,
   then rename). The upload needs no admin signature: the release key
   vouches for the file.
3. It submits `UpdatePublished` signed by the admin. The fold checks the
   trusted comment signature and names, and that the size is not 0.
4. Each DR, after each pull that reached a peer, fetches every published
   binary it lacks from the current members, in turn, and stores it after
   the same checks. A binary that fails is refused with a warning and the
   next member is asked.

Binaries are checked again each time they are read from disk. Old
binaries are never deleted.

### 7.3 Rollout order and soak

The setting `update.version` names the target release. Nothing is pushed
while it is unset. `update.soak_days` sets the days between DRs (default
7). `update::due` decides, from the asking DR's own view of who runs what:

- `no update is pushed`: no target.
- `already on <v>`: the node runs the target.
- `<v> is not published for <component> on <platform>`.
- DRs: the current members, sorted by node ID, update one at a time. Each
  DR waits until every DR before it runs the target and has done so for the
  soak period: `DR <8 hex> has not updated yet` or
  `DR <8 hex> is in its soak period`.
- Agents: wait until every current DR runs the target
  (`DR <8 hex> has not updated yet`). There is no soak between agents.

The soak start is the time when this DR first saw the other DR on the new
release (its handshake or pull), not the install time. `cluster status`
also warns about DRs younger than 7 days on their release; that warning
uses a fixed 7 days (`admin::SOAK_MS`), not `update.soak_days`.

The target need not be newer than the running release. The DR and agent
download paths check only that the target differs from the running one.

### 7.4 How a DR replaces itself

Without `--no-auto-update`, every 600 s the DR:

1. Writes the current `cluster.formats` value to
   `<data>/soor/updates/staged/formats.seen` (for `rollback` with the DR
   stopped).
2. Asks `due` for component `soor-dr` on its platform. Not due: it logs at
   debug level and waits.
3. Loads the binary from its updates directory (checked again). Not there
   yet: `update due; waiting for the binary from a peer`.
4. Installs it:
   - When the process can create a file next to its own executable
     (`can_replace` probe): `release::install`. It writes `<exe>.new`
     (mode 0755 on Unix), removes `<exe>.prev`, renames `<exe>` to
     `<exe>.prev`, renames `<exe>.new` to `<exe>`, and writes the formats
     value to `<exe>.prev.formats`. When the last rename fails, `<exe>.prev`
     is renamed back.
   - Otherwise (the packaged service may not write `/usr/bin`):
     `release::stage` writes `staged/soor-dr`, then `staged/soor-dr.minisig`
     (binary through a `.tmp` file and rename).
5. Logs `alert: update installed; restarting`, stops serving and exits
   with code 75.
6. Systemd starts it again. `ExecStartPre=+soor-dr install-staged` runs as
   root. When a staged binary exists, it checks it again: signed by a
   trusted key, trusted comment names a version, the comment equals the
   expected one for `soor-dr`, this platform and the file's hash, and the
   version is newer than the running one (numeric `x.y.z`). Then it
   installs as above, with the formats value from `formats.seen`. The
   staged files are deleted whether or not it installed. A refused update
   logs `alert: staged update refused` and the DR starts anyway.

The update task ends after one install. A failed check logs
`update check failed` and tries again after 600 s.

### 7.5 How an agent replaces itself

With `auto_update = true` (the default), before each run attempt of a
backup group, the agent:

1. Asks a DR (`UpdateCheck`) for `soor-helper` first, when a helper binary
   sits next to the agent, then for `soor`. The running agent's version is
   sent for both. The reply also carries `cluster.formats`, kept in
   `<state>/staged/formats.seen`.
2. Refuses an announced size above 512 MiB (`update too large`), streams
   the binary, and refuses more bytes than announced
   (`update larger than announced`).
3. Checks the release signature, the exact trusted comment and the BLAKE3
   hash (`update refused: ...`).
4. Installs over the executable or stages it, as the DR does.
5. After the agent binary is replaced, the daemon stops with
   `soor: updated to <v>; restarting` and exit code 75. On Windows the
   service ends with exit code 75 and the service manager starts
   it again (restart delays 5 s, 5 s, 60 s).
6. On Linux the unit's `ExecStartPre=+soor self install-staged` installs a
   staged helper, then a staged agent, with the checks of section 7.4.

An update check that fails only logs `could not check for updates`; the
run goes on. `soor self update` runs the same check once by hand.

### 7.6 Rollback and `cluster.formats`

- `soor-dr rollback --data DIR`: reads `cluster.formats` from the store
  when it opens (DR stopped), else from `formats.seen`. `soor self
  rollback`: asks a DR (15 s timeout), else uses `formats.seen`, and says
  `no DR answered: going by the formats setting as last seen`.
- Rollback needs `<exe>.prev` (`no previous binary at <path>`) and the
  formats value recorded at install (`<exe>.prev.formats`, empty when
  absent) equal to the value now. Otherwise:
  `new formats were switched on since this release was installed
  (cluster.formats was "<a>", now "<b>"); the previous release may not
  read what is written now, so it is not put back`.
- The agent checks both the agent and the helper before it touches
  either.
- The swap: `<exe>` becomes `<exe>.failed`, `<exe>.prev` becomes `<exe>`,
  `<exe>.failed` is deleted. Restart the service after it.
- `cluster.formats` is an ordinary setting. Its only use in the code is
  this rollback gate, and it is reported to agents. Changing it is a
  Quorum-mode sensitive action.

### 7.7 Turning pushed updates off

- DR: `soor-dr serve --no-auto-update`. The update task does not start.
  The DR still stores and serves published binaries to peers and agents.
- Agent: `auto_update = false` in `agent.toml`. `soor self update` still
  works by hand.

---

## 8. soor-server

Source: `crates/soor-server/src/main.rs`.

`soor-server` is one binary with the DR and the dashboard:

- `soor-server mgmt ...`: the `soor-mgmt` command line.
- `soor-server serve --data DIR [--dashboard-config FILE] [DR options]`:
  the DR and the dashboard in one process.
- Anything else: the `soor-dr` command line (on a 16 MiB stack thread).

`serve`:

1. Parses its own flags (`--data`, `--dashboard-config`, and
   `--peer-listen` to learn the peer port; default 7445). Every other flag
   goes to the DR. Missing `--data` gives `--data is required` and exit
   code 2.
2. Loads the DR node key. Without one:
   `no DR in DIR: run `soor-server init --data DIR` first` (exit 2).
3. Creates or loads the dashboard identity in `DIR/mgmt`.
4. Without `--dashboard-config`, writes `DIR/mgmt/mgmt.toml` once: listen
   `127.0.0.1:8443`, one cluster `home` with one DR at
   `127.0.0.1:<peer port>` and this DR's node ID. An existing file is
   never rewritten.
5. Prints the dashboard public key and the `management-approve` command.
6. Starts the dashboard on its own thread. When it stops, it prints
   `soor-server: the dashboard stopped (exit code N); the DR keeps
   running`.
7. Runs `soor-dr serve --data DIR <DR options>` in the foreground. The
   process lives as long as the DR.

See [dashboard.md](dashboard.md) for the dashboard.

---

## 9. Cold export and recover

Source: `crates/soor-dr/src/export.rs`, `crates/soor-dr/src/lib.rs`.

### 9.1 Export format

An export is a directory. Files in it are written once and never
rewritten, so it can sit on write-once storage:

```text
chunks/<first 2 hex>/<storage hash hex>    framed chunk copy (already encrypted)
logs/<DR node ID hex>/<n, 20 digits>        signed log entry n of that log
manifests/<snapshot ID hex>                 sorted 64-byte chunk keys of a snapshot, concatenated
```

Each file is written as `<name>.tmp`, synced, then renamed. A file that
exists is skipped. The code writes only to a local path. It has no S3,
tape or network target; mount such a target as a directory.

### 9.2 Export run

`export_to(dir)`:

1. Chunks: walks every chunk copy in the store, 256 at a time, and writes
   each copy that has no file yet.
2. Logs: for each log held, writes every entry, 1,000 at a time. The file
   number counts from 1.
3. Manifests: for each committed snapshot without a manifest file, writes
   its sorted keys.
4. Appends `ExportCompleted` (target path, time, chunk and entry totals) to
   the DR's log.

Two ways to run it:

- `soor-dr serve --export-to DIR`: every 24 hours, first 24 hours after
  start. Success logs `cold export completed`. Failure raises
  `dr.export_failed` (critical).
- `soor-dr export --data DIR --to EXPORT` with the DR stopped. It prints
  `exported to ...: N new chunk copies (M in all), ...`.

### 9.3 Recover

`soor-dr recover --data DIR --from EXPORT` (DR stopped) rebuilds a new DR
from an export:

1. `DIR` must be initialised (`soor-dr init`) and fresh: no snapshots and
   no cluster ID. Else: `cluster: recover into a freshly initialized data
   directory`.
2. Logs: for each log directory in name order, each file in name order,
   the entry signature is checked (`Entry::open`) and the entry is stored
   as a peer entry. Bad, gapped, deferred or conflicting entries count as
   rejected.
3. Chunks: each file must hash to its name. Good copies are stored in
   batches of 64 with priority 1 (normal).
4. Snapshots: each manifest whose snapshot a stored log entry announces is
   recorded (`import_snapshot` checks the hash and that every chunk is
   held). Others count as rejected.
5. The replication cursor of every log is set to its head.
6. It prints `recovered N snapshots, M chunk copies, K log entries (R files
   rejected)`. When the logs held a genesis it prints
   `cluster <id> kept; this DR is not a member until an admin readmits it`.

Files ending in `.tmp` are ignored. Missing subdirectories count as empty.

---

## 10. Constants

| Name | Value | Source |
|---|---|---|
| `SEAL_TICK` | 1 s | `crates/soor-dr/src/lib.rs` |
| `EXPIRE_TICK` | 60 s | `crates/soor-dr/src/lib.rs` |
| `EXPORT_PERIOD` | 24 h | `crates/soor-dr/src/lib.rs` |
| Update check | 600 s | `crates/soor-dr/src/lib.rs` |
| `REBUILD_CHECK_MS` | 5 min | `crates/soor-dr/src/service.rs` |
| `GC_INTERVAL_MS` | 24 h | `crates/soor-dr/src/service.rs` |
| `INDEX_SNAPSHOT_MS` | 1 h | `crates/soor-dr/src/service.rs` |
| `MAX_LAG` | 1,000 entries | `crates/soor-dr/src/service.rs` |
| `MAX_UNSYNCED_MS` | 15 min | `crates/soor-dr/src/service.rs` |
| `PULL_PERIOD` | 120 s | `crates/soor-dr/src/replicate.rs` |
| `PULL_BATCH` | 1,000 chunks | `crates/soor-dr/src/replicate.rs` |
| `PACED_BATCH` | 16 chunks | `crates/soor-dr/src/replicate.rs` |
| `PEER_LANE_STREAMS` | 4 | `crates/soor-dr/src/replicate.rs` |
| `LOG_FETCH_DEFAULT` / `LOG_FETCH_MAX` | 1,000 / 10,000 entries | `crates/soor-dr/src/peer.rs` |
| `MANIFEST_PART` | 10,000 pointers | `crates/soor-dr/src/peer.rs` |
| `WEIGHTS` | high 6, normal 3, low 1 | `crates/soor-dr/src/links.rs` |
| `TOKEN_LIFETIME_MS` | 15 min | `crates/soor-dr/src/join.rs` |
| `MAX_FAILURES` | 3 wrong codes | `crates/soor-dr/src/join.rs` |
| `FREE_DRS` / `FREE_AGENTS` | 2 / 3 | `crates/soor-log/src/cluster.rs` |
| `RECENT_ALERTS` | 2,000 | `crates/soor-log/src/cluster.rs` |
| `GIVE_UP_MS` | 24 h | `crates/soor-dr/src/alerts.rs` |
| `HEALTHY_MS` | 10 min | `crates/soor-dr/src/alerts.rs` |
| Alert retry | 60 s doubling, at most 1 h | `crates/soor-dr/src/alerts.rs` |
| `REPEAT_MS` | 24 h | `crates/soor-dr/src/alerts.rs` |
| `INTERMEDIATE_WARN_MS` | 60 days (critical under 14) | `crates/soor-dr/src/alerts.rs` |
| Webhook timeout | 15 s | `crates/soor-auth/src/webhook.rs` |
| Agent alert flush | 60 s | `crates/soor-agent/src/daemon.rs` |
| `DEFAULT_SOAK_DAYS` | 7 | `crates/soor-dr/src/update.rs` |
| `MAX_BINARY` | 512 MiB | `crates/soor-dr/src/update.rs`, `crates/soor-agent/src/update.rs` |
| `PART` | 1 MiB | `crates/soor-dr/src/update.rs` |
| `RESTART_EXIT` | 75 | `crates/soor-dr/src/update.rs`, `crates/soor-agent/src/update.rs` |
| Skew OK / refuse | 1 s / 300 s | `crates/soor-proto/src/lib.rs` |
| HLC ahead limit | 300 s | `crates/soor-log/src/hlc.rs` |
| Protocol versions | 1 to 1 | `crates/soor-proto/src/lib.rs` |
| Largest gRPC message | 8 MiB | `crates/soor-proto/src/lib.rs` |

---

## 11. Edge cases and failure behaviour

Error texts are quoted as the code writes them. `soor-dr` prints
`soor-dr: <error>` and exits with 1; a peer error has the form
`peer <address>: <message>`. For general fixes see
[troubleshooting](../troubleshooting.md).

### 11.1 Data directory, start and stop

| Case | What happens | The user sees | Recovery |
|---|---|---|---|
| `init` on an initialised directory | Refused, nothing changes. | `<dir> is already initialized` | Use another directory. |
| Crash during `init` after `node.key` is written | `node.key` exists; the store may not. | `init` again: `already initialized`. | `serve` creates the store on open. No action. |
| `serve` on an uninitialised directory | Refused. | `<dir> is not initialized; run `soor-dr init` first` | Run `init`. |
| `node.key` not 32 bytes or unreadable | Refused. | `<path> is not a valid node key file` | Restore the file from backup. A new key is a new DR. |
| `admin.secret` damaged (crash while it was made) | `open` fails. | `<path>: secret file must hold exactly 32 bytes` | Delete `admin.secret`; the next start makes a new one. |
| Unknown `--time-zone` | The store does not open. | `invalid configuration: unknown time zone` | Use an IANA name. |
| Bad `links.toml` | `serve` stops. | `<path>: <TOML or rate error>` | Fix or delete the file. |
| A port is in use | `serve` stops at bind. | `<dir>: <OS error>` (the data directory names the error, not the port) | Free the port or change the flag. |
| `--admin-listen` not loopback | `serve` stops after the other ports are bound. | `cluster: the admin service only listens on loopback` | Use `127.0.0.1:<port>`. |
| `--insecure-dev` | Plaintext; any caller can claim any agent ID. | Warning in the log. | Development only. |
| QUIC fails to start | TCP lane only. | `data lane: no QUIC` | Check UDP on the lane port. |
| Store commands while the DR runs | The index is locked. | `index database error: ...` | Stop the DR first. |
| `systemctl stop` (SIGTERM) | The process ends without its shutdown steps. | No message. | The next start recovers open segments as after a crash. |
| Crash at any time | Open segments are recovered at the next open; the index is restored from its snapshot if lost (see [storage.md](storage.md)). | Recovery messages in the log. | Start again. |
| Maintenance tick fails | Logged; the next tick runs 1 s later. | `maintenance failed` | Read the error. |
| Bad `cluster.time_zone` or `cluster.cleanup_grace_hours` setting | Not applied; logged at every tick. | `an admin setting could not be applied` | Set a valid value. |
| Garbage collection refused | No collection; retried in 24 h. | `garbage collection refused` with the reason | Raise `cluster.cleanup_grace_hours` above twice the longest backup, or restore lost manifests. |
| Disk full | Fill alerts at 70 % and 85 %; new data paused by priority (see [storage.md](storage.md)). | `dr.fill` alert | Add a disk. |
| Fill alert level after restart | Kept in memory only. | The alert can come again after a restart. | None. |

### 11.2 Joining, removing, moving

| Case | What happens | The user sees | Recovery |
|---|---|---|---|
| Token mistyped | Refused at once. | `cluster: not a join token` | Copy it again. |
| Token older than 15 minutes | Refused on DR2, or on DR1. | `the join token has expired`, or `the join token is unknown, used or expired` | New token. |
| DR1 restarted after the token was made | Tokens are in memory; lost. | `the join token is unknown, used or expired` | New token. |
| Wrong code typed | Counts against every live token with a waiting request. Three: token burned. | `the code does not match any join request` | New token after three. |
| Code typed twice | The second finds no request. | Same message. | None needed. |
| DR2 in a cluster already | Refused. | `cluster: this DR is already in a cluster` | Use a fresh data directory. |
| DR2 is running during join | The store is locked. | `index database error` | Stop DR2. |
| DR1 unreachable or wrong ID | TLS pinning fails or no connection. | `peer <address>: ...` | Check address and firewall (7445). |
| Approval refused or token expires while DR2 waits | DR2 stops polling. | `the join was refused or the token expired` | Start again. |
| `cluster approve` with admins | Refused. | `the cluster has admins: approve with `soor-dr admin approve-dr`` | Use the admin command. |
| Signed join differs from the request | Refused. | `the signed join does not match the request` | Approve again by code. |
| Third DR on the free tier | Refused. | `N DRs in the cluster, the free tier allows 2: install a licence` | Install a licence. |
| Log does not admit DR2 after the pull | Join fails. | `the member's log does not admit this DR` | Check DR1's log; join again. |
| Remove the DR you ask (`cluster remove`) | Refused. | `remove this DR from another member` | Use another member. |
| Remove a node that is not a member | Refused. | `not a current member` | Check the node ID. |
| `cluster remove` with admins | Refused. | `the cluster has admins: remove with `soor-dr admin remove-dr`` | Use the admin command. |
| `admin remove-dr` of the last member | Allowed by the code. | Later admin actions: `this DR is not a cluster member` | Avoid it. Rebuild from an export. |
| Removed DR still running | It learns at its next handshake, stores the entry, stops pulling. Agents learn it from other DRs and refuse it. | `alert: this DR was removed from the cluster; it stops serving peers` | Decommission it. |
| Removed DR wants back in | `cluster join` refuses its directory. | `this DR is already in a cluster` | `init` a new directory; join as a new DR. |
| `set-address` with a bad value | The fold refuses the entry. | Submission fails (malformed). | Use `host:port`, port 1 to 65535. |
| Immutable set to anything but `false` | Refused. | Malformed. | Only `false` is allowed. |
| A DR is lost but not removed | Pull attempts fail every 120 s; update rollout waits for it. | `pull failed` in other DRs' logs. | `admin remove-dr`. |

### 11.3 Replication

| Case | What happens | The user sees | Recovery |
|---|---|---|---|
| Peer unreachable | That peer is skipped; the others are pulled. | `pull failed` | Automatic at the next pull. |
| No peer reachable | The DR keeps its lag values and keeps serving. | Nothing new. | Automatic when the network returns. |
| Peer in another cluster | Pull refused. | `cluster: the peer is in another cluster` | Check addresses and IDs. |
| Peer does not count us as a member | Refused. | `not a member of this cluster` | Check membership. |
| Protocol versions do not overlap | Refused. | `no common protocol version` | Update one side. |
| Clocks differ by more than 300 s | No pull from that peer. | `clocks differ too much: not pulling` | Fix NTP. |
| Peer entry stamped more than 300 s ahead | Held back; counts as remaining. | `log entry ahead of our clock; retrying later` | Fix the clock; automatic after. |
| Two entries under one number, or a backdated entry | That log stops at that number. Remaining stays above 0, so after 15 minutes this DR refuses agents. | `dr.log_conflict` (critical) | Investigate the writer DR (forged or broken log). Remove it if needed. |
| Gap in a peer's log | That log stops for this pull. | None. | Automatic when the entries arrive. |
| Manifest does not match the signed entry | Snapshot not taken from that peer. | `dr.bad_manifest` (critical) | Automatic from another peer; investigate the sender. |
| Rekeyed snapshot, peer not swapped yet | Waits; no alert. | None. | Automatic. |
| Wrong chunk copy sent | Snapshot not finished from that peer. | `dr.bad_chunk` (critical) | Automatic from another peer; investigate. |
| Peer lacks some chunks | Snapshot waits; its log cursor stops before it. | None. | Automatic. |
| Reply out of order on gRPC | Pull from that peer fails. | `a reply does not match the chunk asked for` | Automatic retry. |
| Malformed manifest pointer | Pull fails. | `malformed manifest from peer` | Investigate the peer. |
| A stored log entry does not verify | Snapshot pass fails. | `a stored log entry does not verify` | Store damage; see [storage.md](storage.md). |
| Data lane fails during a pull | gRPC for the rest of that pull. | `data lane to a peer failed; gRPC from now on` | Automatic. |
| Network lost mid-transfer | The current batch fails; copies already stored stay; the cursor did not move past the snapshot. | `pull failed` | The next pull fetches only what is missing. |
| Crash mid-pull | Stored copies stay; unreferenced copies are protected by the GC grace, then collected if never used. | None. | Automatic. |
| Lag above 1,000, or above 0 for 15 minutes | New agent sessions refused. | `this DR is catching up with its peers; try another DR or later` | Wait, or fix the cause of the lag. |
| More than 1,000 snapshots announced since the cursor | One pass reads 1,000 entries per log; the rest come at later pulls. | Slow catch-up. | Automatic. |
| Very slow link | Rates from `links.toml` or `cluster.links`. | Slow pulls. | Change the windows or rates. |
| Peers pulled one at a time | A slow peer delays the others. | None. | None in the code. |
| Unreadable segment | Repaired from peers at the next pull. | `scrub found unreadable segments; repairing from peers`, then `segment repaired from a peer and retired` | Automatic. A restart forgets the repair set until the scrub finds it again. |
| Partition | Both sides accept backups; logs merge after. | Both sides may send cluster-wide alerts. | Automatic. |

### 11.4 Agents and DRs

| Case | What happens | The user sees | Recovery |
|---|---|---|---|
| Home DR down | The next address in the list is used. | None. | Automatic. |
| Home DR up but catching up | The run fails; no other DR is tried in that run. | `backup failed` with the catching-up message | The next run; or put another DR first. |
| Agent clock refused | Session refused. | `the agent's clock differs from the DR's by more than 300 s` | Fix NTP. |
| All DRs unreachable | Cache, alert or retry by `offline`. | `no DR reachable ...` | See [backup-pipeline.md](backup-pipeline.md). |
| A DR was removed | Agents refuse it after any handshake that lists it. | `learned of removed DRs; they are refused from now on` | Remove it from `agent.toml`. |

### 11.5 Alerts

| Case | What happens | The user sees | Recovery |
|---|---|---|---|
| Receiver down or answers non-2xx | Retries 1, 2, 4 ... 60 minutes; given up after 24 hours. | `alert delivery failed` with `retry_in_s`; at the end `alert delivery failed for 24 hours; it stays in the log` | Fix the receiver. The alert stays in the log. |
| POST hangs | Cut after 15 s; counts as a failure. | `timed out` | Fix the receiver. |
| `http://` to a non-loopback host | Refused at send. | `plain http is allowed only to a loopback address` | Use HTTPS. |
| Bad URL | Refused at send (the fold only checks that it starts with `http`). | `bad URL ...`, `URL without host`, `only http(s) URLs` | Remove and add the target again. |
| TLS certificate not trusted | Refused. | `TLS: ...` | Use a certificate the OS trusts. |
| Sending DR lacks the target secret | It skips the target silently. | `alert test`: `this DR does not hold the target's secret` | Wait for `AlertSecretShared`; or add the target again. |
| Quiet hours | Non-critical alerts wait until the window ends. Critical ones go at once. | None. | None. |
| Invalid quiet value in the log | Never matches; alerts are never held. | None. | Set a valid value. |
| `alerts.json` lost or damaged | Treated as empty. | Alerts of the last 24 hours can be sent again. | Receivers de-duplicate by `event_id`. |
| Sending DR changes (lowest healthy DR changes) | The new sender has its own bookkeeping. | Possible duplicates. | De-duplicate by `event_id`. |
| Partition | Each side thinks it is the lowest healthy DR. | Duplicates. | De-duplicate. |
| Alert entry arrives more than 24 hours after it was raised | Never sent. | None. | Read the log or dashboard. |
| More than 2,000 alerts | The oldest leave the fold and are not sent. | None. | Fix the cause of the burst. |
| `--min-severity` other than the three names | CLI refuses. | `--min-severity: info, warning or critical` | Use a valid name. |
| `--quiet` malformed | CLI refuses. | `--quiet: HH:MM-HH:MM` | Fix the value. |
| `--secret-env` variable unset | CLI refuses. | `<VAR> is not set` | Export it. |
| No targets | `alert test` prints it. | `no alert targets` | Add a target. |
| Agent alert over the size limits | The DR refuses it; the agent keeps it and every later alert in the queue and tries again each minute. | `alert too large`; `alerts not sent to a DR` | Remove the line from `alerts.queue`. |
| Agent cannot reach any DR | Its own webhook gets the alerts if `[alerts]` is set. | `alerts not sent to a DR` | They go to a DR later, marked delivered. |
| Agent webhook secret file missing | Offline delivery fails. | `alerts not sent to this machine's webhook` | Fix `secret_file`. |
| Agent queue never drains | The queue file grows; no size cap in the code. | `soor doctor`: `N alert(s) not yet sent` | Restore DR access. |

### 11.6 Updates

| Case | What happens | The user sees | Recovery |
|---|---|---|---|
| Signature by an untrusted key | Refused at publish, upload, fetch and install. | `signed by a key this build does not trust` | Sign with the release key. |
| Signature does not match the file | Refused. | `release signature: ...` or `the signature's trusted comment does not name this file` | Use the right `.minisig`. |
| Trusted comment for another release | Refused. | `the signature names another release` | Use the right file. |
| Uploaded size differs from the publication | Refused. | `size X differs from the published Y` | Upload again. |
| Binary hash differs | Refused. | `the binary does not match the published hash` | Upload again. |
| Binary larger than 512 MiB or size 0 | Refused. | `the binary size is out of range` / `the binary is larger than published` | None. |
| `update.version` names an unpublished release | Nothing installs. | Update check reason: `<v> is not published for <c> on <p>` | Publish it. |
| Binary not on this DR yet | The DR waits. | `update due; waiting for the binary from a peer` | Automatic after the next pull. |
| Agent asks a DR without the binary | Refused. | `this DR does not hold that release yet` | Automatic later. |
| A DR before this one did not update or is soaking | This DR waits. | `DR <hex> has not updated yet` / `DR <hex> is in its soak period` | Wait, or lower `update.soak_days`. |
| A DR before this one is lost | The rollout stops for all later DRs and all agents. | `DR <hex> has not updated yet` | Remove the lost DR. |
| The service cannot write its binary | Staged; installed by the root start step. | `alert: update installed; restarting`, then `installed soor-dr <v>` | None. |
| Staged binary is older or equal | Refused and deleted; the DR starts with the old binary. | `alert: staged update refused` | None. |
| `update.version` set to an older release | The direct install path installs it (it checks only "differs"); the staged path refuses it. | Depends on the install path. | Use rollback instead of an older target. |
| Disk full during install | `install` or `stage` fails; the old binary stays (a failed last rename is undone). | `update check failed` (DR) or `could not check for updates` (agent) | Free space. |
| Crash between the two renames | `<exe>` may be missing, `<exe>.prev` present. | The service does not start. | Rename `<exe>.prev` back to `<exe>`. |
| Rollback after `cluster.formats` changed | Refused. | `new formats were switched on since ...` | Do not roll back; fix forward. |
| Rollback with no previous binary | Refused. | `no previous binary at <path>` | Reinstall the package. |
| Rollback while a DR is unreachable (agent) | Uses the last seen formats value. | `no DR answered: going by the formats setting as last seen` | None. |
| `--no-auto-update` / `auto_update = false` | No pushed install. | `cluster status` version warnings. | Update with packages. |
| Agent update check fails | The run goes on. | `could not check for updates` | None. |
| Platform not published (for example Windows ARM64) | No update for that platform. | Reason `not published for ...` | Publish that platform's binary. |

### 11.7 Cold export and recover

| Case | What happens | The user sees | Recovery |
|---|---|---|---|
| Export target missing or not writable | Export fails. | Serve: `dr.export_failed` alert; CLI: `<path>: <OS error>` | Mount or fix permissions. |
| Export target full | The current file fails; earlier files stay. | As above. | Free space; the next run adds only what is missing. |
| Crash during export | A `.tmp` file may remain; finished files stay. | None. | The next run writes the file again; `recover` ignores `.tmp`. |
| CLI export while the DR runs | The index is locked. | `index database error` | Stop the DR, or use `--export-to`. |
| Export on write-once storage that refuses rename | Each write fails. | Export error. | Use storage that allows rename of new files. |
| No export target given | No daily export. | None. | Add `--export-to`. |
| S3 or tape | Not in the code. | None. | Mount it as a directory. |
| `recover` into a used directory | Refused. | `cluster: recover into a freshly initialized data directory` | `init` a new directory. |
| `recover` stopped half-way | Logs (with the genesis) are imported first, so a second run is refused. | The refusal above. | `init` a new directory and run again. |
| Damaged or misnamed chunk file | Skipped and counted. | `(R files rejected)` | Snapshots that need it fail to import. |
| Entry with a bad signature | Skipped and counted. | Rejected count. | None. |
| Manifest without an announcing entry | Skipped and counted. | Rejected count. | None. |
| Snapshot with a missing chunk | Not recorded; counted. | Rejected count. | Use a more complete export. |
| Recovered DR membership | It holds the cluster ID but is not a member. It does not pull, and admin submissions to it fail with `this DR is not a cluster member`. | `cluster <id> kept; this DR is not a member until an admin readmits it` | See the note below. |

Note on the last row: `cluster join` refuses a directory that holds a
cluster ID, and admin submissions need a member DR. With every DR lost,
the code has no step that makes the recovered DR a member again.

### 11.8 Clock problems

| Case | What happens |
|---|---|
| DR clock more than 300 s off a peer | No pull from that peer (section 3.2). |
| Peer entries more than 300 s ahead | Deferred; counted as lag; may lead to agent refusal after 15 minutes. |
| DR clock jumps forward | Slow-track deadlines can pass early on this DR; it appends `RequestExecuted` (not while refusing agents). Alert give-up and quiet hours use this clock. |
| DR clock jumps back | Its HLC does not go back (see [signed-log.md](signed-log.md)). Alerts older than 24 hours by wall time are not sent. |
| Agent clock off by more than 300 s | Sessions refused. |
| Soak timing | Uses the time this DR first saw each release; a restart does not reset it (stored in the index). |

### 11.9 Platform differences

| Case | Linux | Windows |
|---|---|---|
| DR | Linux only. | Not built. |
| Secret files | Mode `0600`. | The directory ACL governs access. |
| `doctor` permission check on the data directory | Yes. | No. |
| Agent update restart | systemd `Restart=on-failure` and `ExecStartPre=+... self install-staged`. | Service exit code 75; the service manager restarts it (5 s, 5 s, 60 s). The code has no Windows step that runs `install-staged`. |
| Agent time-sync check | `timedatectl`. | `w32tm /query /status` (success only). |
