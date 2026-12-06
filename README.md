# SOOR

Self-hosted, end-to-end encrypted backup for servers and workstations.

Machines (agents) back up to your own storage servers (DR nodes). Data is
encrypted on the machine before it leaves; DRs store and replicate chunks
they cannot read. Several DRs form a cluster that replicates, repairs and
enforces admin-signed decisions on its own.

> **Status: early releases (0.x).** Signed releases are on the
> [Releases](https://github.com/NoDotSA/soor/releases) page. Formats and
> commands may still change before 1.0. Keep another backup of anything
> that matters while you evaluate SOOR.

## Features

- **Encrypted at the source**: per-repository keys (XChaCha20-Poly1305),
  content-defined chunking, keyed deduplication, zstd compression. DRs
  never see plaintext or file names.
- **Incremental and fast**: only changed chunks travel; the NTFS change
  journal (Windows) and fanotify (Linux) skip unchanged folders; a data
  lane over TLS (kernel TLS on Linux) or QUIC.
- **Consistent snapshots**: VSS on Windows; LVM, ZFS and Btrfs snapshots on
  Linux; application hooks; streamed PostgreSQL backup with point-in-time
  restore.
- **Durable storage**: erasure coding across disks, scrubbing and repair,
  replication between DRs, cold export to S3-compatible storage or tape.
- **Admin control**: every sensitive action is signed by an admin key or
  passkey; optional Quorum mode (several admins approve); retention per
  folder; legal deletion; immutable DRs.
- **Restores anywhere**: files, folders or whole snapshots, to the original
  place or elsewhere, with owners, permissions, ACLs, security descriptors
  and alternate data streams; restore tests on a schedule.
- **Dashboard** (passkey sign-in, Prometheus metrics) and a local viewer to
  browse backups on your own computer.

## How it works

```text
 machine (agent)                         DR 1  <── replicates ──>  DR 2
 ───────────────                         ────                      ────
 read files (VSS / snapshot)             store encrypted chunks    same data,
 cut into chunks (FastCDC)    ──TLS──>   on several disks          its own disks
 skip chunks the DR has                  (erasure coding)
 compress (zstd), encrypt                scrub, repair, retention
 (XChaCha20-Poly1305)                    check every admin signature
```

1. **Backup.** The agent reads each folder from a filesystem snapshot (VSS
   on Windows), so open files are consistent. It cuts files into chunks by
   content, so an edit in the middle of a big file changes only a few
   chunks. Each chunk gets a keyed hash; the agent asks the DR which hashes
   it already has and sends only the new chunks, compressed and encrypted.
   The list of files (names, sizes, owners) is encrypted too, as part of
   the snapshot.
2. **Storage.** The DR spreads each chunk over its data disks with erasure
   coding, checks them on a schedule and repairs damage. Other DRs of the
   cluster pull copies. Retention deletes old snapshots by the rules of
   each priority group; unreferenced chunks are removed after a grace
   period.
3. **Decisions.** Every change to the cluster (a new machine, a deleted
   snapshot, a new setting) is an entry in a signed log, signed by an
   admin. Each DR checks every signature itself before it acts. In Quorum
   mode, several admins must approve.
4. **Restore.** The agent downloads the chunks of the files you ask for,
   decrypts them and writes the files with their owners, permissions,
   ACLs and streams. A local viewer (`soor ui`) restores any machine's files
   on another computer, with the key file and an admin key.

## Security model

- **A DR cannot read your data.** Chunks and file lists are encrypted on
  the machine with the repository key, which never reaches a DR in clear.
  Deduplication uses keyed hashes, so a DR cannot test whether you have a
  known file.
- **A stolen DR or admin password is not enough to delete backups.**
  Deletions and other sensitive actions need an admin signature (a key
  file or a passkey), which every DR checks. Quorum mode needs several
  admins; immutable DRs refuse deletion except legal deletion, which waits
  24 hours and is visible to every admin.
- **Machines and DRs authenticate each other** with TLS certificates from
  the cluster's own certificate authority; its root key stays offline.
- **The dashboard cannot act.** It only reads state and forwards requests
  that admins sign.
- **Updates are signed** with the SOOR release key; programs refuse any
  pushed update without that signature.
- **What SOOR does not protect against:** an attacker who controls a
  machine while it runs can read that machine's files and its key ring.
  Keep the repository key file and its recovery code offline as well, or
  nobody (you included) can read the backups.

Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## Components

| Program | Runs on | What it does |
|---|---|---|
| `soor` | Linux, Windows | The agent: backs up and restores a machine |
| `soor-dr` | Linux | A DR node: stores, replicates and serves chunks |
| `soor-mgmt` | Linux | The dashboard |
| `soor-server` | Linux | A DR and its dashboard in one process (home and small setups) |
| `soor-helper` | Linux | Small privileged helpers for the agent (change journal, snapshots, hooks, restores) |

## Supported systems

| Program | Systems | Architectures |
|---|---|---|
| Agent (`soor`) | Linux with systemd (glibc 2.31 or newer: Debian 11, Ubuntu 20.04, RHEL 9 and later); Windows (64-bit) | x86-64, ARM64 (Linux) |
| DR, dashboard, home server | Linux with systemd (glibc 2.31 or newer) | x86-64, ARM64 |

Packages: `.deb` and `.rpm` for the agent and the DR, `.msi` for the
Windows agent, and plain binaries for every program. Filesystem snapshots
on Linux need LVM, ZFS or Btrfs; without them, the agent reads live files,
checks them, and alerts (`snapshot = "auto"`).

## Free to use

SOOR is source-available under the [Business Source License 1.1](LICENSE).
Production use is free for clusters of up to **3 agents and 2 DRs**, for
anyone backing up their own machines: home users, self-hosters, and
companies trying it out. Larger clusters, and offering SOOR to others as a
paid or commercial backup service, need a commercial licence. Each version
becomes Apache 2.0 four years after it is published.

## Install

Download the packages from the
[Releases](https://github.com/NoDotSA/soor/releases) page and check their
signatures first; [docs/install.md](docs/install.md) shows each step.

## Build from source

You need Rust (the version in `rust-toolchain.toml` is installed by
`rustup` automatically) and a C compiler (`build-essential` on Debian and
Ubuntu, Visual Studio Build Tools on Windows).

```sh
git clone https://github.com/NoDotSA/soor
cd soor
cargo build --release
# programs in target/release: soor, soor-dr, soor-mgmt, soor-server, soor-helper
```

## Quick start: a home server and one machine

On the **server** (Linux), with `soor-server`. Ports: 7443 agents, 7444
data lane, 7445 peers, 7446 admin (loopback), 8443 dashboard (loopback).

```sh
# 1. A DR and its cluster
soor-server init --data /var/lib/soor-server              # prints the node ID
soor-server cluster init --data /var/lib/soor-server --address <server address>:7445

# 2. Your admin key (keep it safe; asks for a passphrase)
soor-server admin keygen --out admin.key

# 3. Start the DR and the dashboard (keep it running; a service unit later)
soor-server serve --data /var/lib/soor-server --listen 0.0.0.0:7443 --data-listen 0.0.0.0:7444

# 4. In a second terminal: the first admin and the certificate authority
soor-server admin setup --data /var/lib/soor-server       # prints a one-time code
soor-server admin init --dr 127.0.0.1:7445 --dr-id <node ID> --setup <code> --key admin.key
soor-server ca init --dr 127.0.0.1:7445 --dr-id <node ID> --key admin.key --root-out root.key
```

`admin init` prints a recovery admin key and `ca init` writes the root key
file: store both offline. `ca init` prints the `cluster_fingerprint` line
for the machines.

On the **machine to back up**, create `/etc/soor/agent.toml` (Windows:
`C:\ProgramData\soor\agent.toml`):

```toml
config_version = 1
cluster_fingerprint = "<from ca init>"

[[dr]]
address = "<server address>:7443"

[[folder]]
path = "/home"
```

Then, as root (Windows: as administrator):

```sh
soor init                 # state directory, node key, clock check
soor key init             # first machine only: the key file and its recovery code
                          # (other machines: soor key import --from <key file>)
soor enroll               # shows a code and waits for approval
```

On the server, approve it with the code shown:

```sh
soor-server agent approve --dr 127.0.0.1:7445 --dr-id <node ID> --key admin.key --code <code>
```

Back on the machine: `soor backup` runs a first backup now; `soor install`
installs the agent as a service (systemd, or a Windows service) that backs
up on schedule. `soor snapshots` lists backups; `soor restore --snapshot
latest --target <folder>` restores; `soor doctor` checks the setup.

The dashboard is at `http://127.0.0.1:8443` on the server; `soor-server
serve` prints the one command that approves it.

## Documentation

The [documentation](docs/README.md) explains the setup and every command
step by step:

- [Concepts](docs/concepts.md): agents, DRs, admins, keys and ports.
- [Install](docs/install.md): check the signatures, install the packages.
- [Home setup](docs/setup-home.md) and [cluster setup](docs/setup-cluster.md),
  command by command, with service units.
- [Agent configuration](docs/agent-config.md): every field of `agent.toml`.
- Command references: [`soor`](docs/commands-soor.md),
  [`soor-dr` and `soor-server`](docs/commands-soor-dr.md),
  [`soor-mgmt`](docs/commands-soor-mgmt.md).
- [Operations](docs/operations.md): restores, restore tests, keys, updates,
  alerts, disaster recovery.

## More

- [packaging/README.md](packaging/README.md): packages, releases, signed
  updates.
- [SECURITY.md](SECURITY.md): how to report a vulnerability.
- [CONTRIBUTING.md](CONTRIBUTING.md): building, testing and pull requests.
- Releases are signed with the SOOR release key
  ([packaging/release-key.pub](packaging/release-key.pub)); check a download
  with `minisign -V -p release-key.pub -m <file>`.
