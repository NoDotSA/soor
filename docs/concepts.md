# Concepts

## The parts

**Agent** (`soor`): runs on each machine you back up (Linux or Windows). It
reads the files, cuts them into chunks, removes duplicates, compresses and
encrypts every chunk, and sends only the chunks the DR does not have yet.
On Linux it runs as the unprivileged user `soor` and asks small privileged
helpers (`soor-helper`) for what needs root. On Windows it runs as the
service account `NT SERVICE\soor` with only the privileges it needs.

**DR** (`soor-dr`, Linux): a storage server. It stores the encrypted
chunks on its data disks with erasure coding, checks them (scrubbing),
repairs them, replicates them to the other DRs and deletes old snapshots
by retention. A DR cannot read the data or the file names.

**Cluster**: one or more DRs that trust each other. They share one signed
log of every decision (admins, agents, settings, deletions). Each DR checks
every entry of the log by itself, so one broken or stolen DR cannot change
the rules for the others.

**Dashboard** (`soor-mgmt`): a web server with views of the cluster
(machines, snapshots, disks, alerts), Prometheus metrics, and passkey
sign-in. It only reads state and forwards requests that admins sign.

**`soor-server`**: a DR and the dashboard in one program, for a home or
small setup. It accepts every `soor-dr` command, plus `soor-server mgmt
...` for the dashboard commands.

## Who may do what

**Admin**: a person with an admin key (a key file locked by a passphrase,
made by `soor-dr admin keygen`) or a passkey. Every sensitive action is
signed by an admin: approving machines, deleting snapshots, changing
settings, publishing updates. The first admin is set up with a one-time
code from a DR.

**Recovery admin key**: printed once by `soor-dr admin init`. It can add a
new admin if every admin key is lost; using it alerts every admin. Store it
offline.

**Quorum mode** (optional, needs at least 3 admins): sensitive actions
become requests that other admins approve. A request that nobody approves
runs after a slow-track period (7 to 30 days) unless an admin cancels it.

**Dashboard users**: viewers and auditors. They sign in with passkeys and
cannot change anything.

## Keys

| Key | Made by | Where it lives | Protects |
|---|---|---|---|
| Node key | `soor init`, `soor-dr init` | Each machine and DR | Identity of that node (TLS, signatures) |
| Admin key file | `soor-dr admin keygen` | The admin (keep a backup) | Signs admin actions |
| Recovery admin key | `soor-dr admin init` | Offline (paper or safe) | Adds an admin when all are lost |
| Root CA key file | `soor-dr ca init` | Offline | Issues the DRs' TLS certificates |
| Repository key file | `soor key init` | Every agent; published to the cluster | Encrypts all backup data |
| Recovery code | `soor key init` | Offline | Unlocks the key file without its passphrase |

**Without the repository key file (or its recovery code) nobody can read
the backups, including you.** Keep the key file and its recovery code in
two safe places that are not the machines you back up.

## Snapshots and priority groups

Each folder in `agent.toml` has a priority: `high`, `normal` (default) or
`low`. All folders of one priority form one group; one backup run makes
one snapshot per group, high first. Each group has its own retention
(how many hourly, daily, weekly, monthly and yearly snapshots stay).

## Ports

| Port | Protocol | Listens on (default) | Used by |
|---|---|---|---|
| 7443 | TCP (TLS, gRPC) | `--listen`, default `127.0.0.1:7443` | Agents: control and backups |
| 7444 | TCP (TLS) and UDP (QUIC) | `--data-listen`, default `127.0.0.1:7444` | Agents: the fast data lane |
| 7445 | TCP (TLS) | `--peer-listen`, default `0.0.0.0:7445` | Other DRs and admin commands |
| 7446 | TCP | `--admin-listen`, `127.0.0.1:7446` (loopback only) | Local commands on the DR host |
| 8443 | TCP (HTTP, HTTPS with TLS) | `listen` in `mgmt.toml`, default `127.0.0.1:8443` | The dashboard |

Agents work without port 7444: they then send data over port 7443 (gRPC),
which is slower, and log `data lane unavailable; using gRPC`. Open 7444
(TCP and UDP) to agents for full speed.

Admin commands (`soor-dr admin ...`, `agent ...`, `ca ...`) connect to a
DR's **peer port** (7445) with `--dr <host:port> --dr-id <node ID>`. The
node ID pins the DR's identity, so the connection is safe over any network.

## Default locations

| What | Linux | Windows |
|---|---|---|
| Agent configuration | `/etc/soor/agent.toml` | `C:\ProgramData\soor\agent.toml` |
| Agent state (node key, cache, key ring) | `/var/lib/soor` | `C:\ProgramData\soor\state` |
| Offline cache | `/var/cache/soor` | `C:\ProgramData\soor\cache` |
| Helper sockets | `/run/soor/*.sock` | (named pipes) |
| DR data (package) | `/var/lib/soor-dr` | (DRs run on Linux) |
