# `soor-dr` and `soor-server` commands (the DR)

`soor-dr` runs a DR. `soor-server` is the same program with the dashboard
built in: every command below works as `soor-server <command>`, and
`soor-server mgmt <command>` runs the [dashboard commands](commands-soor-mgmt.md).
Only `serve` differs (see [`serve`](#serve)).

There are two kinds of commands:

- **Local commands** run on the DR host, as the DR's user (`sudo -u soor-dr
  ...`). They take `--data <dir>` (the DR's data directory). Some talk to
  the running DR through its loopback admin port, `--admin` (default
  `127.0.0.1:7446`).
- **Admin commands** (`admin ...`, `ca ...`, `agent ...`) run anywhere and
  are signed with your admin key. They connect to any DR's peer port.

## Options of every admin command

| Option | Meaning |
|---|---|
| `--dr <host:port>` | A DR's peer address (port 7445). |
| `--dr-id <node ID>` | That DR's node ID (64 hex), as `cluster status` shows it. The connection is pinned to it. |
| `--key <file>` | Your admin key file. Its passphrase comes from `SOOR_ADMIN_PASSPHRASE` or is asked. |
| `--yes` | Sign without asking for confirmation. |
| `--request` | Submit as a request (Quorum mode): other admins approve it, or it runs after the slow track. |
| `--reason <text>` | Why. Shown to the other admins and kept in the log. |

Every admin command shows what it will sign and asks first, unless
`--yes`. In the lists below these options are written `<admin options>`.

## Overview

| Area | Commands |
|---|---|
| The DR itself | [`init`](#init), [`serve`](#serve), [`doctor`](#doctor), [`install-staged`, `rollback`](#install-staged-and-rollback) |
| Disks | [`disk add`, `disk list`](#disk) |
| Cluster | [`cluster init`, `status`, `token`, `join`, `approve`, `remove`](#cluster) |
| Admins | [`admin ...`](#admin) |
| Certificates | [`ca init`, `issue`, `revoke`, `status`](#ca) |
| Machines | [`agent approve`, `approve-known`, `revoke`, `retire`, `succeed`, `token-create`, `token-revoke`](#agent) |
| Copies | [`export`, `recover`, `seed import`, `restore`](#copies-cold-export-seeding-bulk-restore) |
| Alerts | [`alert test`](#alert-test) |

## `init`

Creates a data directory with a new node key and an empty store. Prints
the node ID.

```sh
soor-dr init --data /var/lib/soor-dr
```

## `serve`

Runs the DR until stopped. The service unit runs it.

```sh
soor-dr serve --data <dir> [options]
```

| Option | Default | Meaning |
|---|---|---|
| `--listen` | `127.0.0.1:7443` | Agent port (TLS, gRPC). Use `0.0.0.0:7443` for agents on other machines. |
| `--data-listen` | `127.0.0.1:7444` | Data lane (TLS over TCP with kernel TLS where available, and QUIC over UDP on the same port). Use `0.0.0.0:7444`. |
| `--peer-listen` | `0.0.0.0:7445` | Other DRs and admin commands (TLS, pinned to node keys). |
| `--admin-listen` | `127.0.0.1:7446` | Local admin service. Loopback only. |
| `--time-zone` | `UTC` | IANA time zone for retention days (`Europe/Berlin`, `Asia/Riyadh`). The same on every DR of the cluster. |
| `--cleanup-grace-hours` | `48` | Unreferenced chunks younger than this are never deleted. Must be more than twice the longest backup. |
| `--no-cleanup` | off | Never delete snapshots or chunks (retention and cleanup off). |
| `--export-to <dir>` | (none) | Add every chunk and log entry to a cold export here once a day. |
| `--no-auto-update` | off | Never install pushed updates. |
| `--insecure-dev` | off | **Development only**: plaintext agent port, no authentication. |

`soor-server serve` accepts the same options and runs the dashboard too:

```sh
soor-server serve --data <dir> [--dashboard-config <file>] [DR options]
```

`--dashboard-config` defaults to `<dir>/mgmt/mgmt.toml`, written on the
first start with the dashboard on `127.0.0.1:8443`.

## `doctor`

Checks the DR host and the running DR (disks, service, cluster,
replication, versions, licence) and prints a fix for each problem.

```sh
soor-dr doctor --data <dir> [--admin 127.0.0.1:7446] [--json]
```

## `install-staged` and `rollback`

```sh
soor-dr install-staged --data <dir>   # run by the unit's ExecStartPre as root; installs a staged update
soor-dr rollback --data <dir>         # put the previous binary back
```

`rollback` works until new formats are switched on
(`admin set cluster.formats`).

## `disk`

```sh
soor-dr disk add --data <dir> <path> [--enclosure <name>] [--force]
soor-dr disk list --data <dir>
```

`disk add` labels a new or wiped disk for this DR and starts using it.
`<path>` is the disk's mount point or a folder on it.

| Option | Meaning |
|---|---|
| `--enclosure <name>` | The failure domain above the disk (shelf, enclosure). Copies are spread over enclosures. |
| `--force` | Allow a path on the same filesystem as the data directory or `/`. For tests. |

`disk list` shows every disk and its state.

## `cluster`

Membership of DRs.

```sh
soor-dr cluster init --data <dir> --address <host:7445> [--immutable]        # DR stopped: found a cluster
soor-dr cluster status --data <dir> [--admin 127.0.0.1:7446]                  # show the cluster and its members
soor-dr cluster token --data <dir> [--admin 127.0.0.1:7446]                   # on a running member: a one-time join token
soor-dr cluster join --data <dir> --token <token> --address <host:7445>       # on the new, stopped DR
soor-dr cluster approve --data <dir> --code <code> [--immutable] [--admin ...] # on a running member
soor-dr cluster remove --data <dir> --node <node ID> [--reason <text>] [--admin ...]
```

| Command | Notes |
|---|---|
| `init` | `--address` is where other DRs reach this one (its peer port). `--immutable`: this DR never deletes backups, except by legal deletion. |
| `status` | Without `--admin` it reads the stopped DR's data directory; with `--admin 127.0.0.1:7446` it asks the running DR. |
| `join` | Prints a join code and waits until a member approves it. |
| `approve` | Admits the joining DR by its code. `--immutable`: the new DR keeps every backup. |
| `remove` | Removes a DR from the cluster. |

## `admin`

### Keys and the first admin

```sh
soor-dr admin keygen --out <file>                         # a new admin key file; asks for a passphrase
soor-dr admin show-key --key <file>                       # its admin ID and public key
soor-dr admin setup --data <dir> [--admin 127.0.0.1:7446] # on a member DR: a one-time setup code
soor-dr admin init <admin options> --setup <code> [--name admin]
```

`admin init` makes the key the first admin and prints the **recovery admin
key once**.

### Admins

```sh
soor-dr admin add <admin options> --name <name> [--public-key <hex>] [--passkey '<line>']...
soor-dr admin remove <admin options> --admin-id <hex>
soor-dr admin recover --dr ... --dr-id ... --recovery-code <code> --public-key <hex> --name <name>
soor-dr admin rotate-recovery <admin options>
```

| Command | Notes |
|---|---|
| `add` | `--public-key`: the new admin's key (64 hex, from `show-key`). `--passkey`: a line printed by the dashboard's `/register` page; repeat for several. A passkey-only admin has no `--public-key`. |
| `remove` | `--admin-id` from `show-key` or `admin requests`. In Quorum mode, the admin being removed may only object. |
| `recover` | Adds an admin with the recovery admin key, when every admin key is lost. Alerts every admin. |
| `rotate-recovery` | Replaces the recovery admin key; prints the new one once. |

### Dashboard users

```sh
soor-dr admin user-add <admin options> --name <name> --passkey '<line>' [--role viewer|auditor]
soor-dr admin user-remove <admin options> --id <user ID>
soor-dr admin user-role <admin options> --id <user ID> --role <viewer|auditor>
```

Viewers see the state; auditors also see the requests and the audit log.
Neither can change anything.

### Machines and restores

```sh
soor-dr admin restore-request <admin options> --agent <node ID> --snapshot <id> [--path <path>]... [--target <dir>] [--existing skip]
```

Asks a machine to restore one of its snapshots. The machine picks the
request up within a minute and reports the result to the log. Without
`--target` it restores to the original location. The machine refuses
unless its `agent.toml` allows it (`allow_remote_original`,
`remote_restore_targets`).

### Snapshots and deletion

```sh
soor-dr admin delete-snapshot <admin options> --id <snapshot ID> --reason <text>
soor-dr admin legal-delete <admin options> --id <id>,<id>,... --reference <case number> --reason <text>
soor-dr admin approve-retention <admin options> [--series <hex>]
```

| Command | Notes |
|---|---|
| `delete-snapshot` | Deletes a snapshot on every DR. Immutable DRs keep theirs. `--reason` is required. |
| `legal-delete` | Deletes snapshots because the law requires it: on every DR, **immutable ones too**, after 24 hours; at most 10 a day. `--reason` is required. In Quorum mode add `--request`. |
| `approve-retention` | Without `--series`: lists retention changes that keep fewer snapshots and wait for approval. With `--series`: approves one. |

### Cluster settings

```sh
soor-dr admin set <admin options> --name <setting> --value <value>
soor-dr admin set-address <admin options> --node <node ID> --address <host:7445>
```

| Setting | Meaning |
|---|---|
| `cluster.time_zone` | The cluster's time zone (IANA name). |
| `cluster.cleanup_grace_hours` | Hours before an unreferenced chunk may be deleted. |
| `cluster.links` | Replication bandwidth between DRs, as TOML text (see below). |
| `cluster.formats` | Switch on new on-disk and wire formats after an update. After this, rollback to an older version is no longer possible. |
| `dr.<node ID>.immutable` | `false`: make an immutable DR normal again. |
| `update.version` | Start the rollout of a published update (see [Operations](operations.md#updates)). |
| `update.soak_days` | Days each DR runs a new version before the next DR updates. |

`set-address` records a DR's new peer address after it moved.

`cluster.links` limits how fast DRs copy from each other, by time window
(in the DR's time zone). The first `[[link]]` whose `peer` matches wins:

```sh
soor-dr admin set <admin options> --name cluster.links --value '
[[link]]
peer = "*"
rate = "unlimited"
[[link.window]]
days = "mon-fri"
from = "08:00"
to = "18:00"
rate = "200Mbit"
'
```

`peer` is `"*"` or a DR's node ID. `rate` is `unlimited` or a rate such as
`2Gbit`, `500Mbit`, `50MB`. `days` takes `mon`...`sun`, ranges and lists
(`"sat,sun"`); `to` may be past midnight.

### Repository key

```sh
soor-dr admin key-publish <admin options> --key-file <keyfile.soor>
soor-dr admin key-rotate <admin options> --key-file <keyfile.soor> [--compromise]
```

| Command | Notes |
|---|---|
| `key-publish` | Publishes the key file (made by `soor key init`) so new machines can `soor key fetch` it. Run it again after a passphrase change. It asks for the key file passphrase to check the file. |
| `key-rotate` | Adds a new key to the key ring. New data is encrypted with it; each approved machine receives it, encrypted to its own node key. The key file is rewritten in place. After a suspected leak: revoke the leaking machine first, then rotate with `--compromise` (old keys no longer count for deduplication), then run `soor key reencrypt`. |

### Updates, alerts, dashboard, licence

```sh
soor-dr admin update-publish <admin options> --file <binary> [--sig <binary>.minisig]
soor-dr admin alert-target-add <admin options> --id <name> --url <https URL> [--secret-env <VAR>] [--quiet 22:00-07:00] [--min-severity warning]
soor-dr admin alert-target-remove <admin options> --id <name>
soor-dr admin management-approve <admin options> --public-key <hex> --name <name>
soor-dr admin management-revoke <admin options> --node <node ID>
soor-dr admin licence-install <admin options> --file <licence file>
soor-dr admin licence-release <admin options> --cluster <cluster ID> --licence <licence ID> --out <file>
```

| Command | Notes |
|---|---|
| `update-publish` | Stores a signed release binary on the DR and copies it to the others. The signature (`--sig`, default `<file>.minisig`) must be by the SOOR release key. Nodes install it only after `admin set --name update.version`. |
| `alert-target-add` | Sends alerts to a webhook. The secret that signs each body comes from the environment variable named by `--secret-env`, or is generated and printed once. `--quiet` holds non-critical alerts during these hours (cluster time zone). `--min-severity`: `info`, `warning` (default) or `critical`. `http://` is allowed only to a loopback address. |
| `management-approve` | Approves a dashboard server by the public key `soor-mgmt init` printed. It may then read the cluster's state and forward signed requests. |
| `licence-install` | Installs a licence file; replaces an older one. |
| `licence-release` | Releases this cluster's licence to move it; writes a release certificate to send to the vendor. |

### Quorum mode and requests

```sh
soor-dr admin quorum <admin options> [--off] [--slow-track-days 7] [--approvals 0]
soor-dr admin requests --dr ... --dr-id ...
soor-dr admin approve <admin options> --id <request ID>
soor-dr admin cancel <admin options> --id <request ID>
soor-dr admin object <admin options> --id <request ID> --note <text>
```

| Command | Notes |
|---|---|
| `quorum` | Turns Quorum mode on (needs at least 3 admins, and approval) or off (`--off`). `--slow-track-days`: 7 to 30. `--approvals`: approvals needed; 0 is the default formula, and you cannot go below it. |
| `requests` | Lists all requests, open and closed, with their state. |
| `approve` | Approves another admin's request. |
| `cancel` | Cancels a pending request before its slow-track deadline. |
| `object` | Objects to a request, with a note. The admin that a removal targets may only do this. |

## `ca`

The cluster's certificate authority. Agents trust DRs through it.

```sh
soor-dr ca init <admin options> --root-out <root.key> [--replace]
soor-dr ca issue <admin options> --root-key <root.key> [--node <node ID>]
soor-dr ca revoke <admin options> --node <node ID> --serial <hex>
soor-dr ca status --dr <host:7445> --dr-id <node ID>
```

| Command | Notes |
|---|---|
| `init` | Creates the root key file (keep it **offline**), the root certificate and an intermediate certificate for every current DR. Prints the `cluster_fingerprint` for `agent.toml`. `--replace` replaces an existing root (a quorum action in Quorum mode; every agent then needs the new fingerprint). |
| `issue` | Issues or renews DR intermediates: for `--node`, or for every DR without one or within 60 days of expiry. |
| `revoke` | Revokes a certificate by node ID and serial. |
| `status` | Shows the root fingerprint and each DR's intermediate. |

## `agent`

Machines (agents).

```sh
soor-dr agent approve <admin options> --code <code>
soor-dr agent approve-known <admin options>
soor-dr agent revoke <admin options> --node <node ID>
soor-dr agent retire <admin options> --node <node ID> [--keep-snapshots]
soor-dr agent succeed <admin options> --old <node ID> --code <code>
soor-dr agent token-create <admin options> --name <name> --max-uses <n> [--expires-days 7]
soor-dr agent token-revoke <admin options> --token-id <hex>
```

| Command | Notes |
|---|---|
| `approve` | Approves the machine that shows this code (`soor enroll`). Use a DR the machine enrolled with. |
| `approve-known` | Approves every waiting machine that already has snapshots on the DR (machines that backed up before enrolment existed). |
| `revoke` | No DR accepts the machine any more. |
| `retire` | Revokes the machine; its snapshots stay restorable and follow retention, or with `--keep-snapshots` stay until an admin deletes them. |
| `succeed` | A replacement machine: approves the machine showing `--code` as the successor of `--old`. It takes over the old machine's snapshots and retention; the old one is revoked. |
| `token-create` | An enrolment token for mass installs (`soor enroll --token`), printed once. `--max-uses`: machines it may approve, per DR. |
| `token-revoke` | Revokes a token. Machines it approved stay approved. |

## Copies: cold export, seeding, bulk restore

```sh
soor-dr export --data <dir> --to <export dir>              # DR stopped: add to a cold export now
soor-dr recover --data <new dir> --from <export dir>       # DR stopped: rebuild a new DR from a cold export
soor-dr seed import --data <dir> --from <disk dir> [--admin 127.0.0.1:7446]
soor-dr restore --data <dir> --snapshot <id> --to-disk <disk dir> [--admin 127.0.0.1:7446]
```

| Command | Notes |
|---|---|
| `export` | Adds every chunk and log entry to an export folder (for example on a disk you take offline, or a mounted S3 or tape store). Each run adds what is new. |
| `recover` | Rebuilds a freshly initialised DR from a cold export (`init` first). |
| `seed import` | Imports a seed disk written by `soor seed export`. Every chunk is checked; damaged ones are listed; snapshots are committed when complete. |
| `restore` | Writes a snapshot to a portable disk, for a machine to restore with `soor restore --from-disk`. For restores too big for the network. |

## `alert test`

Sends a test alert from this DR to every webhook target, or to one:

```sh
soor-dr alert test --data <dir> [--target <name>] [--admin 127.0.0.1:7446]
```
