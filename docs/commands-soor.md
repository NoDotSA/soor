# `soor` commands (the agent)

`soor` runs on every machine you back up. Run it as root on Linux and in
an administrator terminal on Windows. Every command that reads the
configuration accepts `--config <file>` (default: the system file, see
[Agent configuration](agent-config.md)). Commands with `--json` print a
machine-readable result for scripts.

| Command | What it does |
|---|---|
| [`config check`](#soor-config-check) | Check `agent.toml` |
| [`init`](#soor-init) | Set up this machine |
| [`key ...`](#soor-key) | The repository key: create, import, fetch, show, rotate |
| [`enroll`](#soor-enroll) | Ask the cluster to admit this machine |
| [`backup`](#soor-backup) | Back up now |
| [`snapshots`](#soor-snapshots) | List this machine's snapshots |
| [`restore`](#soor-restore) | Restore files, folders, snapshots or a database |
| [`verify`](#soor-verify) | Test that a snapshot restores |
| [`run`](#soor-run) | Run the agent in the foreground, on schedule |
| [`install`](#soor-install) | Install the agent as a service |
| [`doctor`](#soor-doctor) | Check the setup and print fixes |
| [`ui`](#soor-ui) | A local viewer to browse and restore any machine's backups |
| [`diag bundle`](#soor-diag-bundle) | One file for support |
| [`self ...`](#soor-self) | Updates of this program and rollback |
| [`seed export`](#soor-seed-export) | Write the first backup to a portable disk |

## `soor config check`

Checks the configuration file and prints what the agent understood.

```sh
soor config check [--file <file>] [--json] [--allow-unknown]
```

| Option | Meaning |
|---|---|
| `--file <file>` | The file to check (default: the system file). |
| `--json` | Machine-readable output. |
| `--allow-unknown` | Report unknown fields as warnings instead of errors. |

Exit code 0: the file is valid. Exit code 1: it has errors; each one is
printed with its line number.

## `soor init`

Sets up this machine: creates the state directory and the node key, and
checks that this machine's clock agrees with the DR's.

```sh
soor init [--config <file>] [--silent]
```

| Option | Meaning |
|---|---|
| `--silent` | Do not ask for confirmation; fail only if the clocks are too far apart. For scripted installs. |

Run it once per machine, before `enroll`.

## `soor key`

The repository key encrypts all backup data of the cluster. One key file
(`keyfile.soor` in the state directory) is shared by all machines; it is
locked by a passphrase and can also be unlocked by a recovery code.

Passphrases come from the terminal, or for scripts from
`SOOR_KEY_PASSPHRASE`; the recovery code from `SOOR_KEY_RECOVERY`.

### `soor key init`

Creates the cluster's key ring. **Run it on the first machine only.**

```sh
soor key init [--config <file>]
```

It asks for a new passphrase, writes the key file, and prints the
**recovery code once**. Keep the recovery code offline. Then an admin
publishes the key file with `soor-dr admin key-publish`, so other machines
can fetch it.

### `soor key import`

Installs a key file copied from another machine.

```sh
soor key import --from <key file> [--recovery] [--config <file>]
```

| Option | Meaning |
|---|---|
| `--from <file>` | The key file to import. |
| `--recovery` | Unlock it with the recovery code instead of the passphrase. |

A raw 32-byte master key from before key files is turned into a new key
file.

### `soor key fetch`

Downloads the key file that an admin published in the cluster, and
unlocks it. Use it on a new machine after `enroll`, or on a machine that
missed a key rotation.

```sh
soor key fetch [--recovery] [--config <file>]
```

### `soor key show`

Shows the key ring: the repository ID, the key IDs, and how the key ring
is stored on this machine.

```sh
soor key show [--json] [--config <file>]
```

### `soor key passphrase`

Changes the key file's passphrase. The recovery code stays the same.

```sh
soor key passphrase [--recovery] [--config <file>]
```

With `--recovery`, it unlocks with the recovery code instead of the old
passphrase (for a forgotten passphrase). After the change, an admin runs
`soor-dr admin key-publish` again so new machines fetch the new file.

### `soor key reencrypt`

After a key leak, and after a rotation with `soor-dr admin key-rotate
--compromise`: re-encrypts every snapshot's chunks with the current key and
swaps the snapshots over, so the leaked key no longer opens what the DRs
store. It reads every chunk and writes it once, so it takes long.

```sh
soor key reencrypt --dr <host:7445> --dr-id <node ID> --admin-key <admin.key> [--agent <node ID>]... [--request]
```

| Option | Meaning |
|---|---|
| `--dr`, `--dr-id` | A DR's peer address and node ID. |
| `--admin-key` | Your admin key file (passphrase: `SOOR_ADMIN_PASSPHRASE` or asked). |
| `--agent <node ID>` | Only these machines (repeat the option). Default: all. |
| `--request` | Submit each swap as a request (Quorum mode). |

Run it on a trusted machine that has the key file.

## `soor enroll`

Asks the cluster to admit this machine. It prints a code, waits for an
admin to approve it, then stores this machine's certificate.

```sh
soor enroll [--no-wait] [--token <token>] [--config <file>]
```

| Option | Meaning |
|---|---|
| `--no-wait` | Print the code and end. Run `soor enroll` again after the approval to fetch the certificate. |
| `--token <token>` | An enrolment token from an admin (`soor-dr agent token-create`): approved at once, no code. |

The admin approves with `soor-dr agent approve --code <code> ...`.

## `soor backup`

Backs up now: one snapshot per priority group, high first.

```sh
soor backup [--only <group>] [--json] [--config <file>]
```

| Option | Meaning |
|---|---|
| `--only <group>` | Only these priority groups: `high`, `normal`, `low`. |
| `--json` | The result as JSON. |

Only changed chunks are sent. When no DR can be reached, the
`[offline] mode` decides what happens.

## `soor snapshots`

Lists this machine's snapshots on its home DR.

```sh
soor snapshots [--json] [--config <file>]
```

## `soor restore`

Restores a snapshot, a folder or single files; or a PostgreSQL database to
a point in time.

```sh
soor restore --snapshot <id|latest> (--target <dir> | --original) [options]
soor restore --database <slot> --target <dir> [--time <t> | --lsn <lsn> | --xid <xid> | --restore-point <name>]
```

| Option | Meaning |
|---|---|
| `--snapshot <id>` | Snapshot ID, a unique prefix of it, or `latest`. |
| `--priority <group>` | With `latest`: the newest snapshot of this priority group. |
| `--path <path>` | Restore only this path, as it was backed up. Repeat for several. Default: everything. |
| `--target <dir>` | Restore under this folder. The original paths are kept below it (`/etc/hosts` → `<dir>/etc/hosts`). |
| `--original` | Restore to the original location. |
| `--existing <mode>` | When a file already exists: `skip` (default), `overwrite`, `keep-both` (the restored file gets a new name), or `overwrite-if-newer`. |
| `--dry-run` | Show what would happen; write nothing. |
| `--yes` | Do not ask before replacing files in the original location. |
| `--numeric-ids` | Set owners by numeric user and group IDs, not by name (for a restore on another system). |
| `--from-disk <dir>` | Read from a portable disk that a DR wrote (`soor-dr restore --to-disk`) instead of from a DR. |
| `--json` | The report as JSON. |

Database restore (`--database <slot>`): restores the newest base backup
before the target into `--target`, and writes the log to replay up to the
target.

| Option | Meaning |
|---|---|
| `--database <slot>` | The database, by its replication slot name in `agent.toml`. |
| `--time <time>` | Replay up to this time, RFC 3339: `2026-12-04T10:00:00Z`. |
| `--lsn <lsn>` | Replay up to this log position, for example `0/5000028`. |
| `--xid <xid>` | Replay up to this transaction ID. |
| `--restore-point <name>` | Replay up to this named restore point. |
| `--wal-dir <dir>` | Where the log to replay is written (default `<target>.wal`). Delete it after PostgreSQL has recovered. |

Without a target, all the log is replayed. Examples:

```sh
# One file from the newest snapshot, next to the original
soor restore --snapshot latest --path /etc/nginx/nginx.conf --target /root/restored

# A whole folder back to its place; ask before replacing
soor restore --snapshot 7f3a --path /srv/www --original --existing overwrite

# See first what a full restore would do
soor restore --snapshot latest --target /mnt/new-disk --dry-run

# A database as it was at 10:00 UTC
soor restore --database soor_main --target /var/lib/postgresql/restore --time 2026-12-04T10:00:00Z
```

Restores keep owners, permissions, ACLs, extended attributes, Windows
security descriptors and alternate data streams. `soor restore` writes
the files itself, so run it as root (Windows: as administrator) to set
owners. Restores that an admin requests (`admin restore-request`) go
through the restore helper, which cannot write outside the allowed
folders.

## `soor verify`

Tests that a snapshot restores: restores a random sample of files (or
everything) into a temporary folder, checks them, and deletes the folder.
The result is logged by the DR.

```sh
soor verify [--snapshot <id|latest>] [--priority <group>] [--sample <n> | --full [--hook <command>]] [--json]
```

| Option | Meaning |
|---|---|
| `--snapshot` | Default `latest`. |
| `--priority` | With `latest`: the newest snapshot of this group. |
| `--sample <n>` | How many files, at random (default 100). |
| `--full` | Restore everything (a restore drill). |
| `--hook <command>` | With `--full`: run this command on the restored folder (in `SOOR_VERIFY_DIR`); it must succeed. |

The service also runs it on the schedule in `[verify]`.

## `soor run`

Runs the agent in the foreground: backs up on schedule until stopped
(Ctrl+C). The service runs the same thing. Use it to test, or under your
own service manager.

```sh
soor run [--config <file>]
```

## `soor install`

Installs the agent as a system service.

```sh
soor install [--print] [--config <file>]
```

| Option | Meaning |
|---|---|
| `--print` | Print the service definition instead of installing it. |

On Linux (systemd) it creates the user `soor`, the units `soor.service`,
`soor-journal.socket`/`.service`, `soor-snapshot.socket`,
`soor-hook.socket`, `soor-restore.socket` (and their `@.service` units),
and starts them. The agent runs unprivileged; the helpers do the
privileged parts. On Windows it installs the service `soor` (account `NT
SERVICE\soor`, with the backup privilege only) and the restore helper
service `soor-restore`, which also has the restore privilege. Run it again when another command
tells you to: for example `soor key init` on Linux stores the key ring as a
systemd credential, which the service receives only after `soor install`.

## `soor doctor`

Checks this machine: configuration, keys, certificate, DRs, clocks, disk
space, permissions and helpers. It prints a fix for each problem.

```sh
soor doctor [--json] [--config <file>]
```

Exit code 1 when a check fails. Run it first when something does not
work.

## `soor ui`

A local viewer in your browser to browse and restore **any** machine's
backups on this computer. It listens on loopback only, reads from a DR
under read grants signed with your admin key, and decrypts here with the
key file.

```sh
soor ui --dr <host:7445> --dr-id <node ID> --key-file <key file> [--admin-key <admin.key>] [--recovery] [--listen 127.0.0.1:0]
```

| Option | Meaning |
|---|---|
| `--dr`, `--dr-id` | A DR's peer address and node ID. |
| `--key-file` | The cluster's key file (passphrase: `SOOR_KEY_PASSPHRASE` or asked). |
| `--recovery` | Unlock the key file with its recovery code instead. |
| `--admin-key` | Your admin key file. Without it, paste grants signed with a passkey in the dashboard. |
| `--listen` | The local address (default: a free port on 127.0.0.1). |

It prints the address to open. Use it to restore files of a machine that
is lost, on a new computer.

## `soor diag bundle`

Writes one file for support: the version, the checks of `soor doctor`,
the configuration without secrets, the names of the state files and the
queued alerts.

```sh
soor diag bundle [--out <dir>] [--include-paths] [--config <file>]
```

Paths are replaced by placeholders unless `--include-paths` is given.
Read the file before you send it.

## `soor self`

This program's own updates.

```sh
soor self update [--config <file>]           # install a pushed update now, if it is this machine's turn
soor self rollback [--config <file>]         # put the previous binary back
soor self install-staged [--config <file>]   # used by the service unit (root), not by hand
```

`rollback` works until new formats are switched on in the cluster
(`soor-dr admin set cluster.formats`).

## `soor seed export`

For a first backup that is too big for the network: writes every group's
first backup, encrypted, to a portable disk. Carry the disk to the DR; an
admin imports it there with `soor-dr seed import` within 30 days.

```sh
soor seed export --to <dir on the portable disk> [--config <file>]
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | The command failed, or a check failed (`doctor`, `config check`) |
| 2 | Wrong command line (unknown option, missing value) |
