# Operations

Daily and emergency tasks. Commands use the placeholders from the other
documents: `<admin options>` means `--dr <host:7445> --dr-id <node ID>
--key admin.key`.

## Daily checks

```sh
sudo soor doctor                                   # on a machine
sudo -u soor-dr soor-dr doctor --data /var/lib/soor-dr   # on a DR
```

Both print a fix for each problem and exit with code 1 when a check fails,
so you can run them from cron or your monitoring. The dashboard shows the
same state for all machines, and its `/metrics` feed Prometheus (see
[`soor-mgmt`](commands-soor-mgmt.md#api-and-metrics)).

## Restores

### Files on a working machine

```sh
sudo soor snapshots                                               # find the snapshot
sudo soor restore --snapshot latest --path /home/ana/report.odt --target /tmp/r --dry-run
sudo soor restore --snapshot latest --path /home/ana/report.odt --target /tmp/r
```

Restore to the original place with `--original` (it asks before it
replaces files, unless `--yes`). `--existing keep-both` keeps both the
current and the restored file.

### An older version

`soor snapshots` lists every snapshot with its time. Pass its ID (or a
unique prefix) to `--snapshot`.

### A machine that is lost

**Option 1: a new machine takes over.** Install the agent on the new
machine with the same `agent.toml`, run `soor init` and `soor enroll`, and
approve it as the successor of the old one:

```sh
soor-dr agent succeed <admin options> --old <old node ID> --code <code>
```

The new machine takes over the old machine's snapshots and retention, and
the old identity is revoked. Then fetch the key and restore:

```sh
sudo soor key fetch
sudo soor restore --snapshot latest --original --yes
```

**Option 2: browse from any computer.** With the key file and your admin
key, `soor ui` opens a local viewer of every machine's backups:

```sh
soor ui --dr <host:7445> --dr-id <node ID> --admin-key admin.key --key-file keyfile.soor
# open the printed http://127.0.0.1:.../ address
```

### Large restores: by disk

When the network is too slow, the DR writes the snapshot to a portable
disk, and the machine restores from it:

```sh
sudo -u soor-dr soor-dr restore --data /var/lib/soor-dr --snapshot <id> --to-disk /mnt/usb    # on the DR
sudo soor restore --from-disk /mnt/usb --snapshot <id> --original                            # on the machine
```

### A restore started by an admin

An admin can ask a machine to restore without logging in to it:

```sh
soor-dr admin restore-request <admin options> --agent <node ID> --snapshot <id> --target /srv/restore
```

The machine must allow it in `agent.toml`: `remote_restore_targets =
["/srv/restore"]` for a target folder, or `allow_remote_original = true`
for the original location.

### A PostgreSQL database to a point in time

```sh
sudo systemctl stop postgresql
sudo soor restore --database soor_main --target /var/lib/postgresql/16/restore --time 2026-12-04T09:59:00Z
```

The command writes the base backup into `--target`, the log into
`<target>.wal`, and sets up the folder to recover (`recovery.signal`).
Start PostgreSQL on the restored folder: it replays the log, stops at the
target, and needs no keys or network for that. Then delete the `.wal`
folder.

## Restore tests

The agent tests a sample every 7 days by itself (`[verify]` in
`agent.toml`). Run one now:

```sh
sudo soor verify                       # 100 random files from the newest snapshot
sudo soor verify --full                # everything (a restore drill)
sudo soor verify --full --hook '/usr/local/bin/check-db.sh'
```

Results are in the DR's log and the dashboard.

## Keys

### Change the key file's passphrase

```sh
sudo soor key passphrase
soor-dr admin key-publish <admin options> --key-file keyfile.soor     # so new machines fetch the new file
```

### Forgotten passphrase

Use the recovery code: `sudo soor key passphrase --recovery` sets a new
passphrase.

### Lost admin key

Another admin adds you again with `admin add`. If no admin is left, use the
recovery admin key (its use is recorded in the log and the audit log,
where every admin sees it):

```sh
soor-dr admin keygen --out new-admin.key
soor-dr admin show-key --key new-admin.key
soor-dr admin recover --dr <host:7445> --dr-id <node ID> --recovery-code '<recovery admin key>' --public-key <public key> --name admin
soor-dr admin rotate-recovery <admin options>        # with the new key: a new recovery key
```

### Rotate the repository key

Regular rotation (new data uses a new key; old snapshots stay readable):

```sh
soor-dr admin key-rotate <admin options> --key-file keyfile.soor
```

After a **suspected leak** of the key file and its passphrase:

1. Revoke the machine that leaked it: `soor-dr agent revoke <admin options> --node <node ID>`.
2. Rotate with `--compromise`: `soor-dr admin key-rotate <admin options> --key-file keyfile.soor --compromise`.
3. Re-encrypt the old snapshots, on a trusted machine:
   `soor key reencrypt --dr <host:7445> --dr-id <node ID> --admin-key admin.key`.

After step 3 the leaked key no longer opens the snapshots on normal DRs.
An immutable DR keeps the old copies of re-encrypted snapshots pinned
(it never deletes data early), so the leaked key still opens those copies
until retention removes the snapshots. See
[internals/crypto.md](internals/crypto.md#re-encryption-after-a-leak).

## Machines

| Task | Command |
|---|---|
| Approve a new machine | `soor-dr agent approve <admin options> --code <code>` |
| Many new machines | `soor-dr agent token-create <admin options> --name <name> --max-uses 50`, then `soor enroll --token <token>` on each |
| Replace a machine | `soor-dr agent succeed <admin options> --old <node ID> --code <code>` |
| A machine is gone for good, keep its backups | `soor-dr agent retire <admin options> --node <node ID> [--keep-snapshots]` |
| A machine is stolen | `soor-dr agent revoke <admin options> --node <node ID>`; then consider a key rotation with `--compromise` |
| Delete one snapshot | `soor-dr admin delete-snapshot <admin options> --id <id> --reason '<why>'` |
| A retention change waits | `soor-dr admin approve-retention <admin options>`, then `--series <hex>` to approve |

## DRs and disks

### A disk fails

The DR keeps working: erasure coding rebuilds the missing pieces from the
other disks, and scrubbing repairs what it finds. Replace the disk, then:

```sh
sudo -u soor-dr soor-dr disk add --data /var/lib/soor-dr /srv/disk3/soor
sudo -u soor-dr soor-dr disk list --data /var/lib/soor-dr
```

Add the new path to `ReadWritePaths=` of the service and restart it.

### A DR is lost

With two or more DRs, machines go on with the others. To replace it,
create a new DR, join it to the cluster, and remove the lost one; the new
DR copies the data from the others:

```sh
soor-dr admin remove-dr <admin options> --node <lost node ID> --reason 'disk controller failed'
# new DR: init, cluster token / join / approve, ca issue (see Cluster setup)
```

With only one DR, rebuild it from a cold export:

```sh
sudo -u soor-dr soor-dr init --data /var/lib/soor-dr
sudo -u soor-dr soor-dr recover --data /var/lib/soor-dr --from /mnt/export
```

### A DR moves to a new address

```sh
soor-dr admin set-address <admin options> --node <node ID> --address <new host:7445>
```

Update the `[[dr]]` addresses in `agent.toml` on the machines, and the
`[[cluster.dr]]` entries in `mgmt.toml`.

### Certificates

`soor-dr doctor` warns before a DR's certificate expires. Renew with the
root key (offline otherwise):

```sh
soor-dr ca issue <admin options> --root-key root.key
soor-dr ca status --dr <host:7445> --dr-id <node ID>
```

## Updates

Programs install updates that admins publish, signed by the SOOR release
key; a binary refuses any update without that signature.

```sh
# 1. Publish each component and platform from the signed release files
soor-dr admin update-publish <admin options> --file soor-dr-1.2.0-linux-x86_64 --sig soor-dr-1.2.0-linux-x86_64.minisig
soor-dr admin update-publish <admin options> --file soor-1.2.0-linux-x86_64     --sig soor-1.2.0-linux-x86_64.minisig
soor-dr admin update-publish <admin options> --file soor-1.2.0-windows-x86_64.exe --sig soor-1.2.0-windows-x86_64.exe.minisig

# 2. Start the rollout
soor-dr admin set <admin options> --name update.version --value 1.2.0
soor-dr admin set <admin options> --name update.soak_days --value 7     # optional: days between DRs
```

DRs update one at a time, in node ID order, each after the previous one
has run the new version for the soak period. Machines follow once every
DR runs it. `soor self update` installs a machine's update at once when it
is its turn.

To go back: `soor self rollback` on a machine, `soor-dr rollback --data
<dir>` on a DR. This works until new formats are switched on with
`admin set --name cluster.formats`.

Turn pushed updates off: `auto_update = false` in `agent.toml`, and
`--no-auto-update` for `soor-dr serve`. Then update with the packages.

## Alerts

DRs send alerts (for example failed or missed backups and disk problems)
to webhooks:

```sh
soor-dr admin alert-target-add <admin options> --id ops --url https://hooks.example.com/soor --min-severity warning --quiet 22:00-07:00
sudo -u soor-dr soor-dr alert test --data /var/lib/soor-dr --target ops
```

The command prints the shared secret once (or reads it from the variable
that `--secret-env` names). Each request body is signed with it; check the
signature in your receiver. `--quiet` holds non-critical alerts during
those hours. Remove a target with `admin alert-target-remove --id ops`.

## Quorum mode

With 3 or more admins, turn Quorum mode on so no single admin key can do
damage alone:

```sh
soor-dr admin quorum <admin options> --slow-track-days 7
```

Then sensitive actions are requests:

```sh
soor-dr admin delete-snapshot <admin options> --id <id> --reason 'customer request 1182' --request
soor-dr admin requests --dr <host:7445> --dr-id <node ID>
soor-dr admin approve <admin options> --id <request ID>           # another admin
soor-dr admin object  <admin options> --id <request ID> --note 'not agreed'
soor-dr admin cancel  <admin options> --id <request ID>
```

A request that gets enough approvals runs at once. One that does not runs
after the slow-track period, unless it is cancelled; every admin sees it
in the meantime.

## Legal deletion

When the law requires that data is deleted (also from immutable DRs):

```sh
soor-dr admin legal-delete <admin options> --id <id>,<id> --reference 'case 2026-114' --reason 'erasure request'
```

It runs on every DR after 24 hours, at most 10 snapshots a day, and stays
in the log with its reference.

## Moving data in bulk

| Task | Commands |
|---|---|
| First backup of a big machine without the network | `soor seed export --to /mnt/usb` on the machine; `soor-dr seed import --data /var/lib/soor-dr --from /mnt/usb` on the DR within 30 days |
| An offline copy of everything | `soor-dr serve ... --export-to /mnt/export` (daily), or `soor-dr export --data <dir> --to /mnt/export` with the DR stopped |
| Rebuild a DR from that copy | `soor-dr recover --data <new dir> --from /mnt/export` |

## Support

```sh
sudo soor diag bundle --out /tmp
```

It writes one file with the version, the doctor checks, the configuration
without secrets and the queued alerts; paths are replaced by placeholders.
Read it before you attach it to an issue.
