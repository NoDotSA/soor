# Troubleshooting

This document lists the problems you can meet with SOOR, the messages the
programs show, what they mean and what to do. Find your message with your
browser's or editor's search. Most messages are quoted exactly; a part in
`<angle brackets>` changes from case to case.

Commands use the placeholders from the other documents. `<admin options>`
means `--dr <host:7445> --dr-id <node ID> --key admin.key`. See
[`soor` commands](commands-soor.md), [`soor-dr` commands](commands-soor-dr.md)
and [`soor-mgmt` commands](commands-soor-mgmt.md).

## Contents

- [First steps](#first-steps)
- [How to read a message](#how-to-read-a-message)
- [Install and start](#install-and-start)
- [Init and clock](#init-and-clock)
- [Enroll and approval](#enroll-and-approval)
- [Keys and passphrases](#keys-and-passphrases)
- [Backup](#backup)
- [Restore](#restore)
- [PostgreSQL](#postgresql)
- [DR and disks](#dr-and-disks)
- [Cluster and replication](#cluster-and-replication)
- [Admin actions and Quorum mode](#admin-actions-and-quorum-mode)
- [Licence](#licence)
- [Certificates](#certificates)
- [Updates](#updates)
- [Dashboard and passkeys](#dashboard-and-passkeys)
- [Alerts](#alerts)
- [Windows](#windows)
- [Linux](#linux)
- [Interrupted operations, crashes and power loss](#interrupted-operations-crashes-and-power-loss)
- [Limits](#limits)
- [Exit codes](#exit-codes)

## First steps

1. Run the checks. Each one prints `ok`, `WARN` or `FAIL`, and a `fix:`
   line for each problem.

   ```sh
   sudo soor doctor                                          # on a machine
   sudo -u soor-dr soor-dr doctor --data /var/lib/soor-dr    # on a DR
   ```

2. Read the log.

   | Program | Where the log is |
   |---|---|
   | Agent on Linux | `sudo journalctl -u soor` |
   | Agent on Windows | `C:\ProgramData\soor\state\logs\soor.log` (the older part is `soor.log.1`; each file is at most 10 MiB) |
   | DR | `sudo journalctl -u soor-dr` |
   | `soor-server` | `sudo journalctl -u soor-server` |
   | Dashboard | `sudo journalctl -u soor-mgmt`, or the terminal of `soor-mgmt serve` |

   For more detail, set `RUST_LOG=debug` in the environment of the
   program and start it again.

3. Check the versions: `soor --version`, `soor-dr --version`,
   `soor-server --version`. `soor-dr doctor` lists other releases in the
   cluster.

4. For support, write a bundle: `sudo soor diag bundle --out /tmp`. Read
   it before you send it. See [`soor diag bundle`](commands-soor.md#soor-diag-bundle).

### What `soor doctor` checks

| Check | `FAIL` or `WARN` text | What to do |
|---|---|---|
| `config` | The first error of the file | `soor config check --file <file>` shows every problem with its line |
| `state` | `no state directory` | `sudo soor init` |
| `disk space (state)`, `disk space (offline cache)` | `FAIL` below 100 MiB free, `WARN` below 1 GiB: `<n> MiB free at <path>` | Free space on that disk |
| `key ring` | `missing` | `sudo soor key import --from <key file>`, or `sudo soor key fetch` after you enroll |
| `key ring` | `WARN kept in an owner-only file (no sealing on this system)` | With systemd 250 or later: run `soor key import` again as root, then `soor install` |
| `identity` | The error | `sudo soor init` |
| `certificate` | `not enrolled` | `sudo soor enroll` |
| `certificate` | `FAIL` below 14 days, `WARN` below 30 days: `expires in <n> days` | It renews at the next connection to a DR. Check that the machine is still approved and that a DR is reachable. |
| `permissions` (Linux) | `WARN cannot read every file` | Back up through the service (`soor install`) |
| `change journal helper`, `snapshot helper` (Linux) | `WARN <socket> missing` | `sudo soor install` sets up the helpers |
| `time sync` | `WARN the system clock is not synchronised` | Linux: `sudo timedatectl set-ntp true`. Windows: start the Windows Time service. |
| `DR <address>` | `FAIL` with the connection error | Check the address, that the DR runs, and that port 7443 is open |
| `DR <address>` | `FAIL clocks differ by <n> s` (more than 300 s) | Fix the time here or on the DR |
| `DR <address>` | `WARN ... clocks differ by <n> s` (more than 5 s) | Turn on NTP on both sides |
| `alerts` | `WARN <n> alert(s) not yet sent` | They go out when a DR (or the `[alerts]` webhook) answers |
| `update` | `WARN an update is staged` | Restart the service to install it |

### What `soor-dr doctor` checks

| Check | `FAIL` or `WARN` text | What to do |
|---|---|---|
| `data directory` | `FAIL <dir> is not initialized` | `soor-dr init --data <dir>` |
| `data directory` | `WARN readable by other users` | `chmod 700 <dir>` |
| `disk <path>` | `FAIL` with the error | Check that the disk is mounted |
| `disk <path>` | `WARN <n> MiB free` (below 1 GiB) | Add a disk (`soor-dr disk add`) or free space |
| `disks` | `FAIL` with the error | Fix `disks.toml` in the data directory |
| `DR service` | `FAIL` with the error | `sudo systemctl start soor-dr`, then read its log |
| `cluster` | `WARN this DR is in no cluster` | `soor-dr cluster init` on the first DR, `cluster join` on the others |
| `redundancy` | `WARN a single DR` | Join a second DR, so a lost DR loses no backups |
| `replication` | `WARN catching up with peers (<n> entries behind); agents are refused meanwhile` | Check the network to the other DRs |
| `replication` | `WARN <n> log entries behind` | It catches up at the next pull (every 2 minutes) |
| `versions` | `WARN other releases in use: ...` | Update them: DRs first, then agents |
| `licence` | `WARN expired, within its 30-day grace period` | Install a new licence |
| `licence` | `WARN <n> agents in use, <m> allowed: new approvals are blocked` | Retire machines, or install a larger licence |
| `restore tests` | `WARN <n> machine(s) failed their latest restore test` | `soor-dr cluster status --admin 127.0.0.1:7446` shows which ones |

When a check fails, `soor-dr doctor` ends with `soor-dr: cluster: a check
failed` and exit code 1.

## How to read a message

Each program puts its name first:

```text
soor: <message>
soor-dr: <message>
soor-mgmt: <message>
soor-server: <message>
```

When a DR refuses a request, the agent shows the DR's answer like this:

```text
soor: DR dr1.example.com:7443: code: 'The caller does not have permission to execute the specified operation', message: "the agent is not approved, or was revoked"
```

The text after `message:` is the reason. This document quotes that part.
Admin commands show a DR's refusal as `soor-dr: peer DR: <reason>`.

### "transport error"

`transport error` means the connection did not work. The program does not
show why. Possible causes:

- The address or port is wrong, or the name does not resolve.
- The DR does not run, or a firewall blocks the port.
- The connection took more than the timeout (agents: 5 s; admin commands
  and the dashboard: 10 s).
- The `--dr-id` (or `node_id` in `mgmt.toml`) is not the ID of the DR at
  that address. The TLS check refuses the DR.
- On an agent: `cluster_fingerprint` is not the fingerprint of this
  cluster's root certificate, or the DR has no intermediate certificate
  yet, or the DR was removed from the cluster.

Admin commands show it as `soor-dr: gRPC server: transport error`, also
when the problem is on the client side. Check, in this order:

```sh
nc -vz <host> 7445                                   # does the port answer?
soor-dr cluster status --data <dir> --admin 127.0.0.1:7446   # on the DR: its node ID and address
```

## Install and start

| Message | Meaning | What to do |
|---|---|---|
| `soor: <state dir> not found; run soor init first` | The machine is not set up. | `sudo soor init` |
| `soor: the configuration is invalid; run soor config check` | `agent.toml` has errors. The lines before it show each error with its line number. | `soor config check`, fix the file. See [Agent configuration](agent-config.md). |
| `error: <file>: cannot read <file>: ...` | The configuration file is missing or not readable. | Create it, or pass `--config <file>`. |
| `missing config_version (this agent supports 1)` | The file has no `config_version`. | Add `config_version = 1`. |
| `config_version <n> is newer than this agent supports (1–1)` | A newer agent wrote this file. | Update the agent, or use a file for this version. |
| `no [[dr]] address configured` | No `[[dr]]` table. | Add at least one `[[dr]]` with `address = "<host>:7443"`. |
| ``no `cluster_fingerprint` in the configuration: set it to what `soor-dr admin ca-init` printed`` | The agent does not know which cluster to trust. | Copy the fingerprint that `soor-dr ca init` printed into `cluster_fingerprint`. |
| `cluster_fingerprint must be 64 hex characters (as soor-dr ca init prints it)` | The value is wrong. | Copy it again. |
| `insecure_dev: plaintext to DRs, which are not authenticated; development only` | Warning. Data goes without TLS. | Never use it outside tests. |
| `soor-dr: <dir> is not initialized; run soor-dr init first` | The data directory has no node key. | `sudo -u soor-dr soor-dr init --data <dir>` |
| `soor-dr: <dir> is already initialized` | `init` on a used directory. | Nothing to do, or use an empty directory. |
| `soor-dr: <dir>/... is not a valid node key file` | The node key file is damaged. | Restore it from a backup of the DR host. A new key is a new DR: join it again. |
| `soor-dr: <dir>: Address already in use (os error 98)` | A port of `serve` is taken (another DR, or an old process). The path in the message is the data directory, not the port. | `sudo ss -ltnp` shows who holds 7443 to 7446. Stop it, or change `--listen`, `--peer-listen`, `--data-listen`, `--admin-listen`. |
| `soor-dr: cluster: the admin service only listens on loopback` | `--admin-listen` is not a loopback address. | Use `127.0.0.1:<port>`. |
| `soor-dr: index database error: Database already open. Cannot acquire lock.` | Another `soor-dr` process uses the same data directory. | Stop the other process. Local commands that need a stopped DR (`cluster init`, `cluster join`, `export`, `recover`, `cluster status` without `--admin`) cannot run while the DR runs. |
| `soor: state database: Database already open. Cannot acquire lock.` | Another `soor` process (the service, or a second `soor backup`) uses the state directory. | Wait for it, or stop the service for this command. |
| `soor-dr: peer 127.0.0.1:7446: is the DR running? (no admin secret yet)` | The local command cannot read the DR's admin secret: the DR never started, or you run as another user. | Run as the DR's user: `sudo -u soor-dr soor-dr ...`. Start the DR first. |
| `soor-dr: peer 127.0.0.1:7446: is the DR running? (<reason>)` | The DR does not answer on its admin port. | `sudo systemctl status soor-dr`; check `--admin`. |
| `soor-server: no DR in <dir>: run soor-server init --data <dir> first` | `soor-server serve` found no DR. | `soor-server init --data <dir>` (exit code was 2). |
| `soor-server: --data is required`, `--peer-listen must be host:port`, `<option> needs a value` | Wrong `serve` options. | See `soor-server serve --help`. |
| `soor-server: the dashboard stopped (exit code <n>); the DR keeps running` | The dashboard part failed (bad `mgmt.toml`, port 8443 taken). Backups go on. | Read the line before it, fix the cause, restart the service. |
| `soor-helper is only needed on Linux` | `soor-helper` started on another system. | Nothing to do. |
| `insecure development mode: plaintext gRPC, caller identities are not verified` | Log warning of `soor-dr serve --insecure-dev`. | Development only. |

## Init and clock

`soor init` compares this machine's clock with the first DR that answers:

```text
home DR:     dr1.example.com:7443
local time:  2026-12-13 10:00:00.000 +03:00
DR time:     2026-12-13 10:00:01.250 +03:00
difference:  -1250 ms (large)
warning: enable time sync: `timedatectl set-ntp true`
Are both times correct? [y/N]
```

| Difference | Verdict | Effect |
|---|---|---|
| less than 1 s | `ok` | None |
| 1 s to 300 s | `large` | A warning; backups work |
| more than 300 s | `too large` | `init` fails; the DR refuses backup sessions |

| Message | Meaning | What to do |
|---|---|---|
| `soor: the clocks differ by <n> ms (more than 300 s); fix the time on this machine or the DR` | The clocks are too far apart. `init`, `backup` and `run` stop. | Linux: `sudo timedatectl set-ntp true`. Windows: `w32tm /config /syncfromflags:manual /manualpeerlist:pool.ntp.org /update`, then `w32tm /resync`. Check the DR's clock too. |
| `soor: the clock check was not confirmed` | You did not answer `y`. | Run `soor init` again and answer `y` when both times are right. For scripts: `soor init --silent`. |
| `the agent's clock differs from the DR's by more than 300 s` | The DR refuses a backup session. | Fix the clocks, then back up again. |
| `soor: cannot reach any DR: <address>: <reason>; ...` | `init` needs one DR for the clock check. | See ["transport error"](#transport-error). |
| `cannot restrict access to <path>: <reason>` | The state directory or a key file cannot be made owner-only. | Run as root (Linux) or as an administrator (Windows). Check that the file system supports permissions. |

Clock problems between DRs are in [Cluster and replication](#cluster-and-replication).
Clock problems with signed actions are in [Admin actions and Quorum mode](#admin-actions-and-quorum-mode).

## Enroll and approval

`soor enroll` prints a code and waits. It asks the DR every 3 s. The
request waits on that DR for 24 hours.

```text
node id: <64 hex>
enrollment code: 1234-5678
on DR dr1.example.com:7443 run: soor-dr agent approve --code 12345678
```

The admin must approve on a DR the machine enrolled with (the address in
the output). Other DRs do not know the code.

| Message | Meaning | What to do |
|---|---|---|
| `soor: enrollment: the request expired; run soor enroll again` | Nobody approved within 24 hours. | `sudo soor enroll` again; approve the new code. |
| `soor: enrollment: an admin revoked this machine` | The machine is revoked. It cannot enroll again under the same identity. | If this is a mistake: an admin gives the machine a new identity as successor. Move `node.key`, `node.crt`, `issuer.crt` out of the state directory, run `soor init` and `soor enroll`, then `soor-dr agent succeed <admin options> --old <old node ID> --code <code>`. |
| `soor: enrollment: the DR did not approve the token` | The token enrollment did not end approved. | Check the token; see the next rows. |
| `the token is unknown, revoked, expired or used up` | The enrollment token does not work on this DR. Each DR counts `--max-uses` by itself. | `soor-dr agent token-create <admin options> --name <name> --max-uses <n>` makes a new one. |
| `the token signature is wrong` | The token string is damaged. | Copy the whole `soortk1-...` string again. |
| `soor: enrollment: malformed enrollment token` | The string is not a token. | Copy the whole `soortk1-...` string. |
| `this machine is already known; an admin must approve it` | A token never admits a machine that the cluster knew before (also a revoked or retired one). | Enroll without the token; an admin approves the code. |
| `too many agents are waiting for approval` | 1,000 requests wait on this DR. | Approve or let them expire (24 hours); use enrollment tokens for mass installs. |
| `a hostname of 1 to 255 printable characters` | The host name is not usable. | Set a normal host name. |
| `this DR has no intermediate certificate yet` | The DR cannot issue certificates. | An admin runs `soor-dr ca issue <admin options> --root-key root.key`. See [`ca`](commands-soor-dr.md#ca). |
| `enrollment needs TLS` | The DR runs with `--insecure-dev`. | Run the DR without it. |
| `soor: enrollment: the DR sent a bad certificate: certificate: <reason>` | The certificate does not chain to `cluster_fingerprint`, or is not valid now. | Check `cluster_fingerprint` and the clock. |
| `soor: enrollment: the certificate is not for this machine` | The DR sent a certificate for another key. | Report it; the DR is faulty or not trusted. |
| `soor: enrollment: the DR presented no certificate` | The connection had no DR certificate. | Check that the address is a DR's agent port (7443). |
| `this agent is not enrolled: run soor enroll` | A backup without a certificate. | `sudo soor enroll` |
| `the agent is not approved, or was revoked` | The certificate is valid, but the machine is not (or no more) approved. | Ask an admin. A replacement machine needs `soor-dr agent succeed`. |
| `the certificate was revoked` | An admin revoked this certificate. | Ask an admin. |
| `the certificate's issuer is not a current DR` | The DR that issued this machine's certificate left the cluster. | `sudo soor enroll` gets a new certificate (renewal also works while the machine is approved). |
| `soor: enrollment: the DR no longer approves this machine` | Certificate renewal: the machine is no longer approved. | Ask an admin. |
| Admin: `no agent is waiting with that code` | The code is wrong, expired, or waits on another DR. | Use the DR named in the agent's output; check the code. |
| Admin: `<n> agents in use, the free tier allows 3: install a licence` | The licence limit is reached. | See [Licence](#licence). |

Edge cases:

- Two machines that show the **same** code on one DR: the DR refuses the
  code. Let one of them enroll again.
- The agent is stopped while it waits: the request stays on the DR. Run
  `soor enroll` again; it shows the same code, or stores the certificate
  if the admin approved in the meantime. `soor enroll --no-wait` prints the
  code and ends.

## Keys and passphrases

| Message | Meaning | What to do |
|---|---|---|
| `soor: no master key at <path>; run soor key init on the first machine and soor key import on the others` | This machine has no key ring. | First machine of the cluster: `soor key init`. Other machines: `soor key fetch` (after `enroll`), or `soor key import --from <key file>`. |
| `soor: key: wrong passphrase` | The passphrase does not open the key file. | Type it again; check `SOOR_KEY_PASSPHRASE`. Forgot it: `soor key passphrase --recovery`. |
| `soor: key: a passphrase has 12 to 1,024 characters` | A new passphrase is too short or too long. | Choose 12 to 1,024 characters. |
| `soor: key: the passphrases differ` | The two entries of a new passphrase differ. | Type it again. |
| `soor: key: malformed recovery code checksum (typo?)` | The recovery code has a typo. | Type it again. |
| `soor: key: malformed a recovery code has 56 characters` | The recovery code is too short or too long. | Type all 56 characters. |
| `soor: key: malformed key file version (a newer SOOR wrote it?)` | A newer version made the key file. | Update the agent. |
| `soor: key: malformed not a key file`, `malformed key file length`, `malformed key file does not match its ID` | The file is not a key file, or it is damaged. | Use another copy of the key file. |
| `soor: key: malformed key file of another repository` | The key file belongs to another cluster's repository. | Use the right key file. |
| `soor: key: the cluster's key file belongs to another repository than this machine's key ring` | `soor key fetch` found a key file of another repository than the key ring here. | Check that the machine is in the right cluster. Do not mix repositories. |
| `soor: key: no key file is published in this cluster (soor-dr admin key-publish)` | Nobody published the key file. | An admin runs `soor-dr admin key-publish <admin options> --key-file keyfile.soor`. |
| `soor: <path> already exists` | `key init` or `key import` on a machine that has a key ring. | Nothing to do. `soor key show` shows the ring. |
| `alert: the cluster has newer keys that were not sent to this machine; run soor key fetch` | A key rotation happened, and this machine did not get the new key. | `sudo soor key fetch` |
| `soor: key: the DR sent key <id> as key <n>` | A key delivery does not match. | Report it; run `soor key fetch`. |
| `soor: key: the key ring is sealed with systemd credentials: run this as root, or through the soor service` | Linux: only root or the service can open the key ring. | Run the command with `sudo`. |
| `soor: key: the key ring is <sealing> on another system` | The state directory was copied from another machine. The sealed ring opens only where it was sealed. | `sudo soor key import --from <key file>` on this machine. |
| `soor: key: the sealed key ring is damaged`, `the key ring updates file is damaged` | A key ring file in the state directory is damaged. | `sudo soor key import --from <key file>` (or `soor key fetch`). |
| `systemd-creds encrypt failed; keeping the key ring in an owner-only file` | Log warning (Linux). Sealing did not work. | Use systemd 250 or later and run `soor key import` as root, then `soor install`. |
| `soor-dr: admin: wrong passphrase` | The admin key file passphrase is wrong. | Type it again; check `SOOR_ADMIN_PASSPHRASE`. A lost admin key: see [Lost admin key](operations.md#lost-admin-key). |
| `soor-dr: admin: malformed not an admin key file` | You passed another kind of key file to `--key`. | Use the file from `soor-dr admin keygen`. |
| `soor-dr: admin: key file: wrong passphrase` | `key-publish` or `key-rotate`: the passphrase of the repository key file (`--key-file`) is wrong. | Type it again; check `SOOR_KEY_PASSPHRASE`. |
| `soor-dr: admin: this is not the cluster's root key file` | `ca issue` with a wrong `--root-key`. | Use the root key file from `ca init`. |
| `soor-dr: admin: the cluster's key ring is at key <n>, this key file at key <m>: use the current key file` | `key-publish` with an old key file. | Publish the key file that has the newest key. |
| `soor-dr: admin: the cluster already has another repository's key file` | `key-publish` of a key file of another repository. | Use this cluster's key file. |
| `soor-dr: admin: this key file already has rotated keys; publish needs the first key file` | The first publish needs a key file without rotations. | Publish the original key file. |
| `the key ring update does not follow the published key ring (another repository, or not the next key ID)` | A rotation does not fit the published ring. | Rotate with the current, published key file. |
| `soor: <n> snapshots could not be re-encrypted; run it again` | `soor key reencrypt` did not finish every snapshot. | Run it again; it skips done snapshots. |
| `soor: copies re-sealed earlier in this run are not on the DR; run it again` | Data changed on the DR during `reencrypt`. | Run it again. |

**Without the key file or its recovery code, nobody can read the
backups.** There is no other way back. Keep both in two safe places.

## Backup

### Connection and DR state

| Message | Meaning | What to do |
|---|---|---|
| `soor: cannot reach any DR: <address>: <reason>; ...` | No DR in `[[dr]]` answered. The agent tries them in order. | See ["transport error"](#transport-error). With `[offline] mode = "cache"`, the backup goes into the offline cache instead. |
| `no DR reachable; backing up into the offline cache` | Log (mode `cache`). | Nothing; the cache is sent when a DR answers. |
| `alert: no DR reachable; this run is skipped (offline mode alert)` | Mode `alert`: the run is skipped and an alert is raised. | Fix the network. |
| `no DR reachable; changes are picked up when one returns` | Mode `track`: the service tries again later (1 minute, doubling, at most 15 minutes). | Fix the network. |
| `soor: the offline cache is full (<n> bytes); the backup waits for a DR` | The offline cache reached `cache_max_gb` (default 50). | Make a DR reachable, or raise `cache_max_gb`. |
| `the DR is too full to accept new data of this priority` | The DR's disks are fuller than the pause level for this priority group (high 100 %, normal 95 %, low 90 %). | Add a disk on the DR, or delete snapshots. The service tries again later. |
| `the DR is full; changes are picked up when it has room` | Log of the service for the same case. | As above. |
| `this DR is catching up with its peers; try another DR or later` | The DR lags more than 1,000 log entries behind its peers, or has not caught up for 15 minutes. It refuses agents meanwhile. | List more than one DR in `[[dr]]`. Check the network between the DRs. |
| `the DR is shutting down` | The DR stops (restart, update). | Try again. |
| `session limit reached for this agent` | More than 8 open upload sessions for this machine on this DR. | Wait; sessions end after 24 hours. Do not run many `soor backup` at once. |
| `soor: previous session <id> expired; starting a new one` | The run resumes after more than 24 hours. | Nothing. Data already on the DR is not sent again. |
| `<n> referenced chunks are not stored` | The commit refers to chunks the DR does not have. | Run the backup again. |
| `chunks vanished from the DR during the backup` | Cleanup on the DR deleted chunks the run used. | Run the backup again. If it repeats, raise `--cleanup-grace-hours` (more than twice the longest backup). |
| `soor: the DR rejected <n> chunks` | The DR refused damaged chunks. | Run again; if it repeats, run `soor doctor` and check the machine's memory and disk. |
| `a snapshot with this ID already exists` | A commit was sent twice. | Nothing; the first one counts. |
| `alert: a snapshot kept offline refers to data the DR no longer has; dropped` | An old cached snapshot cannot be completed. | The next backup sends the data again. |

### Files and snapshots

| Message | Meaning | What to do |
|---|---|---|
| `alert: snapshot is partial, more than 1% of entries could not be read` | More than 1 % of the files could not be read. The snapshot is kept and marked partial. | Read the log for the skipped files. Check permissions; run through the service. |
| `soor: snapshot (set snapshot = "auto" to read live files instead): <reason>` | The folder needs a file system snapshot (`snapshot = "required"`), and it failed. | Fix the cause (see [Linux](#linux), [Windows](#windows)), or set `snapshot = "auto"`. |
| `alert: no VSS snapshot; reading live files (snapshot = auto)` | Windows: no VSS snapshot; files are read live. | Run as an administrator or in Backup Operators. |
| `soor: pre hook: <command> failed: exit status: <n>` | A pre hook failed. The group is not backed up. | Fix the hook; test it by hand. |
| ``soor: pre hook: `<command>` was stopped after <n> s`` | A pre hook took longer than `hooks.timeout` (default 10 minutes). | Make it faster, or raise `timeout`. |
| ``soor: pre hook: `<command>` did not start: <reason>`` | The command does not exist or cannot run. | Use a full path. |
| `alert: post hook failed` | A post hook failed. The snapshot is kept. | Fix the hook. Post hooks that did not run after a crash run at the next backup. |
| `alert: runs keep overlapping; use a longer interval or more resources` | 3 runs in a row were still busy when the next was due. | Use a longer schedule, or more CPU, memory or bandwidth (`[limits]`). |
| `run was still busy when the next was due; skipped` | One run was skipped. | As above if it repeats. |
| `soor: unknown priority <name>` | `--only` takes `high`, `normal` or `low`. | Fix the option. |
| `encoded tree is <n> bytes, over the maximum chunk size` | One folder level has too many entries for one chunk (4 MiB). | Split the folder. |
| `a single catalogue entry encodes to <n> bytes, over the maximum chunk size` | One file has metadata (for example extended attributes or a security descriptor) larger than 4 MiB. | Remove or shrink that metadata. |
| `file cache dropped after a key rotation: files are read and sealed again with the current key` | Log after a key rotation. The next backup reads every file. | Nothing; it takes longer once. |
| `data lane unavailable; using gRPC` | Port 7444 is not reachable; data goes over port 7443, slower. | Open 7444 (TCP and UDP) from the machines to the DR, with `--data-listen 0.0.0.0:7444`. |
| `learned of removed DRs; they are refused from now on` | Log. A DR was removed from the cluster. | Remove its `[[dr]]` from `agent.toml`. |

## Restore

| Message | Meaning | What to do |
|---|---|---|
| `soor: no snapshot <which>` | No snapshot has this ID or prefix. | `soor snapshots` lists them. |
| `soor: <which> matches several snapshots` | The prefix is too short. | Give more characters. |
| `soor: no snapshot to restore` | `latest` with no snapshot (of this priority). | Check `soor snapshots` and `--priority`. |
| `soor: nothing in the snapshot matches` | No `--path` is in the snapshot. | Give the path as it was backed up (absolute). |
| `soor: restore: no DR has this snapshot ready` | No reachable DR has the complete snapshot. A DR waits up to 600 s for a snapshot to become complete on it. | Wait for replication, or list the DR that has it in `[[dr]]`. |
| `soor: this snapshot was taken on another kind of system; restore it with --target` | A Windows snapshot on Linux, or the reverse, to the original place. | Use `--target <dir>`. |
| `soor: restore: a chunk is missing on the DR` | The DR lost a piece of data. | Try another DR (list it first in `[[dr]]`). On the DR, run `soor-dr doctor` and check the disks. |
| `chunk failed authentication`, `decrypted plaintext does not match its chunk ID` | The data does not decrypt or does not match. Damage, or a wrong key. | Try another DR. Check `soor key show`; run `soor key fetch` for missing keys. |
| `no key with key_id <n> in the key ring` | The snapshot uses a key this machine does not have. | `sudo soor key fetch` |
| `soor: restore: the DR returned a different copy than the one asked for` | The DR sent wrong data. | Try another DR; report it. |
| `soor: restore: restored size does not match` | A file did not restore completely. | Run the restore again. |
| `soor: the target must be an absolute path` | `--target` is relative. | Use an absolute path. |
| `soor: restore: target has no parent directory` | The target path is a root. | Use a folder. |
| `device, FIFO and socket entries are not restored` | Such entries are skipped. | Nothing. |
| `failed <path>: <reason>` | One file failed. The command ends with exit code 1. | Read the reason. Run again with `--existing overwrite` if a file was in the way. |
| `skipped (exists) <path>` | With `--existing skip` (the default), present files stay. | Use `overwrite`, `keep-both` or `overwrite-if-newer`. |
| `a junction or link is in the way: refused` | Windows: a link in the target path. The restore does not follow links. | Remove the link, or restore into another folder. |
| `soor: <path> is missing: the agent runs unprivileged and needs its helpers` | Linux: the restore helper is not installed. | `sudo soor install` |
| `restores through the helper need Linux 5.6 or later` | The restore helper needs a newer kernel. | Update the kernel, or run `soor restore` as root with `--target`. |
| `file capabilities are not restored under a restore target` | Linux: file capabilities are restored only to the original place. | Restore with `--original` if you need them. |

### Remote restores (requested by an admin)

| Message | Meaning | What to do |
|---|---|---|
| `soor: this machine does not allow remote restores to the original location (allow_remote_original)` | The machine refused a restore to the original place. | Set `allow_remote_original = true` in `agent.toml`, or request a target folder. |
| `soor: this machine does not allow remote restores into <dir> (remote_restore_targets)` | The target is not allowed. | Add the folder to `remote_restore_targets`, or use an allowed one. |
| `soor: the target must be an absolute directory` | The requested target is relative. | Request an absolute path. |
| `restoring another machine's data is an admin action` | A machine asked for another machine's data. | Use `soor ui` or an admin restore request. |
| `alert: restore requested by an admin: starting` | Information: the machine starts a requested restore. | Nothing. |

The machine picks up a request within a minute. The dashboard and
`soor_restores` show the state (`requested`, `running`, `done`, `failed`).

### `soor ui` and read grants

| Message | Meaning | What to do |
|---|---|---|
| `soor: the viewer listens on loopback only` | `--listen` is not a loopback address. | Use `127.0.0.1:<port>`. |
| `soor: --dr-id must be 64 hex characters` | Wrong node ID. | Copy it from `soor-dr cluster status`. |
| `no grant for this machine: sign one in the dashboard (Read grant) and paste it here` | No admin key was given. | Sign a "Read grant" in the dashboard and paste it, or pass `--admin-key`. |
| `no such grant, or it expired` | A grant lasts 10 minutes. | Sign a new one. |
| `not signed by a current admin` | The signer is not an admin now. | Use a current admin's key or passkey. |
| `the grant is for another read` | The grant is for another machine. | Sign a grant for this machine. |
| `not a grant (base64)`, `not a grant` | The pasted text is damaged. | Copy the whole grant again. |

### Portable disks

| Message | Meaning | What to do |
|---|---|---|
| `soor-dr: cluster: the seed was not imported completely` | `seed import` found damaged chunks (`damaged, not imported: ...`) or incomplete snapshots (`not committed: ...`). | Export the seed again, or let the network backup send the rest. A seed import must happen within 30 days of the export. |
| `seed disk: bad snapshot ID`, `seed disk: bad series ID`, `seed disk: <reason>` | The seed disk is damaged. | Export again. |
| `chunk <id> is not readable here` | `soor-dr restore --to-disk` cannot read a chunk on this DR. | Use another DR. |

## PostgreSQL

These messages come from `[[database]]` backups and `soor restore
--database`. They show as `soor: database: <reason>` or in the log.

| Message | Meaning | What to do |
|---|---|---|
| `base backups need PostgreSQL 15 or later`, `WAL streaming needs PostgreSQL 15 or later` | The server is too old. | Use PostgreSQL 15 or later. |
| `the connection string needs a user` | No `user=` in `connection`. | Add the user. |
| `the server asks for a password; put it in the connection string` | Password login. | Add `password=...`, or use `pg_hba.conf` (see [`[[database]]`](agent-config.md)). |
| `the server offers no SCRAM-SHA-256 login` | Only SCRAM-SHA-256 passwords are supported. | Set `password_encryption = scram-sha-256` and set the password again. |
| `the server's SCRAM proof is wrong: <reason>` | The server did not prove the password. | Check the server; possible attack. |
| `sslmode=verify-full needs sslrootcert` | TLS check without a root certificate. | Add `sslrootcert=<file>`. |
| `unknown sslmode <value>`, ``unknown connection setting `<name>` ``, `bad port <value>`, `unterminated quote` | The connection string is wrong. | Fix `connection`. |
| `Unix sockets are not available on this system` | Windows: `host=/...`. | Use a TCP host. |
| `replication slot <slot> is not a physical slot` | The slot exists with another type. | Use another slot name, or drop the slot. |
| `the replication slot has no restart position` | The slot is not usable. | Drop it; the agent creates it again. |
| `alert: the replication slot was (re)created; log before it is missing until the next base backup, taken now` | The slot was missing. Log from before is lost; a new base backup starts. | Nothing. Restores to times before the new base backup work only from older base backups with complete log. |
| `alert: the server keeps a lot of WAL for this agent's slot` | The slot holds more than `slot_lag_alert` (default 20 GB) of log, because the agent does not send it. | Make the agent reach a DR. If disk space on the PostgreSQL server is short, set `slot_lag_drop`. |
| `alert: dropping the replication slot (slot_lag_drop); a new base backup follows` | The limit was reached; the slot is dropped to protect the server. | Nothing; there is a gap in the log until the new base backup. |
| `alert: base backup failed` | The base backup did not work; it is tried again (1 minute, doubling, at most 15 minutes). | Read the reason in the log. |
| `WAL arrived at <lsn> but <lsn> was expected` | A gap in the log stream. | A new base backup closes the gap. |
| `soor: a database restore needs --target (the new data directory)` | `--target` is missing. | Add it (exit code 2). |
| `soor: --time <value>: <reason>` | Bad time. | Use RFC 3339: `2026-12-04T10:00:00Z` (exit code 2). |
| `soor: --lsn <value> is not a log position like 0/5000028` | Bad LSN. | Fix it (exit code 2). |
| ``soor: no [[database]] with slot `<slot>` in the configuration`` | `--database` names no configured slot. | Use the slot name from `agent.toml`. |
| `soor: restore: no base backup of this database before the target` | No base backup is older than the target time. | Choose a later target. |
| `log segment <name> is missing`, `a WAL chunk is missing` | Log for the time range is missing. | Choose a target before the gap, or after the next base backup. |
| `<dir> and <dir> must be empty or not exist` | The target or WAL folder has files. | Use empty folders. |
| `tablespace directory <dir> is not empty` | A tablespace folder has files. | Empty it or restore elsewhere. |

After a database restore, start PostgreSQL on the target. It replays the
log and stops at the target. Then delete the `.wal` folder. See
[A PostgreSQL database to a point in time](operations.md#a-postgresql-database-to-a-point-in-time).

## DR and disks

### Disks

| Message | Meaning | What to do |
|---|---|---|
| `soor-dr: disk refused: the path is not a directory` | `disk add` with a file path. | Give the mount point or a folder on it. |
| `soor-dr: disk refused: the path is on the same filesystem as the DR's data or the system; pass --force if this is intended` | The new disk is not a separate disk. | Mount the disk and use its path. `--force` only for tests. |
| `soor-dr: disk refused: the disk belongs to another DR` | The disk has another DR's label. | Wipe the disk only if its data is not needed. |
| `soor-dr: disk refused: the disk is already added` | Nothing to do. | — |
| `soor-dr: storage is corrupt: disk label checksum mismatch` | The disk label is damaged. | Treat the disk as failed; replace it. |
| `soor-dr: <dir>/disks.toml: <reason>` | The disk list is damaged. | Fix the TOML, or restore it from a backup of the DR host. |
| `out of space: no disk can take new data`, `out of space: not enough disks with free space` | The disks are full beyond the reserve. | Add a disk; delete snapshots. |
| `alert: the DR is <n> % full` (`dr.fill`) | Fill reached 70 % (warning) or 85 % (critical). | Plan more space now. At 90 % low priority uploads stop, at 95 % normal, at 100 % high. |
| `too many shards of the segment are lost to rebuild it` | Too many disks failed at once for a segment. That data is lost on this DR. | Other DRs still have copies; replication brings them back. Replace the disks. |
| `segments are unreadable` | Log: the rebuild found unreadable segments. | Check the disks (`soor-dr disk list`, `dmesg`). |

A disk that does not answer is **missing**. After 30 minutes, or after 10
I/O errors within 10 minutes, it is **dead**: the DR rebuilds its data on
the other disks. A disk without a valid label is never used until you add
it. See [A disk fails](operations.md#a-disk-fails).

The DR keeps headroom for rebuilds: with 1 or 2 disks, 10 % of the space;
with 3 or more, the larger of 10 % and the largest disk, at most 30 %.

### DR start and storage

| Message | Meaning | What to do |
|---|---|---|
| `soor-dr: storage is corrupt: <reason>` | The DR found inconsistent data at start. | Keep a copy of the data directory. Then: with other DRs, remove this DR and join a new one; with one DR, `soor-dr recover` from a cold export. |
| `soor-dr: index database error: <reason>` | The index database failed (disk full, damage, or another process). | Check free space and other processes. |
| `storage failure` | A DR answer to an agent or admin. The DR log has the cause (`storage failure` with `error=`). | Read the DR log. |
| `soor-dr: cluster: recover into a freshly initialized data directory` | `recover` needs an empty, new DR. | `soor-dr init --data <new dir>`, then `recover`. |
| `alert: the daily cold export failed` (`dr.export_failed`) | `--export-to` did not work. | Check the export folder (mounted, writable, free space). |

### Disk full on the host

- Agent state disk full: `soor doctor` fails below 100 MiB. Backups can
  fail with `state database: ...` or `<path>: No space left on device`.
  Free space; the next run goes on.
- DR data disk full: uploads stop by priority (see above). Retention and
  cleanup go on, and free space when snapshots expire. Do not delete files
  in the data directory by hand.

## Cluster and replication

| Message | Meaning | What to do |
|---|---|---|
| `soor-dr: cluster: the join token has expired` | A join token lasts 15 minutes. | `soor-dr cluster token` on a member again. |
| `soor-dr: cluster: not a join token` | The token text is damaged. | Copy it again. |
| `the join token is unknown, used or expired` | The member refuses the token (used, expired, or burned after 3 wrong codes). | Make a new token. |
| `the code does not match any join request`, `no join request with that code` | Wrong code on `cluster approve`. 3 wrong codes burn the token. | Type the 8-digit code that the new DR shows. |
| `soor-dr: cluster: the join was refused or the token expired` | The new DR got no approval. | Start again with a new token. |
| `soor-dr: cluster: this DR is already in a cluster` | `join` or `init` on a member. | Use a new data directory. |
| `soor-dr: cluster: the peer is in another cluster` | The token's DR is in another cluster than expected. | Check the token. |
| `soor-dr: cluster: the member's log does not admit this DR` | The new DR could not be admitted. | Read the member's log. |
| `<n> DRs in the cluster, the free tier allows 2: install a licence` | The third DR needs a licence. | See [Licence](#licence). |
| `the cluster has admins: approve with soor-dr admin approve-dr` | After the first admin, DRs join only with an admin's signature. | Use the admin command, or the dashboard's "Admit a DR". |
| `the cluster has admins: remove with soor-dr admin remove-dr` | The same for removal. | `soor-dr admin remove-dr <admin options> --node <node ID> --reason <text>` |
| `remove this DR from another member` | A DR cannot remove itself. | Run the removal on another DR. |
| `alert: this DR was removed from the cluster; it stops serving peers` | This DR is out. | Expected after removal. Re-use the host only with a new data directory. |
| `not a member of this cluster`, `not the same cluster`, `only DRs are served here` | A peer that is not a member connected. | Check addresses; a removed DR keeps trying. |
| `soor-dr: cluster: the clocks differ too much to pull` (log: `clocks differ too much: not pulling`) | Two DRs' clocks differ by more than 300 s. Replication stops. | Turn on NTP on every DR. |
| `log entry ahead of our clock; retrying later` | A peer's entry is more than 300 s ahead of this DR's clock. | Fix the clocks. |
| `alert: ...` `dr.log_conflict`: `a peer holds two different log entries under one sequence number` | A peer's log contradicts itself. Replication from it stops. | Critical. Isolate that DR, keep its data for analysis, remove it from the cluster. |
| `dr.bad_manifest`: `a peer sent a snapshot manifest that does not match its log entry` | A peer sent wrong data. It was refused. | Check that DR's disks and software. |
| `dr.bad_chunk`: `a peer sent a chunk copy other than the one asked for` | As above. | As above. |
| `this DR is catching up with its peers; try another DR or later` | The DR lags more than 1,000 entries, or 15 minutes. Agents go to other DRs. | Check the network between DRs. It pulls every 2 minutes. |
| `no common protocol version` | Two programs of incompatible versions. | Update the older one. |

**A DR that is down.** Agents use the next `[[dr]]`. The dashboard tries
the next DR after 10 s. When the DR comes back, it catches up; it refuses
agents until it is no more than 1,000 entries behind.

**Network split.** Each side keeps working with its own DRs. Each DR
signs its own log. When the network is back, the DRs exchange their logs
and fold them in time order. Two conflicting admin actions do not both
apply; the log keeps both, and the one that does not apply is ignored by
every DR.

## Admin actions and Quorum mode

Every admin command shows `signing: <what>` and asks `sign this? [y/N]`.
Any answer other than `y` ends with `soor-dr: admin: not signed`.

### Signatures and clocks

An admin command signs an action that is valid for 5 minutes. A dashboard
action is valid for 10 minutes. The DR that receives it checks the time
on its own clock.

| Message | Meaning | What to do |
|---|---|---|
| `the signed action has expired` | The DR's clock is past the action's end. The signer's clock is behind, or the action waited too long. | Fix the clocks; sign again. |
| `the signed action is valid for longer than 10 minutes` | The signer's clock is ahead of the DR's. With the command line, more than 5 minutes ahead; with the dashboard, more than about 1 s ahead. | Turn on NTP on the admin's computer, the dashboard host and the DRs. |
| `this signed action was already used` | The same signature was sent twice. | Nothing; it applied once. |
| `the signature does not verify` | The signature is damaged. | Sign again. |
| `the action is not signed by its requester` | The key does not match the admin in the action. | Sign with your own key. |
| `the signature is for another action` | The signature does not cover this entry. | Sign again. |
| `no admin signature` | The request has no signature. | Use the admin commands. |
| `this needs a valid signature of a current admin` | The key is not (or no more) an admin key. | `soor-dr admin show-key --key <file>` shows the ID. Ask another admin to add you. |
| `the passkey is not registered` | The passkey is not an admin's passkey. | An admin adds it: `soor-dr admin add --passkey`. |
| `the passkey's signature counter went back (cloned key?)` | The authenticator's counter is lower than before. | Treat the passkey as copied. Remove it and investigate. |
| `not an entry type admins submit` | Wrong request. | Use the admin commands. |
| `this DR is not a cluster member` | The DR you sent to is not a member. | Use a member DR. |

### First admin

| Message | Meaning | What to do |
|---|---|---|
| `a valid setup code from this DR is needed` | `admin init` without a valid `--setup` code. A code lasts 15 minutes and works once, on the DR that made it. | `soor-dr admin setup --data <dir>` on that DR, then `admin init` against the same DR. |
| `the cluster already has admins` | `admin init` or `admin setup` after the first admin. | Ask an admin to add you: `soor-dr admin add`. |
| `the cluster cannot be left without admins` | The last admin cannot be removed. | Add another admin first. |

### Quorum mode

| Message | Meaning | What to do |
|---|---|---|
| `in Quorum mode this needs an approved request` | Quorum mode is on, and this action needs other admins. | Add `--request` and `--reason`. Other admins approve with `soor-dr admin approve <admin options> --id <request ID>`. |
| `Quorum mode needs at least 3 admins` | Fewer than 3 current admins. | Add admins. |
| `Quorum mode needs a licence (the free tier has none)` | Switching Quorum mode on needs a licence. A lapsed licence never switches it off. | Install a licence. |
| `no such pending request, or not allowed on it` | The request ID is wrong, the request is over, or you may not act on it (for example you are the admin a removal targets: you may only object). | `soor-dr admin requests --dr ... --dr-id ...` |
| `--slow-track-days` outside 7 to 30 | The change is refused (`malformed control entry`). | Use 7 to 30. |
| A request shows state `failed` | It was approved or became due, but the action no longer applies (for example the machine is gone). | Read its reason; make a new request if needed. |

A request with enough approvals runs at once. Without them it runs after
the slow track (7 to 30 days, default 7), unless an admin cancels it.

### Other admin messages

| Message | Meaning | What to do |
|---|---|---|
| `soor-dr: cluster: --reason is required` | This command needs `--reason`. | Add it. |
| `soor-dr: cluster: --reason is required for a legal deletion` | As above. | Add it. |
| `more than 10 snapshots legally deleted within a day` | Legal deletion is limited to 10 snapshots per day. | Split the list over several days. Each deletion runs 24 hours after it is logged. See [Legal deletion](operations.md#legal-deletion). |
| `soor-dr: admin: --role: viewer or auditor (admins are added with admin add)` | `user-add` takes `viewer` or `auditor`. | Use `admin add` for an admin. |
| `soor-dr: admin: give --public-key, --passkey, or both` | `admin add` without a key. | Add one. |
| `soor-dr: admin: --min-severity: info, warning or critical` | Wrong severity. | Fix it. |
| `soor-dr: admin: --quiet: HH:MM-HH:MM` | Wrong quiet hours. | For example `22:00-07:00`. |
| `soor-dr: cluster: --max-uses must be at least 1` | Token with no uses. | Use 1 or more. |
| `soor-dr: cluster: no shrink is waiting for that series` | `approve-retention --series` with a wrong series. | Run `approve-retention` without `--series` to list them. |
| `soor-dr: cluster: <option> must be 64 hex characters` (`--dr-id`, `--node`, `--public-key`, `--agent`, `--admin-id`, `--old`), `--snapshot must be 32 hex characters`, `--id must be 32 hex characters`, `--token-id must be 32 hex characters`, `--serial must be hex` | Wrong ID format. | Copy the ID again. |
| `soor-dr: admin: malformed passkey (base64)`, `malformed passkey` | The passkey line is damaged. | Copy the whole line from the `/register` page. |

## Licence

Without a licence (the free tier), a cluster has at most **3 machines** and
**2 DRs**, and no Quorum mode. With a licence, DRs are not limited, and
machines are limited by the licence. An expired licence keeps working for
a **30-day grace period**; after that the free tier applies.

| Message | Meaning | What to do |
|---|---|---|
| `<n> agents in use, the free tier allows 3: install a licence` | A fourth machine needs a licence. Revoked machines do not count. | Install a licence, or retire a machine. |
| `<n> agents in use, the licence allows <m>: retire agents or install a larger licence` | The licence limit is reached. | As the message says. |
| `<n> DRs in the cluster, the free tier allows 2: install a licence` | A third DR needs a licence. | Install a licence. |
| `cluster.licence_exceeded`: `<n> agents in use, <m> allowed: new approvals are blocked` | Alert, once a day: more machines than allowed (for example after the licence expired). Existing machines go on. | Retire machines or install a licence. |
| `cluster.licence_grace`: `the licence expired; it keeps working for its 30-day grace period` | Critical alert, once a day. | Install a new licence. |
| `the licence is not valid for this cluster` | The licence was released, or does not fit. | Get a licence for this cluster. |
| `licence refused: the licence is for another cluster` | Wrong cluster ID in the licence. | Ask the vendor for the right one. |
| `licence refused: a newer licence format: upgrade the DR` | Old DR software. | Update the DRs. |
| `licence refused: the licence has a restriction this DR does not know: upgrade the DR` | As above. | As above. |
| `licence refused: signed with a vendor key this build does not trust` | The file is not from the vendor, or is for another build. | Ask the vendor. |
| `malformed licence file`, `malformed licence signature` | The file is damaged. | Download it again. |
| `no licence is installed` | Dashboard "Release the licence" without a licence. | Nothing to release. |

## Certificates

| Certificate | Valid for | Renewed |
|---|---|---|
| Root CA | 10 years | `soor-dr ca init --replace` (every agent then needs the new `cluster_fingerprint`) |
| DR intermediate | 2 years | `soor-dr ca issue` renews every DR within 60 days of expiry |
| Agent certificate | 1 year | By itself, at a connection within 30 days of expiry |

| Message | Meaning | What to do |
|---|---|---|
| `dr.certificate_expiring`: `this DR's certificate expires in <n> days: renew it with soor-dr ca issue` | Alert once a day, from 60 days before expiry (critical below 14 days). | `soor-dr ca issue <admin options> --root-key root.key` |
| `alert: certificate renewal failed` | The agent could not renew. | Check that the machine is approved and a DR is reachable. |
| `certificate: not valid at this time` | A certificate is expired or not valid yet. Often a wrong clock. | Fix the clock; renew. |
| `certificate: bad signature`, `certificate: not a CA certificate`, `certificate: outlives its intermediate` | A certificate does not chain. | Renew the DR's intermediate with `ca issue`. |
| `soor-dr: admin: the cluster already has a root CA; pass --replace to make a new one` | `ca init` twice. | Use `ca issue` to renew. Replace the root only on purpose. |
| `soor-dr: admin: this is not the cluster's root key file` | Wrong root key file. | Use the file from `ca init`. |
| `the cluster has no CA` | Agents cannot be checked yet. | `soor-dr ca init <admin options> --root-out root.key` |

A lost root key file: you cannot issue certificates. Make a new root with
`soor-dr ca init --replace`, then set the new `cluster_fingerprint` on
every machine and enroll them again.

## Updates

| Message | Meaning | What to do |
|---|---|---|
| `soor: updated to <version>; restarting` | The agent installed an update. It ends with exit code 75 so the service manager starts the new binary. | Nothing. Under your own service manager, restart on exit code 75. |
| `alert: update installed; restarting` | The DR installed an update; it ends with exit code 75. | Nothing; systemd restarts it. |
| `soor: update refused: <reason>`, `update refused: the signature names another release` | The update is not signed by the SOOR release key for this file. | Do not install it. Publish the right file and `.minisig`. |
| `the update is not signed by the SOOR release key for what it names` | `update-publish` refused. | Use the official file and its signature. |
| `soor-dr: admin: release signature: <reason>` | The `.minisig` file is wrong or missing. | Pass `--sig <file>.minisig`. |
| `the binary is larger than published`, `update larger than announced`, `update too large` | The file does not match its publication (limit 512 MiB). | Publish again. |
| `this DR does not hold that release yet`, `update due; waiting for the binary from a peer` | The binary is still being copied between DRs. | Wait. |
| `alert: staged update refused` | The staged binary did not pass the check at install. | Publish again. |
| `no update due`, `DR <id> is in its soak period`, `DR <id> has not updated yet` | Rollout order: DRs one at a time, each after the soak period (default 7 days); machines after every DR. | Wait, or lower `update.soak_days`. |
| `soor: no DR answered: going by the formats setting as last seen` | `soor self rollback` without a DR. | Information. |
| `new formats were switched on since this release was installed (cluster.formats was "<a>", now "<b>"); ...` | Rollback is blocked: the old release may not read new formats. | Do not roll back. Fix forward. |
| `no previous binary at <path>` | Nothing to roll back to. | Install the old package by hand. |

## Dashboard and passkeys

See also [Dashboard internals](internals/dashboard.md).

| Message | Meaning | What to do |
|---|---|---|
| `soor-mgmt: <data>: <reason>; run soor-mgmt init first` | No dashboard identity. | `soor-mgmt init --data <dir>` |
| `soor-mgmt: tls_cert and tls_key are required when listening beyond loopback` | Plain HTTP is allowed only on loopback. | Add TLS files, or `listen = "127.0.0.1:8443"`. |
| ``soor-mgmt: node ID `<value>`: 64 hex characters`` | A `node_id` in `mgmt.toml` is wrong. | Copy it from `soor-dr cluster status`. |
| `soor-mgmt: <file>: unknown field ...` | `mgmt.toml` has an unknown field. | Fix it. See [`mgmt.toml`](commands-soor-mgmt.md#mgmttoml). |
| `peer DR: not an approved management server` | The dashboard is not approved, or was revoked. | `soor-dr admin management-approve <admin options> --public-key <key> --name <name>` (the key that `soor-mgmt init` printed). |
| `no DR reachable (<address>: <reason>; ...)` | No DR in `mgmt.toml` answered. | See ["transport error"](#transport-error). With `soor-server`, check that `mgmt.toml` names the real peer address. |
| `sign in, or send a valid bearer token` | No session or token. | Sign in; send `Authorization: Bearer <token>`. |
| `wrong token` | The login page got a wrong or revoked token. | `soor-mgmt token list`; create a new one. |
| `your role does not allow this` | Viewers do not see requests or the audit log. | Ask an admin for the auditor role. |
| `signed in to another cluster` | A passkey session sees only its own cluster. | Sign out and sign in to the other cluster. |
| `passkeys need rp_id and origin in mgmt.toml` | Passkeys are not set up. | Set `rp_id` and `origin`, restart. |
| `passkey assertion refused: wrong relying party` | The browser's host name is not `rp_id`. | Open the dashboard by the `rp_id` name (not by IP address). |
| `passkey assertion refused: wrong origin` | The browser's address is not exactly `origin` (scheme, host and port). | Fix `origin`, or use that address. |
| `passkey assertion refused: user presence and verification required` | The authenticator did not verify you. | Set a PIN or biometrics on it. |
| `passkey assertion refused: only ES256 and EdDSA passkeys` | Another key type. | Use another authenticator. |
| `this passkey belongs to no user of the cluster` | The passkey is not added yet, or the person was removed. | An admin adds the line from `/register`. |
| `unknown or used sign-in` | The sign-in started too long ago, was used, or the dashboard restarted. | Sign in again. |
| `sign-in refused: <reason>` | The passkey check failed. | Read the reason; sign in again. |
| `sign-in: the signed action is valid for longer than 10 minutes` | Audit export refused by the DR: the dashboard's clock is ahead of the DR's. | Turn on NTP on both, or wait as long as the difference. |
| `actions are signed by a signed-in admin's passkey` | An API token cannot sign. | Sign in with a passkey. |
| `only admins sign actions` | Viewers and auditors cannot sign. | Expected. |
| `unknown or expired action` | More than 10 minutes between "Sign" and the passkey, or a double click, or a restart. | Start the action again. |
| `no machine is waiting with that code`, `no DR is waiting to join with that code` | Wrong or expired code. | Check the code (enrollments wait 24 hours, join tokens 15 minutes). |
| `request body too large` | The body is over 1 MiB (for example a large licence file). | Use `soor-dr admin licence-install` instead. |

Edge cases:

- A token user who clicks "Sign out" stays signed in through the
  `soor_token` cookie. Close the browser or delete its cookies.
- A restart of `soor-mgmt` ends every passkey session.
- A removed user is signed out within 5 minutes. A changed role applies
  within 5 minutes.
- When no DR answers, signed-in people are sent to the sign-in page. Their
  session works again when a DR answers.
- On `soor-server`, the dashboard listens on `127.0.0.1:8443`. Open
  `http://127.0.0.1:8443` on the DR host, or use an SSH tunnel:
  `ssh -L 8443:127.0.0.1:8443 <DR host>`.

## Alerts

| Message | Meaning | What to do |
|---|---|---|
| `soor-dr: cluster: a test alert was not delivered` | `soor-dr alert test` did not reach a target. | Check the URL, TLS and the receiver. |
| `the receiver answered <status>` | The webhook answered with an error. | Check the receiver's log. |
| `plain http is allowed only to a loopback address` | `http://` to another host. | Use `https://`. |
| `only http(s) URLs`, `bad URL <url>` | The URL is wrong. | Fix it. |
| `alerts.webhook must be an https:// URL`, `alerts.webhook needs alerts.secret_file`, `alerts.secret_file needs alerts.webhook` | `[alerts]` in `agent.toml` is incomplete. | Set both, with `https://`. |
| `alert too large` | An agent alert is too large for the DR. | Report it. |

Delivery: a failed delivery is tried again after 1 minute, then with
longer waits up to 1 hour between tries, for 24 hours. After that it is
given up. Non-critical alerts wait out a target's quiet hours. Agent
alerts wait in the agent until a DR (or the agent's own webhook) answers;
`soor doctor` shows how many wait. Cluster-wide alerts are sent by one DR
only, so you normally get each alert once.

## Windows

| Message | Meaning | What to do |
|---|---|---|
| `cannot open the service manager (error <n>): run this as an administrator` | `soor install` without administrator rights. | Open the terminal as an administrator. |
| `cannot create the <name> service (error <n>)`, `cannot update the <name> service (error <n>)` | The service could not be set up. | Check that no other program holds the service; run as an administrator. |
| `installed, but it did not start (error <n>)` | The service is installed but stopped. | Read `C:\ProgramData\soor\state\logs\soor.log`; run `soor doctor`. |
| `cannot add the service account to <group> (error <n>)`, `Backup Operators: <reason>` | Group setup failed. | Run as an administrator; on a domain, check group policy. |
| `cannot open the security policy (error <n>)`, `Log on as a service` | The service account cannot get the logon right. | Check group policy for "Log on as a service". |
| `VSS ... is not available (run as an administrator or in Backup Operators)` | VSS needs the backup privilege. | Run the service as installed by `soor install`, or as an administrator. |
| `VSS <step>: <message> (0x<code>)` | A VSS step failed. | `vssadmin list writers` shows failed writers. Free space for shadow copies. Or set `snapshot = "auto"`. |
| `soor: key: DPAPI: <reason>` | The key ring cannot be sealed or opened with DPAPI. | Run as the service or an administrator. A copied state directory: `soor key import` again. |
| `no change journal: <reason>`, `reading the change journal: <reason>` | The NTFS change journal is off or reset. Every backup lists all files. | `fsutil usn createjournal m=1000 a=100 C:` (as an administrator). |
| `restore helper at <path>: <reason> (soor install sets it up)`, `the restore pipe is not served by the restore helper` | The restore helper service does not run. | `soor install` again, as an administrator. |
| `the restore helper may not be able to hand files over` | Warning about privileges of the restore helper. | Run `soor install` again. |
| `soor: soor service is for Windows; use soor run` | `soor service` on Linux. | Use `soor run` or the systemd service. |

On Windows the service restarts after failures and after updates. Its
failure counter resets after 86,400 s (one day).

## Linux

| Message | Meaning | What to do |
|---|---|---|
| `soor: installing as a service is only supported with systemd on Linux so far; use --print or run soor run from your service manager` | No systemd. | `soor install --print` shows the units; adapt them, or run `soor run`. |
| `soor: <path> is missing: the agent runs unprivileged and needs its helpers` | `soor-helper` is not installed next to `soor`. | Install the package, or put `soor-helper` there. |
| `soor: could not create the user soor`, `could not give <dir> to soor`, `systemctl <args> failed` | `soor install` failed a step. | Run with `sudo`; read the output. |
| `<path>: no snapshot method for <type> on <device> (LVM, ZFS and Btrfs are supported)` | The folder's file system cannot be snapshotted. | Put the data on LVM, ZFS or Btrfs, or set `snapshot = "auto"`. |
| `<device> is not an LVM logical volume` | An ext4 or XFS folder not on LVM. | As above. |
| `the LVM snapshot <lv> became invalid (it ran out of space); give the volume group more free space` | The LVM snapshot (20 % of the origin) filled up during the backup. | Free space in the volume group; run again. |
| `removing a leftover snapshot failed: <reason>`, `alert: removing a snapshot failed` | A snapshot from an earlier run could not be removed. | Remove it by hand (`lvs`, `zfs list -t snapshot`, `btrfs subvolume list`). |
| `fanotify (needs CAP_SYS_ADMIN and Linux 5.9 or later): <reason>` | The change journal helper cannot watch. Every backup lists all files. | Use Linux 5.9 or later; run the helper as installed. |
| `not watching <dir>: its path goes through a symbolic link` | The folder path has a symbolic link. | Use the real path in `agent.toml`. |
| `refused a connection from user <uid>` | Another user tried to use a helper. | Only the `soor` user may; check who runs the agent. |
| `refusing to start: <reason>` | The helper's configuration is wrong (exit code 2). | Read the reason; `soor config check`. |
| `soor: the restore helper is soor-helper restore on Linux` | `soor restore-helper` on Linux. | Use `soor-helper restore`. |
| `soor-dr: peer 127.0.0.1:7446: is the DR running? (no admin secret yet)` | Local DR commands run as the wrong user. | `sudo -u soor-dr soor-dr ...` |
| Permission denied on a new data disk | The DR's systemd unit limits writes. | Add the disk path to `ReadWritePaths=` of the unit, then restart. See [Cluster setup](setup-cluster.md). |

## Interrupted operations, crashes and power loss

| What was interrupted | What happens | What to do |
|---|---|---|
| A backup | Nothing is committed until the end. The next run resumes the upload session (for 24 hours); chunks already on the DR are not sent again. Post hooks that did not run, run at the next start. | Nothing. Check that file system snapshots were removed (see [Linux](#linux)). |
| A backup, and the machine is gone for more than 24 hours | The session expired: `previous session <id> expired; starting a new one`. Unreferenced chunks are deleted after the cleanup grace (default 48 hours). | Nothing. |
| A restore | Files already written stay. | Run the same restore again with `--existing overwrite` or `skip`. |
| `soor enroll` | The request waits on the DR for 24 hours. | Run `soor enroll` again. |
| A dashboard action between "Sign" and the passkey | Nothing is logged. | Start again. |
| An admin command after `sign this?` | Either the DR logged the entry or not. A repeated send of the same signature is refused as `already used`. | Check with `soor-dr cluster status` or the dashboard before you sign again. |
| `soor-dr cluster join` | The join token lasts 15 minutes. | Start again with a new token. |
| `soor key reencrypt` | Done snapshots stay done. | Run it again. |
| A DR (power loss) | The DR opens its store again at start. Its rebuild check (every 5 minutes) and the scrub find missing or damaged pieces and rebuild them from other disks; replication fills what other DRs have. A snapshot that was not committed does not exist; the agent sends it again. | Run `soor-dr doctor`. If the DR does not start with `storage is corrupt`, see [DR start and storage](#dr-start-and-storage). |
| A DR update | The previous binary stays. | `soor-dr rollback --data <dir>` if the new one does not start. |
| Two `soor backup` at once on one machine | The second one cannot open the state database. | Run one at a time. |
| Two `soor-mgmt token create` at once | One new token can be lost. | Run one at a time; check with `token list`. |

## Limits

| Limit | Value | Where it applies |
|---|---|---|
| Free tier | 3 machines, 2 DRs, no Quorum mode | Cluster |
| Licence grace period | 30 days after expiry | Cluster |
| Quorum mode | At least 3 admins; slow track 7 to 30 days (default 7) | Cluster |
| Legal deletion | At most 10 snapshots a day; each runs 24 hours after it is logged | Cluster |
| Signed admin action | Valid at most 10 minutes; command line signs for 5 minutes; dashboard for 10 | DR check |
| Clock difference, agent to DR | Under 1 s: ok; up to 300 s: warning; over 300 s: refused | Agent, DR |
| Clock difference, DR to DR | Over 300 s: no replication | DR |
| Join token | 15 minutes; 3 wrong codes burn it | DR |
| Admin setup code | 15 minutes, one use, on the DR that made it | DR |
| Enrollment request | Waits 24 hours; at most 1,000 waiting per DR; agent asks every 3 s | DR, agent |
| Host name | 1 to 255 printable characters | Enrollment |
| Enrollment token uses | `--max-uses` per DR (each DR counts its own); default expiry 7 days | Cluster |
| Agent certificate | 1 year; renewed within 30 days of expiry | Agent |
| DR intermediate certificate | 2 years; alert from 60 days before expiry | DR |
| Root CA certificate | 10 years | Cluster |
| Read grant (`soor ui`) | 10 minutes | DR |
| Backup upload session | 24 hours; at most 8 open per machine on one DR | DR |
| Seed (`soor seed export`) | Import within 30 days | DR |
| Restore hold | 24 hours, renewed while the restore runs | DR |
| Wait for a snapshot to become complete on a DR (restore) | 600 s | DR |
| Chunk size (content-defined) | Min 256 KiB, average 1 MiB, max 4 MiB | Agent |
| Largest chunk | 4 MiB plain, 5 MiB stored | All |
| Largest gRPC message | 8 MiB | All |
| Chunk IDs per "which do you have" call | 10,000 | DR |
| Upload pause by fill (high, normal, low priority) | 100 %, 95 %, 90 % | DR |
| Fill alerts | 70 % (warning), 85 % (critical) | DR |
| Rebuild reserve | 1–2 disks: 10 %; 3 or more: larger of 10 % and the largest disk, at most 30 % | DR |
| Disk declared dead | Missing for 30 minutes, or 10 I/O errors in 10 minutes | DR |
| Cleanup grace | 48 hours (`--cleanup-grace-hours`) | DR |
| Scrub | Every segment once per 30 days, at most 50 MB/s per disk | DR |
| Replication pull | Every 2 minutes; up to 10,000 log entries per fetch (default 1,000) | DR |
| DR refuses agents while behind | More than 1,000 log entries, or not caught up for 15 minutes | DR |
| Alerts kept in a view | The newest 200 (dashboard); 2,000 recent in the cluster state | DR |
| Alert delivery | Retry from 1 minute up to 1 hour between tries, for 24 hours | DR |
| Health alerts (licence, certificate) | At most once a day each | DR |
| Audit export | At most 100,000 entries | DR |
| Update binary | At most 512 MiB; soak period default 7 days per DR | DR, agent |
| Passphrase | 12 to 1,024 characters | Key files |
| Recovery code | 56 characters | Key file |
| Keys in a key ring | At most 65,536 | Key file |
| Offline cache | `cache_max_gb`, default 50 GB | Agent |
| Hook timeout | `hooks.timeout`, default 10 minutes | Agent |
| Retry after a failed run | 1 minute, doubling, at most 15 minutes | Agent |
| Overlap alert | After 3 runs in a row that overlap | Agent |
| Partial snapshot alert | More than 1 % of entries unreadable | Agent |
| Data lane streams | `lane_streams` 1 to 16, default 4 | Agent |
| Memory limit | `memory_mb` at least 256 | Agent |
| Restore test | Every 7 days, 100 files (`[verify]`) | Agent |
| PostgreSQL | Version 15 or later; base backup every 7 days; WAL flush every 5 s (1 to 3,600); slot lag alert 20 GB | Agent |
| Agent connection timeout | 5 s per DR | Agent |
| Windows log file | 10 MiB, plus one older file | Agent |
| Dashboard session | 12 hours; person re-checked every 5 minutes | Dashboard |
| Dashboard request body | 1 MiB | Dashboard |
| Dashboard connection to a DR | 10 s timeout per DR | Dashboard |

## Exit codes

### `soor`

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | The command failed. Also: `doctor` found a `FAIL`; `verify` found a failed file; `restore` could not restore every file |
| 2 | Wrong command line (unknown option, missing value), or a bad `--time`, `--lsn`, or a database restore without `--target` |
| 75 | `soor run` installed an update and ends so the service manager starts the new binary |

`soor config check` has its own codes:

| Code | Meaning |
|---|---|
| 0 | The file is valid |
| 1 | The file has warnings only |
| 2 | The file has errors |
| 3 | `config_version` is newer than this agent supports |

### `soor-dr`

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | The command failed, or `doctor` found a `FAIL` |
| 2 | Wrong command line |
| 75 | `serve` installed an update and ends so systemd starts the new binary |

### `soor-server`

The same as `soor-dr`, and:

| Code | Meaning |
|---|---|
| 2 | `serve`: wrong options, or no DR in `--data` |
| 101 | The DR part stopped with an internal error (a panic) |

`soor-server mgmt ...` uses the `soor-mgmt` codes.

### `soor-mgmt`

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | The command failed (for example `token revoke` of an unknown name, or a bad `mgmt.toml`) |
| 2 | Wrong command line |

### `soor-helper` (Linux)

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | The helper failed |
| 2 | Wrong arguments, a bad configuration (`refusing to start`), or not Linux |
