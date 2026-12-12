# Agent operating-system integration

This document describes how the agent (`soor`) and its privileged helpers
work with the operating system. It covers Linux and Windows. It is for
developers, security reviewers and advanced operators.

For the terms, read [Concepts](../concepts.md). For the user settings,
read [Agent configuration](../agent-config.md). For the commands, read
[`soor` commands](../commands-soor.md). Related internals documents:
[architecture.md](architecture.md), [crypto.md](crypto.md),
[backup-pipeline.md](backup-pipeline.md), [network.md](network.md).
For symptoms and fixes, read [Troubleshooting](../troubleshooting.md).

Source files named here are in `crates/soor-agent/src/` (the agent) and
`crates/soor-helper/src/` (the Linux helper), unless the path is given in
full.

## Contents

1. [Feature matrix](#feature-matrix)
2. [Files and directories](#files-and-directories)
3. [Linux: privilege model](#linux-privilege-model)
4. [Linux: helper line protocol](#linux-helper-line-protocol)
5. [Linux: change journal (fanotify)](#linux-change-journal-fanotify)
6. [Linux: filesystem snapshots](#linux-filesystem-snapshots)
7. [Application hooks](#application-hooks)
8. [Restore helper](#restore-helper)
9. [Restored metadata and translation between systems](#restored-metadata-and-translation-between-systems)
10. [Windows: services and accounts](#windows-services-and-accounts)
11. [Windows: Volume Shadow Copy (VSS)](#windows-volume-shadow-copy-vss)
12. [Windows: NTFS change journal (USN)](#windows-ntfs-change-journal-usn)
13. [Windows: security descriptors, data streams, reparse points, attributes](#windows-security-descriptors-data-streams-reparse-points-attributes)
14. [`soor install`](#soor-install)
15. [State directory](#state-directory)
16. [Resource limits](#resource-limits)
17. [`soor ui`: the local viewer](#soor-ui-the-local-viewer)
18. [`soor diag bundle` and the helper checks of `soor doctor`](#soor-diag-bundle-and-the-helper-checks-of-soor-doctor)
19. [Edge cases and failure behaviour](#edge-cases-and-failure-behaviour)

## Feature matrix

| Feature | Linux | Windows | Other systems |
|---|---|---|---|
| Frozen view while reading | LVM (classic and thin), ZFS, Btrfs, through `soor-helper snapshot` | VSS, taken by the agent itself | None. `snapshot = "required"` fails. |
| Default `snapshot` setting | `auto` | `required` | `auto` |
| Change tracking (skip unchanged directories) | fanotify, through `soor-helper journal` | NTFS USN journal, read by the agent itself | None: every run lists every directory |
| Security attributes kept | Extended attributes (POSIX ACLs, SELinux labels, file capabilities and others) | Security descriptor: owner, group, DACL (no SACL) | None |
| Alternate data streams | No | Yes | No |
| Owner (uid, gid, user and group names) and mode | Yes | No | Yes (Unix) |
| Hard links detected | Yes (files with more than one link) | No: each link is a separate file | Yes (Unix) |
| Symbolic links | Backed up and restored | Backed up; restored directly as file symbolic links; not through the restore helper | Unix: yes |
| Device, FIFO, socket entries | Backed up as entries; never restored | Not backed up | Unix: as Linux |
| Privileged helper | `soor-helper`: journal, snapshot, hook, restore | `soor-restore` service: restore only | None |
| Hooks as root or SYSTEM | Yes, through `soor-helper hook` | No: hooks run as the agent's account | No |
| Hook watchdog (`soor hook-watchdog`) | Used when no hook helper answers | Always used | Used |
| Service install | systemd units | Service Control Manager | `--print` only |
| CPU and memory caps | systemd unit (`CPUQuota=`, `MemoryMax=`) | Job object | None |
| Low priority | `nice 10` and idle I/O class | Background processing mode | None |
| Service log | Standard output (the journal) | `<state>\logs\soor.log`, 10 MiB, one old file | Standard output |
| Sealed key ring on the machine | systemd encrypted credential (`ring.cred`), else an owner-only file | DPAPI (`ring.dpapi`) | Owner-only file |
| `soor ui`, `soor diag bundle`, `soor doctor` | Yes | Yes | Yes |

Key sealing is described in [crypto.md](crypto.md).

## Files and directories

### Linux

| Path | What | Source |
|---|---|---|
| `/etc/soor/agent.toml` | Default configuration file | `config.rs` |
| `/var/lib/soor` | Default state directory (mode `0700`, owner `soor`) | `config.rs`, `state.rs` |
| `/var/cache/soor` | Default offline cache directory (owner `soor`) | `config.rs` |
| `/run/soor/journal.sock` | Change-journal helper socket | `config.rs`, `soor-helper/src/lib.rs` |
| `/run/soor/snapshot.sock` | Snapshot helper socket | same |
| `/run/soor/hook.sock` | Hook helper socket | same |
| `/run/soor/restore.sock` | Restore helper socket | same |
| `/run/soor/snapshots` | Snapshot helper: session locks and LVM mount points (mode `0700`) | `soor-helper/src/linux.rs` |
| `/run/soor/hooks` | Hook helper: session locks and pending post hooks (mode `0700`) | `soor-helper/src/linux.rs` |
| `<subvolume>/.soor-snapshots/` | Btrfs snapshots (mode `0700`) | `snapshot.rs` |
| `/etc/systemd/system/soor*.service`, `soor*.socket` | Units that `soor install` writes | `cli.rs` |

The `[helpers]` table of the configuration changes the four socket paths.
`--mount-dir` and `--run-dir` of `soor-helper` change the two run
directories.

### Windows

`%ProgramData%` is used. When it is not set, `C:\ProgramData` is used.

| Path | What | Source |
|---|---|---|
| `C:\ProgramData\soor\agent.toml` | Default configuration file. ACL: SYSTEM and Administrators full control, `NT SERVICE\soor` read, no inheritance. | `config.rs`, `winsvc.rs` |
| `C:\ProgramData\soor\state` | Default state directory | `config.rs`, `state.rs` |
| `C:\ProgramData\soor\state\logs\soor.log` | Service log (and `soor.log.1`) | `winsvc.rs`, `cli.rs` |
| `C:\ProgramData\soor\cache` | Default offline cache directory | `config.rs` |
| `C:\ProgramData\soor\restore-helper.log` | Restore helper log: next to the configuration file | `winrestore.rs` |
| `\\.\pipe\soor-restore` | Restore helper named pipe | `winrestore.rs` |

## Linux: privilege model

### Users and processes

The agent runs as the system user `soor`. It holds one capability:
`CAP_DAC_READ_SEARCH`. With it, the agent can read every file. It cannot
write files of other users, set owners or take snapshots. A small program,
`soor-helper`, does that work. systemd starts it as root, with a limited
capability set per role.

| Unit | Runs | User | Capabilities (bounding set) | Other hardening |
|---|---|---|---|---|
| `soor.service` | `soor run --config <file>` | `soor` | `CAP_DAC_READ_SEARCH` (also ambient) | `NoNewPrivileges=yes`, `Restart=on-failure`, `RestartSec=30` |
| `soor-journal.service` | `soor-helper journal` (long-running) | root | `CAP_SYS_ADMIN CAP_DAC_READ_SEARCH` | `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=read-only`, `Restart=on-failure`, `RestartSec=10` |
| `soor-snapshot@.service` | `soor-helper snapshot`, one process per connection | root | `CAP_SYS_ADMIN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_CHOWN CAP_MKNOD CAP_IPC_LOCK CAP_SYS_RESOURCE CAP_SYS_RAWIO` | `NoNewPrivileges=yes` |
| `soor-hook@.service` | `soor-helper hook`, one process per connection | root | All (hooks are the administrator's own commands) | None |
| `soor-restore@.service` | `soor-helper restore`, one process per connection | root | `CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_SETFCAP` | `NoNewPrivileges=yes` |

`ExecStartPre=+<soor> self install-staged` runs as root before the agent
starts. It installs a staged update of the agent and the helper.

### Sockets

Each socket unit has `SocketUser=root`, `SocketGroup=soor` and
`SocketMode=0660`. The journal socket has `Accept=no`: one helper process
serves all connections. The snapshot, hook and restore sockets have
`Accept=yes`: systemd starts one helper process per connection and passes
the connection as standard input and output. The agent's unit wants and
starts after the four sockets.

Without `--socket`, the journal helper takes its listening socket from
systemd (`LISTEN_PID` and `LISTEN_FDS`, descriptor 3). With `--socket
PATH`, a helper removes any old file at `PATH`, binds it, and sets mode
`0660`. In this mode the snapshot, hook and restore helpers start one
thread per connection.

### Who may connect

Every helper reads the peer's user ID with `SO_PEERCRED`. It accepts only
root and the user given with `--allow-user` (the units give `soor`).
Other users get no reply; the helper logs `refused a connection from user
<uid>`. `--allow-user` takes a number or a name. A name is looked up in
`/etc/passwd` only.

### What a helper may touch

The agent names folders. It never names commands or arbitrary paths. The
helper reads the scope from the agent's configuration file itself
(`scope.rs`). It reads only these keys: top-level `snapshot`,
`remote_restore_targets`, `allow_remote_original`, and each `[[folder]]`'s
`path`, `snapshot` and `hooks` (`pre`, `post`, `timeout`).

Before it reads the file, the helper checks that the agent cannot change
it (`scope::trusted`):

- It resolves the real path of the file.
- The file and every directory above it must belong to root.
- The file must not be writable by group or others.
- A directory above it must not be writable by group or others, unless it
  has the sticky bit.

If a check fails, the helper stops with exit code 2 and writes `refusing to
start: <reason>`. `soor install` makes the same check before it installs
anything.

A folder path must be absolute and must not contain `..`. The helper
drops `.` parts and trailing separators. A path that the agent and the
helper read differently is refused, never widened.

## Linux: helper line protocol

The protocol is in `proto.rs`. It runs over local Unix stream sockets.

- One request or reply per line, ended by `\n`.
- Words are separated by one space.
- A path is the lowercase hex of its bytes. Any byte is allowed in a
  path. An empty path is invalid.
- The longest line is 1 MiB (`MAX_LINE = 1 << 20`), newline included. A
  longer line, a line without its newline at end of input, or a line that
  is not UTF-8 is an error: `line too long`, `truncated line`, `line is not
  UTF-8`.
- A reason in a reply is one line: newlines are replaced by spaces.
- Any request may get `err <reason>`. An unknown request gets `err unknown
  request`.

### Requests by role

| Role | Request | Replies |
|---|---|---|
| journal | `position <path>...` | `ok <instance as 16 hex> <seq>`, or `no <hex path> is not a configured folder`, or `no <hex path> is not watched` |
| journal | `changed <instance> <seq>` | `dir <path>` lines then `end`; or `gone`; or `err malformed position` |
| snapshot | `snapshot <path>...` (once per connection) | `exclude <path>` lines, `map <original> <frozen>` lines, then `ready`; or `no <reason>`; or `err malformed path` |
| snapshot | `check` | `ok`; `invalid <reason>`; `err no snapshot taken` |
| snapshot | `done` | `removed`, or `err <reasons>`. The session ends. |
| hook | `begin <high\|normal\|low> <folder>...` (once) | `ok`; `no unknown priority`; `no <path> is not a configured folder`; `err malformed path` |
| hook | `pre <folder>` | `ok`; `failed <reason>`; `failed not a folder of this group`; `err no group begun` |
| hook | `end` | `ok` or `failed <reasons>`. The session ends. |
| restore | `begin <target>` (once) | `ok`; `no <reason>` |
| restore | `mkdir`, `remove`, `rename`, `symlink`, `link`, `own`, `mode`, `xattr`, `mtime`, `sd`, `attrs` | `ok` or `err <reason>` |
| restore | `open <path>`, `stream <path> <name>` | `ok` with an open file attached, or `err <reason>` |
| restore | `end` | `ok`. The session ends. |

The agent side is `helper.rs` (journal, snapshot, hook) and
`restorefs.rs` (restore). The agent sets socket read and write timeouts:

| Connection | Timeout | Source |
|---|---|---|
| `position` | 60 s | `helper.rs` |
| `changed` | 300 s | `helper.rs` |
| Snapshot session | 600 s ("creating LVM snapshots can take a while") | `helper.rs` |
| Hook session | 6 h | `helper.rs` |
| Restore session | None | `restorefs.rs` |
| Journal helper, per client | 30 s read, 30 s write | `journal.rs` |

### Passing files (`fdpass.rs`, `sys.rs`)

File data never passes through the restore helper. For `open` and `stream`
the helper opens the file and sends the reply line with the descriptor
attached (`sendmsg` with `SCM_RIGHTS`, `MSG_NOSIGNAL`). The agent receives
it with `recvmsg` and `MSG_CMSG_CLOEXEC` (`fdpass.rs`):

- It reads in blocks of 4096 bytes until the newline.
- It keeps the first descriptor received. It closes the others.
- Only one reply may be outstanding. Bytes after the newline are an
  error: `the restore helper sent more than one reply`.
- A reply longer than 1 MiB: `the restore helper's reply is too long`.
- End of input: `the restore helper closed the connection`.
- Not UTF-8: `the restore helper's reply is not UTF-8`.

On Windows the same protocol runs over a named pipe. The helper duplicates
the handle into the agent's process and sends `ok <handle value>`. See
[Restore helper on Windows](#on-windows).

## Linux: change journal (fanotify)

Source: `journal.rs`, `events.rs`, `changes.rs`, `sys.rs`; agent side
`backup.rs` (`journal_plan`) and `helper.rs`.

### Start

1. The helper creates a fanotify group with `FAN_CLASS_NOTIF |
   FAN_CLOEXEC | FAN_NONBLOCK | FAN_REPORT_DIR_FID`. This needs
   `CAP_SYS_ADMIN` and Linux 5.9 or later.
2. For each configured folder it checks:
   - The canonical path equals the configured path. A folder reached
     through a symbolic link is not watched.
   - It reads the filesystem ID (`statfs`, `f_fsid`, 8 bytes).
   - For the first folder of each filesystem it adds a filesystem mark
     (`FAN_MARK_ADD | FAN_MARK_FILESYSTEM`) with the mask `FAN_CREATE |
     FAN_DELETE | FAN_MOVED_FROM | FAN_MOVED_TO | FAN_MODIFY | FAN_ATTRIB |
     FAN_ONDIR`.
   - It opens the folder and keeps the descriptor, by filesystem ID.
3. A folder that fails a step is not watched. The helper logs `not
   watching <path>: <reason>`. It logs `watching <n> folder(s)`.
4. The helper picks a random 64-bit instance from `/dev/urandom`. If that
   fails, it uses the time XOR the process ID.

### Recording

Each event record carries the handle of the directory it concerns. The
key of a directory is fsid (8 bytes) + handle type (4 bytes, little-endian)
+ handle bytes. Each event adds 1 to a sequence number and stores the
sequence number for that key. The path is not resolved until an agent
asks, so a later rename is already visible.

The helper reads events whenever the group is readable, and also before
every answer. A change made before the agent asked is always counted.

These events cause an overflow:

- `FAN_Q_OVERFLOW` (the kernel dropped events).
- An event without a directory record (`DFID` or `DFID_NAME`).
- A buffer that does not parse: wrong metadata version (not 3), a length
  below 24 or past the buffer, a bad record length, a truncated handle.
- More than 1,000,000 distinct directories remembered (`CAP`).
- A read error of the group while it answers a request (it also replies
  `err <reason>`).

An overflow adds 1 to the sequence number, sets the floor to it, and
forgets all directories. A position below the floor gets `gone`.

### Answering

`position` checks that each folder is configured and watched, then
returns `(instance, seq)`.

`changed <instance> <seq>` returns `gone` when the instance differs, when
`seq` is below the floor, or when `seq` is above the current sequence.
Else it returns every directory stamped after `seq`. A directory that
changed again later is still returned: over-reporting is safe. For each
key the helper opens the handle (`open_by_handle_at`, `O_PATH`, needs
`CAP_DAC_READ_SEARCH`) relative to each folder descriptor of that
filesystem, and reads the path from `/proc/self/fd/<n>`. It drops:

- handles that no longer open (a deleted directory: its parent changed
  too),
- handles longer than 128 bytes,
- paths outside every watched folder or outside the scope,
- duplicate paths.

The journal helper serves one client at a time and reads events between
clients.

### Agent use

Before it scans a group, the agent asks `position` for the group's
folders. The position is recorded as volume `fanotify`, with the instance
and sequence number. The agent stores it in the state database
(`series_journals`) only when the snapshot commits. On the next run of
the same series it asks `changed` for the stored position. The answer
marks those directories and all their ancestors as dirty. Directories that
are not dirty and have a record from the last run are reused without being
listed. See [backup-pipeline.md](backup-pipeline.md).

The agent lists every directory when:

- the helper is not reachable or answers `no` (log: `no change journal;
  listing every directory`),
- there is no stored position for this instance (first run after the
  helper started: it keeps no history),
- the answer is `gone`,
- the read fails (log: `change journal unreadable; listing every
  directory`),
- the second pass of a run starts (after a stale file cache).

## Linux: filesystem snapshots

Source: `snapshot.rs`, `mountinfo.rs`, `linux.rs`; agent side
`backup.rs` (`snapshot`) and `helper.rs`.

### Detection

The helper reads `/proc/self/mountinfo`. It unescapes octal escapes such
as `\040`. It skips malformed lines. The mount of a path is the deepest
mount point above it; on a tie, the one mounted last.

| Filesystem type | Condition | Method |
|---|---|---|
| `btrfs` | The subvolume root is found: walk up while the device stays the same; the top must have inode 256 | Btrfs |
| `zfs` | The mount root is `/` (not a bind mount of a subdirectory) | ZFS, dataset = mount source |
| `ext2`, `ext3`, `ext4`, `xfs` | The mount root is `/` and the source starts with `/dev/mapper/` or `/dev/dm-` | LVM, if `lvs` names a volume group and a logical volume |
| Any other | | Refused: `<path>: no snapshot method for <type> on <source> (LVM, ZFS and Btrfs are supported)` |

Each folder in the request must be a configured folder whose `snapshot`
is not `off`. Else: `<path> is not a configured folder with snapshots`.

### Naming

Each session gets an ID: 8 random bytes from `/dev/urandom`, written as 16
lowercase hex characters (fallback: time XOR process ID). Every snapshot of
the session is named `soor-<id>`. The session holds an exclusive `flock`
on `<mount dir>/<id>.lock` while it lives.

### Creation

The helper takes one snapshot per distinct filesystem:

- **ZFS**: one `zfs snapshot <dataset>@soor-<id> ...` command for all ZFS
  datasets of the request, so they are atomic together. The frozen path is
  `<mountpoint>/.zfs/snapshot/soor-<id>`.
- **Btrfs**: `btrfs subvolume snapshot -r <subvolume>
  <subvolume>/.soor-snapshots/soor-<id>`. The helper creates
  `.soor-snapshots` with mode `0700`. It sends `exclude
  <subvolume>/.soor-snapshots`, so the agent never backs up snapshots.
- **LVM**: `lvcreate --snapshot --name soor-<id> --permission r`.
  - Thin volume (attribute starts with `V`): `--setactivationskip n`, no
    size.
  - Classic volume: `--extents 20%ORIGIN`. If that command fails for any
    reason, the helper runs it again with `--extents 100%FREE`.
  - The helper mounts `/dev/<vg>/soor-<id>` read-only on `<mount
    dir>/<id>-<n>` with `ro,nodev,nosuid,noexec`, plus
    `nouuid,norecovery` for XFS and `noload` for ext3 and ext4.

Programs run with `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`,
`LC_ALL=C` and standard input closed. A non-zero exit is an error with the
command line and its standard error.

For each folder the helper sends `map <folder> <frozen root>/<rest>`.
The agent reads files at the frozen path and records them under the
original path.

If any step fails, the helper removes what it already took and replies
`no <reason>`. One unsupported folder makes the whole request fail.

### Check

`check` runs `lvs --noheadings -o lv_attr` for each LVM snapshot. The
fifth attribute `I` (invalid) or `S` (invalid and suspended), or an empty
answer, means the snapshot ran out of space. The reply is `invalid the
LVM snapshot <vg>/<lv> became invalid (it ran out of space); give the
volume group more free space`. ZFS and Btrfs snapshots are not checked.
The agent sends `check` after the scan, before it finishes the upload.

### Removal

The helper removes the snapshots in reverse order:

- ZFS: `zfs destroy`.
- Btrfs: `btrfs subvolume delete`.
- LVM: `umount` (its error is ignored), remove the mount directory, then
  `lvremove --yes`.

It removes them on `done`, at end of input, and on any error. The agent
sends `done` when the frozen view is dropped. If the agent dies, the
connection closes and the helper removes them.

### Leftovers

When a snapshot session starts, the helper removes leftovers of sessions
whose helper died. A leftover is a snapshot named `soor-<16 lowercase
hex>` whose lock is not held. It looks only on the filesystems of
configured folders with snapshots:

1. It unmounts mounts under the mount directory whose ID lock is not held.
2. It removes directories in the mount directory whose ID lock is not held
   (lock files stay).
3. Btrfs: it deletes entries in `<subvolume>/.soor-snapshots/`.
4. ZFS: `zfs list -H -t snapshot -o name <dataset>`; it destroys matching
   snapshots of that dataset.
5. LVM: `lvs --noheadings -o lv_name <vg>`, once per volume group; it
   removes matching volumes.

A lock file that is not held is deleted when it is tested. Errors are
logged as `removing a leftover snapshot failed: <reason>`.

### Agent use and `snapshot` modes

The agent asks for snapshots of the group's folders whose `snapshot` is
not `off`. The result:

| Outcome | `required` | `auto` |
|---|---|---|
| Snapshots taken | Read from snapshots | Read from snapshots |
| Helper missing, refused, or `no <reason>` | The group fails: `` snapshot (set `snapshot = "auto"` to read live files instead): <reason> `` | Warning `no filesystem snapshot; reading live files (snapshot = auto)`; all folders of the group are read live |
| `check` fails after the scan | The group fails with the same error | The group fails with the same error |

Live reads are checked: a file whose size or modification time changes
while it is read is read again, up to 3 tries, then kept and counted as
inconsistent. See [backup-pipeline.md](backup-pipeline.md).

## Application hooks

Source: `hooks.rs` (agent), `soor-helper/src/hooks.rs`,
`soor-helper/src/linux.rs`, `backup.rs` (`group`).

### Order

Hooks work per group (folders with the same priority). For a group:

1. Post hooks are recorded before any pre hook runs.
2. Pre hooks run in folder order.
3. The group is backed up. The snapshot is taken here, after the pre
   hooks.
4. Post hooks run in reverse folder order.

If a pre hook fails, the post hooks run at once and the group fails with
`pre hook: <reason>`. A post hook failure does not fail the group. It
raises the alert `alert: post hook failed` and adds a problem `post hook`
to the group report.

Each hook gets these environment variables:

| Variable | Value |
|---|---|
| `SOOR_HOOK` | `pre` or `post` |
| `SOOR_FOLDER` | The folder path |
| `SOOR_PRIORITY` | `high`, `normal` or `low` |

The default timeout is 10 minutes. The status is polled every 20 ms.
The errors are:

| Case | Error text |
|---|---|
| The timeout passes. The shell process is killed (`kill` on that process only). | `` `<command>` was stopped after <n> s `` |
| Non-zero exit | `` `<command>` failed: <status> `` |
| The shell does not start | `` `<command>` did not start: <error> `` |

### Linux, with the hook helper

The agent connects to `hook_socket`. If the socket does not exist or
refuses the connection, the agent runs the hooks itself (next section).

- The helper runs `/bin/sh -c <command>` as root, with
  `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`,
  the three variables, standard input and output closed, and standard
  error to the journal. It does not pass the agent's environment.
- Only commands from the configuration run. The agent names folders only.
- At `begin` the helper writes the group's post hooks to `<run
  dir>/<id>.hooks` (write to `.tmp`, then rename). One line per hook: the
  timeout in milliseconds, then the hex of the command, then hex pairs of
  environment names and values.
- At `end`, or when the connection closes without `end`, the helper runs
  the post hooks and deletes the file.
- When a hook session starts, the helper runs the post hooks of dead
  sessions: each `<id>.hooks` file whose lock is not held. It claims a
  file by renaming it to `<id>.hooks.<pid>`, so two sessions never run the
  same hooks. Errors are logged as `leftover post hook failed: <reason>`.

### Agent runs the hooks (Windows, and Linux without the helper)

- The shell is `sh -c <command>` on Unix and `cmd /D /S /C "<command>"`
  on Windows. The command is passed as written. Standard input is closed.
  The agent's environment is passed, plus the three variables.
- Before the first pre hook the agent writes the post hooks as JSON to
  `<state>/hooks-pending` (via `hooks-pending.tmp` and rename).
- If there are post hooks, it starts a watchdog: `soor hook-watchdog
  --state <state>`, the same binary, with a pipe as standard input. The
  binary is the running `soor`, or a `soor` next to it or one directory up.
  If none is found, the agent logs `no agent binary for the hook watchdog;
  post hooks rely on the pending file`.
- When the group is done, the agent runs the post hooks, writes `done\n`
  to the watchdog, waits for it, and deletes `hooks-pending`.
- If the agent dies, the pipe closes without `done`. The watchdog runs the
  pending post hooks. It exits 1 if one failed.
- If both die, the next backup run (`soor backup`, or a scheduled run)
  runs what `hooks-pending` still lists, before its groups. It claims the
  file by renaming it to `hooks-pending.<pid>`. It logs `running post hooks
  left by an interrupted backup`.

## Restore helper

The agent's service account cannot write files of other users or set
owners. For a restore that an admin starts remotely, the agent uses the
restore helper when:

- Linux: the agent does not run as root and `restore_socket` exists.
- Windows: the agent runs as `NT SERVICE\soor`.

Local restores (`soor restore` in a shell), `soor verify`, `soor ui` and
PostgreSQL restores change files directly with the rights of the caller.
Source: `cli.rs` (`remote_restore_fs`), `restorefs.rs`.

### Targets

A restore target is accepted only (`soor-helper/src/restore.rs`,
`allowed`):

- inside one of `remote_restore_targets` (each absolute and below `/`), or
- inside a configured folder, when `allow_remote_original = true`.

Else the reply is
`` no <target> is not inside a restore target this machine allows (`remote_restore_targets`) ``. The target must be absolute without
`..`: `` the target must be an absolute path without `..` ``.

Under a restore target (not the original location):

- `mode` clears the setuid and setgid bits (`& !0o6000`).
- `xattr security.capability` is refused: `file capabilities are not
  restored under a restore target`.

In the original location both are allowed.

The agent opens one connection per target root, on first use. A path that
is outside every root gives `<path> is outside the restore target`. A
rename or link between two roots gives `a rename or link across restore
targets`.

### Path safety on Linux (`beneath.rs`, `sys.rs`)

- The helper opens the allowed base directory by path (`O_PATH |
  O_DIRECTORY`). The configuration names it, so it is trusted.
- It creates the target below the base with `mkdirat`, one name at a
  time, mode `0700` (an existing directory is fine).
- Every later path is relative. It must contain only names and `.`. Else:
  `` paths must be relative to the target, without `..` ``.
- Every path is resolved with `openat2` and `RESOLVE_BENEATH |
  RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`. This needs Linux 5.6.
  Without it: `restores through the helper need Linux 5.6 or later`.
- The last name is acted on without following a link:
  `unlinkat`, `renameat`, `symlinkat`, `linkat(AT_EMPTY_PATH)` on an
  `O_PATH | O_NOFOLLOW` descriptor, `fchownat(AT_SYMLINK_NOFOLLOW)`,
  `utimensat(AT_SYMLINK_NOFOLLOW)`. `mode` and `xattr` use a descriptor
  opened with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY`.
- `open` uses `O_RDWR | O_CREAT | O_NOFOLLOW`, mode `0600`. It never
  truncates. The helper does not check the link count of an existing file.
- The text of a symbolic link is not checked. The helper never follows it.
- `mtime` sets the access and modification time to the same value.
- `sd`, `attrs` and `stream` give `not on this system`.

### On Windows

Source: `winrestore.rs`, `winbeneath.rs`, `winsvc.rs`.

- The helper is the service `soor-restore`. It runs `soor.exe
  restore-helper --config <file>` as LocalSystem, starts on demand, and
  may hold only `SeRestorePrivilege`, `SeBackupPrivilege` and
  `SeChangeNotifyPrivilege`. It enables the first two.
- It reads the configuration with the same scope parser as Linux. It does
  not run the ownership check of `scope::trusted`; the configuration's ACL
  (set by `soor install`) protects it.
- The pipe `\\.\pipe\soor-restore` has the DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;<agent SID>)`.
  It rejects remote clients. The first instance uses
  `FILE_FLAG_FIRST_PIPE_INSTANCE`. Buffers are 65,536 bytes.
- After the first request arrives, the helper impersonates the client for
  a moment and reads its user. The user must be the agent's account (or
  the SID given with `--allow-sid`). Else it replies `no only the agent's
  service account may restore through the helper` and logs `refused a
  client running as <SID>`.
- A file is handed over with `DuplicateHandle` into the client process
  (opened with `PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION`).
  The reply is `ok <handle value>`. If the copy fails: `err handing the
  file over: <error>`.
- The agent lets SYSTEM duplicate handles into its process: it adds an
  entry for SYSTEM (`S-1-5-18`) with `PROCESS_DUP_HANDLE |
  PROCESS_QUERY_LIMITED_INFORMATION` to its own process DACL, once. If
  that fails it logs `the restore helper may not be able to hand files
  over`.
- The agent connects with `CreateFileW`. If the pipe does not exist, it
  starts the service once and tries every 100 ms. If the pipe is busy, it
  waits up to 2 s (`WaitNamedPipeW`). After 30 s it fails with
  `` restore helper at \\.\pipe\soor-restore: <error> (`soor install` sets it up) ``.
- The agent checks the server: the pipe's server process ID must be the
  process ID of the `soor-restore` service. Else: `the restore pipe is not
  served by the restore helper`.
- The service stops when no connection was open for 60 s (checked every
  500 ms). A stop or shutdown request ends the process at once, also
  during a restore.
- Path walking: every name is opened with `NtCreateFile` relative to the
  parent handle, with `FILE_OPEN_REPARSE_POINT` and
  `FILE_OPEN_FOR_BACKUP_INTENT`, case-insensitive. A reparse point (a
  junction or a link) on the way gives `a junction or link is in the way:
  refused`. `remove` and `rename` may act on a reparse point itself.
- Rename and link use `FileRenameInformation` and `FileLinkInformation`
  relative to the parent handle, replacing an existing name.
- `sd` checks `IsValidSecurityDescriptor` and the length, then sets owner,
  group and DACL with `SetKernelObjectSecurity`. An invalid buffer gives
  `not a valid security descriptor`.
- `attrs 0` is sent as `FILE_ATTRIBUTE_NORMAL` (0x80).
- `stream` names must not be empty and must not contain `\`, `/`, `:` or
  NUL: `bad stream name`.
- `symlink`, `own`, `mode` and `xattr` give `a symbolic link is not
  restored through the helper on Windows`, `a POSIX owner is not restored
  ...`, `a POSIX mode is not restored ...`, `an extended attribute is not
  restored ...`.

## Restored metadata and translation between systems

Source: `restore.rs` (`translate`, `apply_meta`, `sidecar`),
`secattr.rs`, `restorefs.rs`.

| Backed up on → restored on | Owner | Mode or attributes | Security attributes | Kept aside |
|---|---|---|---|---|
| Unix → Unix | By user and group name, else numeric IDs (always numeric with `numeric_ids`). Set only when the process is root or uses the helper. | Mode `& 0o7777`; setuid and setgid cleared when the owner changes | Extended attributes, after the mode (so POSIX ACL masks stay) | Attributes that fail |
| Windows → Windows | In the security descriptor | Read-only attribute only | Owner, group and DACL; else the DACL only (direct restore) | Descriptor that fails |
| Windows → Unix | Not set | `0444` read-only file, `0644` file, `0755` directory | Not applied | Always when there is a descriptor, streams, extended attributes or attributes other than read-only, archive, normal, directory |
| Unix → Windows | Not set | Read-only when no write bit | Not applied | Always |

"Kept aside" means: the agent writes `.soor-meta/<path>.json` under the
restore target with the original path, system, mode, uid, gid, user,
group, Windows attributes, descriptor (hex), extended attributes (hex) and
stream names. Data streams that were not written go to
`.soor-meta/<path>.streams/`. A plain stream name is used as the file
name; other names become `x-<hex>`.

Directories get their times and metadata after their contents, deepest
first, because a read-only directory refuses new children.

Device, FIFO and socket entries are never restored: `device, FIFO and
socket entries are not restored`.

## Windows: services and accounts

Source: `winsvc.rs`.

| Service | Account | Start | Privileges allowed | Command |
|---|---|---|---|---|
| `soor` ("SOOR backup agent") | `NT SERVICE\soor` (virtual account) | Automatic | `SeBackupPrivilege`, `SeChangeNotifyPrivilege` | `soor.exe service --config <file>` |
| `soor-restore` ("SOOR restore helper") | LocalSystem | On demand | `SeRestorePrivilege`, `SeBackupPrivilege`, `SeChangeNotifyPrivilege` | `soor.exe restore-helper --config <file>` |

- The agent account is added to the local Backup Operators group
  (`S-1-5-32-551`, looked up by SID so the name works in any language).
  "Already a member" (error 1378) is fine.
- It gets "Log on as a service" (`SeServiceLogonRight`).
- The agent enables `SeBackupPrivilege` before each scan and before VSS.
  It reads files with `FILE_FLAG_BACKUP_SEMANTICS`.
- The restore service's DACL lets the agent account query and start it:
  `D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;CCLCSWRPLOCRRC;;;<agent SID>)`.

### Running

- `soor service` must be started by the Service Control Manager. In a
  console it fails with exit code 2: `` soor: `soor service` is started by
  the Windows service manager (error <n>); in a console use `soor run` ``.
- The service reports running at once. A stop or shutdown request
  reports "stop pending" with a wait hint of 60 s, and asks the scheduler
  to stop.
- Exit codes: a requested stop is (0, 0). Any error is Win32 code 1066
  (the code that tells the service manager to read the service's own code) with the service code 1. After a pushed
  update it is 1066 with the service code 75. Both count as failures.
- Failure actions: restart after 5 s, 5 s, then 60 s. The failure count
  resets after 86,400 s (one day). Non-crash failures count
  (`fFailureActionsOnNonCrashFailures = 1`). So the service restarts with
  the new binary after an update.
- The log goes to `<state>\logs\soor.log`. When a write would make the
  file larger than 10 MiB (`LOG_MAX`), the file is renamed to
  `soor.log.1` (the old `.1` is deleted) and a new file starts.

## Windows: Volume Shadow Copy (VSS)

Source: `vss.rs`, `backup.rs` (`snapshot`).

The agent is a VSS requester. The SDK has no COM interface ID for
`IVssBackupComponents`, so `vss.rs` declares its 48 vtable slots in the
order of `vsbackup.h`. A compile-time assertion checks the count.

### Creation

For each group run, for the folders whose `snapshot` is not `off`:

1. Find each folder's volume root (`GetVolumePathNameW`: `C:\` or a mount
   point). Each volume is used once.
2. `CoInitializeEx` (multithreaded; an error is ignored).
3. `CoInitializeSecurity` once per process: packet privacy,
   identify-level impersonation, dynamic cloaking. An error (already set)
   is ignored.
4. Enable `SeBackupPrivilege`.
5. `CreateVssBackupComponents`. On failure: `VSS is not available (run as
   an administrator or in Backup Operators): <message> (0x<code>)`.
6. `InitializeForBackup`, `SetContext(VSS_CTX_BACKUP)` (non-persistent),
   `SetBackupState(select components = false, bootable = false,
   VSS_BT_COPY, partial = false)`. A copy backup leaves the writers' own
   backup history and logs alone.
7. `GatherWriterMetadata`, wait, `FreeWriterMetadata`. Writers (for
   example SQL Server or the registry) take part.
8. `StartSnapshotSet`, then `AddToSnapshotSet` for each volume (default
   provider).
9. `PrepareForBackup`, wait. `DoSnapshotSet`, wait. Writers flush and
   freeze here.
10. `GetSnapshotProperties` for each volume. The shadow device is
    `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy<N>\`.

Each wait calls `IVssAsync::Wait` with no time limit (`u32::MAX`) and then
`QueryStatus`. The agent sets no timeout of its own. Every error has the
form `VSS <step>: <message> (0x<code>)`.

Each folder is read from `<shadow device>\<path below the volume root>`.
The volume is matched without regard to ASCII case. A folder whose volume
is not in the map is read live, without an alert.

### Cleanup

When the group's read is done, the shadow object is dropped:

1. `BackupComplete`, wait. A failure is logged as a warning `VSS backup
   completion`.
2. If a snapshot set was started: `DeleteSnapshots` for the set, forced.

The same cleanup runs when creation fails after step 5. `AbortBackup` is
not called. The snapshots are non-persistent. If the agent crashes, they
end with its VSS session. The agent has no code that searches for old
shadows.

### Modes

| Outcome | `required` (Windows default) | `auto` |
|---|---|---|
| VSS works | Read from shadows | Read from shadows |
| VSS fails | The group fails: `` snapshot (set `snapshot = "auto"` to read live files instead): VSS ... `` | Alert `alert: no VSS snapshot; reading live files (snapshot = auto)`; all folders of the group are read live |

`soor config check` prints a note when a folder is `required` and the
process is not an administrator: `note: folders need VSS snapshots
(snapshot = "required"): run the agent as an administrator or in Backup
Operators, or set snapshot = "auto"`.

## Windows: NTFS change journal (USN)

Source: `usn.rs`, `backup.rs` (`journal_plan`), `meta.rs`.

### Position

A position is (volume GUID path, journal ID, next USN). The volume GUID
path (`\\?\Volume{...}\`) stays the same when the drive letter changes.

To open the journal the agent first tries the volume device (needs an
administrator). It then uses `FSCTL_READ_USN_JOURNAL`. If that fails, it
opens the volume's root folder with backup semantics and uses
`FSCTL_READ_UNPRIVILEGED_USN_JOURNAL` (Windows 8 and later). This is the
normal path for `NT SERVICE\soor`. `FSCTL_QUERY_USN_JOURNAL` returns the
journal ID, first USN and next USN.

### Changed directories

For each volume of the group, before the scan:

1. Read the current position.
2. Find the stored position with the same volume and the same journal ID.
3. If found, read records from the stored next USN up to the current next
   USN. Buffers are 64 KiB. The reason mask is all reasons. The loop ends
   when the next USN does not advance.
4. Take the parent file reference of each record. Version 2 records have
   64-bit references, version 3 records 128-bit references. Other
   versions are an error.
5. Resolve each parent once with `OpenFileById` and
   `GetFinalPathNameByHandleW` (normalized, buffer of 32,768 characters).
   The `\\?\` prefix is removed. A directory that no longer exists is
   dropped.

`changed_dirs` returns "cannot tell" when the journal ID differs or the
stored USN is below the journal's first USN (old records are gone).

The agent lists every directory of the group when:

| Case | Behaviour |
|---|---|
| A volume has no journal or cannot be opened | Info `no change journal; listing every directory`. No positions are stored for any volume of this run. |
| No stored position for this volume and journal ID (first run, or the journal was recreated) | Full listing. The new position is stored at commit. |
| The stored USN is older than the first record | Full listing. The new position is stored. |
| Reading fails | Warning `change journal unreadable; listing every directory`. The new position is stored. |
| A record does not parse (`truncated USN record`, `malformed USN record`, `unknown USN record version <n>`) | Same as a read failure |

Positions are stored with the snapshot at commit, not before.

### File IDs

The agent also uses the 128-bit file ID (`FileIdInfo`) as the identity of
a directory. A directory record is reused only for the same ID. NTFS IDs
carry a sequence number that changes when a record is reused.

Only references that fit in a signed 64-bit integer are resolved
(`FileIdType`). Larger references, such as ReFS 128-bit IDs, are not
resolved.

## Windows: security descriptors, data streams, reparse points, attributes

### Security descriptors (`secattr.rs`)

At backup the agent opens each entry (not symbolic links) with
`READ_CONTROL`, `FILE_FLAG_BACKUP_SEMANTICS` and
`FILE_FLAG_OPEN_REPARSE_POINT`. It reads owner, group and DACL with
`GetKernelObjectSecurity` as a self-relative descriptor. The SACL is not
read. A descriptor larger than 1 MiB (`MAX_BYTES`), or one that cannot be
read, is stored as empty, without a warning.

At a direct restore, `SetFileSecurityW` sets owner, group and DACL. If
that fails (setting another owner needs the restore privilege), it sets
the DACL only and reports the entry as not fully applied. Through the
helper, `SetKernelObjectSecurity` sets all three.

### Extended attributes on Linux (`secattr.rs`)

The agent lists attributes with `llistxattr` and reads them with
`lgetxattr` (not following a symbolic link). When names plus values
exceed 1 MiB, it keeps none and logs `extended attributes larger than 1
MiB: not kept`. An attribute whose read fails is skipped. At restore,
`lsetxattr` sets each; the names that fail are returned.

### Alternate data streams (`ads.rs`)

The agent lists named data streams with `FindFirstStreamW` and
`FindNextStreamW`. Names are kept without the leading `:` and the trailing
`:$DATA`. The main stream `::$DATA` is skipped. `ERROR_HANDLE_EOF` and
`ERROR_INVALID_FUNCTION` mean "no streams". Each stream is chunked like a
file, opened as `<path>:<name>`. A stream that cannot be read is left out
and reported as a problem of the file (`its data stream <name>: <error>`);
the file is kept. Streams are written back only on Windows → Windows
restores. A stream name with `\`, `/`, `:` or NUL is refused: `bad data
stream name`.

### Reparse points

The agent reads entries with `symlink_metadata`. A reparse point that the
standard library reports as a symbolic link (symbolic links and
junctions) is stored as a symbolic link with its target. The scan does
not follow it. A direct restore on Windows creates a file symbolic link
(`symlink_file`). The restore helper refuses symbolic links on Windows.

### Attributes and times

The agent stores the file attributes (`windows_attrs`). A Windows →
Windows restore applies only the read-only attribute. A direct restore on
Windows does not set directory times (directory handles need backup
semantics). The helper sets them.

## `soor install`

Source: `cli.rs` (`install`, `systemd_units`), `winsvc.rs` (`install`,
`sc_commands`). User steps: [Install](../install.md).

### Linux

1. Load the configuration and make its path absolute.
2. `--print`: print every unit as `# /etc/systemd/system/<name>` and its
   text, then stop. This works on any system.
3. Stop with an error when the system is not Linux.
4. Check that `soor-helper` is next to `soor`. Else: `<path> is missing:
   the agent runs unprivileged and needs its helpers`.
5. Check the configuration with `scope::trusted`.
6. If `id -u soor` fails, run `useradd --system --user-group
   --no-create-home --home-dir <state dir> --shell /usr/sbin/nologin soor`.
7. Create the state and cache directories and run `chown -R soor:soor` on
   each.
8. Write the units to `/etc/systemd/system`.
9. `systemctl daemon-reload`; `systemctl enable --now` the four sockets;
   `systemctl enable --now soor-journal.service soor.service`.

`soor.service` gets `LoadCredentialEncrypted=soor-ring:<state>/ring.cred`
only when `ring.cred` exists at install time. It also gets the limit lines
(see [Resource limits](#resource-limits)).

### Windows

Needs an administrator. In order:

1. Open the Service Control Manager. Else: `cannot open the service manager
   (error <n>): run this as an administrator`.
2. Create or update `soor` (an existing LocalSystem service moves to the
   virtual account), limit its privileges, add the account to Backup
   Operators, grant "Log on as a service".
3. Create the state and cache directories and run `icacls <dir> /grant
   "NT SERVICE\soor:(OI)(CI)M" /T /Q`.
4. Set the configuration ACL: `icacls <file> /inheritance:r /grant:r
   *S-1-5-18:F *S-1-5-32-544:F "NT SERVICE\soor:R"`.
5. Create or update `soor-restore`, limit its privileges, set its DACL.
6. Set the description and failure actions of `soor`.
7. Start `soor`. "Already running" is fine.

`--print` prints the same steps as `sc.exe`, `net localgroup` and
`icacls` commands. One line holds a placeholder for the SID that `sc.exe
showsid soor` prints.

## State directory

Source: `state.rs`, `keystore.rs`, `db.rs`, `keys.rs`, `alerts.rs`,
`hooks.rs`, `update.rs`, `daemon.rs`, `winsvc.rs`.

`StateDir::prepare` (used by `soor init`) creates the directory and
restricts it:

- Unix: mode `0700`.
- Windows: `icacls <dir> /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F
  /grant:r *S-1-5-32-544:(OI)(CI)F`, plus `<USERDOMAIN>\<USERNAME>:(OI)(CI)F`
  when both variables are set. A failure gives `cannot restrict access to
  <dir>: <icacls output>`.

Other commands open the directory without changes. A missing directory
gives `` <dir> not found; run `soor init` first ``.

| Name | Content |
|---|---|
| `node.key` | Node key |
| `node.crt`, `issuer.crt` | Certificate and issuer intermediate (DER), after enrolling; each replaced whole via `.tmp` |
| `keyfile.soor` | Portable key file (locked) |
| `ring.dpapi` / `ring.cred` / `ring.key` | Key ring sealed to this machine (DPAPI / systemd credential / owner-only file) |
| `ring.updates` | Rotated keys delivered since sealing |
| `master.key` | Old key format; read only to migrate |
| `cache-key` | Oldest key ID the file cache may reference |
| `agent.redb` | State database (file cache, directory records, journal positions, sessions, runs) |
| `lineage` | First agent of this machine's line (64 hex) |
| `removed-drs` | Node IDs of removed DRs, one hex per line |
| `alerts.queue` | Alerts not yet sent, one JSON per line |
| `hooks-pending` | Post hooks not yet run (JSON) |
| `last-verify` | Time of the last restore test |
| `staged/` | Updates that wait for the privileged start step |
| `logs/` | Windows service log |

The state directory and the offline cache directory are never backed up.
A `state_dir` inside a configured folder gives a configuration warning.

## Resource limits

Source: `limits.rs`, `config.rs`, `cli.rs`. Settings:
[Agent configuration, `[limits]`](../agent-config.md#limits).

| Setting | Values | Linux | Windows |
|---|---|---|---|
| `cpu_cores` | 0.1 to 4096 cores | `CPUQuota=<millicores / 10>%` (at least 1 %) in `soor.service` | Job object hard CPU-rate cap: `millicores × 10,000 / (cores × 1000)`, clamped to 1..10,000 |
| `memory_mb` | at least 256 | `MemoryMax=<n>M` in `soor.service` | Job object `JobMemoryLimit` |
| `io_priority` | `idle` (default) or `normal` | `IOSchedulingClass=idle` in the unit; at start: `setpriority` nice 10 and `ioprio_set` idle class | `PROCESS_MODE_BACKGROUND_BEGIN` |
| `bandwidth` | rate or `unlimited` | Upload pacing | Upload pacing |
| `backoff_cpu_percent` | 1 to 100 | Pause uploads while host CPU is higher | Same |

- The unit always has `Nice=10`.
- The agent applies OS limits only in its own `soor` process (not when a
  test embeds it), at the start of `soor run` and `soor service`, and in
  `soor limits`. It logs `resource limits applied` with the list.
- On Linux, a hand-started agent has no CPU or memory cap. It still lists
  `CPU and memory caps from the systemd unit` when caps are set.
- On Windows, if the job cannot be created or the process cannot join it,
  the agent logs a warning and runs without the caps. The job handle stays
  open for the life of the process.
- Bandwidth: the uploader sleeps so that bytes sent since the window start
  stay at the rate. After 10 s without uploads the window restarts, so a
  pause does not save up a burst.
- CPU backoff: before a batch the uploader samples host CPU over 1 s
  (`/proc/stat` busy vs. idle + iowait; `GetSystemTimes` on Windows). It
  waits while CPU is above the threshold, at most 30 s per batch
  (`MAX_BACKOFF`). A wait longer than 2 s logs `host busy; uploads paused`.

## `soor ui`: the local viewer

Source: `ui.rs`, `cli.rs`. User steps: [Operations](../operations.md).

- `--listen` defaults to the IPv4 loopback address with port 0 (the system
  picks a free port). A non-loopback address is refused: `the viewer
  listens on loopback only`.
- At start the viewer makes a secret of 16 random bytes (32 hex
  characters). It prints `open http://<address>/?k=<secret> (Ctrl-C to
  stop)`.
- A request with `?k=<secret>` gets `303 See Other` to `/` and the cookie
  `soor_ui=<secret>; HttpOnly; SameSite=Strict; Path=/`. Every other
  request needs that cookie. Without it: `403`, text `open the address soor
  ui printed`. The secret stays valid until the process stops.
- Every reply has `content-security-policy: default-src 'none';
  style-src 'unsafe-inline'; form-action 'self'`, `x-frame-options: DENY`,
  `cache-control: no-store`, `referrer-policy: no-referrer`.
- A POST body is limited to 64 KiB (`413`, `too large`).
- Errors give `502` with an HTML page of the error text.
- Pages: `/` machines, `/m/<agent>` snapshots, `/m/<agent>/<snapshot>?p=`
  a folder (`p` = hex names joined by `/`), `.../get?p=` a file,
  `POST .../restore` (fields `p`, `target`).
- The viewer connects to the DR's peer port with TLS pinned to `--dr-id`
  and a throwaway client key (connect timeout 10 s). It reuses a read grant
  until 60 s before it expires.
- Names and contents are decrypted in the viewer process. Keys and names
  never leave it.
- `get` restores the file into `<temp>/soor-ui-<first 16 hex of the
  path>`, sends it as an attachment, and deletes the folder.
- `restore` needs an absolute target: `the target must be an absolute
  path`. It writes directly, with the rights of the user who runs `soor
  ui`.

## `soor diag bundle` and the helper checks of `soor doctor`

Source: `doctor.rs`.

`soor diag bundle [--config <file>] [--out <dir>] [--include-paths]`
writes `soor-diag-<ms>.json` into `--out` (default: the current
directory). It contains:

| Key | Content |
|---|---|
| `soor` | Agent version |
| `platform` | Release platform name |
| `time_ms` | Time of the bundle |
| `paths_included` | Whether `--include-paths` was given |
| `checks` | Every `soor doctor` check: name, status, detail, fix |
| `config` | The effective configuration. The database connection string is hidden. Secrets are in files the configuration only names. |
| `state_files` | Name and size of each entry in the state directory. Never contents. |
| `last_runs` | Per priority: last run time and skipped count |
| `queued_alerts` | Type, severity, summary and time of each queued alert |

Without `--include-paths`, every JSON string in `config` and `checks`
that starts with `/`, `<letter>:\` or `\\` becomes `<path N>` (the same
path gets the same N). Paths inside a longer text are not replaced.
Alert summaries are not redacted.

`soor doctor` checks on Linux:

- `permissions`: root, or `CAP_DAC_READ_SEARCH` in the effective set
  (`/proc/self/status`, `CapEff`). Else a warning: `cannot read every
  file`.
- `change journal helper` and `snapshot helper`: the socket path exists.
  Else a warning: `` `soor install` sets up the helpers; without them every
  backup lists all files and reads live files ``. The hook and restore
  sockets are not checked.

## Edge cases and failure behaviour

Each row says what happens, what the user sees, and how to recover.
"Log" means the agent log (journal on Linux, `soor.log` on Windows) or
the helper's standard error.

### Linux helpers: start, trust and connection

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| Configuration file not owned by root, or writable by group or others, or a parent directory is (and not sticky) | Every helper refuses to start, exit code 2. `soor install` refuses too. | `refusing to start: <path> must belong to root: the helpers only trust a configuration the agent cannot change` or `<path> must not be writable by group or others` | `chown root:root` and `chmod go-w` the file and its directories. |
| Configuration does not parse for the helper | Helper exits 2 | `refusing to start: agent configuration: <message>`, or `` every folder needs a `path` ``, `` folder `<p>` is not an absolute path ``, `` unknown snapshot setting `<v>` ``, `` restore target `<p>` must be an absolute path below / ``, `` `allow_remote_original` must be true or false `` | Fix the configuration; `soor config check`. |
| Hook `timeout` uses the unit `d` (for example `"1d"`) | The agent accepts it. The helper's parser accepts only `s`, `m`, `h`, so every helper role refuses to start (the scope is parsed for every role). | `refusing to start: hook timeout must look like 30s, 10m or 2h`; the agent sees `the helper closed the connection` | Write the timeout in hours, for example `"24h"`. |
| Bad helper arguments | Exit code 2 with the usage text | `--config is required`, `unknown argument <a>`, `<flag> needs a value`, `unknown user <u>` | Fix the unit. `--allow-user` names are looked up in `/etc/passwd` only; use a numeric ID for directory users. |
| Peer is not root or the allowed user | Connection dropped without a reply | Helper log: `refused a connection from user <uid>` | Run the agent as the user named by `--allow-user`. |
| Journal helper started without `--socket` and not by systemd | Exits with failure | `no --socket and no socket from systemd` | Start it through `soor-journal.socket`, or pass `--socket`. |
| Socket path missing (helper not installed) | Journal: full listing. Snapshot: `auto` reads live, `required` fails. Hook: the agent runs hooks itself. Restore: the agent writes directly. | Info `no change journal; listing every directory`; warning `no filesystem snapshot; reading live files (snapshot = auto)`; `soor doctor` warns | `soor install`. |
| Session lock cannot be taken | Session ends | `session lock is taken` | Not expected (random IDs). Retry. |
| A line longer than 1 MiB or not UTF-8 | The session ends with an error. Snapshots are removed; pending post hooks run. | `reading from the agent: line too long` (or `truncated line`, `line is not UTF-8`) | None needed; the agent retries at the next run. |
| A restore request near 1 MiB (hex doubles the size: an extended attribute value or descriptor above about 512 KiB) | The helper ends the connection | Agent: `the restore helper closed the connection` for that and later requests on that target | Restore that file directly as root. |

### Change journal (Linux)

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| Kernel older than 5.9, or no `CAP_SYS_ADMIN` | Journal helper exits; systemd restarts it every 10 s | `fanotify (needs CAP_SYS_ADMIN and Linux 5.9 or later): <error>`; agent: full listing | Upgrade the kernel. Backups work without the journal. |
| Folder path goes through a symbolic link | Folder not watched; `position` answers `no` | `not watching <path>: its path goes through a symbolic link`; agent: full listing | Configure the real path. |
| Filesystem cannot be marked (for example a Btrfs subvolume other than the top one) | Folder not watched | `not watching <path>: <error>` | Full listing is used for that group. |
| Any folder of the group not watched | The whole group lists everything | `no <hex path> is not watched` in the agent's info log | As above. |
| Folder added to the configuration after the journal helper started | `no <hex> is not a configured folder` | Full listing | `systemctl restart soor-journal.service`. The next run lists everything once. |
| Event queue overflow (`FAN_Q_OVERFLOW`) | Floor raised; older positions get `gone` | Next run lists everything once | None. |
| More than 1,000,000 distinct changed directories | Same as overflow | Same | None. |
| Event that does not parse, unknown metadata version, event without a directory record | Treated as overflow | Same | None. |
| Journal helper restarted (crash, upgrade, reboot) | New instance; old positions are unknown | First run after it lists everything | None. |
| Agent asks with a position from the future | `gone` | Full listing | None. |
| Directory deleted since it changed | Not returned; its parent is returned | None | None. |
| Two folders are different mounts of one filesystem | One mark; each change resolved through each folder's descriptor | None | None. |
| Slow client | The journal helper serves one client at a time; others wait. Per-client timeout 30 s. | Possible delay | None. |
| Agent read of `changed` takes longer than 300 s | Agent error | Warning `change journal unreadable; listing every directory` | None. |
| Stale file cache on the first pass | Second pass without the dirty set | Full listing | None. |

### Filesystem snapshots (Linux)

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| Folder on an unsupported filesystem (plain partition ext4, tmpfs, NFS ...) | `no <path>: no snapshot method for <type> on <source> (LVM, ZFS and Btrfs are supported)` | `auto`: warning, all folders of the group read live. `required`: the group fails with `` snapshot (set `snapshot = "auto"` to read live files instead): ... `` | Use `auto`, set `snapshot = "off"` on that folder, or move it to a group of its own. |
| One folder of the group unsupported, others on Btrfs | The whole request fails | The whole group is read live (`auto`) or fails (`required`) | Put that folder in another priority group, or set its `snapshot = "off"`. |
| ZFS dataset reached through a bind mount of a subdirectory | Not supported (mount root is not `/`) | As above | Configure the dataset's own mount point. |
| Btrfs subvolume root not found | `<path>: could not find the Btrfs subvolume holding it` | As above | Check the mount. |
| Device under `/dev/mapper` that is not LVM (for example LUKS without LVM) | `<device> is not an LVM logical volume` | As above | Use `auto` or `off`. |
| Folder not configured, or its `snapshot = "off"` | `<path> is not a configured folder with snapshots` | Group fails (`required`) or reads live | The agent and helper read the same file; restart after editing. |
| Classic LVM: 20 % of the origin does not fit | Second try with all free space of the volume group | None | Keep free space in the volume group. |
| Classic LVM snapshot fills up while it is read | `check` after the scan answers `invalid` | The group fails in both modes: `` snapshot (...): the LVM snapshot <vg>/<lv> became invalid (it ran out of space); give the volume group more free space `` | Add free space to the volume group, or back up at a quieter time. |
| No free space for any LVM snapshot | `lvcreate` fails | `no lvcreate ...: <stderr>`; `auto` reads live | Add free space. |
| Mount of the LVM snapshot fails | Snapshot removed | `no mount ...: <stderr>` | Check the filesystem type and kernel log. |
| Agent dies during a backup | Connection closes; the helper removes the snapshots | None | None. |
| Snapshot helper dies (killed, crash) | Snapshots stay; lock released | Next snapshot session removes them; log `removing a leftover snapshot failed: <reason>` on errors | Automatic. Manual: remove `soor-<id>` snapshots. |
| Reboot during a backup | `/run` is empty after boot, so no lock is held. ZFS, Btrfs and LVM snapshots stay on disk; LVM snapshots are not mounted. | Removed at the next snapshot session | Automatic. |
| Folder removed from the configuration while a leftover exists on its filesystem | Leftover search covers only configured folders' filesystems | Leftover stays | Remove `soor-<16 hex>` snapshots by hand. |
| Removal fails at `done` | Agent alert | `alert: removing a snapshot failed` with `err <reasons>` | Remove the snapshot by hand; the next session also tries. |
| Snapshot creation takes longer than 600 s | Agent read timeout; connection closes; helper removes what it took | `auto`: reads live. `required`: fails | Check the storage. |
| Second `snapshot` request on one connection | `err unknown request` | Not expected | None. |
| `check` before `snapshot` | `err no snapshot taken` | Not expected | None. |

### Hooks

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| Pre hook exits non-zero or times out | Post hooks run at once; group fails | `` pre hook: `<cmd>` failed: <status> `` or `` pre hook: `<cmd>` was stopped after <n> s `` | Fix the hook. |
| Pre hook cannot start | Same | `` pre hook: `<cmd>` did not start: <error> `` | Fix the command. |
| Post hook fails | Group result kept | `alert: post hook failed`; problem `post hook` in the report | Fix the hook; undo its pre hook by hand if needed. |
| Hook timeout passes | Only the shell process is killed; its child processes may keep running | `` `<cmd>` was stopped after <n> s `` | Make the hook stop its children, or use `exec` in the command. |
| Agent dies during the group (Linux with hook helper) | Connection closes; helper runs the post hooks | Helper log `post hook failed: <reason>` on failure | None. |
| Hook helper dies | `<id>.hooks` stays in `/run/soor/hooks` | Next hook session runs them | Automatic. After a reboot the file is gone (`/run`), so these post hooks do not run. |
| Agent dies (agent runs hooks) | Watchdog runs the post hooks | Watchdog standard error: `soor hook-watchdog: <reason>` | None. |
| Agent and watchdog both die (for example the whole process group is killed) | `hooks-pending` stays | Next backup run: `running post hooks left by an interrupted backup` | Automatic at the next backup run (not at service start). |
| No `soor` binary found for the watchdog | Post hooks rely on `hooks-pending` | `no agent binary for the hook watchdog; post hooks rely on the pending file` | Keep the binary named `soor` (`soor.exe`). |
| `hooks-pending` cannot be written (disk full, permissions) | Group fails before any pre hook | `<path>: <error>` | Free space; fix permissions of the state directory. |
| `hooks-pending` is corrupt | Read as an empty list; deleted | Warning with `count = 0` | Run the post hook by hand. |
| Hook runs longer than 6 h through the helper | The agent's socket read times out; the connection closes; the helper runs the post hooks | `pre hook: helper: <timeout error>` | Keep hook timeouts below 6 h. |
| Folder not configured in the helper's view | `no <path> is not a configured folder` | `pre hook: <path> is not a configured folder` | Restart the agent after config changes so both read the same file. |
| Hook needs root on Windows | Hooks run as `NT SERVICE\soor` | The hook fails | Give the account the rights the hook needs. |

### Restore helper

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| Target outside `remote_restore_targets` and not allowed as original | `begin` refused | `` <target> is not inside a restore target this machine allows (`remote_restore_targets`) `` | Add the directory to `remote_restore_targets`, or set `allow_remote_original = true`. |
| Second `begin` on one connection | Refused | `a target is already open` | Not expected. |
| Request before `begin` | Refused | `err no target: begin first` | Not expected. |
| Path with `..`, absolute path, or a symbolic link on the way (Linux) | Refused | `` paths must be relative to the target, without `..` ``, or the system error from `openat2` (`ELOOP`, `EXDEV`) | Remove the link from the target. |
| Junction or link on the way (Windows) | Refused | `a junction or link is in the way: refused` | Remove the reparse point. |
| Kernel older than 5.6 | Every path operation fails | `restores through the helper need Linux 5.6 or later` | Upgrade, or restore locally as root. |
| setuid or setgid bit under a restore target | Bits cleared | None | Set them by hand if wanted. |
| File capability under a restore target | Refused; kept aside in `.soor-meta` | `file capabilities are not restored under a restore target` | Set it by hand, or restore to the original location with `allow_remote_original`. |
| Symbolic link, owner, mode or extended attribute through the Windows helper | Refused for that item | `a symbolic link is not restored through the helper on Windows` (and the other messages) | Restore locally. |
| Windows helper service not installed | Agent cannot connect after 30 s | `` restore helper at \\.\pipe\soor-restore: <error> (`soor install` sets it up) `` | `soor install`. |
| Another process serves the pipe name | Agent refuses it | `the restore pipe is not served by the restore helper` | Stop that process. |
| Client is not the agent account (Windows) | Refused | `no only the agent's service account may restore through the helper` | Not expected. |
| Handle cannot be copied into the agent | That request fails | `err handing the file over: <error>` | Check the warning `the restore helper may not be able to hand files over`. |
| Windows helper idle 60 s, or stopped | Service stops; a running restore ends | The agent reports the restore failed | Run the restore again; part files resume. |
| The helper sends more than one reply, or a long or non-UTF-8 reply (Linux) | Request fails | `the restore helper sent more than one reply`, `... reply is too long`, `... reply is not UTF-8` | Report a bug. |
| Rename or link across two target roots | Refused by the agent | `a rename or link across restore targets` | Not expected. |
| Owner cannot be set (not root, no helper) | Owner skipped | Mapping in the report | Restore as root. |
| Security attribute cannot be set | Kept aside | Path in the untranslated list; `.soor-meta/<path>.json` | Apply it by hand from the JSON. |
| Restore from another system | See the translation table | `.soor-meta` files | As above. |

### Windows: VSS, USN, service

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| Not an administrator or Backup Operator | VSS cannot start | `VSS is not available (run as an administrator or in Backup Operators): ...`; group fails with `required` | `soor install`, or `snapshot = "auto"`. |
| A volume cannot be added (FAT, network, removable) | Whole set fails | `VSS add volume <root>: ...`; `auto` reads all folders of the group live with an alert | Set `snapshot = "off"` on that folder, or move it to another group. |
| A writer fails during prepare or snapshot | Set fails; created shadows deleted | `VSS prepare: ...` or `VSS snapshot: ...` | Check the writers (`vssadmin list writers`). |
| VSS hangs | The agent waits without a limit | The run does not end | Restart the VSS service or the agent. |
| Agent crashes while shadows exist | Non-persistent shadows end with the VSS session | None | None. |
| `BackupComplete` fails | Shadows still deleted | Warning `VSS backup completion` | None. |
| Volume has no USN journal (FAT, exFAT, deleted journal) | No journal for the whole group; no positions stored | `no change journal; listing every directory` | `fsutil usn createjournal`, or accept full listings. |
| Journal recreated (new journal ID) | Full listing; new position stored | None | None. |
| Journal wrapped: stored USN older than the first record | Full listing | None | Larger journal size. |
| Journal read error or bad record | Full listing | `change journal unreadable; listing every directory` | None. |
| Drive letter changed | Volume GUID path unchanged; journal still used | None | None. |
| ReFS or a file reference above the signed 64-bit range | That directory is not resolved, so it is not marked dirty | None | See the note at the end. |
| `soor service` started in a console | Exit 2 | `` soor: `soor service` is started by the Windows service manager (error <n>); in a console use `soor run` `` | Use `soor run`. |
| `soor restore-helper` started in a console without `--pipe` | Exit 2 | `` soor: `soor restore-helper` is started by the Windows service manager; for a test use --pipe `` | Start it as a service. |
| Agent account missing | Restore helper exits 2 | ``soor: the agent's account NT SERVICE\soor: <error> (`soor install` creates it)`` | `soor install`. |
| Install steps fail | Install stops | `cannot create the <name> service (error <n>)`, `cannot limit the service's privileges ...`, `cannot add the service account to <group> (error <n>)`, `cannot grant "Log on as a service" ...`, `icacls ...: <output>`, `installed, but it did not start (error <n>)` | Run as an administrator; read the error code. |
| Agent stops with an error or after an update | The service manager restarts it after 5 s, 5 s, then 60 s | The service restarts | None. |
| Log file at 10 MiB | Moved to `soor.log.1` | None | None. `restore-helper.log` has no size limit. |

### Install, state and limits

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| `soor-helper` not next to `soor` (Linux) | Install stops | `<path> is missing: the agent runs unprivileged and needs its helpers` | Install both binaries in one directory. |
| User cannot be created | Install stops | `could not create the user soor` | Create it by hand. |
| `chown` fails | Install stops | `could not give <dir> to soor` | Check the path. |
| `systemctl` fails | Install stops | `systemctl <args> failed` | Read `systemctl status`. |
| Not Linux and not Windows | Install stops | `` installing as a service is only supported with systemd on Linux so far; use --print or run `soor run` from your service manager `` | Use `--print`. |
| Key ring sealed as a credential after install | Unit has no `LoadCredentialEncrypted=` | The service cannot load the ring | Run `soor install` again. |
| State directory missing | Commands stop | `` <dir> not found; run `soor init` first `` | `soor init`. |
| `icacls` fails at `soor init` (Windows) | Init stops | `cannot restrict access to <dir>: <output>` | Run as an administrator. |
| Low disk space | `soor doctor`: below 1 GiB warning, below 100 MiB failure | `<n> MiB free at <path>` | Free space. |
| Disk full while a temp file is written | The write fails; the old file stays (write to `.tmp`, then rename) | `<path>: <error>` | Free space. |
| Job object cannot be created or joined (Windows) | No CPU or memory cap | `could not create a job object; CPU and memory caps not applied` or `could not put the agent in its job object; CPU and memory caps not applied` | None; check for another job (some service hosts). |
| Background mode fails (Windows) | Normal priority | `could not lower the agent's I/O priority` | None. |
| Memory cap reached | Allocations fail; the process may end; the service manager restarts it | Service failure | Raise `memory_mb`. |
| Host CPU always above `backoff_cpu_percent` | Each batch waits 30 s, then goes on | `host busy; uploads paused` | Raise the threshold. |

### `soor ui` and `soor diag bundle`

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| `--listen` not loopback | Refused | `the viewer listens on loopback only` | Use a loopback address; tunnel with SSH if needed. |
| `--dr-id` not 64 hex | Refused | `--dr-id must be 64 hex characters` | Copy the DR's node ID. |
| Address cannot be resolved | Stops | `<dr>: <error>` or `<dr>: no address` | Check the address. |
| Request without the cookie | `403` | `open the address soor ui printed` | Open the printed address with `?k=`. |
| POST body above 64 KiB | `413` | `too large` | None. |
| Bad machine, snapshot or path | Error page (`502`) | `bad machine`, `no such snapshot`, `bad path` | Go back. |
| File cannot be restored for download | Error page | `the file could not be restored` | Retry; check DR reachability. |
| Two downloads of the same path at once | They share one temp folder; one can delete the other's file | `the file could not be restored` | Download again. |
| Restore target relative | Error page | `the target must be an absolute path` | Give an absolute path. |
| No admin key and a write action | Refused | `an admin key file is needed (--admin-key)` | Start with `--admin-key`, or paste a grant. |
| Bundle without `--include-paths` | Paths at the start of a JSON string are replaced; paths inside text (`<n> MiB free at <path>`), alert summaries and the webhook URL stay | Partly redacted file | Check the file before you send it. |
| Configuration does not load | Bundle still written, with `config: null` and the failed check | `wrote <file>` | Fix the configuration. |
| `--out` not writable | Stops | `<dir>: <error>` | Pick another directory. |

### Platform differences in short

- Windows hard links are not detected: each name is backed up as a
  separate file and restored as one.
- Windows directory and junction links are restored as file symbolic
  links by a direct restore.
- Windows attributes other than read-only (hidden, system, archive) are
  stored but not applied on a Windows → Windows restore, and they are not
  kept aside.
- Windows SACLs are not backed up.
- On other Unix systems the agent builds, but there is no snapshot,
  change journal, helper or service install.

## Notes on the code

These points looked inconsistent while this document was written. They
are listed so a reviewer can check them.

- Hook timeout units: `config.rs` accepts `d`; `soor-helper/src/scope.rs`
  does not. A `d` timeout stops every helper role.
- `SnapshotMode::platform_default` in `config.rs` says "until
  LVM/ZFS/Btrfs exist, auto". They exist (`snapshot.rs`).
- `usn.rs` resolves only references that fit in `i64`. ReFS 128-bit
  references (and NTFS references with the top bit set) are dropped, so
  those directories are not marked dirty and their changes are not seen
  while the stored position is valid.
- `vss.rs` does not call `AbortBackup` when creation fails; it calls
  `BackupComplete` and `DeleteSnapshots`.
- `../commands-soor.md` says the Windows service `soor` has the backup
  and restore privileges. `winsvc.rs` gives it `SeBackupPrivilege` and
  `SeChangeNotifyPrivilege` only; the restore privilege is in
  `soor-restore`.
