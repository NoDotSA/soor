# Backup and restore pipeline

This document describes how the agent (`soor`) reads files, turns them into
encrypted chunks and a catalogue, uploads them, commits a snapshot, and
brings the data back. It also gives the exact byte and record formats of
the repository data.

Read [concepts](../concepts.md) first for the terms. User steps are in
[operations](../operations.md), [`soor` commands](../commands-soor.md) and
[agent configuration](../agent-config.md). Related internals:
[architecture](architecture.md), [crypto](crypto.md), [storage](storage.md),
[network](network.md), [cluster](cluster.md),
[agent platform](agent-platform.md). For known problems, see
[troubleshooting](../troubleshooting.md).

Source files named below are under `crates/soor-agent/src/` unless the path
says otherwise. Core formats are in `crates/soor-core/`.

## Contents

1. [Overview](#overview)
2. [Snapshot groups and series](#snapshot-groups-and-series)
3. [Scan](#scan)
4. [Metadata that the agent records](#metadata-that-the-agent-records)
5. [Local state: file cache, directory records, sessions](#local-state-file-cache-directory-records-sessions)
6. [Chunking](#chunking)
7. [Chunk IDs, sealing and compression](#chunk-ids-sealing-and-compression)
8. [Framed chunk format](#framed-chunk-format)
9. [Catalogue format](#catalogue-format)
10. [Upload, dedup check and commit](#upload-dedup-check-and-commit)
11. [Resume after an interruption](#resume-after-an-interruption)
12. [Offline cache](#offline-cache)
13. [Seed export](#seed-export)
14. [Retention input from the agent](#retention-input-from-the-agent)
15. [Resource limits](#resource-limits)
16. [Schedule and the daemon loop](#schedule-and-the-daemon-loop)
17. [Restore](#restore)
18. [Restore tests (verify)](#restore-tests-verify)
19. [Remote restore requests](#remote-restore-requests)
20. [PostgreSQL](#postgresql)
21. [Constants](#constants)
22. [Edge cases and failure behaviour](#edge-cases-and-failure-behaviour)

## Overview

One backup run makes one snapshot per snapshot group. For each group the
agent does these steps (`backup.rs`, `Run::group_inner`):

1. It computes the series ID of the group.
2. It opens an upload session on the DR, or resumes the session that a
   crashed run left.
3. It loads the file cache and directory records of the last committed run
   of the series.
4. It asks the change journal which directories changed (when one is
   available).
5. It takes filesystem snapshots, when the folders ask for them.
6. It walks the folders depth first. It reads changed files, cuts them into
   chunks, and seals each chunk. It seals each directory as a catalogue tree
   after all its children.
7. The uploader asks the DR which exact chunk copies it lacks, and sends
   only those. Data chunks go first. Catalogue chunks go after the data
   they refer to.
8. The agent seals the snapshot record and uploads it.
9. It stages the full chunk list (the manifest) and commits the snapshot.
10. It stores the new file cache and directory records, and forgets the
    session, in one local transaction.

A snapshot exists only after step 9. Before that, nothing is visible on the
DR, and a rerun resumes the work.

```text
 files ──► scan ──► chunker ──► seal ──► Sink (Uploader)
                                           │  HaveChunks (10,000 IDs per call)
                                           │  PutChunks / data lane
 directories ─► catalogue trees ─► seal ──►┘
 snapshot record ─► seal ─► PutChunks ─► StageManifest ─► CommitSnapshot
```

## Snapshot groups and series

`config.rs`, `Config::groups`: folders that have the same priority **and**
the same effective retention policy form one group. Groups are sorted by
priority (high first), then by policy. A folder with its own retention
therefore forms its own group, even inside one priority.

The series ID names the group on the DR. It is opaque to the DR
(`crates/soor-core/src/retention.rs`):

```text
series_id = first 16 bytes of
    keyed BLAKE3(id_key, "soor v1 series" || lineage (32) || priority (1) || policy (25))
policy    = keep_last, hourly, daily, weekly, monthly, yearly (u32 LE each)
            || keep_forever (1 byte, 0 or 1)
```

`lineage` is the content of the `lineage` file in the state directory (the
first agent of this machine's line, after a machine replacement). Without
that file it is this agent's node ID. `id_key` is the dedup key of the
repository (see [crypto](crypto.md)).

Because the policy is part of the ID, a change of retention starts a new
series. The new series has no file cache yet, so the first run after the
change reads every file again.

## Scan

`scan.rs`. The scanner walks one group's folders. It returns the root tree
pointer, statistics, the new file cache, the new directory records and a
list of problems (paths that could not be read, with the reason).

### Root tree

The root tree has one `DIR` entry per configured folder. The entry name is
the full folder path, encoded as the catalogue encodes names (raw bytes on
Unix, UTF-16LE on Windows). The root tree is sealed last.

If a folder does not exist or is not a directory, the scanner adds one
skipped entry and the problem `folder is missing`. The run continues.

### Order and depth

The scanner processes directories depth first. In each directory it lists
all children, sorts them by (name bytes, path), and handles each child. It
seals the directory after all children. So catalogue chunks are produced
bottom-up.

### Include and exclude rules

A child is left out (silently, no problem is recorded) when one of these is
true (`Walk::excluded`, `Walk::child`):

| Rule | Detail |
|---|---|
| Nested configured folder | A configured folder inside this folder is backed up by its own entry, so the parent walk skips it. |
| Always excluded | The state directory, the offline cache directory, the paths where filesystem snapshots are mounted, and (for a seed export) the seed directory. The check compares whole paths for equality. |
| Default exclusions (`default_exclusions = true`) | Unix directories `/proc`, `/sys`, `/dev`, `/run`, `/tmp`; Unix files `/swapfile`, `/swap.img` (exact paths only). Windows files named `pagefile.sys`, `hiberfil.sys`, `swapfile.sys` (ASCII case-insensitive), in any directory. |
| `exclude` patterns | `.gitignore` syntax, rooted at the folder path (`ignore::gitignore`). The match tests the path and all its parents (`matched_path_or_any_parents`). An excluded directory is not entered. |
| Other filesystem (Unix) | A subdirectory on another device than the folder root is not entered. Configure that mount as its own folder. Windows has no such check. |
| `max_file_size` | A regular file larger than this is left out. |
| Unknown file type | A type that `meta::entry_type` does not know is left out. |

Exclusions are tested before the device check, so an excluded mount point
is never stat-ed further.

### Entry types

`meta::entry_type` reads the type with `symlink_metadata`, so the scanner
never follows symbolic links.

| Type | What the scanner stores |
|---|---|
| Regular file | Metadata and content (see below). |
| Directory | Metadata and a pointer to its sealed subtree. |
| Symbolic link | Metadata and the link target (raw bytes on Unix, UTF-16LE on Windows). The target is not followed. |
| Hard link (Unix) | A file with more than one link (`nlink > 1`) is identified by (device, inode). The first occurrence in the walk is stored as a file. Each later occurrence is stored as `HARDLINK` with `hardlink_target` = the catalogue path of the first occurrence. |
| Block or character device (Unix) | Metadata and `rdev`. No content. |
| FIFO, socket (Unix) | Metadata only. |

On Windows the scanner does not detect hard links. Each link is stored as a
separate file. Dedup stores the content once.

A directory that holds a file with several hard links is marked "linked".
The agent never reuses the record of a linked directory (see
[directory reuse](#directory-reuse)), because a change journal names only
the directory of the link that the change came through.

### File content

`Walk::file`:

1. The scanner computes the file's stamp: size, mtime (ns), ctime (ns) and
   inode. On Windows the creation time stands in for ctime and the inode is
   0.
2. If the previous run's cache has the same path with the same stamp, and
   every reference in it names an exact copy (an ID and a 32-byte hash),
   the file is not read. Its references are sent to the sink as "reuse".
   Records from older versions without hashes are read again.
3. Otherwise the scanner reads and chunks the file.

#### Files that change while they are read

`Walk::read` reads a file up to `read_tries` times (3 for all runs). After
each read it compares a new stamp with the one before the read. The read is
stable when size and mtime did not change and the number of bytes read
equals the size.

- If a read is stable, the entry is consistent.
- If no read is stable after 3 tries, the agent keeps the last read. It sets
  `possibly_inconsistent = true` and sets `size` to the number of bytes it
  read. The file counts in `inconsistent`. The backup output says
  `<n> files changed while being read`.

The chunks of each failed try are already sealed and sent to the sink.
They stay on the DR only as long as something pins them.

#### Read errors

A file that cannot be opened, or that fails in the middle of a read, is
skipped. The scanner adds the path and the OS error to the problems list
and counts it in `skipped`. Chunks that were sent before the error are not
referenced by the snapshot. A failure of the sink (upload error) is
different: it stops the whole scan.

A directory that cannot be listed is skipped in the same way. A listing
entry that fails is skipped and recorded against its parent directory.

#### Windows reads

On Windows the scan enables `SeBackupPrivilege` and opens every file with
`FILE_FLAG_BACKUP_SEMANTICS`. With the privilege, file permissions do not
stop the read. Details are in [agent platform](agent-platform.md).

### Filesystem snapshots

`backup::snapshot`. Each folder has a `snapshot` mode: `required`, `auto` or
`off`. The default is `required` on Windows and `auto` elsewhere.

- Windows: VSS shadow copies of the volumes that hold the folders.
- Linux: the snapshot helper (`snapshot_socket`, default
  `/run/soor/snapshot.sock`).
- Other systems: none. With `required` the run fails with
  `filesystem snapshots are not available on this platform yet`.

When a snapshot exists, the scanner records the original paths but reads
from the snapshot (`Scanner::source`: the longest matching original prefix
is replaced by the snapshot prefix). After the scan, `Frozen::check` asks
the Linux helper whether a snapshot broke during the read (for example, an
LVM snapshot that ran out of space). A broken snapshot fails the run.

When no snapshot can be taken: `required` fails the run with
`` snapshot (set `snapshot = "auto"` to read live files instead): <reason> ``;
`auto` logs the reason and reads live files. On Windows that is an alert.

### Directory reuse

When a change journal is available (Windows USN journal, Linux fanotify
journal through the journal helper), `Run::journal_plan` returns the set of
directories that changed since the last commit of the series, with all
their ancestors (`scan::Dirty`). A directory is then reused without being
listed when all of these are true (`Walk::reuse_dir`):

- The directory is not in the changed set.
- The last committed run has a record for the path.
- The record has a non-empty identity, and the identity equals the current
  one. The identity is (device, inode, ctime) on Unix, and the 128-bit NTFS
  file ID on Windows (`meta::dir_identity`). A directory that was deleted
  and recreated, or moved in by a rename, has another identity.

For a reused directory, the agent takes its old subtree pointer, sends all
chunks of the subtree to the sink as "reuse", copies the records of all
subdirectories, and adds the subtree totals. It builds the directory's own
entry from fresh metadata. The files below keep their cache records.

The journal answers "everything changed" (no reuse, full listing) when:
there is no journal; the journal ID changed; the helper restarted (the
Linux helper keeps no history); events were lost; or the journal cannot be
read. The run then lists every directory.

### Partial snapshots

`backup::is_partial`: a snapshot is partial when more than 1 % of entries
could not be read:

```text
partial = skipped * 100 > files + dirs + skipped
```

A partial snapshot is still committed, with `partial = true`. The daemon
raises the alert
`snapshot is partial, more than 1% of entries could not be read`.

## Metadata that the agent records

`meta.rs`, `secattr.rs`, `ads.rs`.

| Field | Unix | Windows |
|---|---|---|
| `name` | Raw bytes, never normalised | UTF-16LE, never normalised |
| `mode` | `st_mode & 0o7777` (permission bits, setuid, setgid, sticky) | 0 |
| `uid`, `gid` | Numeric IDs | 0 |
| `user`, `group` | Names from the local user and group database (cached per run; empty when unknown) | empty |
| `mtime_ns` | mtime | Last write time |
| `ctime_ns` | Status change time | Creation time |
| `btime_ns` | Birth time when the OS reports it, else 0 | Creation time |
| `size` | Bytes (files only) | Bytes (files only) |
| `rdev` | Devices only | — |
| `link_target` | Symbolic links | Symbolic links |
| `xattrs` | All extended attributes (`llistxattr`, `lgetxattr`; links not followed), including POSIX ACLs (`system.posix_acl_*`) and SELinux labels | — |
| `windows_sd` | — | Self-relative security descriptor with owner, group and DACL (not SACL), read through a backup-semantics handle |
| `windows_attrs` | — | File attribute bits |
| `ads` | — | Named data streams (see below) |

Extended attributes are read only on Linux. On other Unix systems the list
is empty.

**Size caps** (`secattr::MAX_BYTES` = 1 MiB):

- Linux: if the name list is larger than 1 MiB, no attribute is kept
  (silently). If names plus values exceed 1 MiB, no attribute is kept and
  the log says `extended attributes larger than 1 MiB: not kept`.
- Windows: a security descriptor larger than 1 MiB, or one that cannot be
  read, is stored as empty.

**Alternate data streams** (Windows): `ads::names` lists the named streams
(`FindFirstStreamW`), without the leading `:` and the trailing `:$DATA`,
sorted. The main stream `::$DATA` is not in the list. Each stream is read
as `<path>:<name>` and chunked like a file. A stream that cannot be read is
left out, and the problem list gets `its data stream <name>: <error>`. If
the list itself fails, the file is kept without streams and the problem is
`its data streams: <error>`. Unchanged files reuse their cached streams.

## Local state: file cache, directory records, sessions

`state.rs`, `db.rs`.

The state directory (default `/var/lib/soor`, or
`C:\ProgramData\soor\state`) is restricted to its owner: mode 0700 on Unix;
on Windows an ACL without inheritance for SYSTEM, Administrators and the
current user. It is never backed up.

| File | Content |
|---|---|
| `node.key` | Node key. |
| `node.crt`, `issuer.crt` | Certificate and issuer intermediate (DER). Written to `<name>.tmp`, then renamed. |
| `lineage` | 64 hex characters, when this agent succeeded another. |
| `removed-drs` | Node IDs of DRs that the cluster removed, one hex per line. |
| `agent.redb` | The state database (below). |
| `last-verify` | Time of the last restore test (ms). |
| `hooks-pending` | Post hooks still to run. |
| Key ring files | See [crypto](crypto.md). |

### State database (`agent.redb`)

A [redb](https://docs.rs/redb) database. Each write is one transaction.

| Table | Key | Value |
|---|---|---|
| `series_files` | (series ID, path bytes) | `CacheRow` (protobuf) |
| `series_dirs` | (series ID, directory path bytes) | `DirRow` (protobuf) |
| `series_sessions` | series ID | open session ID (16 bytes) |
| `series_journals` | (series ID, volume name) | (journal ID, next USN or sequence) |
| `runs` | priority (u8) | (last start ms, consecutive skipped runs) |

On open, the database drops the tables `files` and `sessions` of earlier
versions.

```text
CacheRow {                      DirRow {
  1 size          uint64          1 subtree   bytes  (id || hash, 64)
  2 mtime_ns      int64           2 chunks    bytes  (n × 64: id || hash)
  3 ctime_ns      int64           3 files     uint64
  4 inode         uint64          4 dirs      uint64
  5 refs          ChunkRef[]      5 bytes     uint64
  6 inconsistent  bool            6 ident     bytes  (directory identity)
  7 streams       AltStream[]   }
  8 streams_read  bool
}
```

`streams_read = false` marks rows from before streams were cached. For such
rows, the streams are read again.

A `DirRow.chunks` list holds only the chunks that the directory produced
itself: its own catalogue chunks and its files' data chunks and chunk
lists. The chunks of subdirectories are in their own rows.

A row that does not decode is skipped when it is loaded. So a damaged row
costs a re-read, not a failure.

### When the state changes

- `committed_with` (after a successful commit): in one transaction, it
  replaces the series' file rows, directory rows and journal positions,
  and removes the series' session.
- `clear_cache`: drops the file rows, directory rows and journal positions
  of one series (used when the cache refers to chunks the DR lost).
- `clear_all_caches`: drops all of them for all series. `keys::check_cache`
  calls it before a run when the cache may hold copies under a key that is
  no longer accepted (after a key rotation; see [crypto](crypto.md)). The
  log says `file cache dropped after a key rotation: files are read and
  sealed again with the current key`.
- `set_session`: when the DR gives a new session ID.

The new file cache is only stored after the commit. A run that fails
leaves the old cache in place.

## Chunking

`crates/soor-core/src/chunker.rs`. The parameters are part of the
repository format. They never change: a change breaks dedup for all
existing repositories.

| Mode | Parameters | Used for |
|---|---|---|
| `cdc` (default) | FastCDC 2020, minimum 262,144 B (256 KiB), average 1,048,576 B (1 MiB), maximum 4,194,304 B (4 MiB), normalisation level 1 | Normal folders |
| `fixed` | 1,048,576 B (1 MiB) blocks; the last block can be shorter, never empty | Folders with `chunking = "fixed"`; PostgreSQL base backups and WAL |

The gear table seed is per repository:

```text
cdc_seed = first 8 bytes (LE) of derive_key("soor v1 cdc-seed", master key 1)
           (a value of 0 is replaced by 1, because 0 means "unseeded" to the library)
```

The seed always comes from master key 1, so key rotation does not change cut
points. A compile-time check and `validate_cdc_params` check the sizes
against the limits of the linked `fastcdc` crate.

An empty file has no chunks. Both chunkers read the file as a stream, so
memory use per file does not grow with the file size.

## Chunk IDs, sealing and compression

`crates/soor-core/src/keys.rs`, `seal.rs`, `compress.rs`. The full crypto
design is in [crypto](crypto.md). In short:

- **Chunk ID** = keyed BLAKE3 of the plaintext, with the dedup key derived
  from master key 1 (`"soor v1 chunk-id"`). The DR sees the ID and uses it
  for dedup. Without the key, the DR cannot confirm a guess of the content.
- **Storage hash** = plain BLAKE3 of the framed bytes. It names one exact
  stored copy.
- **Chunk pointer** (`ChunkPtr`) = (chunk ID, storage hash). Every reference
  in the catalogue, the manifest, dedup and restore names a pointer, not
  only an ID. A bad copy that some agent uploads under a real ID therefore
  harms nobody else.
- **Encryption** is XChaCha20-Poly1305. The per-chunk key and nonce are
  derived from the encryption key of the current `key_id` and the chunk ID.
  The same plaintext under the same key ring gives the same framed bytes, so
  dedup works across runs and across machines that share the key.

### Compression

zstd, level 3, one frame per chunk, no dictionary, no worker threads. The
zstd library version is pinned (1.6.0, checked at compile time), because
another version could produce other bytes and lose dedup against other
agents.

The agent always seals with `CompressionMode::Auto`. It stores a chunk
compressed only when that saves at least 3 %, in integer arithmetic:

```text
store compressed  ⇔  plain_len > 0  and  compressed_len × 100 ≤ plain_len × 97
```

An empty plaintext is never compressed. `CompressionMode::Never` exists in
the core but no agent code path uses it. There is no per-folder compression
setting.

### Sealing per chunk

`KeyRing::seal(kind, plaintext, mode)`:

1. Refuse plaintext larger than 4 MiB (`PlainTooLarge`).
2. Compute the chunk ID.
3. Compress (Auto mode) and decide with the 3 % rule.
4. Build the 48-byte header with the current `key_id`.
5. Encrypt the body with the header as associated data.
6. Append `cipher_len` and the ciphertext; compute the storage hash.

The scanner seals each data chunk **before** it asks the DR about it. So
the exact stored bytes and their hash are known when the agent asks
"do you hold this copy?".

## Framed chunk format

`crates/soor-core/src/format.rs`. Format version 1. All integers are
little-endian.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `SOOR` |
| 4 | 2 | version (u16) = 1 |
| 6 | 4 | `key_id` (u32) |
| 10 | 1 | kind: 0 data, 1 catalogue, 2 index snapshot, 3 log |
| 11 | 32 | chunk ID |
| 43 | 4 | `plain_len` (u32, uncompressed length) |
| 47 | 1 | compression: 0 none, 1 zstd |
| 48 | 4 | `cipher_len` (u32, ciphertext plus 16-byte tag) |
| 52 | n | ciphertext |

Bytes 0 to 47 are the AEAD associated data. A DR can parse and check the
header without any key (`parse_framed`). It rejects a chunk when:

- it is shorter than 52 bytes (`Truncated`) or longer than 5 MiB
  (`LengthMismatch`);
- the magic is wrong (`BadMagic`), the version is not 1
  (`UnsupportedVersion`), the kind or compression byte is unknown;
- `plain_len` exceeds 4 MiB (`PlainTooLarge`);
- `cipher_len` does not equal the remaining length, or is below 16;
- the lengths are not consistent: uncompressed bodies must have exactly
  `plain_len` bytes; zstd bodies must satisfy the 3 % rule. Signed DR
  chunks (kinds 2 and 3) have their own rule (see [crypto](crypto.md)).

Agents write kinds 0 (data) and 1 (catalogue) only.

`KeyRing::open` checks the header, decrypts, decompresses into exactly
`plain_len` bytes, and recomputes the chunk ID from the plaintext. A
mismatch gives `decrypted plaintext does not match its chunk ID`.

## Catalogue format

`crates/soor-core/proto/soor/v1/catalogue.proto`,
`crates/soor-core/proto/soor/v1/common.proto`,
`crates/soor-core/src/catalogue.rs`.

The catalogue is a Merkle tree of tree chunks. Each tree is one protobuf
message in canonical encoding (fields in tag order, no unknown fields),
sealed as a chunk of kind 1 (catalogue). Field numbers are part of the
storage format and never change. All IDs are raw bytes, never hex.

### Common messages

```protobuf
message ChunkId  { bytes id = 1; }              // 32 bytes, keyed BLAKE3
message NodeId   { bytes id = 1; }              // 32 bytes = BLAKE3(ed25519 public key)
message ChunkPtr { ChunkId id = 1; bytes hash = 2; }  // hash: 32-byte storage hash
message RetentionPolicy {
  uint32 keep_last = 1; uint32 hourly = 2; uint32 daily = 3; uint32 weekly = 4;
  uint32 monthly = 5;   uint32 yearly = 6; bool keep_forever = 7;
}
```

### Tree

```protobuf
message Tree {
  repeated Entry entries = 1;   // sorted by raw name bytes, names unique
  bool continuation = 2;        // true: a split directory (see below)
}
```

The same directory always encodes to the same bytes, so an unchanged
directory gives the same tree chunk and deduplicates.

### Entry

| Tag | Field | Type | Meaning |
|---|---|---|---|
| 1 | `name` | bytes | Raw bytes (Unix) or UTF-16LE (Windows). In the root tree: the full folder path. |
| 2 | `type` | enum | `FILE` 0, `DIR` 1, `SYMLINK` 2, `HARDLINK` 3, `DEVICE` 4, `FIFO` 5, `SOCKET` 6 |
| 3 | `mode` | uint32 | POSIX permission bits with setuid, setgid, sticky |
| 4, 5 | `uid`, `gid` | uint32 | Numeric owner |
| 6, 7 | `user`, `group` | string | Owner names, for restores on hosts with other IDs |
| 8, 9, 10 | `mtime_ns`, `ctime_ns`, `btime_ns` | int64 | ns since the Unix epoch |
| 11 | `size` | uint64 | File size |
| 12 | `content` | ChunkRef[] | `FILE`: ordered references (at most 32,768) |
| 13 | — | reserved | Was a `ChunkId` subtree |
| 14 | `link_target` | bytes | `SYMLINK` |
| 15 | `hardlink_target` | bytes | `HARDLINK`: catalogue path of the first occurrence in the snapshot (names joined with `/`; on Windows a UTF-16LE `/`) |
| 16 | `rdev` | uint64 | `DEVICE` |
| 17 | `xattrs` | Xattr[] | Extended attributes |
| 18 | `windows_sd` | bytes | Windows security descriptor (self-relative) |
| 19 | `windows_attrs` | uint32 | Windows attribute bits |
| 20 | `ads` | AltStream[] | NTFS alternate data streams |
| 21 | `possibly_inconsistent` | bool | The file changed during every read try |
| 22 | `sparse` | bool | Defined; the scanner does not set it |
| 23 | — | reserved | Was a `ChunkId` content list |
| 24 | `subtree` | ChunkPtr | `DIR`: the child tree |
| 25 | `content_lists` | ChunkPtr[] | Large files: chunk lists instead of `content` |

```protobuf
message ChunkRef  { ChunkId id = 1; uint32 plain_len = 2; uint64 offset = 3; bool hole = 4; bytes hash = 5; }
message Xattr     { bytes name = 1; bytes value = 2; }
message AltStream { reserved 3; bytes name = 1; repeated ChunkRef content = 2; repeated ChunkPtr content_lists = 4; }
message ChunkList { repeated ChunkRef refs = 1; }
```

A `ChunkRef` is either a data reference (`id` and a 32-byte `hash`, `hole =
false`) or a hole (`hole = true`, `plain_len`, no `id`, no `hash`). The
restore code writes holes as gaps. The scanner never produces holes: sparse
files are read in full, and their zero ranges become ordinary chunks (which
compress well and deduplicate).

### Validation rules

`validate_tree` runs on encode and on decode. A tree is invalid when:

- entries are not sorted by name bytes or a name repeats
  (`entries not sorted by name or not unique`);
- an entry type is unknown;
- a pointer has no ID, or an ID or hash is not 32 bytes;
- a hole has an ID or a hash, or a data reference has no ID;
- `content` has more than 32,768 references
  (`too many inline chunk references; use chunk lists`);
- both `content` and `content_lists` are set;
- `content_lists` has exactly one list
  (`a single chunk list fits inline and must not be used`);
- the encoded tree exceeds 4 MiB (`TreeTooLarge`).

### Large files: chunk lists

`KeyRing::pack_content`. A file (or a stream) with at most 32,768
references keeps them inline in `content`. A file with more stores them in
`ChunkList` chunks of exactly 32,768 references each (the last can be
shorter), sealed as catalogue chunks, and `content_lists` names them.
A full list is about 2.75 MB, inside the 4 MiB chunk limit.

With fixed chunking, reference *i* is always at offset *i* MiB. A change in
one block range changes only that range's list; the other lists
deduplicate.

When reading, `read_content` requires every list except the last to hold
exactly 32,768 references, and each list to hold 1 to 32,768.

### Large directories: continuation trees

`KeyRing::seal_dir`. A directory whose tree exceeds 4 MiB is split:

1. Entries are packed in name order into parts that each fit in 4 MiB.
2. A parent tree with `continuation = true` holds only `DIR` entries named
   `\0cont\0<n>` (n in decimal ASCII from 0, no leading zeros), whose
   `subtree` is part *n*.
3. If the parent is itself too large, the parts are grouped and the split
   repeats. The depth limit is 8 (`MAX_SPLIT_DEPTH`).

Readers take parts in numeric order of *n* (not byte order: `10` sorts
before `2`). The reader checks that numbers run from 0 without gaps or
duplicates, that names are canonical, that no part is empty, and that part
names continue in ascending order. Only the flag marks a split tree, so a
real file may have any name, including one that starts with `\0cont\0`.

A single entry larger than 4 MiB cannot be split and fails with
`a single catalogue entry encodes to <n> bytes, over the maximum chunk size`.

### Snapshot record

The record is sealed as a catalogue chunk. The DR stores it encrypted.

| Tag | Field | Meaning |
|---|---|---|
| 1 | `snapshot_id` | 16 random bytes |
| 2 | `agent` | Node ID of the agent |
| 3 | `hostname` | Host name at backup time |
| 4 | `folders` | Configured folder paths of the group (lossy UTF-8); `postgres:<slot>` for a base backup |
| 5 | `priority` | 0 high, 1 normal, 2 low |
| 6, 7 | `started_ms`, `finished_ms` | Agent clock |
| 8 | — | reserved (was a `ChunkId` root) |
| 9 | `partial` | More than 1 % unreadable |
| 10 | `files` | File count |
| 11 | `logical_bytes` | Sum of file sizes |
| 12 | `new_bytes` | Plaintext bytes of data chunks the DR did not have |
| 13 | `skipped_files` | Unreadable entries |
| 14 | `format_version` | 1 |
| 15 | `key_id` | Key used for new chunks |
| 16 | `root` | Root tree pointer |
| 17 | `series_id` | 16 bytes |
| 18 | `retention` | The group's policy |
| 19 | `os` | 0 unknown, 1 Unix, 2 Windows: how entry names are encoded |

The commit request also carries, in plaintext for the DR: snapshot ID,
pointers to the record and root, `partial`, `logical_bytes`, series ID and
retention policy. The DR adds the agent, priority and commit time.

For records with `os = 0` (older snapshots), `SourceOs::of_record` guesses:
a folder path that starts with a drive letter (`X:`) means Windows, else
Unix.

### WAL segment

```protobuf
message WalSegment {
  bytes  database_id = 1;        // 16 bytes, keyed derivation
  uint32 timeline = 2;
  uint64 start_lsn = 3;
  uint64 end_lsn = 4;            // exclusive
  int64  first_ms = 5;           // server send time of the first message
  int64  last_ms = 6;
  repeated ChunkRef data = 7;    // the log bytes start_lsn..end_lsn, in order
  repeated TimelineHistory history = 8;
  uint32 wal_segment_size = 9;
  uint64 system_identifier = 10;
  bytes  segment_id = 11;        // 16 random bytes = the commit's snapshot ID
}
message TimelineHistory { uint32 timeline = 1; bytes content = 2; }
```

Validation: both IDs are 16 bytes; `end_lsn ≥ start_lsn`; the sum of
`plain_len` of `data` equals `end_lsn − start_lsn`.

### Versioning

| Item | Current | How a change shows |
|---|---|---|
| Framed chunk | `version` 1 | Other versions are rejected (`unsupported chunk format version <n>`). |
| Snapshot record | `format_version` 1 | Written; the agent does not check it on read. |
| Name encoding | `os` 1 or 2 | 0 means "guess from the folders". |
| Removed fields | tags 13, 23 (Entry), 3 (AltStream), 8 (SnapshotRecord) | Reserved, never reused. |
| File cache row | `streams_read` | `false` in old rows: streams are read again. |
| File cache reference | hash present | References without a hash are read again. |
| Configuration | `config_version` 1 | Other values fail `soor config check`. |

## Upload, dedup check and commit

`backup.rs`, struct `Uploader`. It implements the scanner's `Sink`.

### Sink calls

| Call | Action |
|---|---|
| `data(chunk, plain_len)` | Skip a pointer already seen in this run. Else buffer the sealed chunk. Flush data when 64 MiB of framed bytes (`BATCH_BYTES`) or 10,000 chunks (`MAX_HAVE_IDS`) are buffered. |
| `reuse(ptrs)` | Pointers from the file cache or reused directories. Skip those already seen. Check them when 10,000 are buffered. |
| `catalogue(chunk)` | Skip a pointer already seen. Buffer it. When 64 MiB of catalogue is buffered, flush data, then reuse, then catalogue. |

Every pointer that the snapshot references goes into the list `all` once,
in first-seen order. That list becomes the manifest.

### Dedup check

`Uploader::missing` sends `HaveChunks` with up to 10,000 pointers per call
and the session ID. The DR answers with the indexes it lacks. The DR also
pins every pointer that it has to the session, so cleanup cannot delete it
before the commit.

- Data flush: the agent uploads only the missing data chunks.
- Reuse flush: no upload. If the DR lacks any reused pointer, the uploader
  sets `stale_cache`.
- Catalogue flush: uploads only the missing catalogue chunks.

### Transport

`Uploader::put`:

1. With a seed directory set, the frames are written to the disk instead
   (see [seed export](#seed-export)).
2. Else, when the data lane is open (`transport` not `grpc`), the frames go
   over the lane (see [network](network.md)). If the lane fails, the log
   says `data lane failed; continuing over gRPC`, the lane is dropped for
   the rest of the run, and the frames go over gRPC.
3. gRPC `PutChunks`: a client stream of `PutChunk` messages, one framed
   chunk each, about 32 MiB (`PUT_BYTES`) per call. The DR must accept every
   chunk, else the run fails with `the DR rejected <n> chunks`.

Before each send, the uploader waits while the host is busy and paces to
the bandwidth cap (see [resource limits](#resource-limits)).

### Stale cache: the second pass

When `stale_cache` is set after the scan (the DR no longer holds chunks
that the file cache named, for example after a DR was replaced), the agent
clears the series' cache and scans again without the cache and without the
change journal. If the second pass also finds missing reused chunks, the run
fails with `protocol error: chunks vanished from the DR during the backup`.

### Commit

`Run::group_inner`, `Run::stage_and_commit`:

1. Seal the snapshot record and upload it alone with `PutChunks`.
2. Append its pointer to `all`.
3. `StageManifest`: a client stream of parts with up to 10,000 pointers
   each. The first part has `reset = true`, which drops anything that a
   crashed run staged in this session.
4. `CommitSnapshot` with the record pointer, root pointer, snapshot ID,
   `partial`, `logical_bytes`, series ID and policy. `all_chunks` is empty,
   because the manifest is staged.
5. The DR checks the commit in one transaction (`soor-store`,
   `Store::commit`; see [storage](storage.md)): every staged pointer must be
   stored (`<n> referenced chunks are not stored`); the manifest must hold
   the record and the root; the snapshot ID must be new
   (`a snapshot with this ID already exists`). Then it drops the session
   and applies retention to the series.
6. The agent writes the new cache and directory records and removes the
   session (`StateDb::committed_with`).

### Order of groups

`Run::run` connects to the first reachable DR (in the configured order),
renews the certificate when due, and does the clock handshake. It then runs
post hooks that a dead run left (`hooks::recover`), uploads pending offline
snapshots, and backs up each group in order. A group that fails stops the
run: later groups of the same run are not attempted.

Pre and post hooks run around each group. A failed pre hook fails the group
with `pre hook: <reason>`. Post hooks always run, also after a failure or a
crash (a watchdog process, or the next run). Details are in
[agent platform](agent-platform.md) and [agent configuration](../agent-config.md#hooks).

## Resume after an interruption

The design keeps two facts true at all times:

- A snapshot is visible only after its commit.
- Every chunk that a session uploaded or reported present stays pinned
  while the session lives.

Sessions of kind backup live 24 hours after their last message
(`BACKUP_SESSION_MS` in `crates/soor-store/src/store.rs`). An agent can have
at most 8 open backup sessions (`MAX_BACKUP_SESSIONS`).

| Moment of the crash | State left | What the next run does |
|---|---|---|
| During the scan or upload | DR: chunks uploaded and pinned to the session. Agent: session ID in `series_sessions`; old file cache. | Opens the session with `resume_session_id`. If the DR still has it, the same session continues. `HaveChunks` reports the uploaded chunks as present, so they are not sent again. The scan reads the changed files again (the file cache was not updated). |
| Same, after more than 24 hours | Session expired; its pins are gone; unreferenced chunks may be cleaned. | The DR gives a new session. The agent prints `soor: previous session <hex> expired; starting a new one` and stores the new ID. Chunks that are still on the DR are still found by `HaveChunks`. |
| After the record upload, before or during `StageManifest` | Staged parts in the session. | The first part of the new manifest has `reset = true` and drops the old staged parts. |
| After the DR committed, before the local write | DR: snapshot committed, session dropped. Agent: old cache, old session ID. | The resume fails (session unknown), so a new session starts with the same message as above. The old cache is still valid, so files are reused where it matches. The machine gets one more snapshot. |
| During the local write | redb transaction not committed. | Same as the row above. |

A debug-build test hook, `SOOR_TEST_ABORT_AFTER_PUTS=<n>`, aborts the
process after *n* acknowledged uploads. The test
`killed_mid_backup_leaves_no_snapshot_and_the_rerun_completes` in
`crates/soor-agent/tests/backup.rs` uses it.

## Offline cache

`cache.rs`. With `[offline] mode = "cache"`, a run that cannot reach any DR
backs up every group into `cache_dir` (default `/var/cache/soor` or
`C:\ProgramData\soor\cache`) instead.

```text
cache_dir/chunks/<hex of id||hash>   framed chunk, encrypted as on a DR
cache_dir/pending/<hex snapshot ID>  one snapshot waiting for a DR (JSON)
```

The cache holds no plaintext. A pending file holds IDs, pointers, sizes and
times:

```json
{ "snapshot_id": "...", "series_id": "...", "priority": 1,
  "retention": "<hex of RetentionPolicy protobuf>",
  "record": "<hex ptr>", "root": "<hex ptr>",
  "all": ["<hex ptr>", "..."], "reused": ["<hex ptr>", "..."],
  "partial": false, "logical_bytes": 0, "created_ms": 0 }
```

Rules:

- Every new data and catalogue chunk is written once (temporary name, then
  rename). Chunks from the file cache are not copied; they are listed in
  `reused` and must still be on the DR later.
- The total size of `chunks/` stays at or under `cache_max_gb` × 10⁹ bytes
  (default 50 GB). A chunk that does not fit fails the group with
  `the offline cache is full (<n> bytes); the backup waits for a DR`. The
  cache never evicts snapshots that already wait.
- The offline run does not update the file cache. The next online run
  compares against the last online commit.
- The offline run does not use the change journal.

When a DR is reachable again (at the start of every run when the mode is
`cache` or `pending/` exists), `flush_cache` handles the pending snapshots
oldest first. For each one it opens a fresh session, asks `HaveChunks` for
`all`, and uploads the missing pointers from the cache. If a missing
pointer is not in the cache (a reused chunk that the DR lost), the snapshot
is dropped with the alert
`a snapshot kept offline refers to data the DR no longer has; dropped`.
Otherwise it stages the manifest and commits with the stored snapshot ID.
Then it deletes the pending file. Finally it deletes cached chunks that no
pending snapshot refers to.

A pending file that does not parse is skipped with
`unreadable cached snapshot; skipped`; it stays on disk.

## Seed export

`soor seed export --to <dir>` (`backup.rs`, `Run::seed`). It writes the
first backup of every group to a portable disk instead of the network.

1. Connect to a DR, handshake, and open a session of kind seed. A seed
   session lives 30 days and is not renewed (`SEED_SESSION_MS`). An agent
   can have only one seed session.
2. Write `seed.toml` with the agent node ID and the session ID.
3. For each group: scan without a file cache and without the journal. The
   seed directory is always excluded. The uploader still asks `HaveChunks`
   (so chunks that the DR already has are pinned and not written), and
   writes the missing chunks to the disk.
4. Write the snapshot record chunk, the manifest
   (`manifests/<snapshot hex>`: sorted, deduplicated 64-byte pointer keys)
   and the commit request (`commits/<snapshot hex>.bin`).
5. Store the file cache as if the snapshot were committed, so later runs do
   not read unchanged files again.

Disk layout (`crates/soor-proto/src/disk.rs`):

```text
chunks/<aa>/<storage hash hex>   framed chunk; aa = first byte of the hash
manifests/<snapshot id hex>      sorted 64-byte chunk keys
seed.toml                        agent and seed session (hex)
commits/<snapshot id hex>.bin    the CommitReq to apply
snapshots/<snapshot id hex>.bin  bulk restore: the SnapshotInfo
```

Files are written to `<name>.tmp`, synced and renamed, and never rewritten.
An admin imports the disk with `soor-dr seed import` within 30 days.

If a normal run happens before the import, its reused pointers are missing
on the DR. The stale-cache second pass then reads everything again.

## Retention input from the agent

The agent does not delete snapshots. It sends the policy with each commit,
and the DR applies it (see [storage](storage.md) and [cluster](cluster.md)).

`crates/soor-core/src/retention.rs`, `Policy::default_for`:

| Priority | keep_last | hourly | daily | weekly | monthly | yearly |
|---|---|---|---|---|---|---|
| high (0) | 1 | 48 | 30 | 12 | 24 | 7 |
| normal (1) | 1 | 0 | 14 | 8 | 12 | 0 |
| low (2) | 1 | 0 | 7 | 4 | 3 | 0 |

A folder's `retention` table overrides single fields; the others keep the
priority's default. The policy goes into three places: the series ID (so a
policy change starts a new series), the snapshot record, and the commit
request. When the commit request has no policy, the DR uses the default of
the session's priority.

`Policy::keeps_less_than` and `Policy::union` are helpers for the DR's
checks; a policy that keeps less needs an admin's approval (see
[agent configuration](../agent-config.md#retention)).

## Resource limits

`limits.rs`. See also [agent platform](agent-platform.md).

| Limit | Mechanism |
|---|---|
| `bandwidth` | `Throttle`: before each send, sleep so that the average rate in the current window stays at the cap. The window restarts after 10 s without sends, so an idle time is not "saved up" into a burst. |
| `backoff_cpu_percent` | `Backoff`: before each send, sample the host's CPU use over 1 s (Linux `/proc/stat`, idle + iowait as idle; Windows `GetSystemTimes`). Repeat while it is above the threshold, at most 30 s (`MAX_BACKOFF`). Then send anyway. A wait over 2 s is logged as `host busy; uploads paused`. |
| `io_priority = idle` (default) | Linux: nice 10 and the idle I/O class. Windows: background mode (`PROCESS_MODE_BACKGROUND_BEGIN`). |
| `cpu_cores`, `memory_mb` | Windows: a Job Object with a hard CPU rate cap and a job memory cap. Linux: the systemd unit (`CPUQuota=`, `MemoryMax=`); started by hand, the agent applies only nice and the I/O class. |

Memory use of a run grows with the number of chunks and files: the
uploader keeps every pointer of the snapshot (`all` and a hash set), and the
scanner keeps the previous and the new file cache in memory. The buffers
are bounded: up to 64 MiB of framed data and 64 MiB of catalogue chunks.

## Schedule and the daemon loop

### Schedules

`schedule.rs`, `config.rs`. Each folder has a schedule (default
`daily 02:00`):

| Form | Meaning |
|---|---|
| `every <n>m`, `every <n>min`, `every <n>h`, `every <n>d` | Every *n* units, counted from the previous **start**. *n* > 0. |
| `daily HH:MM` | Once a day at local wall-clock time (24 hours, two-digit minutes). |
| 5-field cron | Standard cron fields, local time (`croner`). |

Times use the system's local time zone. A group runs when any of its
folders' schedules is due (`group_next` takes the earliest next time after
the last start). A group that never ran runs at once.

### Daemon tasks

`daemon.rs`, `soor run`:

| Task | Period | Work |
|---|---|---|
| One loop per priority | Schedule | Runs all groups of that priority. |
| Alerts | 60 s | Sends queued alerts to a DR, else to the agent's own webhook. |
| Remote restores | 60 s | See [remote restore requests](#remote-restore-requests). |
| Restore tests | `[verify] every` (default 7 days) | See [verify](#restore-tests-verify). |
| Per database: log stream | Continuous | See [PostgreSQL](#postgresql). |
| Per database: base backups | Check every 600 s | See [PostgreSQL](#postgresql). |

If any task returns an error, the daemon stops (`scheduler stopped`).

### One priority loop

1. Read (last start, skipped count) from the `runs` table. Sleep until the
   next due time.
2. If `auto_update` is on, check for an update. A newly installed update
   stops the agent (`updated to <v>; restart to run it`), so the service
   manager starts the new binary.
3. Reload the key ring if a rotation added a key.
4. Run the backup for this priority only. Handle the result:

| Result | Action |
|---|---|
| Success | Log `snapshot committed` per group; alert when partial. |
| No DR reachable, offline mode `alert` | Alert `no DR reachable; this run is skipped (offline mode alert)`. Wait for the next schedule. |
| No DR reachable, mode `track` | Retry with backoff. |
| Offline cache full | Alert `offline cache full`; retry with backoff. |
| DR full (`QUOTA_FULL`) | `the DR is full; changes are picked up when it has room`; retry with backoff. |
| Any other error | `backup failed`; wait for the next schedule. |

Backoff: 60 s for the first retry, doubling each time, at most 15 minutes
(`schedule::backoff_ms`, `MAX_BACKOFF_MS`).

5. Count the schedule times that passed while the run was busy
   (`schedule::missed`, at most 10,000 counted). Those runs are skipped, not
   queued. After 3 skips in a row (`SKIP_ALERT`), alert
   `runs keep overlapping; use a longer interval or more resources`.
6. Store the start time and the skip count.

## Restore

`restore.rs`, `restorefs.rs`, `cli.rs` (`restore_on`).

### Choosing the snapshot

`cli::pick`: `--snapshot latest` takes the last snapshot in the list, with
`--priority` the last of that priority. Otherwise the value is a
case-insensitive hex prefix of a snapshot ID. No match gives
`no snapshot <id>`; several matches give `<id> matches several snapshots`.

### Sources

- **DR** (default). The agent connects to the first reachable DR, lists the
  snapshots, then connects to every other configured DR. It puts each in
  restore mode for the snapshot (`RestorePrepare`) and prints progress
  (`<address>: <n>% ready, about <s> s`). A DR that cannot hold the whole
  snapshot prints `not all of the snapshot is there (<n>%); not used`. If no
  DR is ready, the restore fails with `no DR has this snapshot ready`. The
  holds are renewed every hour while the restore runs and released at the
  end.
- **Disk** (`--from-disk <dir>`): a disk that `soor-dr restore --to-disk`
  wrote. The snapshot list comes from `snapshots/*.bin`. A chunk file whose
  storage hash does not match its name is treated as missing.
- **Grant**: the dashboard path of `soor ui` reads through an admin read
  grant, and renews the grant when it runs out mid-restore.

`Fetcher::get` reads lists of pointers. With several sources and at least
16 pointers, it splits the list across the sources and reads in parallel.
What one source lacks or fails is asked of the next. Every returned chunk
must have the requested storage hash, else
`the DR returned a different copy than the one asked for`. When the data
lane fails during a restore, the fetcher falls back to gRPC.

### Planning

`restore::plan_from` walks the catalogue from the root and builds a list of
items:

- Names are decoded for the system that wrote the snapshot (`SourceOs`).
  Names from the other system are converted lossily; on Windows the
  characters `< > : " / \ | ? *` and control characters become `_`; on Unix
  `/` and NUL become `_`.
- `--path` values select subtrees by their backed-up path (component
  prefix). Directories on the way to a selected path are entered but not
  restored.
- `--target <dir>` puts each item at `<dir>/<original path>`; the root or
  drive becomes a plain component (`C:\a\x` → `<dir>\C\a\x`).
  `--original` puts each item at its original path.
- Items are sorted by path, so parents come before children.

If no item matches: `nothing in the snapshot matches`. A snapshot from
another kind of system with `--original` fails with
`this snapshot was taken on another kind of system; restore it with --target`.

### Writing files

`Restorer::file`:

1. Decide the destination with `--existing` (below).
2. Read the reference list (fetching chunk lists for large files).
3. Write to a part file in the target directory:
   `.<name>.soor-part-<16 hex>`, where the hex is a BLAKE3 of the
   reference list (offsets, lengths, hashes). It is created with mode 0600
   and never truncated on open.
4. **Resume**: if the part file exists, `resume_point` reads it chunk by
   chunk and keeps the leading chunks whose bytes match their chunk IDs
   (holes must be zeros). Writing continues after them.
5. For each reference: the offset must equal the current position
   (`chunk offsets are not contiguous`); the chunk must exist
   (`a chunk is missing on the DR`); it is opened (authenticated and chunk
   ID checked) and its length must match (`chunk length does not match`).
   The final size must equal the entry size (`restored size does not
   match`). Then the file is synced.
6. Windows to Windows: write the data streams onto the part file.
7. Set mtime, then owner, mode or read-only flag and extended attributes.
8. Rename the part file onto the destination. On Windows a read-only
   destination is made writable first.
9. Windows: apply the security descriptor after the rename (it can remove
   the right to rename).

A file that fails keeps its part file for the next run, except when the
mtime or the rename fails: then the part file is removed.

### `--existing` modes

| Mode | Existing regular file | Existing symbolic link | Existing path for a hard link |
|---|---|---|---|
| `skip` (default) | Left alone, listed as skipped | Skipped | Skipped |
| `overwrite` | Replaced | Removed, then created | Skipped |
| `keep-both` | Restored next to it as `<name>.soor-restored-<YYYYMMDDTHHMMSSZ>` (UTC) | Skipped | Skipped |
| `overwrite-if-newer` | Replaced only if the backed-up mtime is newer than the current mtime | Skipped | Skipped |

Directories are always created (`create_dir_all`), whatever the mode.

`--original` with `overwrite` or `overwrite-if-newer` is risky. Without
`--yes`, the agent first does a dry run, prints the plan, and asks
`Replace <n> files? [y/N]`. Any answer other than `y`, `Y` or `yes` prints
`nothing restored`.

### Dry run

`--dry-run` builds the plan, counts what would be restored, replaced and
skipped, and prints the owner mapping and the count of entries whose
permissions cannot be applied. It writes nothing. It still reads the
catalogue, so the DR must be in restore mode.

### Other entry types

| Type | Restore |
|---|---|
| Directory | Created. After all items, metadata and mtime are applied deepest first (a read-only directory would refuse new children). On Windows the directory mtime is not set. |
| Symbolic link | Created with the stored target (Windows: a file symbolic link). No owner, mode or time is applied to the link. |
| Hard link | Linked to the place where its first occurrence was restored in this run. If that occurrence was not restored (outside `--path`, or failed): `its first link was not restored`. |
| Device, FIFO, socket | Not restored. Each counts as a failure: `device, FIFO and socket entries are not restored`. |

Only mtime is restored; atime, ctime and birth time are not.

### Ownership and permissions

`Restorer::translate`, `apply_meta`:

| Snapshot from → restored on | What is applied |
|---|---|
| Unix → Unix | Owner: by user and group **name** when the name exists here, else the numeric ID; with `--numeric-ids` always the numeric ID. The owner is set only when the process may (`may_chown`: root, or through the restore helper); otherwise files belong to the user who runs the restore. Mode is applied always, but setuid and setgid are removed when the mapped owner differs from the recorded one. Extended attributes (with ACLs) are set after the mode. |
| Windows → Windows | The read-only attribute (files), the data streams, and the security descriptor (owner, group and DACL when allowed, else the DACL alone). |
| Windows → Unix | Mode 0644 for files, 0444 for read-only files, 0755 for directories. Security descriptors, data streams and attributes other than read-only, archive, normal and directory cannot apply. |
| Unix → Windows | Read-only when no write bit was set. Owner and mode cannot apply. |

What cannot be applied, and every security attribute that failed, is kept
aside when the restore has a target directory:

```text
<target>/.soor-meta/<original path>.json          original metadata (JSON)
<target>/.soor-meta/<original path>.streams/<f>   data streams, when they were not written onto the file
```

The JSON has `path`, `system`, `mode`, `uid`, `gid`, `user`, `group`,
`windows_attrs`, `windows_sd` (hex), `xattrs` (hex name and value),
`streams` (hex names) and `stream_files`. Plain stream names are used as
file names; other names become `x-<hex>`.

### Restore through the helper

`restorefs::Fs` is the set of file operations that a restore makes. `Direct`
does them in the agent process. `Helper` sends them to the restore helper
(Linux: Unix socket, files passed with `SCM_RIGHTS`; Windows: the
`soor-restore` service on `\\.\pipe\soor-restore`, handles passed with
`DuplicateHandle`). The helper accepts paths only inside its target
directories (`<path> is outside the restore target`; renames and links
across targets fail with `a rename or link across restore targets`).
`soor restore` on the command line uses `Direct`; remote restore requests
use the helper when the agent runs as its unprivileged account. Details are
in [agent platform](agent-platform.md).

### Report

The command prints:

```text
restored <n> files (<n> verified) and <n> directories; <n> replaced; <n> skipped; <n> failed
  skipped (exists) <path>
  failed <path>: <reason>
  <n> files had changed while they were backed up
  warning: <n> entries keep their original permissions in .soor-meta/ (not applicable on this system), e.g.:
```

A file counts as "verified" when every chunk passed authentication and the
chunk ID check. `failed_here` counts failures of this machine (I/O and
permission errors), as opposed to missing or damaged data.

## Restore tests (verify)

`verify.rs`, `soor verify`, and the daemon's `[verify]` loop.

1. Pick the snapshot (default `latest`) and put the DRs in restore mode.
2. Create `<temp>/soor-verify-<16 hex>`.
3. Plan the whole snapshot into it.
   - Level 2 (`--sample <n>`, default 100): choose *n* regular files at
     random (Fisher–Yates with OS randomness).
   - Level 3 (`--full`): all items.
4. Restore with `overwrite`, numeric owners, no security attributes, no
   sidecar files.
5. If nothing failed and there is a hook (level 3 only), run it with
   `SOOR_VERIFY_DIR` set, timeout 30 minutes.
6. Delete the folder (also on error, when the scratch value is dropped).
7. Report to the DR (`ReportVerified`): level, files checked, failures,
   host name, result, and the problem class: `test machine` when every
   failure was local, `backup` otherwise, or `app check`.

In the daemon, the first test runs one interval after the agent first ran
(`last-verify` is created then). Each test runs on its own thread.

## Remote restore requests

`remote.rs`, `cli::remote_restore`. Admins request restores through the
cluster log (see [cluster](cluster.md)). Every 60 seconds the daemon asks a
DR for pending requests for this machine. For each request:

1. Log the alert `restore requested by an admin: starting`, and report
   "started" if it was not reported yet.
2. Check the target:
   - Empty target = original location. Refused unless
     `allow_remote_original = true`.
   - Otherwise it must be absolute without `..`
     (`the target must be an absolute directory`) and inside one of
     `remote_restore_targets`.
3. Run the restore like `soor restore`, with `--yes`, `existing` from the
   request (default `skip`) and owners by name.
4. Every 5 seconds (`PROGRESS_EVERY`), send files and bytes done to every
   reachable DR.
5. Report the result with the printed report as its message.

## PostgreSQL

`backup/database.rs`, `pg/*`. This section gives the data path only. Each
`[[database]]` has a physical replication slot; the slot name also names
the database in the agent. PostgreSQL 15 or later is required.

### IDs

```text
database_id = first 16 bytes of keyed BLAKE3(id_key, "soor v1 database" || lineage || slot name)
```

The database ID is also the series ID of its base backups, so base
backups and their log share a series, and the DR keeps the log as long as
a base backup needs it.

### Base backup

`Run::base_backup`, `pg/base.rs`, `pg/tar.rs`, `pg/tree.rs`:

1. Open a backup session at high priority for the database's series.
2. Run `BASE_BACKUP` over the replication protocol (fast checkpoint, WAL
   included, tablespace map as a file).
3. Parse the tar archives as they stream in. `base.tar` maps to `data/`,
   `<oid>.tar` to `tablespaces/<oid>/`. A member path that leaves its
   directory fails with `a base backup path leaves its directory`.
4. Cut each file in fixed 1 MiB chunks, so unchanged blocks dedup against
   the previous base backup. Seal, upload and build the tree as for files.
5. Commit a snapshot with folders `["postgres:<slot>"]`, priority high, and
   the database's retention.

The daemon takes a base backup when no committed base backup of the series
is newer than `base_backup_every` (default 7 days), or at once when the
log stream had to create the slot.

### Log streaming

`Run::stream_database`, `pg/stream.rs`:

1. Start streaming from the slot's restart position. If the slot did not
   exist, it is created and the alert
   `the replication slot was (re)created; log before it is missing until the next base backup, taken now`
   triggers a base backup.
2. Alert when the server keeps more WAL for the slot than
   `slot_lag_alert` (default 20,000,000,000 bytes). If `slot_lag_drop` is
   set and exceeded, drop the slot (`DROP_REPLICATION_SLOT ... WAIT`) and
   start again with a new slot.
3. Open a stream session (one per database).
4. Collect WAL into a segment until `wal_flush` (default 5,000 ms) has
   passed since its first byte, or 16 MiB (`MAX_SEGMENT_BYTES`) has
   arrived.
5. Cut the segment into 1 MiB pieces, seal each, build a `WalSegment`
   record, upload pieces and record in one `PutChunks` call, and commit on
   the stream session with `all_chunks` and no root. The stream session
   stays open.
6. Only then confirm the end position to the server. If the agent dies
   between commit and confirm, the server sends that WAL again; the next
   segment overlaps the previous one.

A timeline switch ends the stream; the history file is fetched and kept in
the next segment's `history`. Streaming errors restart the loop with the
daemon backoff.

### Point-in-time restore

`soor restore --database <slot> --target <dir> [--time|--lsn|--xid|--restore-point]`,
`pg/restore.rs`:

1. Choose the base backup: the newest one committed at or before the target
   time (`--time`), or the newest one for other targets.
2. `<dir>` and the WAL directory (default `<dir>.wal`) must be empty or not
   exist.
3. Restore `data/` into the data directory and each tablespace into the
   place that `tablespace_map` names.
4. Read `START WAL LOCATION` from `backup_label`.
5. Load the WAL segment records committed no more than 24 hours before the
   base backup's commit time, and keep those that end after the start. Per
   timeline, in LSN order, keep segments until one passes the target
   (`--time`: first send time after the target; `--lsn`: start after the
   target), and that one more.
6. Write the WAL bytes into ordinary WAL files of `wal_segment_size`, full
   size, zeros where the stream did not reach. Overlapping segments write
   the same bytes. Write history files. Copy the parent timeline's bytes to
   the start of each child timeline's first file.
7. Create `recovery.signal`, remove `standby.signal`, append
   `restore_command` (`cp` on Unix, `copy` on Windows) and the target to
   `postgresql.auto.conf` with `recovery_target_action = 'promote'` (not
   for "latest").
8. On Unix, give the WAL directory and files to the data directory's owner.

PostgreSQL replays the log when it starts. It needs no keys or network.

## Constants

| Name | Value | Source |
|---|---|---|
| CDC minimum / average / maximum | 256 KiB / 1 MiB / 4 MiB | `crates/soor-core/src/chunker.rs` |
| Fixed chunk size | 1 MiB | `crates/soor-core/src/chunker.rs` |
| Largest chunk plaintext | 4 MiB | `crates/soor-core/src/format.rs` |
| Largest framed chunk | 5 MiB | `crates/soor-core/src/format.rs` |
| Header / prefix / tag | 48 / 52 / 16 bytes | `crates/soor-core/src/format.rs` |
| zstd level | 3 (library 1.6.0) | `crates/soor-core/src/compress.rs` |
| Minimum compression gain | 3 % | `crates/soor-core/src/compress.rs` |
| References per chunk list | 32,768 | `crates/soor-core/src/catalogue.rs` |
| Continuation depth | 8 | `crates/soor-core/src/catalogue.rs` |
| Pointers per HaveChunks / manifest part / GetChunks | 10,000 | `crates/soor-proto/src/lib.rs` |
| Data buffer before HaveChunks | 64 MiB | `backup.rs` |
| Bytes per PutChunks call | 32 MiB | `backup.rs` |
| Read tries per changing file | 3 | `backup.rs` |
| Partial threshold | more than 1 % unreadable | `backup.rs` |
| Extended attribute / descriptor cap | 1 MiB per entry | `secattr.rs` |
| Backup session lifetime | 24 h after the last message | `crates/soor-store/src/store.rs` |
| Seed session lifetime | 30 days, fixed | `crates/soor-store/src/store.rs` |
| Open backup sessions per agent | 8 | `crates/soor-store/src/store.rs` |
| Clock skew refused | more than 300 s | `crates/soor-proto/src/lib.rs` |
| Retry backoff | 60 s doubling to 15 min | `daemon.rs`, `schedule.rs` |
| Skips before an alert | 3 | `schedule.rs` |
| Upload pause while busy | at most 30 s, 1 s samples | `limits.rs` |
| Offline cache cap | 50 GB default | `config.rs` |
| Restore hold renewal | every 3,600 s | `cli.rs` |
| Fetch split threshold | 16 pointers | `restore.rs` |
| Remote restore poll / progress | 60 s / 5 s | `daemon.rs`, `remote.rs` |
| Verify default | every 7 days, 100 files | `config.rs` |
| Verify hook timeout | 30 min | `verify.rs` |
| Hook timeout default | 10 min | `config.rs` |
| WAL segment maximum | 16 MiB | `backup/database.rs` |
| WAL flush default | 5,000 ms | `config.rs` |
| Base backup interval default | 7 days | `config.rs` |
| Base backup check | every 600 s | `daemon.rs` |
| Slot lag alert default | 20,000,000,000 bytes | `config.rs` |

## Edge cases and failure behaviour

Each row gives the case, what happens, what the user sees, and how to
recover. Error texts are quoted from the code. A `soor` error prints as
`soor: <text>` on the command line (see the exit codes in
[`soor` commands](../commands-soor.md#exit-codes)).

### Configuration and input

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| Folder path missing at backup time | The folder gets no root entry; one skipped entry. | Problem `folder is missing`; with only that folder, the snapshot is partial. | Create the folder or remove it from `agent.toml`. |
| Folder path is a file | `config check` fails; at run time it is treated as missing. | `<path> is not a directory` | Fix the path. |
| Relative folder path or `..` | Config error. | `` folder path `<p>` must be an absolute path ``, `` ... must not contain `..` `` | Use an absolute path. |
| Bad exclude pattern | Config error. | `bad exclude pattern: <reason>` | Fix the pattern. |
| Bad `max_file_size` | Config error. | `` `<v>` is not a size like 50GB or 512MiB `` | Use a valid unit. |
| `chunking = "fixed"` on an unusual path | Allowed, with a warning. | `` chunking `fixed` suits databases and disk images; <path> does not look like one `` | Use `cdc` for normal files. |
| Bad schedule | Config error. | `` bad schedule `<s>`: unit must be m, h or d ``, `interval must be positive`, `interval too long`, `` expected `daily HH:MM` in 24-hour time ``, `expected 5 cron fields, ...` | Fix the schedule. |
| Empty folder or empty snapshot group | A tree with no entries is sealed and committed. | Snapshot with 0 files. Restoring it: `nothing in the snapshot matches`. | None needed. |
| Empty file | No chunks; `content` is empty. | Restored as an empty file. | — |
| Folder inside another configured folder | Parent walk skips it; it is its own root entry (or in another group's snapshot). | — | — |
| Change of a folder's retention | New series ID; no file cache for it. | The next run reads every file again; old snapshots stay under the old series. | Expected. |
| State or cache directory inside a backed-up folder | Always excluded by exact path. The comparison is exact, so another spelling (case on Windows, a symbolic link) is not recognised. | Possibly the state directory is backed up. | Configure the canonical path. |

### Reading files

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| Permission denied on a file or directory | Skipped; counted in `skipped`. | `skipped <path>: <OS error>` in the output; partial when more than 1 %. | Grant read access (on Linux through the helpers; see [agent platform](agent-platform.md)). |
| File deleted between listing and reading | `symlink_metadata` or open fails; skipped. | `skipped <path>: No such file or directory ...` | None; the next run sees the current state. |
| File changes during every read try | Last read kept; `possibly_inconsistent`; size = bytes read. | `<n> files changed while being read`; at restore `<n> files had changed while they were backed up`. | Use a filesystem snapshot (`snapshot = "required"`) or a pre hook that stops the writer. |
| File grows or shrinks once during the read | Second try succeeds. | Nothing. | — |
| Read error in the middle of a file | File skipped; its chunks sent so far are not referenced. | `skipped <path>: <error>` | Check the disk. |
| Symbolic links | Stored as links; never followed. A link to a directory outside the folder is not backed up. | — | Configure the real folder. |
| Hard links (Unix) | First occurrence stored as a file; later ones as `HARDLINK`. | — | — |
| Hard links (Windows) | Each link stored as a separate file; content deduplicated. | Restored as separate files. | — |
| Directory junctions and mount points (Windows) | `symlink_metadata` reports name-surrogate reparse points as symbolic links (Rust standard library), so they are stored as links. | Restored as file symbolic links. | Configure the target folder itself. |
| Sparse files | Read in full; zero ranges are stored as chunks. The `sparse` flag and holes are not produced. | Restored files are not sparse; they use their full size on disk. | Make the file sparse again after the restore if needed. |
| Device, FIFO, socket | Recorded without content. | At restore: failure `device, FIFO and socket entries are not restored`. | Recreate them by hand (`mknod`, `mkfifo`). |
| Another filesystem mounted inside a folder (Unix) | Not entered; no problem recorded. | The mount's content is missing from the snapshot. | Add the mount point as its own folder. |
| Non-UTF-8 names (Unix) | Stored as raw bytes. | Restored unchanged on Unix. On Windows, invalid bytes become U+FFFD. | — |
| Unpaired UTF-16 surrogates (Windows) | Stored as raw UTF-16LE. | On Unix, converted lossily (U+FFFD). | — |
| Names that differ only in case, or that become equal after conversion | Distinct in the catalogue. | On a case-insensitive or foreign target the second one meets an existing file and follows `--existing` (`skip` keeps only the first). | Restore with `keep-both` or into separate targets. |
| Very long paths | The agent uses full paths. If the OS refuses one (for example `ENAMETOOLONG` on Linux), the entry is skipped. On Windows the standard library handles long paths for normal file calls; calls that pass the path straight to Windows (data stream listing, security descriptors) follow the system's path length rules, and a failure there loses the streams or the descriptor of that file. | `skipped <path>: File name too long`, or `its data streams: <error>` | Shorten the path, or back up a deeper folder. |
| Extended attributes over 1 MiB | None kept for that entry. | Log `extended attributes larger than 1 MiB: not kept` (not when only the name list is over 1 MiB). | — |
| Security descriptor over 1 MiB or unreadable | Stored empty. | Nothing. | — |
| Data stream unreadable | Stream left out; file kept. | Problem `its data stream <name>: <error>`. | — |
| Very large file | Streamed; more than 32,768 references go into chunk lists. | — | — |
| Very large directory | Split into continuation trees, at most 8 levels. | — | — |
| One entry encodes to more than 4 MiB (for example many large inline data streams) | The scan stops; the group fails. | `a single catalogue entry encodes to <n> bytes, over the maximum chunk size` | Exclude the file. |
| Filesystem snapshot unavailable, `required` | Group fails. | `` snapshot (set `snapshot = "auto"` to read live files instead): <reason> `` | Fix VSS or the helper, or set `auto`. |
| Filesystem snapshot unavailable, `auto` | Live reads. | Log `no filesystem snapshot; reading live files (snapshot = auto)`; on Windows an alert. | — |
| Snapshot breaks during the read (Linux) | Group fails after the scan. | `snapshot (...): <reason>` | Give the snapshot more space. |
| Change journal lost, reset or unreadable | Full listing for that run. | Log `no change journal; listing every directory` or `change journal unreadable; listing every directory`. | None; slower run only. |
| Directory replaced by another with the same path | Identity differs; listed again. | — | — |

### Keys and cache

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| No key ring on this machine | Backup and restore cannot start. | `` no master key at <path>; run `soor key init` on the first machine and `soor key import` on the others `` | Import the key file. |
| Key rotation | New chunks use the new `key_id`. Chunk IDs stay the same (dedup key from key 1), but the framed bytes differ, so new copies are uploaded. The file cache may be dropped. | Log `file cache dropped after a key rotation: ...` | Expected. |
| Restore with a wrong key ring | Opening the record fails. | `chunk failed authentication` or `no key with key_id <n> in the key ring` | Use the right key file. |
| File cache row damaged | Row skipped on load. | The file is read again. | — |
| File cache names chunks the DR lost | Second pass without cache. | Slower run; if it happens again: `protocol error: chunks vanished from the DR during the backup`. | Run again; check the DR. |
| `agent.redb` damaged or locked | Every command that opens it fails. | `state database: <reason>` | Stop other `soor` processes; as a last resort move `agent.redb` aside (the next run reads everything again). |
| Manual `soor backup` while `soor run` is running | Both open `agent.redb`; redb allows one process. | `state database: <reason>` | Run backups through the daemon, or stop it first. |

### Network, DR and clock

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| No DR reachable, mode `track` | Daemon retries with backoff (60 s to 15 min). | Log `no DR reachable; changes are picked up when one returns`; CLI: `cannot reach any DR: <reason>` | Restore the network. |
| No DR reachable, mode `alert` | Run skipped. | Alert `no DR reachable; this run is skipped (offline mode alert)` | — |
| No DR reachable, mode `cache` | Backup into the offline cache. | `(no DR reachable: kept in the offline cache, uploaded when one returns)` | Automatic when a DR returns. |
| Network drops during upload | The call fails; the run fails. The session and uploaded chunks stay. | `DR <addr>: <status>`; daemon logs `backup failed` and waits for the next schedule. | Next run resumes the session. |
| Data lane fails | Falls back to gRPC for the rest of the run. | Log `data lane failed; continuing over gRPC` | — |
| DR full | Upload refused. | `DR <addr>: ... the DR is full`; daemon retries with backoff. | Add disks or free space on the DR. |
| DR rejects chunks | Run fails. | `the DR rejected <n> chunks` | Check the DR log; often a version mismatch. |
| Too many open sessions | Session open refused. | `DR <addr>: ... session limit reached for this agent` | Wait 24 h for old sessions to expire. |
| Session expired before the resume | New session. | `soor: previous session <hex> expired; starting a new one` | — |
| Commit with missing chunks | Commit refused; nothing visible. | `DR <addr>: ... <n> referenced chunks are not stored` | Run again. |
| Clock differs by more than 300 s | Run refused at handshake. | `the clocks differ by <n> ms (more than 300 s); fix the time on this machine or the DR` | Fix NTP. |
| Clock jumps forward | A schedule that is now due runs at once. Missed slots are counted as skips. | Possibly `run was still busy when the next was due; skipped`. | — |
| Clock jumps back | The next run is computed from the stored last start, so it can be later than expected. The sleep in progress is not recomputed. | A late run. | Restart the agent after a large correction. |
| DST change | `daily` and cron times follow the local time zone (`croner`, `jiff`). | — | — |
| A run longer than the interval | Overlapping slots are skipped, never queued. | After 3 skips: alert `runs keep overlapping; use a longer interval or more resources`. | Longer interval or more resources. |

### Crashes and concurrency

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| Agent killed during scan or upload | No snapshot; session and pins stay on the DR (24 h). | — | Next run resumes; no re-upload of acknowledged chunks. |
| Killed after the DR commit, before the local write | Snapshot exists; local cache and session are old. | Next run: `previous session <hex> expired; starting a new one`. | Automatic. |
| Killed while a pre hook ran | Post hooks run by the watchdog or at the next start. | Alert `post hook failed` if they fail. | — |
| Power loss during a local cache write (`chunks/`, `pending/`) | Files are written to `.tmp` and renamed. A leftover `.tmp` in `pending/` is ignored; a leftover chunk `.tmp` is removed by the next cleanup. | — | — |
| Two groups of one priority, one fails | The run stops at the failing group; later groups of the same run are not attempted. | The error of the failing group. | Fix it; the next run does all groups. |
| Two priority loops of the daemon at once | Independent sessions and series; the state database serialises writes. | — | — |
| Two restores to the same target at once | Both write part files with the same name and rename; no lock. | Undefined result for files written by both. | Run one restore at a time per target. |

### Offline cache

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| Cache full | Group fails; nothing evicted. | `the offline cache is full (<n> bytes); the backup waits for a DR`; daemon alert `offline cache full` and backoff. | Raise `cache_max_gb` or bring a DR back. |
| Disk under the cache full | Write fails. | `<path>: No space left on device` | Free space. |
| Pending snapshot needs a reused chunk the DR lost | That snapshot is dropped. | Alert `a snapshot kept offline refers to data the DR no longer has; dropped` | The next normal run backs up the current state. |
| Pending file unreadable | Skipped and left on disk. | Log `unreadable cached snapshot; skipped` | Remove the file by hand. |
| Pointer in a pending file malformed | The flush stops. | `protocol error: malformed cached chunk pointer` or `malformed cached snapshot` | Remove that pending file. |
| Crash after a pending snapshot was committed, before its file was removed | The next flush commits the same snapshot ID again; the DR refuses. | `DR <addr>: ... a snapshot with this ID already exists`; every run stops at the flush. | Remove `cache_dir/pending/<snapshot hex>` by hand (the snapshot is on the DR). |

### Restore

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| Neither `--target` nor `--original` | Usage error. | clap message | Give one. |
| Snapshot ID prefix matches several | Usage error. | `<id> matches several snapshots` | Give a longer prefix. |
| No DR has the snapshot ready | Restore stops. | `restore: no DR has this snapshot ready`; per DR `not all of the snapshot is there (<n>%); not used` | Wait for repair or use another DR or a disk. |
| A chunk missing on every source | That file fails; others continue. | `failed <path>: restore: a chunk is missing on the DR` | Use an older snapshot. |
| A catalogue chunk missing | The plan fails. | `invalid catalogue: catalogue chunk missing on the DR` or `... could not be fetched` | Use another snapshot or DR. |
| Wrong copy returned | That fetch fails; other sources are tried. | `the DR returned a different copy than the one asked for` | Automatic when another source has it. |
| Damaged chunk | Authentication fails. | `chunk failed authentication` | Use another source or snapshot. |
| Network loss mid-restore | Current files fail; the part files stay. | `failed <path>: ...` | Run the same command again: finished files are skipped (`skip`), part files resume after their last good chunk. |
| Disk full on the target | Write fails; the part file stays and takes space. | `failed <path>: <part path>: No space left on device`; counted as a local failure. | Free space and rerun, or delete `.*.soor-part-*` files. |
| Abandoned restore | Part files `.<name>.soor-part-<hex>` stay. | Hidden files in the target. | Delete them, or rerun to finish. |
| Target path is a directory where a file goes | Rename fails; the part file is removed. | `failed <path>: ...` | Move the directory. |
| Running as a non-root user (Unix) | Owners are not set; mode is applied. | Files belong to the restoring user. | Run as root, or use the restore helper. |
| Owner name unknown here | The numeric ID from the backup is used. | `owner <name> (<id>) -> ? (<id>)` in the dry run. | Create the user, or use `--numeric-ids`. |
| setuid file restored to another owner | setuid and setgid removed. | — | Set them by hand if wanted. |
| Extended attributes cannot be set (no privilege, filesystem without xattrs) | Listed; kept aside when a target directory is used. | `warning: <n> entries keep their original permissions in .soor-meta/ ...` | Apply them from the JSON. |
| Snapshot from another system with `--original` | Refused. | `this snapshot was taken on another kind of system; restore it with --target` | Use `--target`. |
| Hard link whose first link is outside `--path` | That link fails. | `failed <path>: restore: its first link was not restored` | Include the first link's path. |
| Device, FIFO or socket entries | Not restored; counted as failures. | `failed <path>: restore: device, FIFO and socket entries are not restored` | Recreate them. |
| `--path` matches nothing | Usage error. | `nothing in the snapshot matches` | Use the path as backed up (absolute). |
| Overwrite in the original location without `--yes` | Dry run and a question. | `Replace <n> files? [y/N]`; other answers: `nothing restored` | Answer `y` or use `--yes`. |
| Windows read-only destination with `overwrite` | Read-only flag cleared, then the rename. | — | — |
| `--from-disk` with a damaged chunk file | Treated as missing. | `failed <path>: restore: a chunk is missing on the DR` | Get a new disk. |
| Restore hold | Each DR holds the snapshot from retention while the restore runs; renewed every hour; released at the end. | — | — |

### Restore tests and remote restores

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| Test machine has no space for the sample | Local I/O failures. | Result `test machine`; alert `restore test failed`. | Free space in the temporary directory. |
| Missing or damaged data in the snapshot | Failures. | Result `backup`; alert `restore test failed`. | Investigate the DR (see [storage](storage.md)). |
| App check hook fails or runs over 30 min | Test failed. | Result `app check` | Fix the hook. |
| Full test (`--full`) of a snapshot with FIFOs, sockets or devices | These entries fail (see restore). | Result `backup` | Known limitation (see below). |
| Report to the DR fails | The result is logged locally. | Log `the restore test could not be reported` | — |
| Remote restore to the original location not allowed | Refused and reported. | `` this machine does not allow remote restores to the original location (`allow_remote_original`) `` | Set the option on the machine. |
| Remote target not allowed | Refused and reported. | `` this machine does not allow remote restores into <dir> (`remote_restore_targets`) `` | Add the directory. |
| Remote target relative or with `..` | Refused. | `the target must be an absolute directory` | Fix the request. |
| Helper path outside the target | That operation fails. | `<path> is outside the restore target` | — |

### PostgreSQL

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| Server older than 15 | Refused. | `WAL streaming needs PostgreSQL 15 or later`, `base backups need PostgreSQL 15 or later` | Upgrade. |
| Invalid slot name or logical slot | Refused. | `` `<slot>` is not a valid replication slot name ``, `replication slot <slot> is not a physical slot` | Fix `slot`. |
| Slot missing | Created; log before it is missing. | Alert `the replication slot was (re)created; ...`; a base backup follows at once. | Automatic. |
| Slot lag too high | Alert; with `slot_lag_drop`, the slot is dropped and recreated. | `the server keeps a lot of WAL for this agent's slot`, `dropping the replication slot (slot_lag_drop); a new base backup follows` | Check the DR connection. |
| WAL gap in the stream | Stream stops; daemon retries. | `WAL arrived at <lsn> but <lsn> was expected` | Automatic; the slot holds the WAL. |
| Agent dies between segment commit and confirm | The WAL is sent again. | Overlapping segments (harmless at restore). | — |
| Base backup fails | Daemon retries with backoff. | Alert `base backup failed` | Check the database connection. |
| Restore without `--target` | Refused. | `a database restore needs --target (the new data directory)` | Give it. |
| Target or WAL directory not empty | Refused. | `<dir> and <dir> must be empty or not exist` | Use empty directories. |
| No base backup before the target time | Refused. | `no base backup of this database before the target` | Choose a later time. |
| Tablespace not in the map, or its directory not empty | Refused. | `tablespace <oid> is not in tablespace_map`, `tablespace directory <dir> is not empty` | Prepare the directories. |
| WAL record or chunk missing | Refused. | `log segment <hex> is missing`, `a WAL chunk is missing`, `a WAL chunk has the wrong length` | Use another DR or an earlier target. |
| Bad `--time` or `--lsn` | Usage error, exit 2. | `` --time `<t>`: <reason> ``, `` --lsn `<l>` is not a log position like 0/5000028 `` | Fix the value. |
| Unknown slot in `--database` | Usage error. | `` no [[database]] with slot `<slot>` in the configuration `` | Use a configured slot. |

### Known limitations and inconsistencies in the code

These points come from reading the code. They are listed so that reviewers
can check them.

- **Sparse files and holes.** The catalogue defines `Entry.sparse` and
  `ChunkRef.hole`, and the restore code writes holes, but the scanner never
  produces them (`scan.rs`). Sparse files lose their sparseness.
- **Full restore tests and special files.** Device, FIFO and socket entries
  always fail at restore (`restore.rs`) and are not counted as local
  failures, so a level 3 test of a snapshot that holds them reports a
  `backup` problem (`verify.rs`).
- **Offline flush after a crash.** If the agent dies after a pending
  snapshot was committed but before its pending file was removed, every
  later flush fails with `a snapshot with this ID already exists`, and each
  try opens a new session (`backup.rs`, `flush_cache`). The same can
  happen when two priority loops of the daemon flush the cache at the same
  time, because `flush_cache` runs at the start of every run regardless of
  `only`.
- **`.soor-meta` message with `--original`.** With `--original` no target
  directory exists, so `sidecar` writes nothing (`restore.rs`), but the
  output still says the entries keep their permissions in `.soor-meta/`.
- **Restore holds on error.** `Restoring::finish` releases the DR holds only
  on the normal path. After an error or a dry run the holds stay until they
  expire on the DR (`cli.rs`, `restore_on`).
- **Base backup sessions.** `base_backup` stores its session ID through
  `open_session`, but never clears it after the commit, so each later base
  backup prints `previous session <hex> expired; starting a new one`
  (`backup/database.rs`).
- **Chunk-list comment.** A comment in `crates/soor-core/src/catalogue.rs`
  says a change "inside one 64 GiB range" changes one list; with 32,768
  references of 1 MiB the range is 32 GiB.
- **`--reset`.** The comment of `backup::abort` names a `--reset` option; no
  such option exists in `cli.rs`.
- **Local restore and the helper.** `soor restore` always uses `Direct`
  file operations (`cli.rs`, `restore_cmd`); only remote restores use the
  restore helper. The user guide says that the helper writes restores on
  Linux.
- **`latest` from a disk.** With `--from-disk`, the snapshot list is in
  file name order (snapshot ID hex), so `latest` picks the last ID, not the
  newest snapshot, when a disk holds more than one (`cli.rs`, `pick`;
  `crates/soor-proto/src/disk.rs`, `read_messages`).
- **Catalogue names are trusted.** `plan_from` joins names from the
  catalogue without checking for `..` or separators when the snapshot is
  from the same kind of system (`meta::safe_component` changes only foreign
  names). The catalogue is authenticated with the repository key, so only
  a key holder can craft such names; the restore helper still confines
  writes to its target.
