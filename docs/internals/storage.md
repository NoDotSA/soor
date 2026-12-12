# Storage on a DR

This document describes how a DR stores data on its disks. It covers the
on-disk layout, the segment and shard formats, erasure coding, placement,
the index, disk management, space, rebuild, scrubbing, garbage collection,
retention, deletions, index snapshots, cold export and seeding. It ends
with a list of edge cases and failure behaviour.

Most of the code is in `crates/soor-store`. The DR program
(`crates/soor-dr`) calls it from its maintenance loop and its commands.

Related documents:

- [architecture.md](architecture.md): how the parts fit together.
- [crypto.md](crypto.md): chunk encryption and the framed chunk format.
- [backup-pipeline.md](backup-pipeline.md): what the agent sends.
- [signed-log.md](signed-log.md): log entries, the cluster fold, admin actions.
- [network.md](network.md): the agent and peer protocols.
- [cluster.md](cluster.md): replication between DRs.
- [../operations.md](../operations.md): operator steps (disk replacement, recovery).
- [../troubleshooting.md](../troubleshooting.md): symptoms and fixes.

A DR cannot decrypt anything it stores. It sees framed chunks, their
chunk IDs, their storage hashes and some plaintext metadata (see
[crypto.md](crypto.md)). Every integrity check in this document works
without a key.

## 1. Terms

| Term | Meaning |
|---|---|
| Framed chunk | One encrypted chunk with its 52-byte prefix (`crates/soor-core/src/format.rs`). The unit the DR stores. |
| Chunk ID | 32-byte keyed hash of the plaintext. Used for dedup. |
| Storage hash | Plain BLAKE3 of the framed bytes (`soor_core::storage_hash`). |
| Copy (`ChunkPtr`) | Chunk ID plus storage hash. The index key is these 64 bytes. Two copies with the same ID but different bytes are two copies. |
| Segment | A group of framed chunks, identified by 16 random bytes. |
| Buffer | The file that holds an open segment while chunks arrive. |
| Shard | One of the k + m pieces of a sealed segment. |
| Layout | `k` data shards and `m` parity shards. |
| Disk | A labelled directory that holds shards. Usually one mount point. |
| Index | The `redb` database `<data>/index.redb`. |
| Series | One snapshot group of one agent (priority plus policy). Opaque 16-byte ID. |

## 2. On-disk layout

### 2.1 The data directory

`soor-dr init --data <dir>` creates the data directory. The package uses
`/var/lib/soor-dr`.

| Path | Written by | Contents |
|---|---|---|
| `node.key` | `soor-dr init` | The DR's node key (32 bytes, mode 0600). See `crates/soor-dr/src/identity.rs`. |
| `index.redb` | `Store::open` | The index (section 9). |
| `placement.seed` | `Store::open` (first open) | 32 random bytes that seed placement (mode 0600). |
| `disks.toml` | `soor-dr disk add` | The disk list (section 11.1). Absent: the data directory is the only disk. |
| `admin.secret` | `soor-dr serve` | Secret of the local admin service. |
| `links.toml` | operator | Bandwidth links (see [network.md](network.md)). |
| `soor/label` | `Store::open` or `disk add` | The disk label when the data directory is a disk. |
| `soor/shards/<aa>/...` | the store | Shards and buffers when the data directory is a disk. |
| `soor/alerts.json` | alert delivery | Alert queue (see [architecture.md](architecture.md)). |
| `soor/updates/` | self-update | Staged releases. |

The placement seed differs on each DR. A joining DR sends the BLAKE3 of
its seed in the join request (`crates/soor-dr/src/cluster.rs`).

### 2.2 A data disk

Each disk is a directory. The store uses only the `soor` subdirectory:

```text
<disk>/soor/label                       disk label (protobuf + BLAKE3)
<disk>/soor/label.tmp                   only during a label write
<disk>/soor/shards/<aa>/<segment hex>.buf      open segment buffer copy
<disk>/soor/shards/<aa>/<segment hex>.<i>      shard i of a sealed segment
<disk>/soor/shards/<aa>/<segment hex>.<i>.tmp  only during a shard write
```

- `<segment hex>` is the 16-byte segment ID as 32 lowercase hex digits.
- `<aa>` is the first byte of the segment ID as 2 hex digits. This keeps
  at most 256 subdirectories.
- `<i>` is the shard index in decimal (0 to k + m − 1).

`LocalDisk::path_of` (`crates/soor-store/src/disk.rs`) accepts only names
of lowercase ASCII letters, digits and `.`, longer than 2 characters,
without `..`. Any other name gives `storage is corrupt: invalid shard name`.

### 2.3 The disk label

The label identifies a disk. The DR matches disks by label, never by path
or slot. The format is the `DiskLabel` protobuf
(`crates/soor-store/proto/soor/v1/store.proto`) followed by the 32-byte
BLAKE3 of the protobuf bytes.

| Field | Meaning |
|---|---|
| `disk_id` | 16 random bytes. Must be 16 bytes. |
| `node_id` | The node ID of the owning DR. Must be 32 bytes. |
| `created_ms` | When the label was written. |
| `enclosure` | Failure domain above the disk (shelf). Empty: none. |
| `index_seq` | Sequence number of the newest index snapshot (0: none). |
| `index_head` | Where the head chunk of that snapshot is (section 23). |

`write_label` writes `label.tmp`, fsyncs it, renames it to `label`, and
fsyncs the directory. A crash leaves either the old or the new label.

`read_label` returns "no label" when the file does not exist. It fails
with one of these errors when the file is bad:

- `storage is corrupt: disk label too short` (less than 32 bytes)
- `storage is corrupt: disk label checksum mismatch`
- `storage is corrupt: malformed disk label`

## 3. Chunk frames

The store stores framed chunks as they come (see [crypto.md](crypto.md)).
The store needs these facts:

- The frame starts with a 48-byte header and a 4-byte `cipher_len`
  (`PREFIX_LEN` = 52).
- The frame length is 52 + `cipher_len`. A frame is self-describing.
- The largest frame is `MAX_FRAMED_LEN` = 5 MiB. The largest plaintext is
  4 MiB.
- `parse_framed` checks magic `SOOR`, version 1, the kind, the
  compression, and the length rules. It needs no key.
- Byte 10 is the kind. The store uses it to find signed log entries in a
  segment (section 22).

Agents may upload only `Data` and `Catalogue` chunks. The upload path
(`store_group` in `crates/soor-dr/src/service.rs`) rejects every other
kind. An agent therefore cannot plant a signed log entry or an index
snapshot chunk.

## 4. Segments

### 4.1 Open segments and buffers

The store keeps one open segment per priority (0 high, 1 normal, 2 low).
New chunks of a priority go to its open segment.

When the store opens a segment, it writes a buffer copy on
`min(m + 1, usable disks)` disks. `m` comes from the layout the segment
would get if it were sealed now (section 5). So an acknowledged chunk
survives as many lost disks as a sealed segment does.

A buffer file is the framed chunks back to back. It has no header and no
trailer. `scan_frames` (`crates/soor-store/src/segment.rs`) reads it frame
by frame. It stops at the first frame that is incomplete or does not
parse. The valid prefix is the content.

### 4.2 Sealing

The store seals an open segment when one of these is true:

- The segment holds `segment_max_bytes` (default 64 MiB) or more.
- The next chunk would take it past `segment_max_bytes`.
- The segment is not empty and is `segment_max_age_ms` (default 30 s)
  old. The maintenance loop checks this every second.
- A legal deletion runs (it seals all open segments first).
- An index snapshot is written (it seals priority 0).

Sealing builds the **logical segment**:

```text
framed chunks | SegmentIndex (protobuf) | index_len u32 LE | "SOORSEG1" | BLAKE3 (32)
```

- The BLAKE3 covers all bytes before it.
- `SegmentIndex` holds the segment ID, and for each chunk its ID, offset,
  framed length and storage hash. Its `k` and `m` fields are written as 0.
  Its `shard_size` field holds the length of the chunk area.
- `parse_logical` refuses an index longer than 64 MiB.

`parse_logical` checks, in this order, and stops at the first failure:

| Check | Error text |
|---|---|
| Length at least 44 bytes | `segment shorter than its trailer` |
| BLAKE3 | `segment checksum mismatch` |
| Magic `SOORSEG1` | `bad segment magic` |
| Index length | `bad segment index length` |
| Protobuf decodes | `malformed segment index` |
| Segment ID and chunk-area length match | `segment index does not match its file` |
| Every frame parses and matches its index entry | `segment index does not match its chunks` |

Each text appears after `storage is corrupt: `.

### 4.3 Segment states

The index keeps a `SegmentRecord` for each segment.

| State | Value | Meaning |
|---|---|---|
| Open | 0 | Buffer copies exist on `buffer_disks`. |
| Sealed | 1 | Shards exist. `shard_disks[i]` holds shard i. |
| Lost | 2 | Open, but no buffer copy was found at start-up. |
| Deleted | 3 | A tombstone. The segment is not in use. Its files are removed when found. |

A read of a chunk in a Lost or Deleted segment fails with
`storage is corrupt: the chunk's segment is lost`.

## 5. Erasure coding

`crates/soor-store/src/ec.rs` erasure codes sealed segments with
Reed-Solomon (`reed-solomon-simd` 3.1.0).

### 5.1 Layout by number of disks

The layout depends on the number of disks that can take data now:
healthy disks whose placement weight is above 0 (section 6).

| Usable disks | Layout (k + m) | Shards | Lost shards survived | Raw space per data byte |
|---|---|---|---|---|
| 0 | none | — | — | refused: `out of space: no disk can take a segment` |
| 1 | 1 + 0 (single copy) | 1 | 0 | 1.0 |
| 2–3 | 1 + 1 (mirror) | 2 | 1 | 2.0 |
| 4–6 | 2 + 1 | 3 | 1 | 1.5 |
| 7–10 | 4 + 2 | 6 | 2 | 1.5 |
| 11 or more | 8 + 3 | 11 | 3 | 1.375 |

With k = 1 the parity shards are full copies of the data shard. No
Reed-Solomon runs. `Layout::new` refuses k = 0 and k + m > 255.

The layout is chosen when a segment is sealed. A segment keeps its layout
until a rebuild re-encodes it (section 13).

### 5.2 Shard size

```text
shard_size = max(1, ceil(logical_len / (4096 × k))) × 4096
```

The logical segment is zero-padded to `shard_size × k` and cut into k data
shards. Parity shards have the same size. Example: a 64 MiB segment in
8 + 3 gives 11 shards of about 8 MiB.

### 5.3 Shard file format

Each shard file describes itself:

```text
shard bytes (shard_size) | footer (48) | BLAKE3 of all preceding bytes (32)

footer:
  offset 0   8  "SOORSHD1"
  offset 8  16  segment ID
  offset 24  1  k
  offset 25  1  m
  offset 26  1  shard index
  offset 27  1  0
  offset 28  4  shard size, u32 LE
  offset 32  8  logical length, u64 LE
  offset 40  8  zero bytes
```

`open_shard` checks the BLAKE3, then the footer. `parse_footer` checks the
magic, the zero bytes, the index (below k + m), and that `shard_size`
matches the layout and the logical length. Errors:

- `shard file too short`
- `shard checksum mismatch`
- `bad shard magic`
- `shard footer is inconsistent`
- `invalid erasure coding layout`

The footer alone (read without the checksum) lets the index be rebuilt
from the disks (section 23.3).

### 5.4 Reconstruction

`reconstruct` fills every missing shard from any k present shards:

1. It fails with `too many shards of the segment are lost to rebuild it`
   when fewer than k shards are present.
2. It fails with `shards of different sizes` when present shards differ
   in size.
3. It restores missing data shards (Reed-Solomon decode, or a copy for
   k = 1).
4. It recomputes missing parity shards from the complete data.

`join` puts the data shards back together and cuts the padding.

## 6. Placement

`disk::place` (`crates/soor-store/src/disk.rs`) picks the disks of a
segment with weighted rendezvous hashing.

For each candidate disk:

```text
h      = BLAKE3 keyed with the placement seed of ("soor v1 placement" || segment ID || disk ID)
x      = first 8 bytes of h, u64 LE
u      = ((x >> 11) + 0.5) / 2^53          (uniform in (0, 1))
score  = weight / −ln(u)
```

- The weight is the disk's free space, less the disk's share of the
  reserve (section 12). Rebuilds and compaction may use the reserve; new
  backups may not.
- Disks with weight 0 are not candidates.
- Disks are sorted by score, highest first. Ties go to the lower disk ID.
- First pass: the store takes disks from distinct enclosures. A disk
  without an enclosure counts as its own enclosure.
- Second pass: the store fills the rest with the best remaining disks.
- Placement fails (`None`) when fewer candidates exist than shards.

Placement is deterministic for one seed, segment and set of weights.
Emptier disks get more segments.

## 7. Write path and durability

### 7.1 Durability rule

The store acknowledges a chunk only after:

1. the chunk is written to every buffer copy of its segment,
2. every buffer copy is fsynced (`sync_data`), and
3. the index entry of the chunk is committed.

### 7.2 `put_batch`

`Store::put_inner` (`crates/soor-store/src/store.rs`) does this:

1. It checks the priority (0, 1 or 2). Else: `priority must be 0, 1 or 2`.
2. It looks up which copies the index already holds.
3. When at least one copy is new, it checks the fill (section 12). When
   the DR is too full for this priority it fails with
   `the DR is too full to accept new data of this priority`. Batches of
   duplicates only are accepted when full.
4. For each chunk:
   - An invalid frame gives `Rejected(<reason>)`. It is not stored.
   - A copy the index holds, or a repeat in the same batch, gives
     `Duplicate`.
   - When the chunk does not fit in the open segment, the store flushes
     and seals the segment first.
   - The store appends the frame to every buffer copy.
5. It flushes: fsyncs every copy, then commits all new index entries in
   one transaction with a fresh HLC stamp.
6. It seals any open segment that is due.

A copy is a duplicate only if the exact same bytes are stored. A second
copy with the same chunk ID and other bytes is stored next to the first.
So a bad copy uploaded under someone else's chunk ID harms no one.

`replace_copies` writes every copy even when the index knows it, and
points the index at the new one. Peer repair uses it (section 14.3).

### 7.3 Sealing steps

`seal_slot` seals one open segment:

1. Read the bytes of the first readable buffer copy. None readable:
   `storage is corrupt: no readable buffer copy`.
2. Build the logical segment.
3. Choose the layout and the disks (sections 5 and 6), without the
   reserve.
4. Delete leftovers of an earlier, interrupted seal of this segment:
   shard names with index 0 to 31 on every healthy disk.
5. Erasure code and write each shard with `put`: write `<name>.tmp`,
   fsync, rename, fsync the directory, set the immutable attribute.
6. Commit the record as Sealed with the layout and shard disks.
7. Delete the buffer copies (errors ignored).

A failure in steps 1 to 6 leaves the segment open. The buffer copies stay.
The next seal tries again.

### 7.4 The immutable attribute

After it writes a shard, `put` runs `chattr +i` on Linux
(`set_immutable`). This happens on every DR, in every mode. It fails
silently on filesystems without support (tmpfs) or without the
`CAP_LINUX_IMMUTABLE` capability. `delete` runs `chattr -i` first.
Buffers do not get the attribute.

### 7.5 fsync points

| Operation | fsync |
|---|---|
| New buffer copy | directory of the buffer |
| Chunk append | file (`sync_data`) at flush, before the index commit |
| Torn buffer tail cut at recovery | file (`sync_all`) |
| Shard write | temporary file, then directory after the rename |
| Label write | temporary file, then directory after the rename |
| Placement seed and node key | file |
| Index | each `redb` commit |

Directory fsync is skipped on Windows (`sync_dir`). DRs run on Linux.

## 8. Read path

`Store::get` reads exactly one copy:

1. Find the copy in the index. Not there: `None`.
2. Find the segment record. Missing: `storage is corrupt: chunk in an unknown segment`.
3. Open segment: read the frame from each buffer copy in turn. Check its
   storage hash and frame. None good:
   `storage is corrupt: no buffer copy holds the chunk`.
4. Sealed segment: read the byte range from the data shards that hold it
   (a chunk can span two shards). Check the storage hash.
5. If the direct read fails (disk not healthy, short file, wrong bytes),
   read every shard, verify each, reconstruct the segment and cut the
   chunk out. Check the storage hash again.

Every read returns verified bytes or an error. A read never returns
damaged bytes.

## 9. The index

The index is one `redb` 5.0.0 database, `<data>/index.redb`. Every change
is a `redb` write transaction. A transaction commits fully or not at all.

### 9.1 Tables

| Table | Key | Value | Purpose |
|---|---|---|---|
| `chunk_copies` | chunk ID (32) ‖ storage hash (32) | location (69 bytes) | Every stored copy |
| `segment_records` | segment ID (16) | `SegmentRecord` | State, layout, disks |
| `missing_disks` | disk ID (16) | ms | When a missing or absent disk was last seen |
| `sessions` | session ID (16) | `SessionRecord` | Upload sessions |
| `pin_copies` | session (16) ‖ copy (64) | — | Copies a session uploaded or reported present |
| `staged_copies` | session (16) ‖ copy (64) | — | Manifest staged for the next commit |
| `snapshots` | snapshot ID (16) | `SnapshotMeta` | Committed snapshots |
| `manifest_copies` | snapshot (16) ‖ copy (64) | — | Every copy a snapshot references |
| `series_policies` | agent (32) ‖ series (16) | `RetentionPolicy` | Policy applied to a series |
| `pending_shrinks` | agent (32) ‖ series (16) | `RetentionPolicy` | Shrinks waiting for an admin |
| `restore_holds` | snapshot (16) | ms | Restore holds |
| `log_entries` | DR ID (32) ‖ seq (u64 BE) | copy (64) | Every log entry held |
| `log_membership` | HLC wall (u64 BE) ‖ logical (u32 BE) ‖ DR ID ‖ seq | copy (64) | Control entries in HLC order |
| `replication_cursors` | DR ID (32) | seq | How far a peer's log was acted on |
| `seen_versions` | node (32) | `VersionRecord` | Releases of peers and agents |
| `rekey_staged_copies` | snapshot (16) ‖ copy (64) | — | Staged re-sealed chunk list |
| `rekey_staged` | snapshot (16) | root key ‖ record key ‖ ms | Staged swap metadata |
| `kept_copies` | snapshot (16) ‖ copy (64) | — | Old copies an immutable DR keeps after a swap |
| `meta` | name | bytes | `clock`, `scrub`, `index_snapshots`, `manifests_missing`, `removed_from_cluster`, `own_version` |
| `gc_marks` | copy (64) | — | Temporary. Created and dropped inside one GC transaction |

### 9.2 Location record

```text
segment ID 16 | offset u64 LE | framed_len u32 LE | storage hash 32 | first_seen u64 LE | priority u8
```

- `first_seen` is the HLC wall time when the copy was first indexed. GC
  uses it for the grace period.
- `priority` is the highest priority (lowest number) of any snapshot that
  references the copy. A commit lowers it when a higher-priority snapshot
  shares the copy. Rebuild uses it to order work.

### 9.3 The clock

The store keeps a hybrid logical clock (`soor_log::hlc`). The last stamp
is saved in `meta/clock` in the same transaction as each change that uses
it. After a restart the clock resumes from that stamp, so it never goes
back even if the wall clock did.

## 10. Sessions, pins and commits (storage side)

The protocol is in [network.md](network.md) and
[backup-pipeline.md](backup-pipeline.md). The store enforces these rules.

| Kind | Lifetime | Renewed | Limit per agent |
|---|---|---|---|
| Backup (0) | 24 h | by every message | 8 open at once (`session limit reached for this agent`) |
| Stream (1) | 24 h | by every message | 1 per database ID; needs a database ID |
| Seed (2) | 30 days | never | 1 |

- `open_session` checks the fill first. A full DR refuses new sessions.
- A resume ID returns the same session while it is valid, belongs to the
  agent and has the same kind.
- Another agent's session gives `unknown session`. An expired one gives
  `session expired`.
- Pins and staged rows are GC roots until the session ends.
- `expire_sessions` runs every 60 s (`EXPIRE_TICK`). It drops expired
  sessions with their pins and staged rows.

`commit` does all of this in one transaction:

- It adds `all_chunks` to the staged rows.
- Each staged copy must be stored. Else: `<n> referenced chunks are not stored`.
- The manifest must hold the snapshot record
  (`invalid commit: the manifest must include the snapshot record`) and
  the root tree (`invalid commit: the manifest must include the root tree`).
- A snapshot ID that exists gives `a snapshot with this ID already exists`.
- A snapshot needs a root. A log segment must not have one.
- The staged rows become the manifest.
- Backup sessions close. Stream sessions stay open and drop their pins
  and staged rows. Seed sessions keep their pins and drop staged rows.

A failed commit changes nothing. The staged manifest and the session stay.

After the commit the store appends a `SnapshotCommitted` log entry with
the manifest hash, then applies retention to the series (section 17).

`hold` keeps a snapshot from retention until a time. A restore sets a
hold of 24 h (`RESTORE_HOLD_MS` in `crates/soor-dr/src/service.rs`).

## 11. Disks

### 11.1 The disk list

`<data>/disks.toml` lists the disks (`crates/soor-dr/src/disks.rs`):

```toml
[[disk]]
path = "/srv/disk1"
enclosure = "shelf-a"   # optional
```

- Without the file, the data directory is the only disk. The store labels
  it on first open.
- The DR reads the file only at start. A change needs a restart.
- `soor-dr disk add` writes `disks.toml.tmp` and renames it.

### 11.2 Disk states

`DiskSet::open` classifies each configured path at start:

| State | Condition | Used |
|---|---|---|
| Healthy | Directory with a valid label for this DR | Yes |
| Missing | Path is not a directory (or the label vanished while running) | No |
| Dead | Missing for 30 min, or 10 I/O errors in 10 min | No |
| Unlabeled | Directory without a valid label | Never, until `disk add` |
| Foreign | Label of another DR | Never |

An unmounted mount point is usually an empty directory. It is therefore
Unlabeled, not Missing. The DR never writes to an unlabelled path. So a
failed mount cannot fill the system disk.

`refresh_disks` runs at every maintenance pass (every second):

- Healthy, label no longer valid: Missing since now.
- Missing, label valid again: Healthy.
- Missing for `MISSING_TIMEOUT_MS` (30 min): Dead.
- Dead stays Dead while the DR runs, even if the disk returns.

The Dead state is not saved. After a restart a disk with a valid label is
Healthy again. The `missing_disks` table saves when each missing or absent
disk was last seen, so the 30-minute timeout spans restarts.

**Absent disks.** Segment records can name a disk ID that is not among the
configured, labelled disks: removed from `disks.toml`, wiped, unlabelled
or not mounted at start. The store tracks these as absent, with the time
it first saw them. An absent disk counts as lost after 30 min.

### 11.3 Adding a disk

`soor-dr disk add --data <dir> <path> [--enclosure <name>] [--force]`:

1. The path must be a directory. Else: `disk refused: the path is not a directory`.
2. Without `--force` the path must not be on the filesystem of the data
   directory or of `/`. Else:
   `disk refused: the path is on the same filesystem as the DR's data or the system; pass --force if this is intended`.
   On Unix this compares device numbers. On Windows it compares the
   volume.
3. A label of another DR: `disk refused: the disk belongs to another DR`.
4. A valid label of this DR: `disk refused: the disk is already added`, or
   `disk refused: the disk is already labelled for this DR` when the disk
   is not in the list.
5. A missing or damaged label: the disk gets a new random ID and a new
   label.
6. When `disks.toml` does not exist yet and the data directory has a
   label, the data directory stays in the list. Its data is not lost.
7. The command saves the list and prints `added disk <id> at <path>`.

Restart the DR to use the disk. See [../operations.md](../operations.md).

`soor-dr disk list` prints each disk's ID (or dashes), path, state and
enclosure.

### 11.4 Removing a disk

There is no remove or drain command. To take a disk out:

1. Remove its entry from `disks.toml` and restart the DR. The disk becomes
   absent.
2. After 30 min its shards count as lost. Rebuild writes them to other
   disks (section 13).

The disk's segments run with less redundancy during that time. A segment
that has more shards on removed disks than its `m` becomes unreadable on
this DR until the disk returns (or a peer supplies its chunks).

`Store::mark_disk_dead` declares a disk dead at once. Only tests call it.

### 11.5 I/O errors

`note_io_error` records an I/O error against a disk. These events count:

- A buffer copy cannot be created on it.
- A shard write to it fails during seal, compaction or rebuild.
- Its free space cannot be read.

Ten errors within 10 min (`IO_ERROR_LIMIT`, `IO_ERROR_WINDOW_MS`) make
the disk Dead. Read errors do not count. A read falls back to the other
shards.

A disk that becomes read-only fails its writes. After 10 failures it is
Dead and its shards are rebuilt elsewhere. Until then each failed write
returns an error to the caller.

## 12. Space accounting

`crates/soor-store/src/store/space.rs`. The store never deletes backups to
make room.

### 12.1 Reserve

```text
reserve = total / 10                                   with 1 or 2 healthy disks
reserve = min(max(total / 10, largest disk), total × 3 / 10)  with 3 or more
```

`total` is the capacity of the healthy disks. The reserve keeps room so
one disk's rebuild fits. `StoreConfig.reserve` overrides it (not exposed
on the command line).

### 12.2 Fill

```text
used    = total − Σ min(available, capacity)
usable  = total − reserve
percent = used × 100 / usable       (100 when usable = 0)
```

`used` counts every byte on the disks, not only SOOR data.

| Fill | Effect |
|---|---|
| 70 % | Alert `dr.fill`, warning |
| 85 % | Alert `dr.fill`, critical |
| 90 % | New low-priority data refused |
| 95 % | New normal-priority data refused |
| 100 % | New high-priority data refused |

The alert is a log entry `AlertRaised` with the text `the DR is <level> % full`.
When the fill drops, the DR logs `DR fill back below <level> %`.

A refusal gives `the DR is too full to accept new data of this priority`.
The agent sees gRPC `RESOURCE_EXHAUSTED` with `soor-error: QUOTA_FULL`.
The agent keeps its data in its offline cache and retries.

### 12.3 Placement weight

Each disk gets a share of the reserve in proportion to its capacity.
Weight = available − share. A disk with less free space than its share has
weight 0. It takes no new segments, and it does not count when the store
chooses the layout. So full disks make new segments narrower. Example: 11
disks with 5 full give 6 usable disks and the 2 + 1 layout.

## 13. Rebuild

`crates/soor-store/src/store/rebuild.rs`.

### 13.1 When a shard is lost

A shard is lost when its disk is:

- Dead, Unlabeled or Foreign, or
- Missing for 30 min or more, or
- absent from the configured disks for 30 min or more.

### 13.2 Queue

`rebuild_queue` lists sealed segments with lost shards. Order:

1. most lost shards first,
2. then priority (the segment's own, or the highest priority of any copy
   in it),
3. then oldest,
4. then segment ID.

### 13.3 Pass

The maintenance loop calls `rebuild` when a disk changed state, and else
every 5 min (`REBUILD_CHECK_MS`). After progress with work left, it calls
it again at the next tick (1 s).

`rebuild` takes the queue in batches of `min(16, configured disks)`
segments. It works on each batch in parallel threads. It stops after the
first batch that made progress. Segments that must wait do not block the
rest of the queue.

For each segment, `plan_and_write`:

1. Reconstructs and verifies the logical segment. Fewer than k good shards
   or invalid content: **Unreadable**.
2. **Same layout** when enough healthy disks outside the segment have
   space: lost shards go to new disks (placement among free disks). Damaged
   shards on healthy disks are rewritten in place.
3. **Re-encode** when too few disks are left for the width, there are at
   least 2 usable disks, and a narrower layout exists: the segment is
   encoded in the layout for the usable disks. Shard indexes are assigned
   so that no disk receives the name of an old shard it already holds
   (`assign_indices`, a bipartite matching). The old shard files stay
   until the new record is saved.
4. Otherwise **Waiting**. A mirror that lost one of 2 disks waits for a
   new disk. A single disk keeps a degraded segment as it is.

Then the store saves the new record and deletes the old shards on healthy
disks (re-encode only). Chunk locations never change during a rebuild:
offsets are in the logical segment, not in a shard.

A shard write failure counts an I/O error against that disk and puts the
segment in Waiting.

The DR logs these lines:

- `rebuilt segments` (with counts)
- `segments cannot be rebuilt: too few disks or no space`
- `segments are unreadable`

Rebuild may use the reserve.

## 14. Scrubbing and repair

### 14.1 The scrubber

`crates/soor-store/src/store/scrub.rs`. The scrubber reads every sealed
segment once per `scrub_interval_ms` (default 30 days).

- A pass walks sealed segments in segment ID order from a cursor.
- The cursor and progress are saved in `meta/scrub` (`ScrubState`) after
  each step. A restart resumes where the pass stopped.
- A new pass starts when none ran yet, or when the last one finished and
  its interval is over.
- Pace: fast enough to finish in the interval, at most
  `scrub_rate_per_disk` (default 50,000,000 bytes/s) per healthy disk. A
  late pass reads at the full rate.
- Credit is earned for at most 10 s between calls. A DR that was down
  does not scrub in one burst.

For each segment the scrubber calls `verify_segment`. It reads every
shard, checks the checksum and footer, rebuilds the segment and runs
`parse_logical`.

- Damaged shards on healthy disks: `repair` rewrites them in place. Log:
  `scrub repaired damaged shards`.
- Unreadable segment: the DR logs
  `scrub found unreadable segments; repairing from peers` and queues the
  segment for peer repair.

### 14.2 Local repair

`Store::repair` is the same code as a rebuild pass for a given list of
segments.

### 14.3 Repair from peers

`crates/soor-store/src/store/repair.rs` and
`crates/soor-dr/src/replicate.rs`. For a segment lost beyond its parity:

1. `chunks_in(seg)` lists the copies the index places in it.
2. The DR fetches each copy by its exact pointer from a peer. It keeps
   only bytes whose pointer matches.
3. `replace_copies` stores them in a new segment (priority 1) and points
   the index there.
4. `retire_if_unused` tombstones the old segment when no copy points at it,
   and deletes its reachable shards. Log:
   `segment repaired from a peer and retired`.

The repair queue is in memory. See [cluster.md](cluster.md) for the
network side.

## 15. Orphan sweep

`sweep_orphans` removes shard and buffer files on healthy disks that no
segment uses:

| File | Segment state | Kept when |
|---|---|---|
| `.buf` | Open | this disk is in `buffer_disks` |
| shard | Open | never |
| `.buf` | Sealed | never |
| shard `.<i>` | Sealed | `shard_disks[i]` is this disk |
| any | Deleted | never |
| any | not in the index | always (counted as `unknown`) |

The sweep runs at the first maintenance pass after start, and when a disk
becomes healthy again. It removes duplicates on a returning disk, old
shards of a re-encoded segment, buffers of sealed segments, and files of
tombstoned segments. Log: `swept shard files`.

## 16. Garbage collection and compaction

`crates/soor-store/src/store/gc.rs`.

### 16.1 Collection

Collection is mark and sweep in one index transaction. It never counts
references.

Roots:

- every copy in a committed snapshot's manifest,
- every pinned and staged copy of an open session,
- staged re-sealed lists and kept old copies (section 20),
- the chunks of the two kept index snapshots,
- the chunks of every stored log entry.

Steps:

1. Refuse when cleanup is off (`--no-cleanup`): return without work.
2. Refuse when manifests were lost with the index:
   `invalid configuration: snapshot manifests were lost with the index; cleanup stays off until they are restored`.
3. Refuse when the grace period is not more than twice the longest backup
   (session open to commit) of the last 30 days:
   `invalid configuration: the cleanup grace period must exceed twice the longest backup of the last 30 days`.
4. `gc_start` = a fresh HLC stamp. `cutoff` = `gc_start` − grace.
5. Mark all roots. Delete from the index each unmarked copy with
   `first_seen` < `cutoff`.
6. Commit. Append a `GcCompleted` log entry.

Deleted copies become dead bytes in their segments. Compaction removes
them.

The grace period defaults to 48 h (`--cleanup-grace-hours`). The cluster
setting `cluster.cleanup_grace_hours` overrides it. Collection runs at the
first maintenance pass and then every 24 h (`GC_INTERVAL_MS`). A refusal
is logged as `garbage collection refused`.

### 16.2 Compaction

`compact_step` runs every second:

- It finds the sealed segment with the lowest share of live bytes below
  50 %. When there is none it waits 10 min before it looks again.
- It is paced to `compaction_rate` (default 100,000,000 bytes/s). The cost
  of a segment is its shard bytes × 2.
- `compact` rewrites the live copies, in offset order, into a new segment.

Crash-safe order:

1. Save the new segment record as **Deleted** (not live).
2. Write all new shards (reserve allowed).
3. One transaction: the new record becomes Sealed; each copy that still
   points at the old segment moves to the new one; the old record becomes
   Deleted.
4. Delete the old shards on healthy disks (errors ignored).

A segment with no live copy is only tombstoned. Its shards are deleted.

## 17. Retention

`crates/soor-store/src/store/retention.rs` and
`crates/soor-core/src/retention.rs`.

### 17.1 Policies

A policy has six counts and a flag: `keep_last`, `hourly`, `daily`,
`weekly`, `monthly`, `yearly`, `keep_forever`.

Defaults when the agent sends no policy (`Policy::default_for`):

| Priority | keep_last | hourly | daily | weekly | monthly | yearly |
|---|---|---|---|---|---|---|
| 0 high | 1 | 48 | 30 | 12 | 24 | 7 |
| 1 normal | 1 | 0 | 14 | 8 | 12 | 0 |
| 2 low | 1 | 0 | 7 | 4 | 3 | 0 |

The agent sets each group's policy in `agent.toml` (see
[../agent-config.md](../agent-config.md)).

### 17.2 Series

The agent computes the series ID:

```text
series_id = first 16 bytes of keyed_hash(id_key,
    "soor v1 series" || lineage (32) || priority (1) || canonical policy (25))
canonical policy = keep_last, hourly, daily, weekly, monthly, yearly as u32 LE || keep_forever (1 byte)
```

The DR sees only the opaque ID. A new priority or a new policy gives a new
series. The DR prunes a series with the policy of its newest snapshot.

### 17.3 Which snapshots stay

`kept_snapshots` takes the snapshots of a series, newest first:

1. `keep_forever`: keep all.
2. Always keep the newest snapshot, partial or not.
3. Keep the newest `keep_last` complete snapshots.
4. For each of `hourly`, `daily`, `weekly`, `monthly`, `yearly`: walk the
   complete snapshots newest first; keep the first snapshot of each new
   period, until the count is reached. A period without a snapshot uses
   no slot.
5. Partial snapshots never fill a slot.

Periods use the DR's time zone (`--time-zone`, default `UTC`, or the
cluster setting `cluster.time_zone`). Weeks are ISO weeks. Months and
years are calendar periods. All DRs must use the same time zone. A
snapshot whose time cannot be converted fills no period slot.

### 17.4 When retention runs

`apply_retention(agent, series)` runs after each commit to the series and
after each replicated snapshot of the series is recorded. It does nothing
when any of these is true:

- cleanup is off,
- the newest snapshot's agent is retired with its snapshots kept,
- manifests were lost with the index,
- this DR is immutable.

The series spans the agent's lineage: snapshots of predecessors and
successors are pruned together.

Database log segments in the series are not judged by the policy. A log
segment is deleted when it was committed more than `LOG_MARGIN_MS`
(10 min) before the oldest kept base backup started. A series without a
base backup keeps all its log.

Snapshots under a restore hold stay until the hold ends.

Deletion removes the snapshot, its manifest and its rekey rows in one
transaction. Then a `SnapshotDeleted` log entry with reason `retention`
is appended. GC frees the chunks later.

### 17.5 Approval of retention changes

A new policy that keeps less than the policy applied so far
(`keeps_less_than`: any count lower, or `keep_forever` dropped) is not
applied:

1. The store applies the union of both policies (the larger of each
   count).
2. It saves the new policy in `pending_shrinks` and logs
   `retention shrink needs approval; keeping the longer policy`.
3. An admin lists and approves it with `soor-dr admin approve-retention`
   (see [../commands-soor-dr.md](../commands-soor-dr.md)). This appends
   `RetentionShrinkApproved`.
4. At the next commit to the series, if the approved policy equals the
   newest policy exactly, the store applies it and clears the pending row.

Because the series ID includes the policy, an honest agent that changes a
policy starts a new series. A shrink within one series comes only from an
agent that sends another policy under an old series ID.

## 18. Admin deletions and legal deletion

### 18.1 Admin deletion

`soor-dr admin delete-snapshot` appends a signed `SnapshotDeleted` entry.
`apply_admin_deletions` runs at each maintenance pass. It deletes each
named snapshot that this DR holds, unless this DR is immutable. GC then
frees the chunks after the grace period.

### 18.2 Legal deletion

`soor-dr admin legal-delete` appends a signed `LegalDeletion` entry with
snapshot IDs, a reference and a reason. The cluster fold
(`crates/soor-log/src/cluster.rs`) applies these rules:

- The reference and reason must not be empty.
- At most 10 snapshots per 24 h, cluster-wide (`LEGAL_DAILY_CAP`). Over the
  cap, the entry is refused:
  `more than 10 snapshots legally deleted within a day`.
- The deletion takes effect 24 h after the entry's HLC time
  (`LEGAL_DELAY_MS`).

When that time has passed, the maintenance pass calls `legal_delete` for
each snapshot this DR holds. Immutable DRs do it too.

`legal_delete` (`crates/soor-store/src/store/legal.rs`):

1. Collect the snapshot's manifest, plus its staged and kept rekey copies.
2. Collect every copy that anything else references (other manifests,
   pins, staged rows, other rekey rows).
3. One transaction: delete the snapshot, its manifest and rekey rows;
   delete from the index each of its copies that nothing else references.
   No grace period applies.
4. Seal all open segments, so buffered copies get compacted too.
5. Compact every sealed segment that held a removed copy. The bytes leave
   the disks.
6. Log `legal deletion carried out`.

Copies that other snapshots share stay. They are those snapshots' data.

## 19. Immutable DR mode

A DR is immutable when it joined with `--immutable` (or founded the
cluster so). `Cluster::is_immutable` decides it. On an immutable DR:

| Action | Effect |
|---|---|
| Retention | not applied |
| Admin deletion | not applied |
| Legal deletion | applied |
| Rekey swap | old copies kept pinned in `kept_copies` |
| GC | runs, but snapshots are never removed, so it frees only unreferenced copies (for example of expired sessions) |

Immutability is only turned off: the setting
`dr.<node>.immutable = false`. It takes effect after the slow track
(7 days, or the Quorum slow-track period). See [signed-log.md](signed-log.md).

## 20. Rekey (storage side)

`crates/soor-store/src/store/rekey.rs`. After a key leak, a trusted agent
re-seals a snapshot's chunks. The protocol and the admin step are in
[crypto.md](crypto.md).

1. The agent uploads the re-sealed copies in a session and calls
   `stage_rekey`. Every copy must be stored. The list must hold the new
   root and record. The list goes to `rekey_staged_copies`; root, record
   and time go to `rekey_staged`. The session closes. The call returns the
   list hash and count.
2. An admin signs `SnapshotRekeyed` with that hash and count.
3. `rekey_snapshot` checks the hash and count
   (`chunk list does not match its log entry`), the root and record, and
   that every copy is stored. In one transaction it replaces the manifest,
   root and record. On an immutable DR it first copies the old manifest
   rows that leave into `kept_copies`.
4. `tidy_rekeys` runs at each maintenance pass. It drops staged lists older
   than 30 days (`REKEY_STAGED_MS`). On a DR that is not immutable it drops
   all `kept_copies`.

Staged lists and kept copies are GC roots. A legal deletion takes them
too.

## 21. Replica bookkeeping (storage side)

`crates/soor-store/src/store/replica.rs`. [cluster.md](cluster.md)
describes the transfer.

- `replication_cursors` stores, per peer DR, the highest log entry acted on.
- `announced` decodes a `SnapshotCommitted` entry.
- `import_snapshot` records a replicated snapshot:
  - It does nothing when the snapshot exists.
  - The sorted, deduplicated chunk keys must match the entry's count and
    hash. Else: `storage is corrupt: manifest does not match its log entry`.
  - Every copy must be stored. Else: `<n> referenced chunks are not stored`.
  - It writes the snapshot and manifest in one transaction, without a log
    entry of its own. The origin's entry is the record.
  - It applies this DR's retention to the series.
- `copies_after` pages through every copy in key order (export and peer
  sync).

## 22. The store log

`crates/soor-store/src/store/log.rs`. The DR keeps its own log and a copy
of each peer's log. [signed-log.md](signed-log.md) describes the entries.
Storage facts:

- Each entry is a signed chunk, stored at priority 0 like any data.
- `log_entries` maps (DR ID, seq) to the copy. `log_membership` keeps
  control entries in HLC order.
- `append_log` does nothing when the store has no signing key (tests,
  offline commands without a key).
- `store_peer_entry` accepts a peer's entry only as the next sequence
  number. Results: Stored, Known (same copy), Gap (an earlier entry is
  missing), Conflict (another entry under a held number), Deferred (more
  than 5 min ahead of this clock), Backdated (HLC not after the previous
  entry).
- When a buffer is recovered or the index is rebuilt,
  `index_log_frames` indexes log entries found in the segment bytes. A
  (DR ID, seq) already indexed stays as it is.

## 23. Index snapshots and index recovery

`crates/soor-store/src/store/index_snapshot.rs`.

### 23.1 Writing

The DR writes an index snapshot one hour after start and then every hour
(`INDEX_SNAPSHOT_MS`):

1. One read transaction copies these tables as rows: `chunk_copies`,
   `segment_records`, `snapshots`, `manifest_copies`, `series_policies`,
   `log_entries`, `log_membership`, and `meta/clock`.
2. Rows are cut into parts below `MAX_PAYLOAD − 64 KiB`
   (4 MiB − 64 KiB). Each part is an `IndexPart` signed with the node key
   (kind `IndexSnapshot`).
3. The parts are stored (priority 0) and sealed.
4. A head (`IndexHead`: DR ID, seq, HLC, the place of each part, row
   count) is signed, stored and sealed.
5. An `IndexSnapshot` log entry is appended.
6. `meta/index_snapshots` keeps the newest two snapshots (`KEEP` = 2) as
   GC roots.
7. Every healthy disk's label gets the new `index_seq` and `index_head`.

A failure is logged as `index snapshot failed`. The next try is one hour
later.

Tables not in the snapshot: sessions, pins, staged rows, restore holds,
missing disks, replication cursors, seen versions, pending shrinks, rekey
tables and scrub state.

### 23.2 Detecting a lost index

At open, the index counts as lost when `segment_records` and
`chunk_copies` are both empty and a healthy disk holds a shard or a
buffer. The store then calls `restore_index` before anything else.

### 23.3 Restoring

1. Inventory the shard and buffer files on every healthy disk.
2. Collect the heads named by the disk labels. Try them from the highest
   seq down.
3. For each head: read the head and its parts without the index. The store
   learns each segment's layout from the shard footers (majority vote),
   reconstructs the segment and checks the storage hash. Each chunk must
   be signed by this DR, of kind `IndexSnapshot`, with matching DR ID, seq
   and part number. On any failure the store logs
   `index snapshot unusable`, clears the partial load and tries the next
   head.
4. Reconcile with the disks:
   - Known open segments with buffers stay open (buffer disks updated).
   - Known segments with shards get their placement from the footers.
     Segments open at snapshot time but sealed since are read and their
     chunks indexed.
   - Known sealed segments with no shards found are tombstoned, but only
     when every configured disk is healthy.
   - Segments the snapshot did not know are read and their chunks indexed
     (priority 1, `first_seen` = now).
   - Known sealed segments with fewer than k shards found count as gone.
     Copies moved from them into new segments (compaction after the
     snapshot) point to the new segment. Copies still pointing at a
     compacted gone segment are dropped (they had been collected). A gone
     segment that no copy points at is tombstoned.
   - Buffers of unknown segments get an open record (priority 1). The
     normal buffer recovery then indexes them.
5. Without a usable snapshot, the index comes from the disks alone. Snapshot
   manifests cannot be rebuilt that way. The store sets
   `meta/manifests_missing`. Then GC and retention stay off.
6. The store logs `index rebuilt` with the counts.

## 24. Versions and format switches

`crates/soor-store/src/store/versions.rs` records releases:

- `seen_versions`: per peer or agent, the release it last reported, since
  when (first seen with it) and last seen.
- `meta/own_version`: this DR's release and since when. `soor-dr serve`
  records it at each start.

These records feed upgrade warnings and soak periods (see
[architecture.md](architecture.md)).

The store's own formats carry their version in the magic: `SOORSEG1`,
`SOORSHD1`, frame version 1. A reader refuses any other value. The
cluster setting `cluster.formats` names the formats that are switched on.
`soor-dr rollback` refuses to put back the previous binary when
`cluster.formats` changed since that binary was replaced:
`new formats were switched on since this release was installed ...`
(`crates/soor-auth/src/release.rs`).

New `redb` tables are created at open. A newer release can therefore add
tables without a migration step.

## 25. Cold export and recovery

`crates/soor-dr/src/export.rs`.

### 25.1 Format

```text
chunks/<aa>/<storage hash hex>    framed chunk (encrypted)
logs/<DR ID hex>/<seq, 20 digits> signed log entry
manifests/<snapshot ID hex>       sorted 64-byte chunk keys of the snapshot
```

Each file is written once: to `<name>.tmp`, fsynced, renamed. A file that
exists is never rewritten. The directory can be on write-once storage.

### 25.2 Export

`soor-dr serve --export-to <dir>` exports every 24 h (`EXPORT_PERIOD`).
The first export runs 24 h after start. `soor-dr export --data <dir> --to <dir>`
exports now; run it with the DR stopped.

1. Page through every copy (256 per step). Write the missing ones.
2. For each log held, write the missing entries.
3. For each snapshot, write the manifest when it is missing.
4. Append `ExportCompleted`.

A failed daily export raises the critical alert `dr.export_failed`.

### 25.3 Recovery

`soor-dr recover --data <dir> --from <dir>` imports an export into a fresh
DR. The DR must have no snapshots and no cluster. Else:
`cluster: recover into a freshly initialized data directory`.

1. Logs, in order per DR: each entry's signature is checked
   (`store_peer_entry`).
2. Chunks: each file must hash to its name. Stored at priority 1, 64 per
   batch.
3. Manifests: imported only when a `SnapshotCommitted` entry in the logs
   announces the snapshot, and the hash and count match.
4. Replication cursors are set to the log heads.

Output: `recovered <n> snapshots, <n> chunk copies, <n> log entries (<n> files rejected)`.
The DR keeps the cluster ID but is not a member until an admin readmits
it. See [../operations.md](../operations.md).

## 26. Seed import and bulk restore to disk

`crates/soor-dr/src/seed.rs`. The portable disk uses the export layout
plus:

```text
seed.toml                         agent and seed session (hex)
commits/<snapshot ID hex>.bin     the CommitReq to apply (seeding)
snapshots/<snapshot ID hex>.bin   the SnapshotInfo (bulk restore)
```

### 26.1 Seed import

`soor-dr seed import --data <dir> --from <disk>`:

1. Read `seed.toml`. A bad file gives `seed disk: malformed seed.toml`.
2. Read every chunk file, 64 per step. A file whose storage hash is not
   its name goes to the `damaged` list. The others are stored for the seed
   session, which pins them.
3. Commit each snapshot in `commits/`:
   - Another session's commit: `<id>: not of this seed's session`.
   - No record or root: `<id>: no record or root`.
   - A commit error: `<id>: <message>` (for example missing chunks).
4. When all commits succeed, the seed session ends. Else it stays (30 days
   from its creation), and the import can run again.

### 26.2 Bulk restore to disk

`soor-dr restore --snapshot <id> --to-disk <dir>` writes the snapshot's
chunks, manifest and `SnapshotInfo`. A chunk that cannot be read stops it:
`chunk <hash> is not readable here`.

## 27. Maintenance schedule

`crates/soor-dr/src/lib.rs` runs `maintain` every second (`SEAL_TICK`).
Each pass does these steps in order:

| Step | When |
|---|---|
| Refresh disk states | every pass |
| Orphan sweep | first pass, and when a disk became healthy |
| Rebuild | disk change, else every 5 min; at once again after progress |
| Fill alert | every pass |
| Admin settings, admin deletions | every pass |
| Legal deletions due | every pass |
| Rekey swaps and tidy | every pass |
| Garbage collection | first pass, then every 24 h |
| Compaction step | every pass (paced) |
| Index snapshot | 1 h after start, then every hour |
| Scrub step | every pass (paced) |
| Seal due segments | every pass |
| Expire sessions | every 60 s |

An error in a step ends that pass. The DR logs `maintenance failed`. The
next pass starts one second later.

## 28. Constants

| Constant | Value | Source |
|---|---|---|
| Segment size limit | 64 MiB | `StoreConfig::default` (`store.rs`) |
| Segment age limit | 30 s | `StoreConfig::default` |
| Shard alignment | 4096 bytes | `ec.rs` |
| Shard footer / checksum | 48 / 32 bytes | `ec.rs` |
| Largest segment index | 64 MiB | `segment.rs` |
| Missing disk timeout | 30 min | `disk.rs` |
| I/O errors for dead | 10 in 10 min | `disk.rs` |
| Backup and stream session | 24 h | `store.rs` |
| Seed session | 30 days | `store.rs` |
| Backup sessions per agent | 8 | `store.rs` |
| GC grace | 48 h | `store.rs`, `--cleanup-grace-hours` |
| GC backup window | 30 days | `gc.rs` |
| Compaction threshold | live < 50 % | `gc.rs` |
| Compaction rate | 100,000,000 B/s | `store.rs` |
| Compaction search interval | 10 min | `gc.rs` |
| Scrub interval | 30 days | `store.rs` |
| Scrub rate | 50,000,000 B/s per disk | `store.rs` |
| Pacing credit gap | 10 s | `gc.rs`, `scrub.rs` |
| Rebuild parallelism | min(16, disks) | `rebuild.rs` |
| Pause thresholds | 100 / 95 / 90 % | `space.rs` |
| Alert thresholds | 70 / 85 % | `space.rs` |
| Index snapshots kept | 2 | `index_snapshot.rs` |
| Index snapshot interval | 1 h | `crates/soor-dr/src/service.rs` |
| Rebuild check | 5 min | `crates/soor-dr/src/service.rs` |
| GC interval | 24 h | `crates/soor-dr/src/service.rs` |
| Restore hold | 24 h | `crates/soor-dr/src/service.rs` |
| Log margin | 10 min | `retention.rs` |
| Staged rekey lifetime | 30 days | `rekey.rs` |
| Legal delay / cap | 24 h / 10 per day | `crates/soor-log/src/cluster.rs` |
| Peer clock limit | 5 min ahead | `crates/soor-log/src/hlc.rs` |
| Export period | 24 h | `crates/soor-dr/src/lib.rs` |

## 29. Edge cases and failure behaviour

Unless the table says otherwise, an internal store error reaches the agent
as gRPC `INTERNAL` with the text `storage failure`. The DR log then holds
the full text (`storage failure` with the error). Store error texts below
are the `Display` texts of `crates/soor-store/src/error.rs`.

### 29.1 Crash in the middle of an operation

| Crash point | State left | Recovery at start |
|---|---|---|
| During a chunk append, before fsync | Buffer copies with a torn or missing tail. No index entry. | `BufferWriter::recover` cuts each copy to its valid frames. The chunk was not acknowledged; the agent sends it again. |
| After fsync, before the index commit | Chunk in every buffer copy, not indexed. | `recover` indexes every frame in the longest copy. The agent's retry is then a duplicate. |
| Buffer copies of different length | Some copies longer (unacknowledged tail). | The longest copy wins. Shorter copies are deleted and rewritten from it. A failure to recreate a copy stops the start with the I/O error. |
| No buffer copy readable | Record Open, no file. | The record becomes Lost. Reads of its chunks fail: `storage is corrupt: the chunk's segment is lost`. |
| During shard writes of a seal | Some shards (or `.tmp` files) written. Record Open. Buffers present. | The segment reopens from its buffers. The next seal deletes shard names 0–31 of the segment on healthy disks first. Leftovers on other disks are swept later. |
| After the Sealed record, before buffer delete | Sealed segment and stale buffers. | The orphan sweep deletes the buffers. |
| Compaction before the switch | New segment tombstoned, its shards on disk. Old segment live. | The sweep deletes the new shards. |
| Compaction after the switch | Old segment tombstoned, its shards on disk. | The sweep deletes the old shards. |
| Rebuild before the record is saved | New shards on new disks, not in the record. | The sweep deletes them. The next pass rebuilds again. |
| Re-encode after the record, before old deletes | Old shards on old disks. | The sweep deletes them. |
| In-place repair between delete and write | Damaged shard deleted, new one missing. | The segment is degraded. The scrubber or a read falls back to the other shards. The next scrub repairs it. |
| During GC | One `redb` transaction. | Nothing or everything is collected. |
| Legal deletion after the index commit, before compaction | Snapshot and its copies gone from the index. Bytes still in segments. | `has_snapshot` is now false, so the legal deletion is not retried. Normal compaction removes the bytes only when the segment falls below 50 % live. |
| Index snapshot before the label update | New snapshot stored and kept. Labels name the older one. | Restore tries the newest seq first; the older snapshot is still kept, so either works. |
| Label write | `label.tmp` and the old `label`. | The rename is atomic. The old label stays valid. |
| `disk add` | `disks.toml.tmp`, or an updated `disks.toml`. | The rename is atomic. The file is not fsynced, so after a power loss the old or an empty list can remain. Check `disk list`. |
| Export or seed write | `<name>.tmp` file. | Readers skip `.tmp` files. The next run writes the file again. |
| Shard `.tmp` files | `<name>.tmp` in a shard directory. | `list` skips `.tmp` files. The next `put` of the same name overwrites it. Other `.tmp` files stay on the disk. |

### 29.2 Invalid or corrupt input

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| Invalid frame in an upload | Rejected, not stored. | Per-chunk rejection, or `invalid chunk: ...` (gRPC `INVALID_ARGUMENT`, `soor-error: CHUNK_INVALID`). | The agent re-reads and resends. |
| Agent uploads a non-data kind (log, index snapshot) | Rejected. | Chunk rejected. | None needed. |
| Copy uploaded under another agent's chunk ID | Stored as a separate copy. | Nothing. | None needed. Each snapshot names its exact copy. |
| Frame longer than 5 MiB | Rejected by `parse_framed`. | Chunk rejected. | — |
| Buffer with garbage in the middle | The scan stops at the garbage. Frames after it are cut off at recovery. | Missing chunks show at commit: `<n> referenced chunks are not stored`. | The agent uploads them again. |
| Shard bit rot | Checksum fails. Read falls back to reconstruction. | Nothing while ≤ m shards are bad. | The scrubber rewrites the shard. |
| More than m shards bad | `too many shards of the segment are lost to rebuild it`. | Reads of those chunks fail; restore reports missing chunks. | Peer repair (cluster), or the chunk is lost on this DR. |
| Shard footer disagrees with the record | Shard treated as missing. | — | Rewritten by scrub or rebuild. |
| Damaged disk label | Disk is Unlabeled at start. Never written. | `disk list` shows `Unlabeled`. | `disk add` gives the disk a **new** ID. Its old shards then belong to no record and the sweep deletes them. The segments are rebuilt from other disks after 30 min. |
| Corrupt index snapshot | `index snapshot unusable` logged; next older head tried. | — | Falls back to the disks alone (cleanup stays off). |
| Index snapshot signed by another DR | Refused: `index snapshot not signed by this DR`. | — | As above. |
| Malformed records in the index | `storage is corrupt: malformed segment record` (or session, snapshot metadata, clock state, scrub state). | `storage failure`; maintenance or start fails. | Remove `index.redb`; the index is rebuilt (section 23). |
| Export chunk file not matching its name | Skipped and counted. | `(<n> files rejected)`. | — |
| Export manifest without its announcing entry | Skipped and counted. | Same. | — |
| Seed chunk not matching its name | Listed as damaged. | The `damaged` list. | Copy it again from the agent and re-run the import. |
| `seed.toml` missing or bad | Import stops. | `seed disk: ...` or `seed disk: malformed seed.toml`. | Fix the disk. |
| Malformed manifest on a seed disk | Import stops. | `seed disk: malformed manifest`. | — |

### 29.3 Wrong key or identity

| Case | What happens | What the user sees |
|---|---|---|
| Disk labelled by another DR | Foreign at start; never used. `disk add` refuses it. | `disk refused: the disk belongs to another DR` |
| Data directory used with another node key | Every disk is Foreign. The data directory itself as a disk (no `disks.toml`) is Foreign too. No disk is healthy, so the fill is 100 %. | `the DR is too full to accept new data of this priority` on every upload |
| `node.key` missing | The DR does not start. | ``<dir> is not initialized; run `soor-dr init` first`` |
| Session of another agent | Refused. | `unknown session` (`soor-error: SESSION_UNKNOWN`) |
| Peer log entry with a bad signature | Refused. | `storage is corrupt: invalid log entry` |

### 29.4 Limits reached

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| DR fill at the pause threshold | New data and new sessions of that priority refused. Duplicates accepted. | `the DR is too full to accept new data of this priority` (`RESOURCE_EXHAUSTED`, `QUOTA_FULL`). Alerts at 70 % and 85 %. | Add disks, tighten retention, wait for GC and compaction. |
| No disk with weight above 0 | Seal and new segments fail. | `out of space: no disk can take a segment` or `out of space: no disk can take new data` (`QUOTA_FULL`). | As above. Data already acknowledged stays in buffers. |
| Fewer weighted disks than the width | Placement fails. | `out of space: not enough disks with free space`. | As above. |
| Seal fails in maintenance | The segment stays open. The buffers stay durable. | `maintenance failed` each second. | Free space. |
| 9th backup session of one agent | Refused. | `session limit reached for this agent` (`SESSION_LIMIT`) | Finish or abort sessions; they expire after 24 h. |
| 2nd seed session | Refused. | Same. | End the first seed. |
| 2nd stream session for one database | Refused. | Same. | — |
| Stream session without a database ID | Refused. | `invalid session request: stream sessions need a database ID` | — |
| More than 10 legal deletions in 24 h | The log entry is refused. | `more than 10 snapshots legally deleted within a day` | Wait. |
| GC grace too short for long backups | GC refused. | `garbage collection refused` with `the cleanup grace period must exceed twice the longest backup of the last 30 days`. Space is not freed. | Raise `--cleanup-grace-hours` or `cluster.cleanup_grace_hours`. |
| Segment index over 64 MiB | `bad segment index length`. | — | Cannot happen with the 64 MiB segment limit. |

### 29.5 Disk problems

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| Disk disappears while running | Missing at once; Dead after 30 min. Shards rebuilt after 30 min. | `disk state changed` with the state. | Remount within 30 min: Healthy again. |
| Disk returns after rebuild | Dead while the DR runs. After restart: Healthy. Its old shards are duplicates. | `swept shard files`. | Automatic. |
| Configured disk not mounted at start | Unlabeled (empty mount point) or Missing (no directory). It stays so while the DR runs, even when mounted later, because the disk has no ID in memory. Its shards count as absent and are rebuilt after 30 min. | `disk list` shows `Unlabeled` or `Missing`. | Mount it and restart the DR. |
| Disk removed from `disks.toml` | Absent. Shards rebuilt after 30 min. | `rebuilt segments`. | — |
| More disks lost than `m` | Segments unreadable on this DR. | `segments are unreadable`; restores of those chunks fail. | Return a disk; or peer repair after the scrubber finds them. |
| Mirror (2 disks), one dead | Waits; segments degraded but readable. | `segments cannot be rebuilt: too few disks or no space`. | Add a disk. |
| Single disk lost | All data on this DR lost. | — | Peers, or `soor-dr recover` from a cold export. |
| Disk becomes read-only | Writes fail; 10 failures in 10 min make it Dead. Reads go on. | `storage failure` for affected uploads; then `disk state changed`. | Replace the disk. |
| Disk full while others have space | Weight 0; no new segments on it. Layout narrows when fewer disks remain. | Fill alert when the whole DR fills. | Add disks. |
| Disk full during a write (`ENOSPC`) | The write fails; I/O error noted. | `storage failure`. | Free space. See the note in 29.11. |
| Space of a disk cannot be read | I/O error noted; the disk is skipped for placement. The fill check fails, so the fill alert is skipped. | Uploads and new sessions fail with `storage failure`. | Check the mount. |
| Path on the system filesystem | `disk add` refuses without `--force`. | `disk refused: the path is on the same filesystem as ...` | Use another mount or `--force`. |
| Path not a directory | `disk add` refuses. | `disk refused: the path is not a directory` | — |
| Permission denied on a disk | Label or shard writes fail. | `<path>: Permission denied` (or `storage failure`). | Fix ownership; add the path to the service's `ReadWritePaths=` (see [../operations.md](../operations.md)). |
| No `chattr` or no capability | Shards stay mutable. | Nothing. | — |

### 29.6 Index problems

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| `index.redb` deleted | Rebuilt from the newest index snapshot and the disks at open. | `index rebuilt` in the log. | Automatic. Sessions, holds, cursors, pending shrinks and scrub progress are lost. Agents start new sessions. |
| No index snapshot yet (DR ran less than 1 h, or restarted more often than hourly) | Rebuilt from the disks alone. Manifests lost. GC and retention stay off. | `garbage collection refused` with `snapshot manifests were lost with the index; cleanup stays off until they are restored`. | No command clears the flag (see 29.11). |
| Index lost on an immutable DR | `kept_copies` is not in the snapshot, so old copies after a rekey lose their pin. | — | — |
| Index open by another process (DR running while `export`, `recover` or a cluster command runs) | `redb` refuses the second open. | `index database error: ...` (a `redb` lock message). | Stop the DR first. |

### 29.7 Concurrent operations

- One mutex guards the store. Every request and every maintenance step
  takes it. So two writers never run at once.
- Rebuild writes shards of several segments in parallel threads. It saves
  records afterwards, under the lock.
- Compaction moves only copies that still point at the old segment.
- GC marks and deletes in one transaction. Nothing can pin a copy in
  between.
- `disk add` while the DR runs: the label is written at once, but the DR
  uses the disk only after a restart.

### 29.8 Clock problems

| Case | Effect |
|---|---|
| Wall clock goes back | The HLC stays at its last value. Stamps keep increasing. Age checks use `saturating_sub`, so timers (missing disk, scrub, compaction credit) pause. |
| Wall clock jumps forward | Sessions expire (24 h). A jump over 30 min makes missing disks Dead at once. A jump over the grace period can let GC collect copies of sessions that expired in the jump. Agents see `session expired` and start again. |
| Peer entry more than 5 min ahead | Deferred and retried later. |
| Peer entry not after its predecessor | Refused as Backdated. |
| DRs in different time zones | Retention buckets differ between DRs. Use one `cluster.time_zone`. |
| Unknown time zone | `invalid configuration: unknown time zone` at start. A bad `cluster.time_zone` setting logs `an admin setting could not be applied` and keeps the old zone. |
| Bad `cluster.cleanup_grace_hours` | `bad cleanup grace` logged; the old value stays. |

### 29.9 Network loss mid-transfer

- An upload that stops before the flush leaves unacknowledged frames. They
  are indexed only if they reached the fsync. Unreferenced copies are
  collected after the grace period.
- A session survives a lost connection for 24 h (renewed by each
  message). A resumed session keeps its pins and staged manifest.
- Peer repair stores only copies whose bytes match the asked pointer.
- Export and recovery are local file operations. A recovery stopped
  halfway leaves a partly filled DR. It usually holds the cluster's log
  already, so a second `recover` refuses it. Start again with a fresh data
  directory.

### 29.10 Empty and very large inputs

| Case | Effect |
|---|---|
| Empty open segment | Never sealed. |
| Segment with no live copy | Compaction tombstones it without a rewrite. |
| Snapshot list empty for a series | Retention does nothing. |
| Policy with all counts 0 | Only the newest snapshot stays. |
| `keep_forever` | Nothing is deleted from the series. |
| Empty index on empty disks | A new DR. No restore runs. |
| Large manifests | Staged in many parts (`stage_manifest`). |
| Large index | Index snapshot split into parts of about 4 MiB. |
| Chunk across two data shards | Read from both shards. |

### 29.11 Places where the code may not do what the comments say

These are observations, not fixes:

- `manifests_missing` is never cleared. GC and retention stay off for
  good after an index rebuild without a snapshot.
- `BufferWriter::append` does not move the file position back after a
  failed `write_all`. A partial write (for example `ENOSPC`) can leave
  bytes in a buffer copy that its in-memory length does not count. A later
  seal reads that copy if it is the first.
- After a legal deletion that fails at compaction (or a crash there), the
  deletion is not retried. The bytes stay until normal compaction.
- A disk that is not mounted at start is not picked up when it is mounted
  later; a restart is needed.
- The Dead state of a configured disk is not saved; it is Healthy again
  after a restart.
- Retention runs only on commit or import into a series. After an agent
  changes a group's policy (new series ID), the old series is not pruned
  again.
- The peer repair queue is in memory. Segments that rebuild reports as
  unreadable are not queued; only the scrubber queues them.
- Stale shard `.tmp` files are never removed.
- `disks.toml` is renamed without an fsync.

### 29.12 Platform differences

| Item | Linux | Windows |
|---|---|---|
| Directory fsync | yes | skipped |
| `chattr +i` on shards | yes, when supported | no |
| Same-filesystem check | device numbers | volume prefix |
| System path in the check | `/` | `C:\` |
| Secret file mode | 0600 | directory ACL |

DRs are supported on Linux only. The Windows code paths exist for
development and tests.
