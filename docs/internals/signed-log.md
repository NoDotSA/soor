# Signed cluster log, admin authority and governance

This document tells how the cluster records its decisions, who may make
them, and how each DR turns the records into the cluster state. It is for
developers, security reviewers and advanced operators.

For the user steps, read [Concepts](../concepts.md),
[`soor-dr` commands](../commands-soor-dr.md) and [Operations](../operations.md).
Related internals: [architecture.md](architecture.md), [crypto.md](crypto.md),
[storage.md](storage.md), [network.md](network.md), [cluster.md](cluster.md),
[dashboard.md](dashboard.md). For problems, see
[../troubleshooting.md](../troubleshooting.md).

Main source files:

| File | Contents |
|---|---|
| `crates/soor-log/proto/soor/v1/log.proto` | Wire format of every entry and payload |
| `crates/soor-log/src/entry.rs` | Entry type names, setting keys, sealing and opening an entry |
| `crates/soor-log/src/hlc.rs` | Hybrid logical clock |
| `crates/soor-log/src/cluster.rs` | The fold: cluster state from the control entries |
| `crates/soor-auth/src/action.rs` | Signed admin actions |
| `crates/soor-auth/src/licence.rs` | Licence files |
| `crates/soor-auth/src/recovery.rs` | Recovery admin key as a printed code |
| `crates/soor-auth/src/webauthn.rs` | Passkey assertions |
| `crates/soor-store/src/store/log.rs` | Log storage and pulled entries on a DR |
| `crates/soor-dr/src/control.rs` | `Control` service: admission of admin actions |
| `crates/soor-dr/src/admin.rs` | Local `Admin` service (loopback) |
| `crates/soor-dr/src/admin_cli.rs`, `crates/soor-dr/src/lib.rs` | `soor-dr admin` commands |
| `crates/soor-dr/src/replicate.rs`, `crates/soor-dr/src/peer.rs` | Log pull between DRs |
| `crates/soor-dr/src/audit.rs` | Audit log export |

---

## 1. Overview

- Each DR has its own append-only log. Only that DR can write to it.
- Each entry is one signed chunk. The DR's node key signs it.
- Each DR keeps a copy of the log of every other DR. It pulls the copies
  from its peers.
- Each DR folds the *control entries* of all logs, in HLC order, into one
  `Cluster` value: members, admins, agents, settings, deletions, requests,
  licence and more.
- Each DR checks every rule by itself. A broken or stolen DR can write
  entries to its own log, but the other DRs refuse the entries that break
  a rule. A refused entry stays in the log. It has no effect.
- Before the cluster has admins, a member DR may change membership alone.
  After the first admin is set up, every control entry that changes the
  cluster needs an admin signature over its exact payload.

```text
 admin key / passkey        DR (admission)                every DR (fold)
 ------------------        ----------------               ----------------
 sign AdminAction  ---->   verify, fresh, nonce,   ---->  pull entry, verify chunk,
 (type, BLAKE3 of           trial fold, append to          store in order, refold all
  payload, nonce,           own log, hint peers            control entries by HLC
  not_after)
```

---

## 2. Log entries

### 2.1 Format

An entry is a *kind-3* signed chunk (`Kind::Log`). The chunk format is in
`crates/soor-core/src/signed.rs` (see also [crypto.md](crypto.md)):

```text
header (48 bytes) | cipher_len u32 = payload_len + 96
  | payload (LogEntry protobuf) | signer Ed25519 public key (32) | signature (64)
chunk_id  = derive_key("soor v1 dr-chunk-id", public key || payload)
signature = Ed25519 over "soor v1 dr-chunk\0" || header || payload
key_id = 0 (signed, not encrypted), compression = 0
```

The payload is a `LogEntry` (`crates/soor-log/proto/soor/v1/log.proto`):

| Tag | Field | Meaning |
|---|---|---|
| 1 | `dr_id` (bytes, 32) | The DR that owns the log. It must be the signer: `dr_id` = BLAKE3 of the signer public key. |
| 2 | `seq` (u64) | 1, 2, 3 ... in each log, with no gaps. 0 is invalid. |
| 3 | `hlc_wall_ms` (u64) | HLC wall time in ms. |
| 4 | `hlc_logical` (u32) | HLC logical counter. |
| 5 | `type` (string) | Entry type name, for example `SnapshotCommitted`. |
| 6 | `payload` (bytes) | The protobuf message of the type. |
| 7 | `admin_sigs` (repeated bytes) | Encoded `AdminAssertion` messages. Empty for entries a DR writes alone. |

The HLC node of an entry is its `dr_id`.

### 2.2 Writing and reading an entry

- `Entry::seal` (`crates/soor-log/src/entry.rs`) refuses a key that is not
  the key of `dr_id` (`log entry signed by a DR other than the log's owner`).
- The largest payload of one signed chunk is 4 MiB
  (`MAX_PAYLOAD` = `MAX_PLAIN_LEN`, `crates/soor-core/src/format.rs`).
- `Entry::open` verifies the chunk signature, checks that the chunk kind is
  `Log`, decodes the `LogEntry`, checks that `dr_id` is 32 bytes and equals
  the signer, and checks that `seq` is not 0. It returns the entry and its
  `ChunkPtr` (the address of the stored copy).
- Entries are always verified over their stored bytes. They are never
  encoded again. Fields that a later release adds survive older readers.
- Unknown entry types are kept and skipped. They are not control entries.

Errors of `crates/soor-log/src/entry.rs`:

| Error | Text |
|---|---|
| `Chunk` | `invalid log chunk: <chunk error>` |
| `Malformed` | `malformed log entry` |
| `WrongSigner` | `log entry signed by a DR other than the log's owner` |

### 2.3 Hashing and chaining

- Entries are **not** linked by a hash of the previous entry.
- The integrity of one entry comes from the chunk signature.
- The order inside one log comes from `seq`: a DR stores a peer entry only
  when its `seq` is the next one (head + 1).
- The HLC of each entry in a log must be strictly greater than the HLC of
  the entry before it. A DR refuses a pulled entry that breaks this rule
  (`Backdated`).
- Two different entries under one `(dr_id, seq)` are a *conflict*. A DR
  keeps the first copy it stored. It compares the chunk keys to tell a
  known copy from a conflict (section 6.3).
- `manifest_hash(sorted_keys)` is BLAKE3 over the sorted 64-byte chunk keys
  of a snapshot. `SnapshotCommitted` and `SnapshotRekeyed` carry it.

### 2.4 Control entries

`Entry::is_control()` is true when:

- `types::is_membership(type)` is true (the list in `entry.rs`), or
- the type is `SnapshotDeleted` and the entry has admin signatures.

Only control entries go into the fold. A DR's own retention deletion
(`SnapshotDeleted` without admin signatures) is informational.

### 2.5 Entry types

"Admin" means: the fold needs a valid signature of a current admin
(section 8). "Quorum" means: in Quorum mode the entry is applied only
through an approved request (section 13). "Info" means: not a control
entry; the fold does not read it.

| Type | Written by / authority | Quorum | Effect in the fold |
|---|---|---|---|
| `ClusterGenesis` | The founding DR, alone | - | Sets the cluster ID (16 bytes) and the first member. Only one per cluster. `founder` must be the writer and BLAKE3 of `founder_public_key`. |
| `DrJoined` | Before admins: a current member DR. After: admin (any DR may write it) | No | Adds or replaces a member (`address`, `immutable`, joined HLC). Checks the DR limit for a new member. |
| `DrRemoved` | Before admins: a current member DR. After: admin | Yes | Marks the member removed and drops its intermediate certificate. |
| `SnapshotCommitted` | The DR that stored the snapshot | Info | - |
| `SnapshotDeleted` | Admin (control), or the DR alone (retention, info) | Yes (admin form) | Adds the snapshot to `deletions`. |
| `GcCompleted` | The DR | Info | - |
| `IndexSnapshot` | The DR | Info | - |
| `ExportCompleted` | The DR | Info | - |
| `AdminsInitialized` | A current member DR, signed by the first admin key it names | - | Adds the first admin, sets the recovery key and (when not empty) the root CA. Only once. |
| `AdminAdded` | Admin | Yes | Adds or replaces an admin (key and/or passkeys). |
| `AdminRemoved` | Admin | Yes | Marks the admin removed. Refused if it would leave fewer than 1 admin (3 in Quorum mode). |
| `RecoveryKeyUsed` | The recovery admin key | Yes (slow track only) | Adds an admin (payload is an `AdminAdded`). |
| `RecoveryKeyRotated` | Admin | Yes | Replaces the recovery public key. |
| `SettingChanged` | Admin | Some keys | Sets a setting, a DR address, or turns a DR's immutability off (section 15). |
| `RetentionShrinkApproved` | Admin | Yes | Lets a series keep less than before. |
| `QuorumModeChanged` | Only through an executed request | Always a request | Turns Quorum mode on or off, or changes its numbers. |
| `LegalDeletion` | Admin | Yes (fast track only) | Schedules snapshots for removal from every DR after 24 hours. |
| `SnapshotRekeyed` | Admin | Yes | Records a swap to re-sealed copies. |
| `LicenceInstalled` | Admin | No | Installs a vendor licence file. |
| `LicenceReleased` | Admin | Yes | Releases the licence (new agent approvals stop). |
| `RootCaSet` | Admin | Yes, only when a root is already set | Sets or replaces the root CA and the DR intermediates. |
| `CertificateIssued` | Admin (DR intermediate), or the writing member DR without admin signature (agent certificate) | No | Records the certificate. |
| `CertificateRevoked` | Admin | No | Adds `(node, serial)` to the revoked set. |
| `AgentApproved` | Admin, or the writing member DR with an enrollment token signature | No | Approves an agent. Checks the agent limit. |
| `AgentRevoked` | Admin | No | Revokes the agent. |
| `AgentRetired` | Admin | No | Revokes and retires the agent. |
| `AgentSucceeded` | Admin | No | Approves a successor in the same lineage; retires the old agent. |
| `EnrollmentTokenCreated` | Admin | No | Adds a token. |
| `EnrollmentTokenRevoked` | Admin | No | Revokes a token. |
| `RequestCreated` | Admin, or the recovery key (for `RecoveryKeyUsed` only) | - | Opens a request. |
| `RequestApproved` | Admin | - | Adds an approval. |
| `RequestCancelled` | Admin | - | Cancels a pending request. |
| `RequestObjected` | Admin, or the admin the request would remove | - | Adds a note. |
| `RequestExecuted` | A current member DR, alone | - | Says that this DR's clock passed the slow-track deadline. |
| `RestoreVerified` | A current member DR | No | Records an agent's latest restore test. |
| `KeyRingUpdated` | Admin | Yes | Publishes the repository key file, or adds the next key. |
| `UpdatePublished` | Admin, plus the SOOR release key signature | No | Records a release binary. |
| `ManagementApproved` | Admin | No | Approves a management server. |
| `ManagementRevoked` | Admin | No | Revokes it. |
| `AlertTargetChanged` | Admin | No | Adds, replaces or removes a webhook target. |
| `AlertSecretShared` | A current member DR | No | Gives a target's sealed secret to a DR that lacks it. |
| `AlertRaised` | A current member DR | No | Keeps the latest 2,000 alerts (`RECENT_ALERTS`). |
| `UserAdded` | Admin | No | Adds a dashboard user (viewer or auditor). |
| `UserRemoved` | Admin | No | Removes a user. |
| `UserRoleChanged` | Admin | No | Changes a user's role. |
| `CatalogueBrowsed` | The DR that served the read | Info | Read event for the audit log. |
| `RestoreStarted` | A current member DR | No | Marks a requested restore as running. |
| `AuditExported` | The DR that served the export | Info | Read event for the audit log. |
| `RestoreRequested` | Admin | No | Asks an agent to restore a snapshot. |
| `RestoreFinished` | A current member DR | No | Records the result of a requested restore. |

Details of the CA, agent, key ring, update and alert entries are in
[cluster.md](cluster.md), [network.md](network.md), [crypto.md](crypto.md)
and [agent-platform.md](agent-platform.md).

---

## 3. Hybrid logical clock

Source: `crates/soor-log/src/hlc.rs`.

- A timestamp is `Hlc { wall_ms: u64, logical: u32, node: [u8; 32] }`.
- The total order is `(wall_ms, logical, node)`. Two DRs never produce
  equal timestamps, because `node` differs.
- `tick(now_ms)` (local or send event): `wall = max(last wall, now)`. If the
  wall did not move, `logical + 1` (saturating). Else `logical = 0`.
- `observe(m, now_ms)` (receive event):
  - If `m.wall_ms - now_ms > MAX_AHEAD_MS` (300,000 ms = 5 minutes), it
    returns `ClockAhead`: `remote clock is <n> ms ahead (limit 300000 ms)`.
    The clock does not change.
  - Else `wall = max(own wall, m.wall, now)`, and the logical counter
    follows the standard HLC rules.
- `Clock::restore(node, last)` resumes from the last saved timestamp. The
  clock never runs backwards after a restart, even if the system clock did.
- The store saves the clock in its `META` table after each log write and
  each pulled entry (`save_clock`, `crates/soor-store/src/store.rs`).

Other clock limits that touch the log:

| Limit | Value | Source | Effect |
|---|---|---|---|
| `MAX_AHEAD_MS` | 300,000 ms | `hlc.rs` | A pulled entry further ahead of our clock is deferred. |
| `SKEW_OK_MS` | 1,000 ms | `crates/soor-proto/src/lib.rs` | Handshake skew below this: OK. |
| `SKEW_REFUSE_MS` | 300,000 ms | `crates/soor-proto/src/lib.rs` | Handshake skew above this: the DR does not pull from that peer. Between the two: warning. |
| `SKEW_MS` | 300,000 ms | `cluster.rs` | Slack between a signature's expiry and the HLC of the entry that carries it. |

---

## 4. Log storage on a DR

Source: `crates/soor-store/src/store/log.rs`. See [storage.md](storage.md)
for chunks and segments.

- An entry chunk is stored like any other chunk (`put_batch`, priority 0).
- Table `log_entries`: key `dr_id (32) || seq (u64 BE)`, value the 64-byte
  chunk key.
- Table `log_membership`: key `wall_ms (u64 BE) || logical (u32 BE) ||
  dr_id (32) || seq (u64 BE)`, value the chunk key. Only control entries go
  here. The key order is the HLC order.
- `append_log_signed`: `seq = log_head(own) + 1`, `hlc = clock.tick(now)`,
  seal, store the chunk, index it in one transaction, then save the clock in
  a second transaction. Without a signing key it does nothing and returns
  `None`.
- `cluster()` folds all entries of `log_membership`. It caches the result
  and folds again only when the row count or the last key changes.
- All log chunks are roots for garbage collection. Log entries are never
  deleted.
- When the index is rebuilt from the segments, `index_log_frames` indexes
  every valid log chunk again. A `(dr_id, seq)` that is already indexed
  stays as it is.

---

## 5. How entries spread between DRs

Networking is in [network.md](network.md). In short
(`crates/soor-dr/src/replicate.rs`, `crates/soor-dr/src/peer.rs`):

- **Pull.** Each DR pulls from every current peer every 120 s
  (`PULL_PERIOD`), and at once when a peer sends a hint.
- **Hint.** After a DR writes to its own log, `announce()` sends a `Hint`
  (`log_owner`, `latest_seq`) to every current peer.
- **Handshake.** The puller sends `Hello` with its cluster ID and wall
  clock. The peer refuses another cluster (`not the same cluster`) and a
  node that was never a member (`not a member of this cluster`). It replies
  with the head `seq` of the log of every DR the cluster knows (removed
  ones too).
- **Fetch.** For each log where the peer is ahead, the puller calls
  `LogFetch(after_seq, limit)`. The default limit is 1,000 entries
  (`LOG_FETCH_DEFAULT`); the server caps it at 10,000 (`LOG_FETCH_MAX`).
- **Store.** Each pulled entry goes through `store_peer_entry` (section
  6.3).
- **Logs first.** A DR pulls the logs before snapshots, so membership
  changes apply before anything else is pulled.
- **Lag.** After a pull round that reached a peer, `lag` is the largest
  number of entries a peer still had that this DR lacks. The DR refuses
  agent sessions while `lag` > 1,000 (`MAX_LAG`) or while it has been
  unsynced for more than 15 minutes (`MAX_UNSYNCED_MS`,
  `crates/soor-dr/src/service.rs`). A DR that reaches no peer keeps
  working.
- **Join.** A joining DR pulls the logs from the member that admitted it
  (`cluster::join` in `crates/soor-dr/src/cluster.rs`). The join fails with
  `the member's log does not admit this DR` if the pulled logs do not make
  it a member.

---

## 6. Forks, conflicts and duplicates

### 6.1 Concurrent actions in different logs

- Different DRs write to their own logs at the same time. This is normal.
- Every DR folds all control entries sorted by `(hlc, dr_id, seq)`. Once two
  DRs hold the same entries, they compute the same state.
- A late entry (for example from a DR that was cut off) can have an HLC
  before entries already folded. The DR folds everything again from the
  start. A decision can change: for example, of two concurrent admin
  removals that would leave no admin, the one with the lower HLC applies
  and the other is refused (`LastAdmin`).
- Actions that a DR already carried out (a deleted snapshot, a legal
  deletion, an installed update) are not undone by a later refold.

### 6.2 Duplicates of one signed action

- The fold identifies a signed action by `Action::hash()` = BLAKE3 of its
  canonical encoding.
- The same signed action in two logs applies once. The second copy is
  refused with `Duplicate` (`this signed action was already applied`).
- A captured `RequestCreated` replayed in another log is refused: the
  request ID exists (`BadRequest`) and the action hash was applied.

### 6.3 Pulled entry outcomes

`store_peer_entry` returns a `PeerEntry`:

| Outcome | Condition | What the puller does |
|---|---|---|
| `Stored` | `seq` = head + 1, HLC above the previous entry, clock check OK | Counts it, continues. |
| `Known` | `seq` <= head and the chunk key equals the stored one | Skips it. |
| `Conflict` | `seq` <= head and the chunk key differs | Raises a critical alert `dr.log_conflict` ("a peer holds two different log entries under one sequence number"), stops pulling that log from that peer. |
| `Gap { expected }` | `seq` > head + 1 | Stops this log for this round. |
| `Deferred` | HLC more than 300 s ahead of our clock | Logs `log entry ahead of our clock; retrying later`, stops this log, retries next round. |
| `Backdated` | HLC not greater than the previous entry of that log | Same as `Conflict` (same alert text). |

A log never forks silently. A DR that holds one copy never takes the
other. There is no automatic repair of a forked log (section 18).

---

## 7. The fold

Source: `crates/soor-log/src/cluster.rs`.

### 7.1 Order and entry point

- `Cluster::from_entries` keeps the control entries, sorts them by
  `(hlc, dr_id, seq)` and calls `apply` on each. It ignores the result of
  each `apply`. A refused entry changes nothing.
- `apply(e)` = `apply_one(e)`, then `settle(e)`. `settle` runs the requests
  that became due and expires stale ones (section 13).
- `apply_one`:
  - Request entries go to `apply_request`.
  - `QuorumModeChanged` outside a request execution: `NeedsQuorum`.
  - In Quorum mode, an entry for which `is_quorum_action` is true, outside
    a request execution: `NeedsQuorum`.
  - Else `apply_direct`.

### 7.2 Membership authority

- Before admins exist (`admins` is empty): a `DrJoined` or `DrRemoved` is
  valid when its writer is a current member. No admin signature is needed.
- After `AdminsInitialized`: these entries need an admin signature. The
  writer does not need to be a member (an admitted DR may write its own
  `DrJoined`).

### 7.3 Admin signature rules in the fold

`authorised(entry, by)` checks the signatures in `admin_sigs` in order. It
uses the first one that passes all checks:

1. The bytes decode as an `AdminAssertion`.
2. `action::verify` passes (signature, canonical encoding; section 8).
3. The action authorises this entry: `action_type` = entry type and
   `params` = BLAKE3 of the entry payload.
4. `entry.hlc.wall_ms <= action.not_after_ms + 300,000` (`SKEW_MS`).
5. The signer fits:
   - `By::Key(k)` (first admin key, recovery key): an Ed25519 signer with
     exactly that public key.
   - `By::Admin`, Ed25519: the admin ID (BLAKE3 of the key) is a current
     admin and that admin's stored key is this key.
   - `By::Admin`, passkey: the credential belongs to a current admin, and
     that admin is the action's `requester`.
6. The action hash was not applied before. Else it remembers `Duplicate`
   and tries the next signature.

On success, the fold records the action hash in `applied`, the pair
`(requester, nonce)` in `nonces`, and for a passkey the highest
`sign_count` per credential in `counters`.

The fold does **not** check freshness against the current time, nonce
reuse, or passkey counters. These are admission checks (section 9.2). The
fold also does not read the action's `target` field.

### 7.4 Refusal reasons

`Refused` (texts as in the code):

| Variant | Text |
|---|---|
| `SecondGenesis` | `the cluster already has a genesis entry` |
| `BadGenesis` | `genesis must name its own signer as founder` |
| `NotAMember` | `only a current member may change membership` |
| `AlreadyInitialized` | `the cluster already has admins` |
| `NeedsAdmin` | `this needs a valid signature of a current admin` |
| `Duplicate` | `this signed action was already applied` |
| `LastAdmin` | `the cluster cannot be left without admins` |
| `NeedsQuorum` | `in Quorum mode this needs an approved request` |
| `TooFewAdmins` | `Quorum mode needs at least 3 admins` |
| `BadRequest` | `no such pending request, or not allowed on it` |
| `OverCap` | `more than 10 snapshots legally deleted within a day` |
| `BadLicence` | `the licence is not valid for this cluster` |
| `LicenceLimit(msg)` | The message (section 16) |
| `BadCertificate(msg)` | `certificate refused: <msg>` |
| `NotApproved` | `the agent is not approved, or was revoked` |
| `BadToken` | `the enrollment token is unknown, revoked, expired, used up or its signature is wrong` |
| `KeyRing` | `the key ring update does not follow the published key ring (another repository, or not the next key ID)` |
| `BadRelease` | `the update is not signed by the SOOR release key for what it names` |
| `Malformed` | `malformed control entry` |

The fold does not log refusals. An admin sees a refusal only at admission
(section 9.2), where the same rules run on a trial copy.

### 7.5 Rules per entry (governance entries)

| Entry | Checks before it applies |
|---|---|
| `ClusterGenesis` | No cluster ID yet. `founder` 32 bytes = writer = BLAKE3(`founder_public_key`). `cluster_id` 16 bytes. |
| `DrJoined` | `node` = BLAKE3(`public_key`). Membership authority. DR limit only when the node is not a current member. |
| `DrRemoved` | Membership authority. Removing a node that is not a member changes nothing but records the action. |
| `AdminsInitialized` | No admins yet. Writer is a current member. Both keys 32 bytes. Signed by the first admin key it names. A non-empty root CA must pass `ca::check_root`. |
| `AdminAdded` | `admin_id` 32 bytes. If `public_key` is set, `admin_id` = BLAKE3(`public_key`). Passkeys decode. At least a key or one passkey. Admin signature. |
| `RecoveryKeyUsed` | As `AdminAdded`, but signed by the current recovery key. No recovery key: `NeedsAdmin`. |
| `AdminRemoved` | Admin signature. If the target is a current admin: refused when current admins <= floor (floor 1; 3 in Quorum mode). |
| `RecoveryKeyRotated` | Key 32 bytes. Admin signature. |
| `SettingChanged` | Section 15. |
| `SnapshotDeleted` (signed) | Snapshot ID 16 bytes. Admin signature. Records the first deletion time only. |
| `RetentionShrinkApproved` | Agent 32 bytes, series 16 bytes, a policy. Admin signature. |
| `LegalDeletion` | Section 14.2. |
| `LicenceInstalled`, `LicenceReleased` | Section 16. |
| `QuorumModeChanged` | Section 13.1. |
| `UserAdded` | User ID 16 bytes, role 1 or 2, at least one passkey, ID not used before. Admin signature. |
| `UserRemoved`, `UserRoleChanged` | The user exists and is not removed. Role 1 or 2. Admin signature. |
| `RestoreRequested` | ID 16 bytes and new. `existing` is empty, `skip`, `overwrite`, `keep-both` or `overwrite-if-newer`. The agent is approved and not revoked. Admin signature. |

---

## 8. Signed admin actions

Source: `crates/soor-auth/src/action.rs`, `crates/soor-auth/proto/soor/v1/*.proto`.

### 8.1 What is signed

```text
message AdminAction {
  string action_type = 1;   // the entry type it authorises, e.g. "DrJoined"
  bytes  target = 2;        // what it acts on (the CLI leaves it empty)
  bytes  params = 3;        // BLAKE3 of the entry payload (32 bytes)
  bytes  requester = 4;     // admin ID (32 bytes)
  bytes  nonce = 5;         // 16 random bytes
  uint64 not_after_ms = 6;  // good until then
}

message AdminAssertion {
  bytes action = 1;         // canonical AdminAction bytes
  oneof signer {
    Ed25519Signature  ed25519  = 2;  // { public_key 32, signature 64 }
    WebAuthnAssertion webauthn = 3;  // { credential_id, authenticator_data,
  }                                  //   client_data_json, signature }
}
```

- Admin ID = BLAKE3 of the Ed25519 public key (`admin_id`).
- Ed25519 (admin key file or recovery key): signature over
  `"soor v1 AdminAction\0" || action bytes`. The verifier checks that
  `admin_id(public_key)` = `requester` (else `the action is not signed by
  its requester`).
- Passkey: a WebAuthn assertion with
  `challenge = BLAKE3("soor v1 admin-action" || action bytes)`.
  `webauthn::verify` checks: type `webauthn.get`, the challenge, the
  registered origin, the RP ID hash, user present and user verified flags,
  and the signature (ES256 or EdDSA). It returns the signature counter.
- `Action::decode` refuses any encoding that is not canonical (it encodes
  the decoded value again and compares): `malformed admin action is not
  canonical`.
- The action binds to one entry type and one exact payload. The test
  `a_signature_authorises_exactly_its_payload_once`
  (`crates/soor-log/tests/admins.rs`) shows that a signature moved to
  another payload or another type is refused.

### 8.2 Lifetime and replay protection

| Rule | Value | Where |
|---|---|---|
| CLI lifetime of a new action | 5 minutes (`LIFETIME_MS`) | `crates/soor-dr/src/admin_cli.rs` |
| Longest lifetime | 10 minutes (`MAX_LIFETIME_MS`); `Action::new` caps it | `action.rs` |
| Admission: expired | `not_after_ms <= now`: `the signed action has expired` | `check_fresh` |
| Admission: too long | `not_after_ms - now > 10 min + 1 s`: `the signed action is valid for longer than 10 minutes` | `check_fresh` |
| Admission: nonce | `(requester, nonce)` already in the fold: `this signed action was already used` | `Cluster::admissible` |
| Admission: passkey counter | `sign_count != 0` and not above the highest seen: `the passkey's signature counter went back (cloned key?)` | `Cluster::admissible` |
| Fold: late entry | entry HLC wall > `not_after_ms` + 300 s: signature ignored | `authorised` |
| Fold: duplicate | action hash already applied: `Duplicate` | `authorised` |

An entry logged while its signature was fresh stays valid for ever. A
replay of the log later does not depend on the time of the replay.

---

## 9. Submitting an admin action

### 9.1 CLI flow

All `soor-dr admin` commands that sign use the shared options (`Target` in
`crates/soor-dr/src/lib.rs`): `--dr host:port`, `--dr-id <64 hex>`,
`--yes`, `--request`, `--reason`.

1. The command builds the payload.
2. With `--request`, `send` wraps it into a `RequestCreated` with a random
   16-byte request ID and prints `request <id>`.
3. `confirm` prints `signing: <description>` and asks `sign this? [y/N]`.
   Any answer other than `y` stops with `not signed`. `--yes` skips the
   question.
4. The command signs a new `AdminAction` (new nonce) with the admin key.
5. It opens a TLS connection to the DR with a new throwaway node key and
   calls `Control.Submit(entry_type, payload, admin_sigs, setup_code,
   join_code)`.

The admin key file is described in [crypto.md](crypto.md) (Argon2id, 256
MiB, 3 passes; passphrase 12 to 1,024 characters).

### 9.2 Admission on the DR

`Control::submit` (`crates/soor-dr/src/control.rs`) does these checks in
this order. The first failure stops it. Nothing is logged on failure.

| Step | Failure text (gRPC code) |
|---|---|
| Type is one of the 36 submittable types (all control types except `ClusterGenesis`, `QuorumModeChanged`, `RequestExecuted`, `AlertSecretShared`, `AlertRaised`, `RestoreVerified`, `RestoreStarted`, `RestoreFinished`) | `not an entry type admins submit` (invalid argument) |
| This DR is a member of a cluster | `this DR is not a cluster member` (failed precondition) |
| At least one signature | `no admin signature` (permission denied) |
| Each signature decodes | `malformed admin signature` |
| Each signature verifies (passkeys of current admins only) | the `soor-auth` error text, for example `the signature does not verify`, `the passkey is not registered` |
| Each signature is for this type and payload | `the signature is for another action` |
| Each signature is fresh, nonce unused, counter not back | section 8.2 |
| `AdminsInitialized`: the setup code of this DR | `a valid setup code from this DR is needed` |
| `DrJoined`: a pending join with that code | `malformed DrJoined`, `no join request with that code`, `the signed join does not match the request` |
| Trial fold: the entry applies to a copy of the cluster, stamped `(now, logical u32::MAX)` | the `Refused` text (failed precondition) |
| `DrJoined`: the join code is approved | the join error text |
| Append to the own log | `this DR cannot sign its log` (internal) or a store error |

After the append, the DR logs `admin action logged`, sends a hint to its
peers, refreshes its agent certificate, and returns the new `seq` and the
stored entry bytes.

### 9.3 Local `Admin` service

`crates/soor-dr/src/admin.rs`. It serves DR-local tasks that need no admin
signature.

- It listens on loopback only, port 7446 by default
  (`DEFAULT_ADMIN_LISTEN`). A non-loopback address fails with `the admin
  service only listens on loopback`.
- Each call carries the hex of `admin.secret` (32 random bytes, owner-only
  file in the data directory) in the `soor-admin-secret` metadata. The DR
  creates the file when it opens the directory. A wrong value:
  `wrong admin secret`. The comparison runs in constant time.
- Calls: join token, approve join and remove DR (only before admins
  exist), setup code, cluster status, seed import, snapshot to disk, alert
  test.

---

## 10. Admins, users and roles

| Principal | Defined by | Signs actions | Dashboard role |
|---|---|---|---|
| Admin with key | `AdminAdded.public_key` (Ed25519) | Yes | admin (only if it also has passkeys) |
| Admin with passkeys | `AdminAdded.passkeys` | Yes (WebAuthn) | admin |
| Viewer | `UserAdded`, role 1 | No | viewer |
| Auditor | `UserAdded`, role 2 | No | auditor |
| Recovery key | `AdminsInitialized` / `RecoveryKeyRotated` | Only `RecoveryKeyUsed` (or a request for it) | - |

- `Role` order: viewer (1) < auditor (2) < admin (3).
- `principals()` lists current admins that have passkeys (role admin) and
  current users.
- A passkey-only admin's ID (made by the CLI) is
  BLAKE3(`"soor v1 passkey admin"` || first credential ID). The fold
  accepts any 32-byte ID when no key is given.
- `AdminAdded` for an existing admin ID replaces the record (name, key,
  passkeys) and clears `removed`. An admin can be added again after
  removal.
- A user ID cannot be reused after removal (`UserAdded` with a known ID is
  `Malformed`).
- Viewer and auditor passkeys cannot sign actions: only current admins'
  passkeys are looked up.
- The dashboard checks the role for each page (see
  [dashboard.md](dashboard.md)). The DR checks the role again for the
  audit export (section 17).

---

## 11. First admin setup

1. On a member DR: `soor-dr admin setup --data <dir>`. The local `Admin`
   service makes a code of 10 random bytes in base32 (16 characters). It
   keeps only its BLAKE3 hash, in memory, for 15 minutes
   (`TOKEN_LIFETIME_MS`). A new code replaces the old one. The call fails
   with `the cluster already has admins` when admins exist. The CLI prints
   the code and `valid for 15 minutes; use it with `soor-dr admin init --setup``.
2. Anywhere: `soor-dr admin init --dr ... --dr-id ... --setup <code> --key
   <admin key file> [--name admin]`. The CLI makes a new recovery key and
   submits `AdminsInitialized` (first admin public key, name, recovery
   public key, empty root CA), signed with the admin key.
3. The DR checks the code (trimmed, upper case) and uses it up. Then it
   runs the trial fold.
4. On success the CLI prints `first admin set up` and the recovery code
   once.

From this entry on, the DR alone can no longer change membership.

---

## 12. Recovery admin key

### 12.1 Printed code

`crates/soor-auth/src/recovery.rs`:

```text
32-byte Ed25519 seed || first 3 bytes of BLAKE3("soor v1 recovery code" || seed)
  = 35 bytes = 56 Crockford base32 characters, printed in 8 groups of 7
alphabet 0123456789ABCDEFGHJKMNPQRSTVWXYZ
```

Reading accepts lower case, dashes and spaces, `I`/`L` for 1 and `O` for 0.
Errors: `malformed recovery code character`, `malformed a recovery code has
56 characters`, `malformed recovery code checksum (typo?)`.

### 12.2 `admin recover`

`soor-dr admin recover --dr ... --dr-id ... --recovery-code <code>
--public-key <64 hex> --name <name>`:

- Outside Quorum mode: it submits `RecoveryKeyUsed` (payload `AdminAdded`
  for the new key), signed by the recovery key. The fold adds the admin at
  once.
- In Quorum mode, the direct entry is refused (`NeedsQuorum`). Add
  `--request`. The recovery key may sign a `RequestCreated` only for
  `RecoveryKeyUsed`. Such a request is *slow track only*: nobody can
  approve it, and any current admin can cancel it before the deadline.
- An admin key cannot use the recovery path, and the recovery key cannot
  sign any other action (test
  `the_recovery_key_only_adds_admins_and_can_be_rotated`).
- The CLI prints `admin added with the recovery key; every admin is
  alerted`. The entry appears in every DR's log and in the audit log.

### 12.3 `admin rotate-recovery`

An admin submits `RecoveryKeyRotated` with a new public key. The CLI prints
the new code once after the DR accepted the entry. It is a Quorum action.
The old recovery key stops working when the entry applies.

---

## 13. Quorum mode and requests

### 13.1 Turning it on, off, or changing it

- `soor-dr admin quorum [--off] [--slow-track-days 7] [--approvals 0]`
  always sends a request (`--request` is forced).
- The fold applies `QuorumModeChanged` only while it executes a request.
- On (`enabled = true`): `slow_track_days` must be 7 to 30 (else
  `Malformed`). At least 3 current admins (else `TooFewAdmins`). To switch
  it on (not to change it), the licence must allow Quorum mode (else
  `LicenceLimit`: `Quorum mode needs a licence (the free tier has none)`).
- Off: no checks besides the request.
- A lapsed licence never switches Quorum mode off.
- While Quorum mode is off, a request to switch it on can run only by
  approvals. It never runs by the slow track.

### 13.2 Quorum actions

`is_quorum_action(kind, payload)`:

- Always: `SnapshotDeleted`, `RetentionShrinkApproved`, `AdminAdded`,
  `AdminRemoved`, `DrRemoved`, `RecoveryKeyUsed`, `RecoveryKeyRotated`,
  `QuorumModeChanged`, `LegalDeletion`, `SnapshotRekeyed`,
  `LicenceReleased`, `KeyRingUpdated`.
- `RootCaSet` when a root CA is already set.
- `SettingChanged` for: `cluster.time_zone`, `cluster.formats`, any key
  ending in `.immutable`, and `cluster.cleanup_grace_hours` when the new
  value is lower than the current one (default 48) or not a number.

Everything else (for example `DrJoined`, `AgentApproved`, `UserAdded`,
`cluster.links`, `update.version`, `dr.<node>.address`) applies with one
admin signature, also in Quorum mode.

### 13.3 Requests

A `RequestCreated` payload holds `request_id` (16 random bytes),
`entry_type`, `payload`, `reason`. The fold checks:

- The ID is new and `entry_type` is not a request type (else `BadRequest`).
- Signed by a current admin; or by the recovery key for `RecoveryKeyUsed`
  (then `slow_only`). An admin request for `RecoveryKeyUsed` is
  `BadRequest`.
- `deadline_ms` = entry wall time + slow-track period (the Quorum value, or
  7 days when Quorum mode is off: `SLOW_TRACK_MS`).
- `expires_ms` = deadline + 7 days.
- `target` = the admin an `AdminRemoved` would remove.

Requests also work outside Quorum mode (`--request`), with the 7-day slow
track.

| Entry | Who | Rule |
|---|---|---|
| `RequestApproved` | A current admin | Not the requester, not the target, not on a `slow_only` request. The request is pending. |
| `RequestCancelled` | A current admin | Not the target. Only before the deadline (entry wall time < deadline). |
| `RequestObjected` | A current admin, or the target admin's key | Adds a note. Changes nothing else. |
| `RequestExecuted` | A current member DR | Entry wall time >= deadline. Adds the DR to `past_deadline`. |

Each DR writes `RequestExecuted` from its maintenance loop (every second)
when its own clock passed the deadline of a pending request, once per
request, and only while it is not catching up with peers
(`crates/soor-dr/src/service.rs`).

### 13.4 When a request runs

After each applied entry, `settle` checks every pending request:

1. If the requester is no longer a current admin (and the request is not
   `slow_only`): the request becomes `Cancelled`.
2. `votes` = approvals by current admins other than the requester and the
   target.
3. **Fast track:** not `slow_only` and `votes >= required_approvals()`.
4. **Slow track:** the type is not `LegalDeletion`; for `QuorumModeChanged`
   only while Quorum mode is on; and every current member DR is in
   `past_deadline`.
5. If neither and entry wall time >= `expires_ms`: `Expired`.
6. A due request runs its action through `apply_direct` with the requester
   as the authority. The result is `Executed(hlc)` or `Failed(reason)`.

`required_approvals()`:

```text
n = max(1, current_admins / 2)          (integer division)
if current_admins >= 4: n = max(n, 2)
n = max(n, configured required_approvals)
```

| Admins | Default approvals needed |
|---|---|
| 1-3 | 1 |
| 4-5 | 2 |
| 6-7 | 3 |
| 8-9 | 4 |

`soor-dr admin requests` prints, per request:
`<id> <state> - <description> (approvals <n>/<required>[, slow track only]; reason: <reason>)`
and one line `    objection: <note>` per objection. States: `pending`,
`executed`, `cancelled`, `expired`, `failed: <reason>`.

---

## 14. Deletion governance and immutable DRs

### 14.1 Admin deletion

- `soor-dr admin delete-snapshot --id <32 hex> --reason <text>` submits a
  signed `SnapshotDeleted`. `--reason` is required (`--reason is
  required`).
- The fold records the snapshot in `deletions`. It is a Quorum action.
- Each DR that is not immutable deletes the snapshot from its index in its
  maintenance loop (every second) and again if a copy arrives later
  (`apply_admin_deletions`, `crates/soor-store/src/store/retention.rs`).
  The bytes go with normal garbage collection.
- Immutable DRs keep their copy.

### 14.2 Legal deletion

- `soor-dr admin legal-delete --id <id>[,<id>...] --reference <case>
  --reason <text>`. `--reason` is required (`--reason is required for a
  legal deletion`).
- The fold requires: at least one ID, a non-blank reference and reason,
  16-byte IDs, an admin signature.
- Daily cap: the number of IDs legally deleted in the 24 hours before the
  entry (by entry wall time, cluster-wide) plus the new IDs must not exceed
  10 (`LEGAL_DAILY_CAP`). Else `OverCap`.
- Each ID gets `effective = entry wall time + 24 h` (`LEGAL_DELAY_MS`). A
  second legal deletion of the same ID keeps the first time.
- In Quorum mode it needs a request with approvals. It never runs by the
  slow track (legal deadlines are too short for it).
- Each DR, **immutable ones too**, carries it out when its clock passes
  `effective`: `legal_delete` (`crates/soor-store/src/store/legal.rs`)
  removes the snapshot, drops each chunk copy that nothing else references
  without the grace period, and compacts the segments that held them.
  Copies that other snapshots share stay.

### 14.3 Immutable DRs

- A DR is immutable when it was founded or admitted with `--immutable`
  (`ClusterGenesis.founder_immutable`, `DrJoined.immutable`).
- An immutable DR never deletes by retention or by admin deletion. Only a
  legal deletion removes data from it.
- `admin set --name dr.<node hex>.immutable --value false` turns it off.
  Only `false` is accepted. The node part must be 64 hex characters.
- The fold records the first such entry per node. The DR stays immutable
  until `entry wall time + slow-track period` (7 days, or the Quorum
  value). In Quorum mode the setting itself also needs a request.

---

## 15. Settings

`SettingChanged { key, value }`. The fold stores every key except the two
DR keys below. Unknown keys are kept and ignored. The fold does not check
the values of normal keys. The DR checks them when it uses them.

| Key | Value | Used by | Bad value | Quorum |
|---|---|---|---|---|
| `cluster.time_zone` | IANA name, for example `Asia/Riyadh`. Default `UTC`. | Retention calendar, alert quiet hours, link windows | Error log `an admin setting could not be applied` with `unknown time zone `<tz>``; the DR keeps its previous zone. Alerts fall back to UTC. | Yes |
| `cluster.cleanup_grace_hours` | Whole hours. Default 48. | Garbage collection grace | `bad cleanup grace `<v>``; previous value kept. GC is refused while the grace is not more than twice the longest backup of the last 30 days. | When lowered or not a number |
| `cluster.links` | TOML text with `[[link]]` tables (see [commands](../commands-soor-dr.md#cluster-settings)) | Replication rate limits | Error log `the admin link setting is invalid`; previous limits kept | No |
| `cluster.formats` | Any text | Update rollback guard | - (any change blocks rollback to the release installed before it) | Yes |
| `update.version` | A release version | Pushed updates | `<v> is not published for <component> on <platform>` | No |
| `update.soak_days` | Whole days. Default 7. | Time between one DR's update and the next | Not a number: default 7 | No |
| `dr.<node hex>.immutable` | `false` only | Section 14.3 | Any other value, or a bad node hex: `Malformed` | Yes |
| `dr.<node hex>.address` | `host:port`, host not empty, port 1-65535 | Where peers reach that DR (`admin set-address`) | `Malformed`; also when the node is unknown | No |

DRs read the settings in their maintenance loop (every second). Updates
are in [cluster.md](cluster.md) and [network.md](network.md).

---

## 16. Licence and free tier

Sources: `crates/soor-auth/src/licence.rs`, `crates/soor-log/src/cluster.rs`.

### 16.1 Licence file

```text
LicenceFile { payload (Licence bytes, as signed), signature (64), vendor_key_id }
signature = Ed25519 over "soor v1 licence\0" || payload
Licence { format_version, licence_id (16), cluster_id, company, max_agents,
          issued_ms, expires_ms, features[], replaces_licence_id, replaces_cluster_id }
Feature { name, value (flag | number | text), critical }
```

`verify` checks, in order:

| Check | Error text |
|---|---|
| Decodes | `malformed licence file` |
| `vendor_key_id` is a trusted key (built-in `vendor-keys.txt`; debug builds also trust a test key) | `licence refused: signed with a vendor key this build does not trust` |
| Signature | `the signature does not verify` |
| `Licence` decodes | `malformed licence` |
| `format_version` is 1 | `licence refused: a newer licence format: upgrade the DR` |
| No unknown critical feature (known: `quorum_mode`, `max_workstations`, `support_tier`) | `licence refused: the licence has a restriction this DR does not know: upgrade the DR` |
| `cluster_id` is this cluster | `licence refused: the licence is for another cluster` |
| `licence_id` is 16 bytes | `malformed licence ID` |

In the fold, any failure is `BadLicence`. A licence with an older
`issued_ms` than the installed one is refused (no downgrade).

### 16.2 Limits

| State | Agents | DRs | Quorum mode |
|---|---|---|---|
| No licence, released, or expired past grace (free tier) | 3 (`FREE_AGENTS`) | 2 (`FREE_DRS`) | Cannot be switched on |
| Valid, or within 30 days after `expires_ms` (`GRACE_MS`) | `max_agents` | No limit | Allowed unless feature `quorum_mode` is `false` |

- Agents in use = approved agents that are not revoked (retired agents are
  revoked).
- The agent limit is checked for a new agent or a revoked agent that comes
  back (`AgentApproved`). Re-approving an agent in use adds none. A
  successor (`AgentSucceeded`) replaces its predecessor and is allowed at
  the limit.
- The DR limit is checked when a node that is not a current member joins.
- The checks use the entry's wall time, not the current time.
- Only *new* approvals are blocked. Agents and DRs already in the cluster
  keep working when the licence lapses or is released.

Messages:

- `<n> agents in use, the licence allows <m>: retire agents or install a larger licence`
- `<n> agents in use, the free tier allows 3: install a licence`
- `<n> DRs in the cluster, the free tier allows 2: install a licence`

Alerts (`crates/soor-dr/src/alerts.rs`, checked every hour, raised at most
once a day, by the lowest healthy DR only):

- `cluster.licence_exceeded` (warning) when agents in use > allowed:
  `<n> agents in use, <m> allowed: new approvals are blocked`.
- `cluster.licence_grace` (critical) during the grace period: `the licence
  expired; it keeps working for its 30-day grace period`.

### 16.3 Install and release

- `admin licence-install --file <file>` submits `LicenceInstalled` with the
  file bytes as they are.
- `admin licence-release --cluster <hex> --licence <hex> --reason <text>
  --out <file>` submits `LicenceReleased`. The fold requires the installed,
  not released licence with that ID and this cluster ID. After it: no new
  agent approvals or successors (`BadLicence`), and the free tier applies.
  The CLI writes the stored entry (the signed chunk) to `--out`. This is
  the release certificate for the vendor. With `--request`, the
  certificate is the `LicenceReleased` entry once the request runs.

---

## 17. Audit log

Source: `crates/soor-dr/src/audit.rs`.

- The audit log is every entry of every log the DR holds, plus the read
  events `CatalogueBrowsed`, `RestoreStarted` and `AuditExported`.
- Only an approved management server (or a member DR) may call `Audit`
  (else `not an approved management server`).
- The caller gives either a sign-in proof or a management API token name:
  - Proof: the DR finds the principal (`unknown or removed user`), checks
    the passkey assertion for this management (`sign-in: <reason>`), and
    requires role auditor or admin (`the audit log is for auditors and
    admins`).
  - Token: the DR records `token:<name>` as the reader. The DR trusts the
    management for the token.
  - Neither: `a sign-in proof or token is required`.
- Filters: `from_ms`, `to_ms` (0 means now), entry type, person (the
  reader of a read event or the requester of any admin signature), machine.
- Each entry has: time (HLC wall), DR, seq, type, summary (the same text as
  the CLI confirmation), signer admin IDs, reader, machine.
- At most 100,000 entries (`MAX_ENTRIES`), sorted by time and seq.
- Each export writes an `AuditExported` entry (reader, management, range,
  count) to the serving DR's log.

---

## 18. Edge cases and failure behaviour

### 18.1 Invalid or corrupt input

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| Pulled entry with a bad signature, wrong kind, `seq` 0, or `dr_id` not the signer | `store_peer_entry` fails | Pull fails for that peer: `pull failed` with `storage is corrupt: invalid log entry` | The peer must hold a good copy; investigate the peer |
| Control entry whose payload does not decode | Refused `Malformed`; kept in the log | At admission: `malformed control entry` | Fix the client |
| Unknown entry type | Kept, skipped by the fold | Nothing | None needed |
| Admin signature not canonical | Ignored by the fold; refused at admission | `malformed admin action is not canonical` | Sign again |
| Signature moved to another payload or type | Fold ignores it (`NeedsAdmin`) | `the signature is for another action` | - |
| Invalid setup code, or a code from another DR | Refused at admission | `a valid setup code from this DR is needed` | `admin setup` on the DR you submit to |
| Recovery code typo | CLI stops before signing | `malformed recovery code checksum (typo?)`, `malformed a recovery code has 56 characters`, `malformed recovery code character` | Type it again |
| Bad hex in CLI options | CLI stops | `--dr-id must be 64 hex characters`, `--id must be 32 hex characters`, and similar | Fix the option |
| `set-address` value without a port, port 0, or unknown node | `Malformed` | `malformed control entry` | Use `host:port` of a known DR |
| `dr.<node>.immutable` with any value but `false` | `Malformed` | `malformed control entry` | Immutability is only turned off |
| Invalid licence file | `BadLicence` at admission | `the licence is not valid for this cluster` | Check the file, the cluster ID, the DR version |
| `RestoreRequested` with an unknown `existing` value | `Malformed` | `malformed control entry` | Use `skip`, `overwrite`, `keep-both` or `overwrite-if-newer` |
| `AdminsInitialized` with an invalid root CA (not sent by the CLI) | Refused, but the first admin is already added before the CA check, and the recovery key is not set | Admission refuses it with the certificate error | Only a non-CLI client can do this; do not log such entries |
| Stored log entry that no longer opens, during an audit export | Skipped | Entry missing from the export | Repair the store |

### 18.2 Wrong key, passphrase or role

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| Wrong admin key passphrase | CLI stops | `wrong passphrase` | Use the right passphrase; see [operations](../operations.md#lost-admin-key) |
| Key of a removed admin | Admission refuses (trial fold `NeedsAdmin`) | `this needs a valid signature of a current admin` | Use a current admin key |
| Key that never was an admin | Same | Same | Same |
| Passkey of a viewer or auditor | Not looked up | `the passkey is not registered` | Only admin passkeys sign |
| Admin key used as recovery key (`RecoveryKeyUsed`) | Refused | `this needs a valid signature of a current admin` | Use the recovery code |
| Old recovery code after rotation | Refused | Same | Use the latest code |
| Passkey assertion with wrong origin, RP, flags or challenge | Refused | `passkey assertion refused: wrong origin` (or `wrong relying party`, `user presence and verification required`, `challenge does not match the action`, `not an assertion`) | Sign in on the registered management origin |
| Passkey counter goes back | Refused at admission | `the passkey's signature counter went back (cloned key?)` | Treat the passkey as cloned; remove it |
| Viewer exports the audit log | Refused | `the audit log is for auditors and admins` | Use an auditor or admin |
| Wrong local admin secret | Refused | `wrong admin secret` | Run the CLI as a user that can read the data directory |
| CLI cannot read `admin.secret` | CLI stops | `is the DR running? (no admin secret yet)` | Start the DR once; check file permissions |

### 18.3 Limits reached

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| 4th agent on the free tier | Refused | `3 agents in use, the free tier allows 3: install a licence` | Install a licence, or retire an agent |
| Agents above `max_agents` | Refused | `<n> agents in use, the licence allows <m>: retire agents or install a larger licence` | Larger licence or retire agents |
| 3rd DR on the free tier | Refused (also on the local `approve` before admins: resource exhausted) | `2 DRs in the cluster, the free tier allows 2: install a licence` | Install a licence |
| More agents in use than allowed (licence lapsed) | Existing agents keep working; new approvals blocked | Alert `cluster.licence_exceeded` | Install a licence |
| Licence in grace | Works as valid | Alert `cluster.licence_grace` daily | Install a new licence within 30 days |
| Licence past grace | Free tier for new approvals; Quorum mode stays on | `install a licence` messages | Install a licence |
| Agent approval after a licence release | Refused | `the licence is not valid for this cluster` | Install a licence |
| More than 10 legal deletions in 24 h | Refused | `more than 10 snapshots legally deleted within a day` | Wait; the window slides with entry time |
| Duplicate IDs in one legal deletion | Each counts toward the cap | - | Remove duplicates |
| Quorum mode with fewer than 3 admins | Request fails | `failed: Quorum mode needs at least 3 admins` | Add admins, request again |
| Quorum mode on the free tier | Request fails | `failed: Quorum mode needs a licence (the free tier has none)` | Install a licence |
| `--slow-track-days` outside 7-30 | Request fails | `failed: malformed control entry` | Use 7 to 30 |
| `--approvals` above the admin count | Fast track never reaches it | Request stays `pending` until the slow track or expiry | Request a lower number |
| Removing the last admin (3rd in Quorum mode) | Refused | `the cluster cannot be left without admins` (also in Quorum mode at 3) | Add an admin first |
| Entry payload above 4 MiB | Store cannot sign it | `storage is corrupt: cannot sign log entry` | Make the payload smaller |
| gRPC message above 8 MiB (`MAX_GRPC_MESSAGE`) | Refused by gRPC | gRPC error | - |
| Audit export above 100,000 entries | Truncated to 100,000 | Fewer entries than expected | Use a shorter time range |
| 2,000 alerts in the fold | Oldest dropped from the fold | Older alerts only in the log and audit | - |
| Enrollment token used on several DRs | Each DR counts its own uses: up to `max_uses` per DR in the fold | More agents than `max_uses` overall can join | Revoke the token when enough agents joined |

### 18.4 Disk full

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| DR at 100 % of usable space | Writing an entry (priority 0) fails | Admin action fails: `the DR is too full to accept new data of this priority`; DR-written entries (alerts, `RequestExecuted`) fail in the maintenance loop | Add disks or free space; see [storage.md](storage.md) |
| No disk can take a segment | Same | `out of space: no disk can take a segment` | Same |
| Pulled entries cannot be stored | Pull from that peer fails | `pull failed` in the log; lag grows; agents are refused after lag > 1,000 or 15 minutes | Free space; the next pull catches up |

### 18.5 Crash in the middle of an operation

| Case | State left | Recovery |
|---|---|---|
| Crash after the entry chunk is stored, before it is indexed | The chunk is in a segment but not in `log_entries`. On restart the head is lower; the next own entry reuses that `seq`. No peer saw the old chunk. | Nothing. An index rebuild indexes only the `seq` that is not indexed yet. |
| Crash after indexing, before the clock is saved | The clock restarts from an older saved value. With a normal system clock the next tick is still later. | If the system clock also went back, the next own entry can carry an HLC not above the previous one; peers then refuse it as `Backdated` (section 18.6). Keep system clocks correct. |
| Crash during a pull | Each stored entry is committed alone. The next pull continues from the head. | Automatic. |
| DR crashes or the reply is lost after `Control.Submit` logged the entry | The entry is logged; the CLI shows an error. | Check `soor-dr cluster status` or `admin requests` before you retry. A retry signs a new action (new nonce), so it logs the action a second time. For `legal-delete` this uses the cap twice; for `--request` it opens a second request. |
| Reply lost after `admin init` | The first admin exists, but the CLI did not print the recovery code. | Run `admin rotate-recovery` at once to get a new code. |
| Reply lost after `admin rotate-recovery` | The new key is in force; its code was not printed. | Run `admin rotate-recovery` again. |
| `key-rotate` fails after writing `<file>.new` | The new key file is next to the old one; the old one is unchanged. | If the entry was not logged, delete `<file>.new` and retry. With `--request`, replace the file only after the request executes. |
| DR restarts with a pending setup code or join | These live in memory only and are lost. | Make a new setup code or join token. |
| Setup code used, then the trial fold refuses | The code is used up. | Make a new code. |

### 18.6 Forks, conflicts and duplicates

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| A DR signs two different entries for one `seq` (stolen key, or a data directory restored from an old copy that then writes new entries) | Each peer keeps the copy it got first; it stops pulling that log from a peer with the other copy | Critical alert `dr.log_conflict`: `a peer holds two different log entries under one sequence number` | Investigate. Remove that DR (`admin remove-dr`) and add it back as a new node with a new data directory. |
| Pulled entry with an HLC not above the previous entry of its log | Refused as `Backdated` | Same alert and text as a conflict | Same |
| The same signed action logged by two DRs | Applies once | Second copy refused `Duplicate` in the fold | None needed |
| One signed action submitted to two DRs at once | Both admit it (neither knew the nonce); the fold applies it once | Both CLIs report success | None needed |
| Two `AdminsInitialized` on two DRs at once (two setup codes) | The lower HLC wins; the other is refused `AlreadyInitialized` | Both CLIs said `first admin set up`; one recovery code is useless | Check `cluster status`; the losing admin asks the winner to add it |
| Two concurrent removals that leave no admin | The lower HLC applies; the other is refused `LastAdmin` | Both CLIs reported success | Check `cluster status` |
| Two DRs approve agents at once near the licence limit | Each passes its own check; the fold refuses the later one | The agent was told it is approved, but it gets `NOT_APPROVED` when it connects | Install a licence or retire an agent, then approve it again |
| An action that a DR already carried out becomes refused after a refold (late entry with lower HLC) | The deletion or update stays done | Nothing | Not reversible |
| A removed DR is shown a `DrRemoved` naming it | It stores the entry and stops pulling and serving | Error log `alert: this DR was removed from the cluster; it stops serving peers` | An admin readmits it as a new DR |

### 18.7 Clock problems

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| Peer clock differs by more than 300 s | The DR does not pull from that peer | Error log `clocks differ too much: not pulling`; `the clocks differ too much to pull` | Fix NTP on both |
| Pulled entry stamped more than 300 s ahead of our clock | `Deferred`, retried next round | `log entry ahead of our clock; retrying later` | Fix the clock of the writer |
| System clock goes back on a DR | HLC keeps its last value; entries stay ordered | Nothing | Fix the clock |
| Admin's clock is wrong by more than the action lifetime | Admission refuses | `the signed action has expired` or `the signed action is valid for longer than 10 minutes` | Fix the admin machine's clock |
| Admin waits more than 5 minutes before the DR receives the action | Admission refuses | `the signed action has expired` | Sign again |
| DR clock far ahead when it logs an action | The fold ignores signatures whose entry is stamped more than 300 s after `not_after_ms` | Admission already refuses an expired action | Fix the DR clock |
| A DR's clock is behind | Its `RequestExecuted` comes late; slow-track requests wait for it | Request stays `pending` after the deadline | Fix the clock |
| A DR's clock is ahead | Its `RequestExecuted` is valid only when its entry wall time >= deadline; it cannot run a request alone, because every member must write one | - | Fix the clock |
| Cancel after the deadline (by entry wall time) | Refused | `no such pending request, or not allowed on it` | - |
| HLC logical counter reaches 4,294,967,295 within one ms | It saturates; later ticks in that ms carry equal stamps | Peers can refuse such entries as `Backdated` | Only a forged peer entry can cause it; investigate |

### 18.8 Network loss

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| CLI cannot reach the DR | Nothing is signed or sent | `is the DR running? (...)` (local) or a peer connection error | Check `--dr` and the network |
| Pull stream breaks mid-transfer | Entries stored so far stay; the pull fails | `pull failed` | Next pull (120 s, or on a hint) continues |
| A DR is cut off | It keeps writing its own log; others do not see it | Lag on the others after it comes back; agents refused on a DR while it catches up | Automatic catch-up |
| A member DR is offline for good | Slow-track requests never run, because every current member must write `RequestExecuted` | Requests stay `pending`, then `expired` | Use the fast track (approvals). Remove the dead DR with an approved request. |
| All admin keys lost, Quorum mode on, and a member DR is down | A recovery request is slow track only and cannot run | Request `pending`, then `expired` | Bring the DR back up so it writes `RequestExecuted` |
| Hint lost | The change arrives with the next periodic pull | Delay up to 120 s | Automatic |

### 18.9 Version and format mismatch

| Case | What happens | What the user sees | Recovery |
|---|---|---|---|
| Entry type unknown to an older DR | Kept and skipped | That DR ignores it | Update the DR |
| New fields in a known payload | Kept (bytes are never re-encoded) | Nothing | - |
| Protocol versions do not overlap | Handshake refused | `VERSION_MISMATCH` | Update the DR |
| Licence of a newer format or with an unknown critical feature | Refused | `licence refused: a newer licence format: upgrade the DR` or `...restriction this DR does not know: upgrade the DR` | Update the DR |
| `cluster.formats` changed after an update | Rollback refused | `new formats were switched on since this release was installed (...)` | Roll forward |

### 18.10 Empty inputs

| Case | What happens | What the user sees |
|---|---|---|
| No admin signature | Refused | `no admin signature` |
| `AdminAdded` with no key and no passkey | CLI: `give --public-key, --passkey, or both`; fold: `Malformed` | |
| `UserAdded` without a passkey | `Malformed` (the CLI requires `--passkey`) | |
| Legal deletion without IDs, or blank reference or reason | `Malformed`; CLI requires `--reason` | `--reason is required for a legal deletion` |
| `delete-snapshot` or `licence-release` without `--reason` | CLI stops | `--reason is required` |
| `admin requests` with no requests | - | `no requests` |
| `approve-retention` with nothing waiting | - | `no retention shrinks are waiting` |
| Empty log (new DR) | Head 0; cluster has no ID | `this DR is not a cluster member` on submit |
| `cluster.links` empty | Unlimited everywhere | |

### 18.11 Very large inputs

| Case | Behaviour |
|---|---|
| Many log entries to catch up | Pulled 1,000 per call (at most 10,000), repeated while there is progress |
| Many control entries | The fold runs again only when `log_membership` changes; the result is cached |
| Very many agents in a key rotation | `KeyRingUpdated` grows with one sealed key per agent; the payload must stay below 4 MiB |
| Audit export of a large cluster | At most 100,000 entries |

### 18.12 Concurrency on one DR

| Case | Behaviour |
|---|---|
| Two admin submissions to one DR at once | The store lock serialises the appends; each gets the next `seq` |
| A submission while a pull stores peer entries | Same lock; the trial fold uses the state read before the append |
| Trial fold and real fold differ | The trial stamps the entry at `(now, logical u32::MAX)`; a pulled entry with a lower HLC can still change the result later (section 6.1) |

### 18.13 Permission and platform

| Case | Behaviour |
|---|---|
| `admin.secret` permissions | Created owner-only by `secret_file::create`; the CLI must run as a user that can read it |
| Admin service on a non-loopback address | Refused at start: `the admin service only listens on loopback` |
| `admin setup`, `cluster token`, `cluster approve` | Need the local admin service: run them on the DR host |
| Signed admin commands | Run anywhere that reaches the DR's peer port |
| DR platform | Linux only (see [agent-platform.md](agent-platform.md)) |

### 18.14 Governance behaviour to know

| Case | Behaviour |
|---|---|
| `DrJoined` for a DR that is already a member | The fold replaces its record: address, `immutable` flag and joined time. `DrJoined` is not a Quorum action. |
| A DR removed and later admitted again | An earlier `dr.<node>.immutable = false` still counts for it |
| Recovery key use | The entry is in every log and in the audit log; no separate webhook alert is raised for it |
| Approval count shown by `admin requests` | Counts all approvals given, also by admins removed since; the fold counts only current admins |
| Legal deletion outside Quorum mode | Cannot be cancelled once logged; it runs after 24 hours |
| Requests outside Quorum mode | Possible with `--request`; 7-day slow track |
| Objection | A note only; it does not block a request |
