# Network, protocols and identity

This document tells how SOOR nodes find, trust and talk to each other. It
covers the ports, the gRPC protocol, the data lane, TLS and the
certificate authority, agent enrollment, DR join, the agent's connection
logic and the DR's request handling.

For terms (agent, DR, cluster, admin, node key), read
[Concepts](../concepts.md). For user steps, read
[Home setup](../setup-home.md), [Cluster setup](../setup-cluster.md) and
[Operations](../operations.md). Related internals:
[architecture.md](architecture.md), [crypto.md](crypto.md),
[backup-pipeline.md](backup-pipeline.md), [storage.md](storage.md),
[signed-log.md](signed-log.md), [cluster.md](cluster.md),
[agent-platform.md](agent-platform.md), [dashboard.md](dashboard.md).

Source files named here are relative to the repository root.

---

## 1. Ports and listeners

A DR (`soor-dr serve`, or `soor-server serve`) opens four listeners. The
dashboard (`soor-mgmt`) opens one more.

| Port | Proto | Default bind | Flag | What speaks there | Security |
|---|---|---|---|---|---|
| 7443 | TCP | loopback | `--listen` | gRPC services `Backup` and `Enrollment` for agents | TLS 1.3, mutual. DR shows its intermediate and the cluster root. Plaintext only with `--insecure-dev`. |
| 7444 | TCP | loopback | `--data-listen` | Data lane (framed chunks, not gRPC) for agents and peer DRs | TLS 1.3, mutual, ALPN `soor-data/1`; kernel TLS on Linux |
| 7444 | UDP | same address as the TCP data lane | (same) | Data lane over QUIC | QUIC with TLS 1.3, same certificates |
| 7445 | TCP | all interfaces | `--peer-listen` | gRPC services `Cluster` (DR to DR) and `Control` (admin actions, dashboard, read grants) | TLS 1.3, mutual, self-signed node certificates, pinned by node ID |
| 7446 | TCP | loopback | `--admin-listen` | gRPC service `Admin` for the local `soor-dr` command line | Plaintext; each call carries the admin secret |
| 8443 | TCP | loopback | `listen` in `mgmt.toml` | Dashboard web server and API | HTTP on loopback; TLS 1.3 required beyond loopback |

Sources: `crates/soor-dr/src/lib.rs` (`DEFAULT_LISTEN`,
`DEFAULT_DATA_LISTEN`), `crates/soor-dr/src/peer.rs`
(`DEFAULT_PEER_LISTEN`), `crates/soor-dr/src/admin.rs`
(`DEFAULT_ADMIN_LISTEN`), `crates/soor-proto/src/lane.rs`
(`DEFAULT_PORT`), `crates/soor-mgmt/src/lib.rs`.

Notes:

- The agent and data lane ports bind to loopback by default. A production
  DR must set `--listen` and `--data-listen` to a reachable address. The
  setup guides show the flags.
- The DR refuses to start when `--admin-listen` is not a loopback address:
  `soor-dr: cluster: the admin service only listens on loopback`.
- QUIC binds UDP on the same address and port as the TCP data lane. If the
  UDP bind fails, the DR logs `data lane: no QUIC` and offers TCP only.
- The DR announces the data lane port in every `HelloReply`
  (`data_port`, `data_transports`). It announces the port it bound, not a
  port seen from outside. A client connects to the host of the DR address
  it already uses, with that port.
- `soor-server serve` starts the DR and the dashboard in one process. On
  first start it writes `DATA/mgmt/mgmt.toml` with the dashboard on
  loopback port 8443 and the DR's peer port as the cluster address
  (`crates/soor-server/src/main.rs`).

### 1.1 Who connects where

```text
agent ──TLS gRPC──────────► DR :7443   Backup, Enrollment
agent ──TLS/kTLS/QUIC─────► DR :7444   data lane (PUT, GET)
DR    ──TLS gRPC (pinned)─► DR :7445   Cluster (logs, chunks, join)
DR    ──TLS/kTLS (pinned)─► DR :7444   data lane (GET only)
admin CLI ──TLS gRPC──────► DR :7445   Control (signed actions)
dashboard ──TLS gRPC──────► DR :7445   Control (View, Audit, Submit)
soor-dr CLI ──plain gRPC──► DR :7446   Admin (loopback, admin secret)
browser ──HTTP(S)─────────► dashboard :8443
```

---

## 2. Identity

### 2.1 Node keys and node IDs

Every agent, DR and dashboard has an Ed25519 node key. The **node ID** is
the BLAKE3 hash of the 32-byte public key. The DR keeps its key in
`<data>/node.key` (`crates/soor-dr/src/identity.rs`). The agent keeps it
in `<state>/node.key` (`crates/soor-agent/src/state.rs`).

SOOR never trusts names, host names or IP addresses. A peer is who its key
is. All TLS checks reduce to "which Ed25519 key signed this handshake".

### 2.2 Agent state files

| File | Content |
|---|---|
| `node.key` | Node key |
| `node.crt` | Agent certificate (DER), after enrollment |
| `issuer.crt` | Intermediate of the DR that issued it (DER) |
| `removed-drs` | Node IDs of DRs the cluster removed, one hex per line |
| `lineage` | First agent of this machine's line (64 hex), after a succession |

Source: `crates/soor-agent/src/state.rs`.

---

## 3. TLS

All TLS code is in `crates/soor-auth/src/tls.rs`. The DR wrapper is
`crates/soor-dr/src/tls.rs`.

### 3.1 Common settings

- TLS 1.3 only. A TLS 1.2 signature check always fails
  (`PeerIncompatible::Tls12NotOffered`).
- Signature scheme: Ed25519 only.
- Crypto provider: `ring`.
- Cipher order: AES-GCM first when the CPU has AES instructions (x86-64:
  `aes` and `pclmulqdq`; ARM64: `aes`). Otherwise ChaCha20-Poly1305 first.
- ALPN `h2` on gRPC ports. ALPN `soor-data/1` on the data lane.
- The client always sends the server name `soor-dr`. The server ignores
  it.
- Both sides present a certificate. A server never accepts a client
  without a certificate.

### 3.2 Three trust rules

| Verifier | Used by | Accepts |
|---|---|---|
| `PinnedServer` | DR to DR (peer port and peer data lane), admin CLI, dashboard | A server certificate whose Ed25519 key has the expected node ID. Dates, names and issuer do not matter. |
| `ClusterRoot` | Agent to DR (agent port and data lane) | A server chain that contains a root whose BLAKE3 hash is the configured `cluster_fingerprint`. The end certificate must be a CA certificate signed by that root, valid now. Its key must not be a removed DR. |
| `AnyKeyClient` | Every SOOR server | Any client certificate that carries an Ed25519 key. Each RPC then decides what the caller may do. |

The handshake signature is always checked against the key in the end
certificate. So a peer must hold the private key of the node ID it claims.

`ClusterRoot` does not check the root's dates when it looks it up by
fingerprint, but `check_intermediate` then checks that the root is
self-signed, is a CA and is valid now.

### 3.3 Certificate contents

The cluster CA code is in `crates/soor-auth/src/ca.rs`.

| Certificate | Signed by | Key certified | Common name | CA | Path length | Key usage | Lifetime |
|---|---|---|---|---|---|---|---|
| Root | Itself (root key) | Root key | `SOOR cluster root <cluster ID hex>` | yes | 1 | keyCertSign, cRLSign | 10 years |
| Intermediate (one per DR) | Root key | DR node key | `SOOR DR <node ID hex>` | yes | 0 | keyCertSign, digitalSignature | 2 years, never past the root |
| Agent (leaf) | DR node key | Agent node key | `SOOR node <node ID hex>` | no | – | digitalSignature | 1 year, never past the intermediate |
| Self-signed node certificate | Node key | Node key | DNS name = node ID hex | – | – | – | rcgen default |

Serial numbers: root `1`. Intermediates and leaves get 16 random bytes,
with the top bit cleared and the low bit of the first byte set, so the
serial is positive and never starts with a zero byte.

A DR uses its own node key as its intermediate's key. So the DR signs agent
certificates with its node key, and the agent sees the DR's node ID in the
DR's end certificate.

SOOR checks only: the signature chain, the validity dates, the CA flag and
the certified keys. Names and other extensions are for tools.

`check_chain` (leaf, intermediate, root, now) refuses:

| Case | Error text |
|---|---|
| Not an Ed25519 key | `certificate: not an Ed25519 key` |
| Not signed with Ed25519 | `certificate: not signed with Ed25519` |
| Bad signature | `the signature does not verify` |
| Root or intermediate not a CA | `certificate: not a CA certificate` |
| Leaf is a CA | `certificate: a node certificate is not a CA` |
| Outside `not_before .. not_after` | `certificate: not valid at this time` |
| Leaf expires after its intermediate | `certificate: outlives its intermediate` |
| Extra bytes after the DER | `certificate: trailing bytes after the certificate` |

### 3.4 Lifetimes and renewal windows

| Constant | Value | Source |
|---|---|---|
| `ROOT_VALID_MS` | 10 × 365 days | `crates/soor-auth/src/ca.rs` |
| `INTERMEDIATE_VALID_MS` | 2 × 365 days | same |
| `LEAF_VALID_MS` | 365 days | same |
| `INTERMEDIATE_RENEW_MS` | 60 days | same |
| `LEAF_RENEW_MS` | 30 days | same |
| `INTERMEDIATE_WARN_MS` | 60 days (alert `dr.certificate_expiring`) | `crates/soor-dr/src/alerts.rs` |

- **Intermediates** renew by hand: `soor-dr ca issue` (with the root key
  file) issues a new intermediate for every DR that has none, has an
  invalid one, or has 60 days or less left. `--node` renews one DR. Each
  new intermediate is a `CertificateIssued` log entry.
- **Agent certificates** renew by themselves. Before each backup run, the
  agent calls `EnrollStatus` when its certificate has 30 days or less
  left. The DR returns the last certificate it issued while that one has
  more than 30 days left. Otherwise it issues a new one and logs
  `CertificateIssued`.
- The DR re-reads the log every second (maintenance tick,
  `crates/soor-dr/src/lib.rs` `SEAL_TICK`). When its intermediate or the
  root changes, it serves the new chain at the next handshake on the agent
  port, the data lane and QUIC (`CertSlot`, `refresh_agent_cert`).

### 3.5 Root creation and replacement

`soor-dr ca init` (`crates/soor-dr/src/ca_cli.rs`):

1. Asks the DR (Control `Members`) for the cluster ID and current members.
2. Refuses when a root exists, unless `--replace`:
   `the cluster already has a root CA; pass --replace to make a new one`.
3. Makes a new root key and writes the root key file first (passphrase
   from `SOOR_ROOT_PASSPHRASE` or a stdin line). So no root exists whose key
   nobody holds.
4. Makes the root certificate and one intermediate per current member.
5. Submits a `RootCaSet` entry signed by the admin.
6. Prints `cluster_fingerprint = "<hex>"`: BLAKE3 of the root DER.

Agents need this fingerprint in their configuration. A replaced root has a
new fingerprint. Every agent must get the new value.

### 3.6 Revocation

- `soor-dr ca revoke --node --serial --reason` logs `CertificateRevoked`.
  `check_agent` then refuses that leaf: `the certificate was revoked`.
- `soor-dr agent revoke` logs `AgentRevoked`. Every DR refuses the agent:
  `the agent is not approved, or was revoked`.
- A removed DR's intermediate stops counting at once:
  `the certificate's issuer is not a current DR`. Agents also learn removed
  DRs from `HelloReply.removed_drs` and refuse their TLS from then on.

There is no CRL or OCSP. The signed log is the only revocation list.

### 3.7 How each port authenticates a caller

| Port / service | Caller identity | Admission check per call |
|---|---|---|
| 7443 `Backup.Handshake` | Node ID of the TLS client key (enrolled or not) | `Hello.role` must be `AGENT`; `Hello.node` must equal the TLS node ID |
| 7443 other `Backup` RPCs | Agent certificate chain (leaf + intermediate) | `check_agent`: chain to the root through the **logged** intermediate of a current member, not revoked, key of an approved agent |
| 7443 `Enrollment` | Public key of the TLS client certificate | None (anyone with a key may ask); approval is an admin entry or a token |
| 7444 data lane | Same chain as 7443 | `enrolled` as an agent; else a current member DR by its node ID (read only) |
| 7445 `Cluster.Handshake` | Node ID of the TLS client key | Role `DR`; node ID matches; same cluster ID; a member (a removed member gets its removal entry) |
| 7445 `Cluster` other RPCs | Same | Current member, except `Join` and `JoinStatus` (anyone) |
| 7445 `Control.Submit` | Not the connection | Admin signatures: valid, fresh, unused, for this exact payload; entry must apply |
| 7445 `Control.View` | Node ID | Approved management server or current member |
| 7445 `Control.OpenRead` | Not the connection | Admin assertion of type `CatalogueRead`; logged |
| 7445 `Control.ReadChunks` | Grant ID (bearer) | Grant exists, not expired, chunk belongs to the granted machine |
| 7445 `Control.Audit` | Session proof or management API token | See [dashboard.md](dashboard.md) |
| 7445 `Control.Members`, `KeyRingInfo`, `Requests`, `PendingShrinks`, `PendingJoin`, `PendingEnroll`, `PutUpdate` | None | None by connection. `PutUpdate` checks the release key signature. |
| 7446 `Admin` | Admin secret in metadata `soor-admin-secret` (hex) | Equal-time compare with `<data>/admin.secret` (32 random bytes, owner-only) |

### 3.8 Development mode

`soor-dr serve --insecure-dev` and `insecure_dev = true` in the agent
configuration switch the agent port and the data lane to plaintext.

- gRPC: the agent names itself in metadata `soor-node-id` (64 hex). Errors:
  `missing soor-node-id`, `malformed soor-node-id` (UNAUTHENTICATED).
- Data lane: the client writes its 32-byte node ID as the first bytes of
  the connection.
- The `Enrollment` service is not served. `soor enroll` needs a
  `cluster_fingerprint`.
- No QUIC.
- Anyone who reaches the port can act as any agent. The DR logs
  `insecure development mode: plaintext gRPC, caller identities are not verified`.
  The agent configuration check warns
  `insecure_dev: plaintext to DRs, which are not authenticated; development only`.

The peer port stays TLS in this mode. Peer data lane connections are
plaintext when the DR serves agents in development mode.

---

## 4. The gRPC protocol (`soor-proto`)

### 4.1 Files and services

`crates/soor-proto/build.rs` compiles `proto/soor/v1/backup.proto` and
`proto/soor/v1/cluster.proto` with protox (no `protoc`). Shared types
(`ChunkId`, `NodeId`, `ChunkPtr`, `RetentionPolicy`) come from `soor-core`,
so the catalogue and the wire use the same Rust types. Package: `soor.v1`.

| Service | File | Port | Purpose |
|---|---|---|---|
| `Enrollment` | backup.proto | 7443 | `Enroll`, `EnrollStatus` |
| `Backup` | backup.proto | 7443 | Handshake, sessions, chunks, manifests, commit, snapshots list, restore mode, alerts, restore requests, key ring, updates |
| `Cluster` | cluster.proto | 7445 | Handshake, `LogFetch`, `Notify`, `GetChunks`, `HaveChunks`, `GetManifest`, `Join`, `JoinStatus`, `GetUpdate` |
| `Control` | cluster.proto | 7445 | `Submit` and read-only helpers for admins and the dashboard |
| `Admin` | cluster.proto | 7446 | Local administration |

Wire rules (from the proto comments):

- IDs are raw bytes, never hex strings.
- Field numbers never change. Replaced fields are `reserved`.
- Chunks are always named by `ChunkPtr` (32-byte ID + 32-byte storage hash
  of the exact stored copy), never by ID alone. A chunk is "present" only
  when exactly that copy is stored.

### 4.2 Version negotiation

```text
PROTOCOL_MIN = 1
PROTOCOL_MAX = 1
chosen = min(max_a, max_b), refused if chosen < max(min_a, min_b)
```

`negotiate` also refuses a range whose min is above its max. A refusal is
FAILED_PRECONDITION with `soor-error: VERSION_MISMATCH` and the text
`no common protocol version`. This build speaks version 1 only.

The `Hello.transports` and `Hello.features` fields are informational. The
DR does not read them. `Hello.software` and `HelloReply.software` carry the
release (`x.y.z`). Each DR records what version each agent and peer runs
(`note_version`).

### 4.3 Handshake

```text
Hello      { min_version, max_version, node, role, wall_clock_ms,
             transports, features, cluster_id (DRs), software }
HelloReply { version, wall_clock_ms, skew_ms, skew, log_lag, node,
             cluster_id, heads, removed, removal, software,
             removed_drs, data_port, data_transports }
```

- To an agent, the DR returns `log_lag` (entries it is behind its peers),
  `removed_drs` (every removed member) and its data lane port and
  transports (bit 1 TCP, bit 2 QUIC).
- To a peer, the DR returns its cluster ID and the head sequence number of
  every member log it holds, or `removed = true` with the signed
  `DrRemoved` entry.

### 4.4 Limits

| Constant | Value | Source |
|---|---|---|
| `MAX_GRPC_MESSAGE` | 8 MiB (encode and decode on `Backup`, `Cluster`, agent client, dashboard client) | `crates/soor-proto/src/lib.rs` |
| `MAX_FRAMED_ON_WIRE` | 5 MiB per framed chunk | same |
| `MAX_HAVE_IDS` | 10,000 chunk pointers per `HaveChunks`, `GetChunks`, `ManifestPart`, `ReadChunks`, lane `GET` | same |
| `LOG_FETCH_DEFAULT` / `LOG_FETCH_MAX` | 1,000 / 10,000 entries per `LogFetch` | `crates/soor-dr/src/peer.rs` |
| `MANIFEST_PART` | 10,000 pointers per `GetManifest` part | same |
| Hostname in `Enroll` | 1 to 255 bytes, no control characters | `crates/soor-dr/src/enroll.rs` |
| `RaiseAlert` | type ≤ 64 B, summary ≤ 1,024 B, details ≤ 16 KiB | `crates/soor-dr/src/service.rs` |
| `ReportRestore.message` | cut to 4,000 characters in the log | same |
| Update binary | ≤ 512 MiB, sent in 1 MiB parts | `crates/soor-dr/src/update.rs` |

The `Control` and `Admin` servers do not raise tonic's default decode
limit (4 MiB).

### 4.5 Machine-readable errors

The DR puts a code in the gRPC metadata key `soor-error`
(`crates/soor-proto/src/lib.rs` `errors`, `crates/soor-dr/src/service.rs`
`coded`, `store_status`).

| `soor-error` | gRPC code | Cause | Text the caller sees |
|---|---|---|---|
| `SKEW_REFUSED` | FAILED_PRECONDITION | Agent clock off by more than 300 s at the last handshake | `the agent's clock differs from the DR's by more than 300 s` |
| `NOT_APPROVED` | PERMISSION_DENIED | No agent certificate, or `check_agent` failed | `this agent is not enrolled: run `soor enroll``, or the reason from `check_agent` |
| `QUOTA_FULL` | RESOURCE_EXHAUSTED | Store full for this priority, or out of space | `the DR is too full to accept new data of this priority`, `out of space: ...` |
| `VERSION_MISMATCH` | FAILED_PRECONDITION | No common protocol version | `no common protocol version` |
| `SESSION_UNKNOWN` | NOT_FOUND / INVALID_ARGUMENT | Unknown, expired or foreign session; or no session given | `unknown session`, `session expired`, `a session is required` |
| `SESSION_LIMIT` | RESOURCE_EXHAUSTED | Too many open sessions for this agent | `session limit reached for this agent` |
| `CHUNK_INVALID` | INVALID_ARGUMENT | Frame shorter than a chunk header, or a chunk error | `frame shorter than a chunk header` |
| `CHUNKS_MISSING` | FAILED_PRECONDITION | Commit references chunks not stored | `<n> referenced chunks are not stored` |
| `TOO_MANY_IDS` | INVALID_ARGUMENT | More than 10,000 pointers in one call | `at most 10000 IDs per call` |
| `LICENCE_LIMIT` | – | Defined; not set by the DR in this build | – |

Other store errors map to: INVALID_ARGUMENT (bad priority, bad session
request, bad commit), ALREADY_EXISTS (`a snapshot with this ID already exists`),
UNIMPLEMENTED (`not supported yet: ...`), INTERNAL (`storage failure`; the
real cause goes to the DR log).

### 4.6 Clock checks

```text
skew_ms = receiver wall clock − sender's Hello.wall_clock_ms
|skew| <  1,000 ms     OK
|skew| ≤ 300,000 ms    WARN
|skew| > 300,000 ms    REFUSE
```

Source: `crates/soor-proto/src/lib.rs` (`SKEW_OK_MS`, `SKEW_REFUSE_MS`,
`skew_verdict`).

- **Agent init.** `soor init` handshakes with the first reachable DR and
  prints local time, DR time and the difference
  (`crates/soor-agent/src/setup.rs`). REFUSE stops setup:
  `the clocks differ by <n> ms (more than 300 s); fix the time on this machine or the DR`.
  WARN or REFUSE prints an NTP hint (`timedatectl set-ntp true` on Linux,
  `w32tm` commands on Windows). Without `--silent`, the user must answer
  `y` to `Are both times correct? [y/N]`; else
  `the clock check was not confirmed`.
- **Agent backup.** Every run handshakes first. REFUSE stops the run with
  the same `ClockRefused` error. The DR also stores the verdict per agent
  in memory and refuses `OpenSession` with `SKEW_REFUSED` until a new
  handshake gives a better verdict.
- **DR to DR.** The puller reads the verdict in the peer's `HelloReply`.
  REFUSE stops the pull: `the clocks differ too much to pull`. Log entries
  whose HLC wall time is more than 300 s ahead of the local clock are held
  back and retried (`crates/soor-log/src/hlc.rs` `MAX_AHEAD_MS`).
- **Admin signatures.** A signed action is valid at most 10 minutes. The DR
  refuses `the signed action has expired` when its clock is past
  `not_after_ms`, and `the signed action is valid for longer than 10 minutes`
  when `not_after_ms` is more than 10 min + 1 s ahead of its clock
  (`crates/soor-auth/src/action.rs`).
- **Certificates.** Every chain check uses the checker's clock. A clock
  outside a certificate's dates gives `not valid at this time`.
- `soor doctor` on the agent fails above 300 s and warns above 5 s.

---

## 5. The data lane

The data lane moves chunk bytes outside gRPC, with less copying and
optional kernel TLS. gRPC `PutChunks` and `GetChunks` remain the fallback.
Frames: `crates/soor-proto/src/lane.rs`. Client: `crates/soor-lane/src/lib.rs`.
Server: `crates/soor-dr/src/lane.rs`.

### 5.1 Frame format

```text
offset  size  field
0       1     type        1 PUT, 2 ACK, 3 GET, 4 CHUNK, 5 MISSING, 6 ERROR, 7 READY
1       16    session_id  upload session (all zero for reads and peers)
17      1     priority    sent as 0; the server uses the session's priority
18      4     len         body length, big endian
22      len   body
```

`HEADER = 22`. `MAX_BODY = MAX_FRAMED_ON_WIRE + 64 + 1024` (5 MiB +
1,088 bytes). A larger `len` is a malformed frame.

### 5.2 Exchanges

On one stream, the server answers frames in order.

| Client sends | Body | Server answers |
|---|---|---|
| `PUT` | One framed chunk | `ACK`: the chunk's 64-byte key (ID ‖ storage hash) + 1 status byte: 0 STORED, 1 REJECTED, 2 FULL |
| `GET` | Up to 10,000 keys of 64 bytes | One `CHUNK` (key ‖ framed chunk) or `MISSING` (key) per key, in request order |
| anything else | – | `ERROR` (text), then the stream ends |
| – | – | `READY` (empty): first server frame on TCP, after the server switched to kernel TLS |

The client derives the key of each PUT from the frame header (chunk ID at
bytes 11..43) and the storage hash of the bytes (`key_of`). It checks that
each `ACK` names the chunk it sent, in order:
`data lane: ACK does not match the chunk sent`. On GET it checks each reply
key: `data lane: reply does not match the chunk asked for`.

### 5.3 Flow control

| Constant | Value | Meaning |
|---|---|---|
| `WINDOW_CHUNKS` | 64 | Unacknowledged PUTs per stream |
| `WINDOW_BYTES` | 64 MiB | Unacknowledged PUT bytes per stream |
| Buffers | 1 MiB read, 1 MiB write | Per stream, client side |
| `GET_SPREAD` | 64 | A GET uses more streams only above 64 keys per stream |
| `STREAM_BYTES` | 64 GiB | A TCP stream is replaced after this many bytes sent |
| Server batch | 64 chunks or 16 MiB | PUTs of one session read ahead and stored together |
| Server group commit | 1,024 chunks or 256 MiB | Batches of all streams written in one store write and one sync |
| Ingest queue | 256 batches | Between streams and the store task |
| Server read-ahead | 128 frames per stream | `WINDOW_CHUNKS × 2` |

The stream replacement at 64 GiB exists because rustls in user space
starts a TLS key update after some hundreds of gigabytes, and a kernel TLS
peer cannot follow it.

PUTs spread round-robin over the streams. The client hashes nothing extra;
the server hashes each frame on the stream's own task, so streams hash in
parallel, and one ingest task writes.

### 5.4 Transports and fallback

```text
agent configuration: transport = auto | tcp | quic | grpc   (default auto)
                     lane_streams = 1..16                    (default 4)
```

Source: `crates/soor-agent/src/config.rs`, `crates/soor-agent/src/client.rs`
(`open_lane`).

| `transport` | Order tried |
|---|---|
| `auto` | TCP (TLS, kernel TLS when possible), then QUIC |
| `tcp` | TCP only |
| `quic` | QUIC only |
| `grpc` | No data lane |

A transport is skipped when the DR does not offer it (`data_transports`).
When none opens, the agent logs
`data lane unavailable; using gRPC` and uses gRPC for the whole run.
When the lane fails during a run, the agent logs
`data lane failed; continuing over gRPC` and drops the lane for the rest
of that run.

**TCP with TLS.** 10 s connect timeout. TCP no-delay on. The client sends
ALPN `soor-data/1`, has session resumption off and allows secret
extraction. The server sends no session tickets (nothing may follow the
handshake before the kernel takes over), allows secret extraction and
chooses the cipher by its own order (`ignore_client_order`), because the
DR decrypts most of the lane traffic. The server's TLS handshake times
out after 10 s.

**Kernel TLS (Linux).** `crates/soor-auth/src/ktls.rs`.

- Available when `/proc/sys/net/ipv4/tcp_available_ulp` lists `tls`, or
  `/proc/net/tls_stat` exists.
- After the handshake, rustls hands over the traffic secrets. The code sets
  `TCP_ULP = "tls"`, then `TLS_TX` and `TLS_RX` with the cipher's key, IV,
  salt and record sequence number.
- Ciphers: AES-128-GCM (51), AES-256-GCM (52), ChaCha20-Poly1305 (54).
  Others: `cipher not supported by kernel TLS`.
- The server sends `READY` only after its own socket uses kernel TLS. The
  client must not read before that, so no data is lost inside rustls.
- Each side chooses kernel TLS on its own. A kernel TLS side and a
  user-space side interoperate.
- Offload to the network card: counters `TlsCurrTxDevice` and
  `TlsCurrRxDevice` in `/proc/net/tls_stat` (`offloaded()`).
- Non-Linux systems always keep rustls in user space.

**QUIC.** Same TLS server configuration (same certificates and ALPN), on
UDP at the data lane port. One QUIC connection, one bidirectional stream
per lane stream. No `READY` frame on QUIC. 10 s connect timeout.

| QUIC setting | Server | Client |
|---|---|---|
| Max concurrent bidirectional streams it accepts | 64 | 0 |
| Max concurrent unidirectional streams | 0 | 0 |
| Stream receive window | 16 MiB | 16 MiB |
| Connection receive window | 256 MiB | 256 MiB |
| Send window | 256 MiB | 256 MiB |
| Keep-alive interval | 10 s | 10 s |

The client binds a random local UDP port on any local address of the same
family (IPv4 or IPv6) as the DR address. QUIC needs TLS: a client in
development mode gets `data lane: QUIC needs TLS`, and a DR in
development mode offers no QUIC.

### 5.5 Who may use the lane

On each new TCP connection (or QUIC connection), the server runs `who`:

1. The caller is an enrolled agent (same check as the agent port): it may
   PUT and GET.
2. Else, the caller's certificate key is a current cluster member: it may
   only GET. A PUT gives `ERROR peers only read on the data lane`.
3. Else the server sends `ERROR` with the agent refusal text and closes.
   On QUIC it closes the connection with code 1 and the text.

For a PUT, the server checks the session against the agent (owner and
expiry) when it stores the batch. A wrong or expired session gives an
`ERROR` with the session error and ends the stream. Nothing of that batch
is stored.

Server checks per frame:

| Case | Result |
|---|---|
| Frame body larger than 5 MiB (but within `MAX_BODY`) | `ACK` REJECTED |
| Frame not a data or catalogue chunk, or not parseable as one | REJECTED (the store refuses it) |
| Store full for the session's priority, or out of space | `ACK` FULL for each frame of that priority |
| Other store error | `ERROR` with the message, stream ends |
| GET body not a multiple of 64, or more than 10,000 keys | `ERROR malformed GET` |
| Unknown frame type, or `len` above `MAX_BODY` | The server stops reading; the stream closes without `ERROR` |
| DR shutting down | `ERROR the DR is shutting down` |

### 5.6 DR to DR

A puller opens a data lane to a peer when the peer's `HelloReply`
offers TCP (`crates/soor-dr/src/replicate.rs` `peer_lane`). It uses 4
streams (`PEER_LANE_STREAMS`), TLS pinned to the peer's node ID, and the
peer's IP with the announced data port. It never uses QUIC to peers. It
falls back to `Cluster.GetChunks` when the lane does not open or fails.
Each received copy must have the storage hash the puller asked for.

---

## 6. Portable disks

`crates/soor-proto/src/disk.rs` defines the disk layout for seeding (first
backup carried to a DR) and bulk restore (a snapshot carried from a DR).

```text
chunks/<aa>/<storage hash hex>   framed chunk (encrypted); aa = first byte of the hash
manifests/<snapshot id hex>      sorted, de-duplicated 64-byte chunk keys
seed.toml                        seeding: agent and seed session (hex)
commits/<snapshot id hex>.bin    seeding: the CommitReq to apply
snapshots/<snapshot id hex>.bin  bulk restore: the SnapshotInfo
```

```toml
# A SOOR seed: import it on a DR with `soor-dr seed import`.
agent = "<64 hex>"
session = "<32 hex>"
```

- Chunk, manifest and message files are written once: to `<name>.tmp`,
  then `fsync`, then renamed. An existing file is never rewritten.
  `seed.toml` is written directly.
- Readers ignore `.tmp` files.
- A reader checks every chunk's storage hash. A file with other bytes
  counts as missing (`read_chunk` returns none).
- Everything on the disk is already encrypted. A lost disk reveals nothing.

---

## 7. Agent enrollment

Code: `crates/soor-agent/src/enroll.rs`, `crates/soor-dr/src/enroll.rs`,
`crates/soor-dr/src/ca_cli.rs`, `crates/soor-auth/src/token.rs`. User
steps: [Cluster setup](../setup-cluster.md).

### 7.1 Preconditions

- The cluster has a root CA and the DR has an intermediate. Before that,
  the DR serves a self-signed certificate, and the agent refuses it.
- The agent configuration has `cluster_fingerprint`. Without it:
  ``no `cluster_fingerprint` in the configuration: set it to what `soor-dr admin ca-init` printed``.

### 7.2 Enrollment by code

```text
agent                                   DR (agent port 7443)             admin
  │ TLS: self-signed cert for node key ─►│ AnyKeyClient accepts the key
  │◄── DR intermediate + root ───────────│ agent: root hash == fingerprint?
  │                                      │        intermediate signed by root, valid?
  │ EnrollStatus {} ────────────────────►│ state of this key
  │◄── UNKNOWN ──────────────────────────│
  │ Enroll {hostname} ──────────────────►│ add Pending (memory, 24 h)
  │◄── EnrollResp {expires_ms} ──────────│ log line "agent waiting for approval"
  │ prints node ID and code NNNN-NNNN    │
  │                                      │◄── Control.PendingEnroll {code} ── soor-dr agent approve --code
  │                                      │──► AgentApproved payload ─────────►│
  │                                      │◄── Control.Submit (signed) ────────│ admin signs
  │                                      │    checks signature, logs entry
  │ every 3 s: EnrollStatus {} ─────────►│ approved, not revoked:
  │                                      │   reuse last cert if > 30 days left
  │                                      │   else issue leaf, log CertificateIssued
  │◄── APPROVED {cert, intermediate,     │
  │     root, lineage} ──────────────────│
  │ check chain and that the cert        │
  │ certifies this node key; store       │
  │ node.crt, issuer.crt (and lineage)   │
```

The **enrollment code** is 8 digits:

```text
code = u64_le(first 8 bytes of BLAKE3_derive_key("soor v1 enroll code", DR node ID ‖ agent node ID)) mod 10^8
```

The agent shows it as `NNNN-NNNN`. The DR keeps only digits from what the
admin types. A matching code proves the agent reached this DR with this
key. The code depends on the DR, so the admin must approve on the DR the
agent enrolled with (pending requests live in that DR's memory only).

Limits (`crates/soor-dr/src/enroll.rs`):

| Constant | Value |
|---|---|
| `MAX_PENDING` | 1,000 waiting requests per DR |
| `PENDING_MS` | 24 h per request |
| `MAX_HOSTNAME` | 255 bytes |
| Agent poll (`POLL`) | 3 s |

A repeated `Enroll` from the same key replaces its request and its
expiry. `soor enroll --no-wait` prints the code and returns; a later
`soor enroll` fetches the certificate.

`soor-dr agent approve-known` approves every waiting agent that already has
snapshots on that DR (machines that backed up before enrollment existed).

### 7.3 Enrollment by token

`soor-dr agent token-create --name --max-uses N [--expires-days 7]` makes an
Ed25519 token key pair. The log gets `EnrollmentTokenCreated` with the
public key, `max_uses` and the expiry. The admin gets the token string once:

```text
soortk1-<base32 without padding of: token ID (16) ‖ token private seed (32)>
```

```text
agent                                         DR
  │ Enroll {hostname, token_id,                │
  │   token_signature = token key signs        │
  │   (token ID, agent public key)} ──────────►│ agent not yet known?
  │                                            │ licence allows one more agent?
  │                                            │ token known, not revoked, not expired,
  │                                            │   uses by this DR < max and total uses < max?
  │                                            │ signature valid?
  │                                            │ log AgentApproved {token_id, token_signature}
  │◄── EnrollResp {expires_ms: 0} ─────────────│
  │ EnrollStatus ─────────────────────────────►│ issue certificate
  │◄── APPROVED ───────────────────────────────│
```

- No DR ever sees the token's private key. Each DR re-checks the token
  signature when it folds the entry.
- Use counting: each DR counts the uses it logged. When it folds the log,
  a DR refuses a token entry from a DR that already logged `max_uses`. When
  a DR admits a new agent, it also needs the cluster-wide total below
  `max_uses`. So the total stays at `max_uses` while DRs are in sync. During
  a network split, each DR may admit up to `max_uses`.
- A token never re-admits a known agent (revoked or retired):
  `this machine is already known; an admin must approve it`.
- `soor-dr agent token-revoke` stops further use. Agents it approved stay
  approved.

### 7.4 Succession

`soor-dr agent succeed --old <node> --code <code>` approves a new machine
as the successor of an old one. The `AgentSucceeded` entry revokes and
retires the old agent and gives the new agent the old agent's **lineage**
(the first agent of the line). `EnrollStatus` returns the lineage. The
agent stores it in `lineage` when it differs from its own node ID.

The DR then lets the new agent list, restore and hold the snapshots of
every agent of its lineage (`lineage_members`). Restoring another line's
snapshot needs an admin read grant:
`restoring another machine's data is an admin action`.

### 7.5 Renewal

Before each backup run, `renew_if_due` checks the stored certificate. When
30 days or less remain, it calls `EnrollStatus` on the connected DR,
checks the new chain and stores it. Failure is logged as
`alert: certificate renewal failed` and the run continues with the old
certificate.

---

## 8. DR join

Code: `crates/soor-dr/src/join.rs`, `crates/soor-dr/src/cluster.rs`,
`crates/soor-dr/src/peer.rs`, `crates/soor-dr/src/control.rs`,
`crates/soor-dr/src/admin.rs`. Cluster semantics: [cluster.md](cluster.md).

### 8.1 Join token

`soor-dr cluster token` (on a running member, through the admin port)
creates a token. The member keeps only the BLAKE3 hash of the secret, in
memory.

```text
byte 0        version = 1
bytes 1..17   cluster ID
bytes 17..49  DR1 node ID (the member)
bytes 49..65  secret (16 random bytes)
bytes 65..73  expiry, u64 little endian (ms)
bytes 73..    DR1 peer address (UTF-8)
encoding      base32 without padding; decoding ignores spaces, '-' and case
```

`TOKEN_LIFETIME_MS` = 15 min.

### 8.2 Flow

```text
DR2 (stopped; soor-dr cluster join)          DR1 (member, peer port 7445)            admin
  │ decode token; not expired; DR2 not in a cluster
  │ TLS pinned to DR1 node ID ──────────────────►│ AnyKeyClient
  │ Join {secret, address, BLAKE3(placement seed)}►│ token live? record Pending
  │◄── JoinResp {cluster_id} ─────────────────────│
  │ prints "join code NNNN NNNN"                  │
  │ every 500 ms: JoinStatus ────────────────────►│ member? waiting?
  │                                               │◄── admin types the code:
  │                                               │    no admins yet: soor-dr cluster approve --code (admin port)
  │                                               │    admins exist:  soor-dr admin approve-dr --code
  │                                               │                   (PendingJoin, then signed Submit DrJoined)
  │                                               │ logs DrJoined; burns the token
  │◄── JoinStatus {member: true} ─────────────────│
  │ Cluster.Handshake + LogFetch: pull all logs   │
  │ check: log admits DR2 in this cluster         │
```

The **join code**:

```text
code = u64_le(first 8 bytes of BLAKE3_derive_key("soor v1 join code", secret ‖ DR1 ID ‖ DR2 ID)) mod 10^8
```

A matching code proves that the request DR1 holds is the one the admin
sees on DR2. When admins sign, `Submit` also checks that the signed
`DrJoined` names the same node, key, address and placement seed hash as
the waiting request (`same_join`).

Rules (`Joins` in `crates/soor-dr/src/join.rs`):

- A new request from the same DR replaces its old one.
- The right code admits once and burns the token. Other requests on the
  same token are dropped.
- On the admin-port path (`cluster approve`), a wrong code counts against
  every live token with a waiting request. Three wrong codes
  (`MAX_FAILURES`) burn a token.
- Tokens, requests and the setup code live in memory. A DR restart drops
  them.
- `cluster approve` and `cluster remove` work only while the cluster has no
  admins. After that:
  ``the cluster has admins: approve with `soor-dr admin approve-dr` ``.
- A licence DR limit refuses the join (RESOURCE_EXHAUSTED with the licence
  text).

**Setup code.** `soor-dr admin setup` asks the admin port for a one-time
code (10 random bytes, base32, 15 min). `Submit AdminsInitialized` must
carry it: `a valid setup code from this DR is needed`. The DR refuses a new
code once admins exist: `the cluster already has admins`.

### 8.3 Link rates (`links.toml`)

`<data>/links.toml` limits how fast this DR **pulls** from peers
(`crates/soor-dr/src/links.rs`). The admin setting `cluster.links` holds
the same TOML and, when set, replaces the file's rules on every DR at the
next maintenance tick.

```toml
[[link]]
peer = "*"              # or a peer's node ID (hex); the first match wins
rate = "unlimited"      # outside every window
[[link.window]]
days = "mon-fri"        # mon..sun; ranges and lists ("sat,sun")
from = "08:00"
to = "18:00"            # may wrap past midnight
rate = "2Gbit"          # Kbit/Mbit/Gbit or KB/MB/GB per second, or "unlimited"
```

- Times use the cluster time zone.
- A window that wraps midnight counts its evening part for its own day and
  its morning part for the day before.
- A rate below 1 byte/s, an unknown unit or a non-number is refused. A
  file error stops the DR at start (`<path>: bad rate ...`). A bad
  `cluster.links` setting is logged (`the admin link setting is invalid`)
  and the previous rules stay.
- With a rate, the puller fetches 16 chunks per batch (`PACED_BATCH`) and
  sleeps to hold the rate. Without, it fetches 1,000 per batch.
- Pending snapshots are pulled by priority weights: high 6, normal 3,
  low 1.

---

## 9. The agent client

Code: `crates/soor-agent/src/client.rs`, `crates/soor-agent/src/backup.rs`,
`crates/soor-agent/src/daemon.rs`, `crates/soor-agent/src/schedule.rs`,
`crates/soor-agent/src/cli.rs`.

### 9.1 DR selection

The configuration lists DRs as `[[dr]] address = "host:port"` (the agent
port). The check refuses an empty list (``no `[[dr]]` address configured``),
a missing address and a value that is not `host:port`. A repeated address
gives a warning and is used once.

`connect_first` tries the addresses in file order. For each one it opens
TCP, runs the TLS handshake and builds the gRPC channel. The first success
wins. Failures are collected; when all fail, the error is
`cannot reach any DR: <addr>: <reason>; <addr>: <reason>`.

| Situation | Result |
|---|---|
| Connect or TLS fails (closed port, wrong root, removed DR, expired intermediate) | Next address |
| No `cluster_fingerprint` and not `insecure_dev` | Stops at once (no failover) |
| DR reached, then an RPC fails (refusal, full, catching up, skew) | The run fails; no other DR is tried in that run |

Backup and most commands use one DR per run. A restore uses every
reachable DR (9.4).

### 9.2 Timeouts

| What | Timeout | Source |
|---|---|---|
| gRPC connect (TCP + TLS) | 5 s (`CONNECT_TIMEOUT`) | `crates/soor-agent/src/client.rs` |
| Data lane TCP connect | 10 s | `crates/soor-lane/src/lib.rs` |
| Data lane QUIC connect | 10 s | same |
| QUIC keep-alive | 10 s | same |
| DR TLS handshake (all TLS ports and lane) | 10 s | `crates/soor-dr/src/peer.rs`, `crates/soor-dr/src/lane.rs` |
| DR to peer connect | 10 s | `crates/soor-dr/src/peer.rs` |
| gRPC calls after connect | No deadline | – |
| Data lane frame reads on TCP | No deadline | – |

### 9.3 Retries and backoff

The daemon (`soor run`) keeps one loop per priority group
(`crates/soor-agent/src/daemon.rs`).

| Result of a run | What the daemon does |
|---|---|
| Success | Waits for the next schedule |
| No DR reachable, offline mode `alert` | Logs `alert: no DR reachable; this run is skipped (offline mode alert)` |
| No DR reachable, offline mode `track` | Retries after backoff: `no DR reachable; changes are picked up when one returns` |
| No DR reachable, offline mode `cache` | Backs up into the local offline cache; uploads it, oldest first, at the next connection |
| Offline cache full | Retries after backoff: `alert: offline cache full` |
| DR full (`QUOTA_FULL`) | Retries after backoff: `the DR is full; changes are picked up when it has room` |
| Any other error | Logs `backup failed` and waits for the next schedule |

Backoff (`crates/soor-agent/src/schedule.rs`):

```text
wait(failures) = min(60 s × 2^(failures − 1), 15 min)     failures ≥ 1
```

The base is 60 s (`retry_base_ms`). The shift stops at 20. The cap is
15 min (`MAX_BACKOFF_MS`).

Separate from network backoff, the uploader pauses up to 30 s while host
CPU use is above `backoff_cpu_percent`, and a bandwidth throttle limits
send speed (`crates/soor-agent/src/limits.rs`).

### 9.4 Upload sessions

| Constant | Value | Source |
|---|---|---|
| `BACKUP_SESSION_MS` | 24 h, renewed by every message | `crates/soor-store/src/store.rs` |
| `SEED_SESSION_MS` | 30 days, not renewed | same |
| `MAX_BACKUP_SESSIONS` | 8 open backup sessions per agent | same |
| Seed sessions | 1 per agent | same |
| Stream sessions | 1 per database | same |

The agent stores the session ID per snapshot series. After a crash it asks
`OpenSession` to resume that ID. The DR resumes it only when the session
exists on that DR, belongs to the agent, has the same kind and has not
expired. Else it opens a new one, and the agent prints
`soor: previous session <hex> expired; starting a new one`. Chunks already
stored are found again by `HaveChunks` (deduplication), so they are not
sent twice.

---

## 10. The DR service side

Code: `crates/soor-dr/src/service.rs`, `crates/soor-dr/src/enroll.rs`,
`crates/soor-dr/src/lane.rs`, `crates/soor-dr/src/peer.rs`,
`crates/soor-dr/src/control.rs`, `crates/soor-dr/src/read.rs`,
`crates/soor-dr/src/admin.rs`, `crates/soor-dr/src/replicate.rs`.

### 10.1 Request handling

- Every store access runs on a blocking thread under one store lock
  (`with_store`).
- TLS listeners accept in a loop. Each handshake runs in its own task with
  a 10 s timeout. A failed or slow handshake is dropped silently.
- Accepted connections go to the gRPC server through a queue of 16
  (`tls_incoming`).
- Streaming replies (`GetChunks`, `LogFetch`, `GetManifest`,
  `RestorePrepare`) use small bounded channels (4 to 16 items), so a slow
  reader slows the DR's reading, not its memory.

### 10.2 `Backup` RPCs

| RPC | Who | Main checks |
|---|---|---|
| `Handshake` | Any TLS key | Role AGENT; node matches; version; records skew verdict and software version |
| `OpenSession` | Enrolled | Not catching up; skew not refused; kind 0/1/2; priority fits in a byte and is 0..2; room for the priority; session limits |
| `AbortSession` | Enrolled | Own session |
| `HaveChunks` | Enrolled | ≤ 10,000; session valid (renews it); pins present chunks to the session |
| `PutChunks` | Enrolled | One session per stream (`one PutChunks stream carries one session`); frames > 5 MiB rejected by ID; batches of 64 chunks or 16 MiB |
| `GetChunks` | Enrolled | ≤ 10,000 pointers; one `GotChunk` per pointer, `missing` when absent |
| `StageManifest` | Enrolled | ≤ 10,000 per part; one session per stream; `reset` drops earlier parts |
| `CommitSnapshot` | Enrolled | Session, IDs of 16 bytes, all chunks stored; then announces to peers |
| `StageRekey` | Enrolled | Session and pointers |
| `ListSnapshots` | Enrolled | Only own lineage: `agents list only their own snapshots` |
| `RestorePrepare` | Enrolled | Own lineage; places a 24 h hold; streams progress |
| `KeyRing` | Enrolled | Returns keys sealed to this agent after `have_key_id` |
| `UpdateCheck`, `GetUpdate` | Enrolled | See [operations](../operations.md) |
| `PendingRestores`, `ReportRestore` | Enrolled | Own restore requests only: `no such restore for this machine` |
| `RaiseAlert`, `ReportVerified` | Enrolled | Size limits; logged |

### 10.3 Refusing agents while behind

A DR refuses `OpenSession` with UNAVAILABLE
`this DR is catching up with its peers; try another DR or later` when:

- it is more than 1,000 log entries behind a peer it reached
  (`MAX_LAG`), or
- it reached a peer and has not caught up within 15 min
  (`MAX_UNSYNCED_MS`).

A DR that reaches no peer keeps serving agents.

### 10.4 Rate and connection limits

SOOR has no per-address rate limit and no global connection cap. The
limits that exist are:

| Limit | Value | Where |
|---|---|---|
| Waiting enrollments | 1,000 per DR (`too many agents are waiting for approval`) | `enroll.rs` |
| Wrong join codes | 3 per token (admin-port path) | `join.rs` |
| Join token, setup code lifetime | 15 min | `join.rs`, `admin.rs` |
| Open backup sessions | 8 per agent | `soor-store` |
| QUIC streams | 64 concurrent per connection | `lane.rs` |
| TLS handshake | 10 s | `peer.rs`, `lane.rs` |
| Admin action lifetime | ≤ 10 min, nonce used once | `soor-auth` `action.rs`, `soor-log` |
| Read grant lifetime | ≤ 10 min | `read.rs` |
| Ids per call | 10,000 | `soor-proto` |

### 10.5 Peers

- `Notify` (a hint) from a member wakes the puller at once. Otherwise it
  pulls every 120 s (`PULL_PERIOD`). A hint is never a command.
- After each committed snapshot or logged entry, the DR announces its log
  head to every current member.
- A removal is believed only when the peer sends a `DrRemoved` entry that
  names this DR and opens as a valid signed entry. Then the DR stops
  pulling and logs `alert: this DR was removed from the cluster; it stops serving peers`.
- A peer that sends a chunk copy other than the one asked for raises the
  critical alert `dr.bad_chunk`.

---

## 11. Message flows

### 11.1 Backup upload

```text
agent                                             DR
  │ connect_first (TLS, ClusterRoot) ────────────►│
  │ [EnrollStatus if cert ≤ 30 days left] ───────►│
  │ Handshake {versions, clock, software} ───────►│ skew verdict stored
  │◄── HelloReply {skew, data_port, transports,   │
  │     removed_drs} ─────────────────────────────│
  │ (REFUSE → stop: ClockRefused)                 │
  │ open data lane (TCP/kTLS, else QUIC) ────────►│ TLS, who = agent, READY
  │ per priority group:                           │
  │   OpenSession {priority, resume id} ─────────►│ new or resumed session
  │   loop over 64 MiB of plaintext:              │
  │     HaveChunks {≤10,000 ptrs, session} ──────►│ pins present chunks
  │◄──    missing_idx ────────────────────────────│
  │     lane: PUT × n (window 64 / 64 MiB) ──────►│ batch → group commit
  │◄──    ACK {key, STORED|REJECTED|FULL} × n ────│
  │     (lane failed → PutChunks over gRPC)       │
  │   catalogue chunks, then SnapshotRecord chunk (same way)
  │   StageManifest {parts of ≤10,000, reset first}►│
  │   CommitSnapshot {record, root, series, ...} ►│ checks all chunks stored
  │◄──  CommitResp {snapshot_id, committed_at} ───│ announce to peers
```

A snapshot exists only after `CommitSnapshot`. Any failure before it
leaves pinned chunks in the session. The next run resumes the session or
lets it expire after 24 h. See [backup-pipeline.md](backup-pipeline.md).

### 11.2 Restore download

```text
agent                                  DR A (first reachable)         DR B, C ... (others reachable)
  │ connect_first ───────────────────►│
  │ ListSnapshots ───────────────────►│ own lineage only
  │◄── SnapshotInfo list ─────────────│
  │ connect to every other [[dr]] ─────────────────────────────────────►│
  │ RestorePrepare {snapshot} ───────►│ 24 h hold; % here    RestorePrepare ►│
  │◄── RestoreStatus every 2 s ───────│ (pulls missing chunks from peers)  │
  │    ready | unavailable after 600 s│                                     │
  │ DRs not ready are not used: "not all of the snapshot is there (N%); not used"
  │ Handshake + open lane per ready DR│                                     │
  │ fetch: each request split over the ready DRs (≥ 16 chunks);          │
  │   lane GET (≤10,000 keys) ───────►│      lane GET ───────────────────►│
  │◄── CHUNK / MISSING ───────────────│◄── CHUNK / MISSING ───────────────│
  │   missing or failed on one DR → asked of the next DR                  │
  │   each copy: storage hash == asked hash, else error                   │
  │ every 3,600 s: RestorePrepare again (renew holds)                     │
  │ end: RestorePrepare {release: true} on each DR                        │
```

When no DR is ready: `restore: no DR has this snapshot ready`. Restore does
not check the clock verdict; only `OpenSession` does. See
[agent-platform.md](agent-platform.md) for how files are written.

### 11.3 Admin action

```text
admin CLI (throwaway TLS key)                      DR (peer port)
  │ TLS pinned to --dr-id ───────────────────────►│
  │ [PendingEnroll / PendingJoin / Members ...] ──►│ read-only helpers
  │ sign AdminAction (type, BLAKE3(payload),        │
  │   nonce, not_after ≤ 10 min)                    │
  │ Submit {type, payload, sigs, setup/join code} ►│ type allowed? DR a member?
  │                                                 │ each signature valid, fresh, unused,
  │                                                 │   for this payload; passkey counter forward
  │                                                 │ setup code / join match
  │                                                 │ trial apply on a copy of the cluster state
  │◄── SubmitResp {seq, entry} ─────────────────────│ log, announce, refresh agent cert
```

The connection proves nothing. The signatures do. See
[signed-log.md](signed-log.md).

---

## 12. Edge cases and failure behaviour

### 12.1 Configuration and start-up

| Case | What happens | The user sees | Recovery |
|---|---|---|---|
| Agent has no `cluster_fingerprint` and no `insecure_dev` | Every network command stops before connecting | ``no `cluster_fingerprint` in the configuration: set it to what `soor-dr admin ca-init` printed`` | Set it to the value `soor-dr ca init` or `soor-dr ca status` prints |
| `cluster_fingerprint` not 64 hex | Configuration check fails | ``cluster_fingerprint must be 64 hex characters (as `soor-dr ca init` prints it)`` | Fix the value |
| No `[[dr]]` | Configuration check fails | ``no `[[dr]]` address configured`` | Add a DR |
| `[[dr]]` address not `host:port` | Configuration check fails | `` `<value>` is not a host:port address`` | Fix it |
| Same DR address twice | Warning; used once | `DR address <a> listed twice` | Remove the copy |
| `transport` unknown | Configuration check fails | ``transport must be auto, tcp, quic or grpc, not `<v>` `` | Fix it |
| `lane_streams` outside 1..16 | Configuration check fails; default 4 used | `lane_streams must be 1 to 16` | Fix it |
| `--admin-listen` not loopback | DR does not start | `soor-dr: cluster: the admin service only listens on loopback` | Use a loopback address |
| A listen port in use, or no permission to bind | DR does not start | `soor-dr: <data dir>: <OS error>` | Free the port or change the flag |
| QUIC UDP bind fails | DR runs with TCP lane only | Log `data lane: no QUIC` | Free UDP port 7444 if QUIC is wanted |
| Data lane bound to loopback (default) on a real DR | DR announces port 7444; remote agents fail to open the lane | Agent log `data lane unavailable; using gRPC` | Set `--data-listen` to a reachable address; open 7444 TCP and UDP |
| Firewall or NAT maps the data port to another number | Agent connects to the announced port and fails | Same | Use the same port outside and inside |
| `links.toml` invalid | DR does not start | `soor-dr: <data>/links.toml: bad rate ...` (or `bad days`, `bad time`, `peer ... is not "*" or a node ID`, TOML errors) | Fix the file |
| `cluster.links` setting invalid | Previous rules stay | DR log `the admin link setting is invalid` | Set a valid value |
| `node.key` missing or bad | DR does not start | `... is not initialized; run `soor-dr init` first` or `<path> is not a valid node key file` | Initialise, or restore the key file |
| Admin CLI before the DR ever ran, or cannot read `admin.secret` (permissions) | No secret to send; every read error gives the same text | `peer <addr>: is the DR running? (no admin secret yet)` | Start the DR once; run the CLI as the DR's user or root |
| DR not listening on the admin port | Connect fails | `peer <addr>: is the DR running? (<error>)` | Start the DR; check `--admin` |
| Wrong admin secret | Every Admin RPC refused | `wrong admin secret` | Use the data directory of the running DR |
| Dashboard on a non-loopback address without TLS files | Dashboard does not start | `tls_cert and tls_key are required when listening beyond loopback` | Add both, or listen on loopback |

### 12.2 TLS and certificates

| Case | What happens | The user sees | Recovery |
|---|---|---|---|
| Cluster has no root CA, or DR has no intermediate yet | DR serves a self-signed certificate; agents refuse it | `cannot reach any DR: <addr>: ...` | `soor-dr ca init`, or `soor-dr ca issue` for a new DR |
| Wrong `cluster_fingerprint` | Root not found in the chain | `cannot reach any DR: ...` (the `init` test `a_dr_outside_the_cluster_root_is_not_trusted`) | Copy the fingerprint again |
| Root replaced (`ca init --replace`) | Old fingerprint no longer matches | Same | Give every agent the new fingerprint |
| DR intermediate expired | Agents refuse the DR (`not valid at this time`); agent certificates it issued also fail | `cannot reach any DR` | `soor-dr ca issue`; alert `dr.certificate_expiring` warns 60 days before |
| Intermediate has less than 30 days left | Every `EnrollStatus` near the leaf's end issues a new, short leaf (capped by the intermediate) and logs it | New `CertificateIssued` entries at each run | Renew the intermediate |
| Agent certificate expired | Chain check fails | `NOT_APPROVED`: `certificate: not valid at this time` | Run `soor enroll` (approved agents get a new certificate at once) |
| Agent certificate made by a key that is not a member's intermediate | Refused | `NOT_APPROVED`: `the certificate's issuer is not a current DR` | `soor enroll` |
| The DR that issued the agent's certificate was removed | All DRs refuse the agent; renewal only runs when 30 days or less remain | `NOT_APPROVED`: `the certificate's issuer is not a current DR` | Run `soor enroll`: it presents a self-signed certificate and gets a new one |
| Crash between writing `issuer.crt` and `node.crt` | The two files may come from different DRs | `NOT_APPROVED` at the next run | Run `soor enroll` |
| Certificate revoked by serial | Refused on every DR that folded the entry | `NOT_APPROVED`: `the certificate was revoked` | Approve again, then `soor enroll` |
| Agent revoked | Refused; `soor enroll` reports it | `enrollment: an admin revoked this machine` | An admin approves it again |
| Removed DR still running | Agents that learned it refuse its TLS; peers refuse it | Agent: next DR is used | Remove the host |
| Agent never handshaked a live DR after a removal | It still trusts the removed DR's valid chain | – | Any handshake with a current DR updates `removed-drs` |
| Client without a certificate | TLS handshake fails | Connection error | Use a SOOR client |
| Client certificate not Ed25519 | `BadEncoding` at handshake | Connection error | – |
| TLS 1.2 client | Refused | Connection error | – |
| TLS handshake not finished in 10 s | Server drops the connection | Client connect error or timeout | Check the network |
| Peer certificate with another key than `--dr-id` | Pinned check fails | `peer <addr>: ...` transport error | Use the node ID from `soor-dr cluster status` |

### 12.3 Protocol, limits and malformed input

| Case | What happens | The user sees | Recovery |
|---|---|---|---|
| Protocol versions do not overlap | Handshake refused | `VERSION_MISMATCH`: `no common protocol version` | Update the older side |
| `Hello.role` wrong for the port | Refused | `only agents are served on this port` / `only DRs are served here` | Use the right port |
| `Hello.node` not the TLS key | Refused | `node ID does not match the caller` / `node ID does not match the certificate` | – (client bug or attack) |
| gRPC message above 8 MiB | Refused by tonic | RESOURCE_EXHAUSTED or OUT_OF_RANGE from tonic | Clients split by design |
| More than 10,000 pointers | Refused | `TOO_MANY_IDS`: `at most 10000 IDs per call` | Split the call |
| Pointer not 32 + 32 bytes | Refused | `chunk must name a chunk copy (32-byte ID and 32-byte hash)` | – |
| Session, snapshot or series ID not 16 bytes | Refused | `session_id must be 16 bytes` (and so on) | – |
| No session on an agent call | Refused | `SESSION_UNKNOWN`: `a session is required` | – |
| Two sessions in one `PutChunks` or `StageManifest` stream | Refused | `one PutChunks stream carries one session` | – |
| Frame above 5 MiB in `PutChunks` | Listed in `rejected` by its header ID | Agent: `the DR rejected <n> chunks` | – (should not happen) |
| Frame shorter than a chunk header | Whole call refused | `CHUNK_INVALID`: `frame shorter than a chunk header` | – |
| Invalid chunk on the lane | `ACK` REJECTED | `the DR rejected <n> chunks` | – |
| Unknown session kind or priority | Refused | `unknown session kind`, `bad priority`, `priority must be 0, 1 or 2` | – |
| Commit before all chunks are stored | Refused | `CHUNKS_MISSING`: `<n> referenced chunks are not stored` | Upload the missing chunks; retry |
| Commit with an existing snapshot ID | Refused | `a snapshot with this ID already exists` | – |
| Lane frame type unknown or `len` above `MAX_BODY` | Server stops reading; stream closes without `ERROR` | `data lane: the DR closed the stream` → gRPC fallback | Automatic |
| Lane stream ends inside a header | Malformed | `data lane: malformed frame: stream ended inside a header` | Automatic fallback |
| Lane `ACK` for another chunk | Client aborts the lane | `data lane: ACK does not match the chunk sent` | Automatic fallback |
| Lane `GET` malformed | `ERROR` | `data lane: malformed GET` | Automatic fallback |
| Lane `PUT` from a peer DR | `ERROR` | `data lane: peers only read on the data lane` | – |
| Lane caller neither agent nor member | `ERROR` then close (QUIC: close code 1) | `data lane: <refusal text>`; then gRPC fails the same way | Enroll the agent |
| Portable disk manifest size not a multiple of 64 | Read fails | `malformed manifest` | Write the disk again |
| `seed.toml` missing a field or bad hex | Read fails | `malformed seed.toml` | Write the seed again |
| Damaged chunk file on a disk | Counted as missing; listed by seed import | `damaged, not imported: <file>` | Get the chunk again |
| Undecodable `.bin` on a disk | Read fails | `<path>: <decode error>` | Write the disk again |
| Alert too large | Refused | `alert too large` | – |
| Hostname empty, too long or with control characters | Refused | `a hostname of 1 to 255 printable characters` | The agent sends `unknown` for an empty hostname |

### 12.4 Enrollment

| Case | What happens | The user sees | Recovery |
|---|---|---|---|
| Code typed on another DR | That DR has no request with it | `no agent is waiting with that code` | Approve on the DR that `soor enroll` names |
| Two waiting agents with the same 8-digit code on one DR | `by_code` returns nothing | `no agent is waiting with that code` | Ask one agent to enroll again later, or with another DR |
| Request older than 24 h | Dropped | Agent: `enrollment: the request expired; run `soor enroll` again` | Run `soor enroll` |
| DR restarted while the agent waited | Request lost (memory only); status UNKNOWN | Same | Run `soor enroll` |
| 1,000 requests waiting | New requests refused | `too many agents are waiting for approval` | Approve or wait 24 h |
| Approved, but this DR has no intermediate | `EnrollStatus` refused | `this DR has no intermediate certificate yet` | `soor-dr ca issue` |
| DR sends a chain that does not verify, or for another key | Agent refuses to store it | `enrollment: the DR sent a bad certificate: ...` / `enrollment: the certificate is not for this machine` | Check the DR |
| Enrollment over plaintext | Refused | `enrollment needs TLS` | Use TLS |
| Licence agent limit reached | Approval refused | `<n> agents in use, the licence allows <m>: ...` or the free-tier text | Retire agents or install a licence |
| Licence released | Approvals refused | `the licence is not valid for this cluster` | Install a licence |
| Token malformed | Agent stops | `enrollment: malformed enrollment token` | Copy the whole token |
| Token unknown, revoked, expired or used up | Refused | `the token is unknown, revoked, expired or used up` | New token |
| Token from another cluster or wrong seed | Signature refused, or unknown | `the token signature is wrong` / same as above | Right token |
| Token used by a known (revoked, retired) machine | Refused | `this machine is already known; an admin must approve it` | Admin approves by code |
| Network split during token rollout | Each DR may admit up to `max_uses` | – | Revoke the token when enough machines are in |
| Token approved but status not APPROVED | Agent stops | `enrollment: the DR did not approve the token` | Run `soor enroll --token` again |
| Renewal fails during a backup | Run continues with the old certificate | Log `alert: certificate renewal failed` | Check approval and reachability; `soor doctor` |
| `EnrollStatus` during renewal returns not APPROVED | Renewal error | `enrollment: the DR no longer approves this machine` | Approve again |

### 12.5 DR join

| Case | What happens | The user sees | Recovery |
|---|---|---|---|
| Token text damaged | Refused | `soor-dr: cluster: not a join token` | Copy it again |
| Token expired (15 min) before join or while waiting | Refused | `the join token has expired` / `the join was refused or the token expired` | New token |
| DR2 already in a cluster | Refused | `this DR is already in a cluster` | Use a fresh data directory |
| DR2 has no placement seed file | Refused | `<data>/placement.seed: <OS error>` | Run `soor-dr init` again on a fresh directory |
| DR1 restarted after the token was made | Token unknown | `the join token is unknown, used or expired` | New token |
| DR1 not in a cluster or not a member | Refused | `this DR is not in a cluster` / `this DR is not a member` | Use a member |
| Wrong code on `cluster approve` (no admins) | Counted; 3 burn the token | `the code does not match any join request`; after 3: DR2 sees `the join was refused or the token expired` | New token |
| Wrong code on `admin approve-dr` | Refused; not counted | `no join request with that code` | Type the code again |
| Signed `DrJoined` differs from the request | Refused | `the signed join does not match the request` | Approve again |
| `cluster approve` after admins exist | Refused | ``the cluster has admins: approve with `soor-dr admin approve-dr` `` | Use the admin command |
| DR licence limit | Refused | `<n> DRs in the cluster, the free tier allows <m>: install a licence` | Install a licence |
| Member's log does not admit DR2 after sync | DR2 stops | `the member's log does not admit this DR` | Check the cluster status |
| DR1 unreachable | DR2 stops | `peer <addr>: ...` | Check address and port 7445 |
| Second request from the same DR2 | Replaces the first | New code printed | Use the newest code |

### 12.6 Peers and replication

| Case | What happens | The user sees | Recovery |
|---|---|---|---|
| Caller not a member | Refused | `not a member of this cluster` | Join first |
| Other cluster ID | Refused | `not the same cluster` / `the peer is in another cluster` | – |
| Peer clocks differ more than 300 s | Pull stops | DR log `clocks differ too much: not pulling` | Fix NTP |
| Peer log entry more than 300 s ahead | Entry held back, retried | DR log `log entry ahead of our clock; retrying later` | Fix NTP |
| This DR removed | It stops pulling | `alert: this DR was removed from the cluster; it stops serving peers` | Re-join with a new data directory |
| Peer sends a wrong chunk copy | Pull of that snapshot stops | Critical alert `dr.bad_chunk` | Check the peer |
| Peer lane fails | Falls back to `Cluster.GetChunks` | DR debug log | Automatic |
| No peer reachable | DR keeps serving agents alone | – | – |
| Behind by more than 1,000 entries, or 15 min after reconnect | Agent sessions refused | `this DR is catching up with its peers; try another DR or later` | Wait; or put another DR first in the agent's list |
| Pull rate limited | Batches of 16, paced | – | Change `links.toml` or `cluster.links` |

### 12.7 Agent connections and transfers

| Case | What happens | The user sees | Recovery |
|---|---|---|---|
| No DR reachable | Depends on offline mode (9.3) | `cannot reach any DR: ...` | Backoff 60 s doubling to 15 min |
| First DR reachable but refuses (catching up, skew, not approved) | Run fails; other DRs not tried in this run | The refusal text, prefixed `DR <addr>:` | Fix the cause; or reorder `[[dr]]` |
| DR full | Lane `ACK` FULL or gRPC `QUOTA_FULL` | Log `the DR is full; changes are picked up when it has room` | Add disks; backoff retries |
| Session limit (8) | `OpenSession` refused | `SESSION_LIMIT`: `session limit reached for this agent` | Sessions expire after 24 h; fewer groups |
| Session expired between runs | New session | `soor: previous session <hex> expired; starting a new one` | Automatic |
| Session from another DR | Unknown there; new session | Same message | Automatic |
| Network drops during a lane PUT | Lane error; rest of the run on gRPC | `data lane failed; continuing over gRPC` | Automatic |
| Network drops during gRPC | Run fails; nothing committed | `DR <addr>: <status>` | Next run resumes the session |
| DR stalls without closing the connection | No call deadline; the call waits | – | Restart the agent run; TCP or QUIC keep-alive ends dead links |
| Crash before `CommitSnapshot` | No snapshot; chunks pinned to the session | – | Next run resumes; dedup skips stored chunks |
| Kernel TLS available but switch fails (client) | That transport fails; next transport or gRPC | `data lane unavailable; using gRPC` | – |
| Kernel TLS switch fails (server) | That connection breaks | Same on the client | Check the kernel `tls` module |
| Cipher not supported by kernel TLS | Switch fails | Same | – |
| TCP stream reaches 64 GiB | Client opens a new stream before the next batch | – | Automatic |
| DR announces no data port | gRPC used | – | – |
| `transport = quic` against a DR in development mode | The DR offers no QUIC; the lane is skipped | `data lane unavailable; using gRPC` (reason `not offered by the DR`) | Use `tcp` or `auto` |
| Restore: no DR has the snapshot ready in 600 s | DR reports unavailable | `<addr>: not all of the snapshot is there (N%); not used`; then `restore: no DR has this snapshot ready` | Wait for replication; retry |
| Restore: one DR lacks some chunks | Asked of the next DR | Log `reading from this source failed; trying another` on errors | Automatic |
| Restore: a DR returns other bytes | Error for that source | `restore: the DR returned a different copy than the one asked for` | Another DR is tried |
| Restore: wrong number of replies over gRPC | Error | `protocol error: GetChunks returned the wrong number of chunks` | – |
| Restore of another line's snapshot | Refused | `restoring another machine's data is an admin action` | Admin read grant (`soor ui`) |
| Read grant expires during a restore | Renewed once, then retried | – | Automatic when a renew function is set |
| Read grant unknown or expired | Refused | `no such grant, or it expired` | Open a new grant |

### 12.8 Admin actions over the network

| Case | What happens | The user sees | Recovery |
|---|---|---|---|
| Entry type not submittable | Refused | `not an entry type admins submit` | – |
| DR not a member | Refused | `this DR is not a cluster member` | Use a member |
| No signature | Refused | `no admin signature` | – |
| Malformed signature | Refused | `malformed admin signature` | – |
| Signature for another payload | Refused | `the signature is for another action` | Sign again |
| Admin clock behind or ahead | Refused | `the signed action has expired` / `the signed action is valid for longer than 10 minutes` | Fix the admin machine's clock |
| Signed action sent twice | Refused | `this signed action was already used` | Sign a new one |
| Passkey counter went back | Refused | `the passkey's signature counter went back (cloned key?)` | Check the passkey |
| Entry would not apply | Refused | FAILED_PRECONDITION with the fold's reason | Fix the cause |
| Setup code wrong or expired | Refused | `a valid setup code from this DR is needed` | `soor-dr admin setup` again |
| User declines the prompt | Nothing sent | `admin: not signed` | – |

### 12.9 Platform differences

| Item | Linux | Windows | Other |
|---|---|---|---|
| Kernel TLS | Yes, when the `tls` module is loaded | No | No |
| QUIC | Yes | Yes | Yes |
| Cipher order | AES-GCM first with AES-NI/ARMv8 AES, else ChaCha20 | Same | ChaCha20 first (no detection) |
| DR | Yes | No | No |
| Agent hostname | `gethostname` | `COMPUTERNAME` | – |
| NTP hint | `timedatectl set-ntp true` | `w32tm` commands | – |

For problems not listed here, see [Troubleshooting](../troubleshooting.md).
