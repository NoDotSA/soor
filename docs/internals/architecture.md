# Architecture

This document shows how the parts of SOOR fit together. The other
documents in this folder describe each part in detail and list its edge
cases. For the words used here, read [../concepts.md](../concepts.md)
first.

## Parts

| Program | Crate | Runs on | Role |
|---|---|---|---|
| `soor` | `soor-agent` | Linux, Windows | The agent. It backs up and restores one machine. It also holds the admin commands that run from any computer (`soor ui`, `soor key reencrypt`). |
| `soor-helper` | `soor-helper` | Linux | Small privileged helpers for the agent: change journal (fanotify), filesystem snapshots, hooks, restores. |
| `soor-dr` | `soor-dr` | Linux | A DR node. It stores encrypted chunks, replicates them, applies the signed log and checks admin signatures. It also holds the admin commands. |
| `soor-mgmt` | `soor-mgmt` | Linux | The dashboard. It reads state from the DRs and forwards actions that admins sign. It holds no admin key. |
| `soor-server` | `soor-server` | Linux | `soor-dr` and `soor-mgmt` in one process, for home and small setups. |

Library crates:

| Crate | Contents | Details |
|---|---|---|
| `soor-core` | Chunking (FastCDC), keyed chunk IDs, compression (zstd), sealing (XChaCha20-Poly1305), the framed chunk format, the catalogue (snapshot) format, retention rules, secret files | [crypto.md](crypto.md), [backup-pipeline.md](backup-pipeline.md) |
| `soor-auth` | Node identities, TLS and the cluster CA, kernel TLS, admin key files, signed admin actions, passkeys (WebAuthn), API tokens, key files and key rings, release signatures, licences, webhook signatures | [crypto.md](crypto.md), [network.md](network.md) |
| `soor-proto` | gRPC messages, protocol versions, error codes, data lane frames, portable disk format | [network.md](network.md) |
| `soor-lane` | The data lane client (TLS, kernel TLS or QUIC) | [network.md](network.md) |
| `soor-log` | The signed per-DR log, the hybrid logical clock, and the fold that turns the log into cluster state | [signed-log.md](signed-log.md) |
| `soor-store` | DR storage: segments, erasure coding, placement, the index, scrubbing, repair, garbage collection, retention, legal deletion, rekey, index snapshots | [storage.md](storage.md) |

Dependencies point one way:

```text
soor-core  <-  soor-auth  <-  soor-log  <-  soor-store
    ^              ^             ^              ^
    |              |             |              |
soor-proto  <-  soor-lane        |              |
    ^              ^             |              |
    +--------------+------ soor-dr -------------+
                               ^
                 soor-agent ---+      soor-mgmt ---> soor-dr
                                          ^
                               soor-server (soor-dr + soor-mgmt)
```

## Ports

| Port | Listener | Who connects | Details |
|---|---|---|---|
| 7443 | DR agent service (gRPC over mutual TLS) | Agents | [network.md](network.md#1-ports-and-listeners) |
| 7444 | DR data lane (chunks outside gRPC) | Agents, other DRs | [network.md](network.md#5-the-data-lane) |
| 7445 | DR peer and control service | Other DRs, admin commands, the dashboard | [network.md](network.md) |
| 7446 | DR local admin service (loopback) | Commands on the DR itself | [network.md](network.md) |
| 8443 | Dashboard (loopback by default) | Browsers, Prometheus | [dashboard.md](dashboard.md) |

## Data flow of a backup

```text
agent                                             DR
-----                                             --
1. take a filesystem snapshot (VSS, LVM, ZFS, Btrfs) or read live files
2. scan folders; skip unchanged ones (USN journal, fanotify, file cache)
3. cut files into chunks (FastCDC)
4. chunk ID = keyed hash of the plaintext
5. ask which IDs the DR has            ----->     index lookup
6. compress + seal only the new chunks
7. send chunks (gRPC or data lane)     ----->     append to a segment buffer
                                                  seal segment, erasure-code
                                                  shards onto the data disks
8. write the catalogue (file list), sealed, as chunks too
9. commit the snapshot                 ----->     check that every chunk is
                                                  stored, record the snapshot,
                                                  run retention for the series
                                                  other DRs pull it later
```

See [backup-pipeline.md](backup-pipeline.md) for the agent side,
[storage.md](storage.md) for the DR side and [cluster.md](cluster.md) for
replication.

## Trust and authority

- **Data confidentiality** rests on the repository key ring. Only agents
  (and admins with the key file) hold it. DRs and the dashboard never do.
  See [crypto.md](crypto.md).
- **Authority** rests on admin signatures. Every change to the cluster is
  an entry in a signed log. Each DR checks every signature and applies the
  entries in the same deterministic way (the fold). No DR, and not the
  dashboard, can act for an admin. See [signed-log.md](signed-log.md).
- **Identity** rests on node keys and certificates from the cluster's own
  CA. Agents pin the cluster fingerprint. See [network.md](network.md).
- **Updates** rest on the SOOR release key. See
  [cluster.md](cluster.md#7-updates).

## Where state lives

| State | Where | Lost when | Recovered by |
|---|---|---|---|
| Encrypted chunks | DR data disks (shards) | All DRs and all exports are lost | Replication, `recover` from a cold export |
| DR index | DR data directory (redb) | The data directory is lost | Index snapshots, rebuild from the disks ([storage.md](storage.md)) |
| Signed log | Every DR | All DRs are lost | Replication between DRs |
| Repository key ring | Agents, the key file, the published copy on the DRs | Every copy and the recovery code are lost | Nothing. Keep the key file and its recovery code offline. |
| Agent file cache and sessions | Agent state directory | Any time | A full scan on the next backup; it re-uses chunks the DR has |
| Dashboard identity and tokens | Dashboard data directory | The directory is lost | `soor-mgmt init` and a new approval |

## Edge cases

Each document in this folder ends with a section "Edge cases and failure
behaviour". The user-facing summary of errors and fixes is
[../troubleshooting.md](../troubleshooting.md).
