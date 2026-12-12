# SOOR internals

These documents explain exactly how SOOR works: formats, protocols,
algorithms, limits and failure behaviour. They are for developers,
security reviewers and operators who need more than the user guides. Each
one names the source files it describes and ends with a section "Edge
cases and failure behaviour".

The code is the final authority. When a document and the code disagree,
the code is right; please open an issue.

| Document | Contents |
|---|---|
| [Architecture](architecture.md) | Programs, crates, ports, data flow, trust, where state lives |
| [Cryptography and keys](crypto.md) | Primitives, the key ring and key file, sealing, admin keys, passkeys, the CA, release signatures, threats |
| [Backup pipeline](backup-pipeline.md) | Scan, chunking, deduplication, the catalogue format, upload and commit, restore, verify, PostgreSQL |
| [Storage on a DR](storage.md) | Disk layout, segments, erasure coding, the index, scrubbing, repair, GC, retention, deletions, exports |
| [Signed log and governance](signed-log.md) | Log entries, the clock, the fold, admin actions, roles, Quorum mode, settings, licence, audit |
| [Network and protocols](network.md) | Ports, TLS and certificates, gRPC, the data lane, enrollment, DR join, the agent client |
| [Cluster, replication and updates](cluster.md) | The DR process, membership, replication, alerts, doctor checks, updates, cold export |
| [Agent platform integration](agent-platform.md) | VSS, USN, fanotify, LVM/ZFS/Btrfs, the helper, hooks, services, metadata, `soor ui` |
| [Dashboard](dashboard.md) | Sessions, tokens, passkeys, signed actions in the browser, routes, metrics |

For error messages and what to do, see
[../troubleshooting.md](../troubleshooting.md).
