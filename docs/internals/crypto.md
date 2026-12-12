# Cryptography and keys

This document describes every cryptographic primitive, key, file format
and check in SOOR. It is for developers, security reviewers and advanced
operators. For the user steps, read [Concepts](../concepts.md) and
[Operations](../operations.md). For the transport (TLS, kernel TLS, data
lane), read [network.md](network.md). For the signed log and its fold,
read [signed-log.md](signed-log.md).

All values in this document come from the code. Each section names the
source files.

## Contents

1. [Summary](#summary)
2. [Primitives](#primitives)
3. [Context strings](#context-strings)
4. [Key inventory](#key-inventory)
5. [The repository key ring](#the-repository-key-ring)
6. [The chunk format and sealing](#the-chunk-format-and-sealing)
7. [Signed DR chunks](#signed-dr-chunks)
8. [The key file `keyfile.soor`](#the-key-file-keyfilesoor)
9. [The key ring on an agent](#the-key-ring-on-an-agent)
10. [Key delivery to one node](#key-delivery-to-one-node)
11. [Publish, fetch and refresh](#publish-fetch-and-refresh)
12. [Key rotation](#key-rotation)
13. [Re-encryption after a leak](#re-encryption-after-a-leak)
14. [Node keys and secret files](#node-keys-and-secret-files)
15. [Admin keys and admin key files](#admin-keys-and-admin-key-files)
16. [Signed admin actions](#signed-admin-actions)
17. [The recovery admin key](#the-recovery-admin-key)
18. [Passkeys (WebAuthn)](#passkeys-webauthn)
19. [Dashboard sign-in and API tokens](#dashboard-sign-in-and-api-tokens)
20. [The cluster CA](#the-cluster-ca)
21. [Enrollment tokens and codes](#enrollment-tokens-and-codes)
22. [Release signatures and updates](#release-signatures-and-updates)
23. [Licences](#licences)
24. [Webhook signatures](#webhook-signatures)
25. [Secrets in memory and on disk](#secrets-in-memory-and-on-disk)
26. [What each party knows](#what-each-party-knows)
27. [Threats](#threats)
28. [Edge cases and failure behaviour](#edge-cases-and-failure-behaviour)

## Summary

- One **key ring** encrypts all backup data of a cluster. All agents of
  the cluster share it. Key 1 of the ring also gives the dedup key and the
  chunking seed, which never change.
- Each chunk is encrypted with XChaCha20-Poly1305. The key and the nonce
  come from the chunk ID. The same plaintext under the same ring gives the
  same bytes, so dedup works on encrypted data.
- The DRs store and check chunks but never hold the key ring. They can
  parse a chunk header without a key.
- The key ring is kept in a portable **key file** (`keyfile.soor`), locked
  by a passphrase (Argon2id) and by a printed **recovery code**. On each
  agent a second copy is sealed to the machine (DPAPI, systemd encrypted
  credential, or an owner-only file), so the service starts unattended.
- Every node (agent, DR, dashboard) has an Ed25519 **node key**. Its node
  ID is BLAKE3 of the public key.
- Admins sign actions with an Ed25519 **admin key** (in a passphrase-locked
  file) or with a **passkey**. A **recovery admin key** can add an admin
  when all are lost.
- A cluster CA (root kept offline, one intermediate per DR) certifies
  node keys for TLS between agents and DRs.
- Release binaries carry minisign-compatible signatures by the **release
  key**. Licences carry signatures by a **vendor key**. Both public keys
  are built into the binaries.

## Primitives

| Primitive | Crate | Used for | Why |
|---|---|---|---|
| XChaCha20-Poly1305 | `chacha20poly1305` | Chunk encryption; key file wraps; admin, root, vendor and release key files; key delivery | 24-byte nonce, so random nonces are safe; fast without AES hardware; one AEAD for everything |
| BLAKE3 keyed hash | `blake3` | Chunk IDs (dedup), per-chunk key and nonce, series and database IDs | Fast; a keyed hash hides content from anyone without the key |
| BLAKE3 `derive_key` | `blake3` | Derived keys from master keys; recovery wrap key; delivery key; signed chunk IDs; enrollment and join codes | Key derivation with a context string (domain separation) |
| BLAKE3 plain hash | `blake3` | Node IDs, admin IDs, storage hash of a framed chunk, root CA fingerprint, action hash, API token hash, release and vendor key IDs | Collision-resistant 32-byte digest |
| Argon2id v0x13 | `argon2` | Passphrase to wrap key (key file and all locked key files) | Memory-hard; resists GPU guessing |
| Ed25519 | `ed25519-dalek` | Node keys, admin keys, recovery admin key, root CA and intermediates, enrollment tokens, signed DR chunks, release key, vendor key | Small keys and signatures; deterministic signing |
| X25519 (from Ed25519) | `curve25519-dalek` | Key delivery to one node | Encrypt to an existing node key without a second key pair |
| ECDSA P-256 (ES256) | `p256` | Passkey assertions | Most passkeys use ES256 |
| SHA-256 | `sha2` | WebAuthn RP ID hash and client data hash; webhook HMAC | Required by WebAuthn; common for webhooks |
| HMAC-SHA256 | `hmac` | `X-Soor-Signature` of webhook bodies | Receivers can check it with any library |
| BLAKE2b-512 | `blake2` | Prehash of minisign signatures | Required by the minisign format |
| zstd 1.6.0 (pinned) | `zstd` `=0.14.5`, `zstd-sys` `=2.2.0` | Compression before encryption | The pinned, deterministic build gives the same bytes on every agent (see below) |
| TLS 1.3 | `rustls` with the `ring` provider | All node-to-node traffic | See [network.md](network.md) |
| OS random source | `getrandom` | Every key, salt, nonce, serial and token | No user-made keys |

Keys are never typed by hand and never come from a password directly.
`MasterKey::generate` takes 32 bytes from the OS random source
(`crates/soor-core/src/keys.rs`).

Test vectors in `testvectors/v1.json` fix the chunk format. An
independent Python implementation (`tools/ref/check_vectors.py`) checks
them. See [CONTRIBUTING](../../CONTRIBUTING.md).

## Context strings

Each use of a hash or a signature has its own context. The context
strings are part of the formats and never change.

| Context | Kind | Source file | Use |
|---|---|---|---|
| `soor v1 chunk-id` | `derive_key` | `soor-core/src/keys.rs` | Dedup key from master key 1 |
| `soor v1 chunk-enc` | `derive_key` | `soor-core/src/keys.rs` | Encryption key from each master key |
| `soor v1 cdc-seed` | `derive_key` | `soor-core/src/keys.rs`, `chunker.rs` | FastCDC gear seed from key 1 |
| `key`, `nonce` | keyed-hash prefix | `soor-core/src/keys.rs` | Per-chunk AEAD key and nonce |
| `soor v1 series`, `soor v1 database` | keyed-hash prefix | `soor-core/src/retention.rs` | Opaque series ID and database ID |
| `soor v1 dr-chunk-id` | `derive_key` | `soor-core/src/signed.rs` | ID of a signed DR chunk |
| `soor v1 dr-chunk\0` | signature prefix | `soor-core/src/signed.rs` | Signature of a signed DR chunk |
| `soor key id` | hash prefix | `soor-auth/src/ringfile.rs` | `master_key_id` (the repository ID) |
| `soor keyfile v1` + type byte | AEAD AAD | `soor-auth/src/ringfile.rs` | Key file entry wrap |
| `soor keyfile v1 ring` | AEAD AAD | `soor-auth/src/ringfile.rs` | Key file ring |
| `soor v1 recovery` | `derive_key` | `soor-auth/src/ringfile.rs` | Recovery code to wrap key |
| `soor v1 key file recovery code` | checksum prefix | `soor-auth/src/ringfile.rs` | Checksum of the key file recovery code |
| `soor v1 recovery code` | checksum prefix | `soor-auth/src/recovery.rs` | Checksum of the recovery admin key code |
| `soor admin key v1` | AEAD AAD | `soor-auth/src/keyfile.rs` | Admin key file |
| `soor root ca key v1` | AEAD AAD | `soor-auth/src/keyfile.rs` | Root CA key file |
| `soor vendor key v1` | AEAD AAD | `soor-auth/src/keyfile.rs` | Vendor key file |
| `soor release key v1` | AEAD AAD | `soor-auth/src/keyfile.rs` | Release key file |
| `soor v1 key delivery` | `derive_key` and AAD prefix | `soor-auth/src/delivery.rs` | Key delivery to one node |
| `soor v1 AdminAction\0` | signature prefix | `soor-auth/src/action.rs` | Admin key signature |
| `soor v1 admin-action` | hash prefix | `soor-auth/src/action.rs` | WebAuthn challenge of an action |
| `soor v1 dashboard sign-in` | hash prefix | `soor-auth/src/passkey.rs` | Sign-in challenge |
| `soor v1 passkey admin` | hash prefix | `soor-dr/src/admin_cli.rs` | ID of a passkey-only admin |
| `soor v1 enrollment token\0` | signature prefix | `soor-auth/src/token.rs` | Token signature over an agent key |
| `soor v1 enroll code` | `derive_key` | `soor-auth/src/ca.rs` | 8-digit enrollment code |
| `soor v1 join code` | `derive_key` | `soor-dr/src/join.rs` | 8-digit DR join code |
| `soor v1 licence\0` | signature prefix | `soor-auth/src/licence.rs` | Licence signature |
| `soor key ring` | DPAPI entropy | `soor-agent/src/keystore.rs` | Windows sealed ring |

## Key inventory

| Key | Type | Made by | Stored | Protected by | Holders |
|---|---|---|---|---|---|
| Master keys 1..n (the key ring) | 32 random bytes each | `soor key init`; new keys by `soor-dr admin key-rotate` | `keyfile.soor` (locked) and a sealed copy on each agent | Passphrase or recovery code; machine sealing | Every agent; admins who unlock the key file |
| File key | 32 random bytes | `soor key init` | Inside `keyfile.soor`, wrapped once per entry | Passphrase (Argon2id) or recovery code | Anyone who unlocks the key file |
| Key file recovery code | 32 random bytes, printed | `soor key init` (shown once) | Paper, offline | Physical | The owner |
| Node key | Ed25519 seed (32 bytes) | `soor init`, `soor-dr init`, first `soor-mgmt` start | `node.key` in the state or data directory | File permissions (0600 on Unix, directory ACL on Windows) | That node only |
| Admin key | Ed25519 seed | `soor-dr admin keygen` | Admin key file (`SOORADM1`) | Passphrase (Argon2id) | The admin |
| Recovery admin key | Ed25519 seed, printed | `soor-dr admin init`, `admin rotate-recovery` | Paper, offline | Physical | The owner |
| Passkey | ES256 or EdDSA, in the authenticator | The browser, at registration | The authenticator | The authenticator (user verification) | The person |
| Root CA key | Ed25519 seed | `soor-dr ca init` | Root key file (`SOORCA01`), offline | Passphrase (Argon2id) | The admin who keeps it |
| DR intermediate | The DR's node key, certified by the root | `soor-dr ca init`, `ca issue` | Certificate in the log; key is `node.key` | As the node key | That DR |
| Enrollment token key | Ed25519 seed | `soor-dr agent token-create` | Token string `soortk1-...` | Whoever holds the string | Installers |
| Release key | Ed25519 seed | Offline release tooling | Release key file (`SOORREL1`), offline | Passphrase (Argon2id) | The release signer |
| Vendor (licence) key | Ed25519 seed | Offline vendor tooling | Vendor key file (`SOORVND1`), offline | Passphrase (Argon2id) | The vendor |
| Webhook secret | 32 random bytes as 64 hex characters, or from an environment variable | `soor-dr admin alert-target-add` | Sealed to each DR node key in the log | Node keys | Every current DR; the receiver |
| API token | `soor_` + 64 hex characters | `soor-mgmt token create` (shown once) | Only its BLAKE3 hash, in `tokens.json` | Not stored | The token user |
| Dashboard session ID | 32 random bytes, hex | Sign-in | In memory on the dashboard; a cookie in the browser | `HttpOnly; Secure; SameSite=Strict` | The browser |

The public halves of the release key and the vendor key are built into the
binaries from `crates/soor-auth/release-key.pub` and
`crates/soor-auth/vendor-keys.txt`.

## The repository key ring

Source: `crates/soor-core/src/keys.rs`, `crates/soor-core/src/chunker.rs`,
`crates/soor-core/src/retention.rs`, `crates/soor-auth/src/ringfile.rs`.

### Derivation

```text
id_key    = blake3::derive_key("soor v1 chunk-id",  master_key_1)    permanent dedup key
enc_key_n = blake3::derive_key("soor v1 chunk-enc", master_key_n)    one per key_id
cdc_seed  = u64 LE of derive_key("soor v1 cdc-seed", master_key_1)[0..8]; 0 becomes 1
chunk_id  = blake3::keyed_hash(id_key, plaintext)
chunk_key = blake3::keyed_hash(enc_key_n, "key"   || chunk_id)
nonce     = first 24 bytes of the XOF of keyed_hash(enc_key_n, "nonce" || chunk_id)
series_id = first 16 bytes of keyed_hash(id_key,
              "soor v1 series" || agent_id 32 || priority 1 || canonical policy 25)
master_key_id = BLAKE3("soor key id" || master_key_1)               the repository ID
```

### Rules

- Key 1 has `key_id` 1 (`FIRST_KEY_ID`). Rotated keys have IDs 2, 3, and
  so on. `KeyRing::add_key` refuses an ID of 1 or less, or an ID that
  exists (`InvalidKeyId`).
- New chunks are sealed with the highest `key_id` (`current_key_id`).
- The dedup key `id_key` and the CDC seed always come from key 1. A
  rotation does not change chunk IDs or chunk boundaries. Dedup continues
  across rotations.
- Old keys stay in the ring, so old chunks stay readable.
- `master_key_id` names the repository. It is public: it is in the key
  file header and in the log. It does not reveal key 1.
- `MasterKey` and `KeyRing` have no `Clone` and no `PartialEq`. `Debug`
  prints `<redacted>`. All derived secrets are wiped on drop.

### Why a keyed chunk ID

The chunk ID is a keyed hash. A DR sees chunk IDs but cannot compute the
ID of a known file, so it cannot confirm that a machine holds that file.
Inside one repository, equal plaintexts have equal IDs; this is how dedup
works across all agents of the cluster.

## The chunk format and sealing

Source: `crates/soor-core/src/format.rs`, `crates/soor-core/src/seal.rs`,
`crates/soor-core/src/compress.rs`.

### Layout (format version 1, little-endian)

```text
offset size field
0      4    magic "SOOR"
4      2    version (u16) = 1
6      4    key_id (u32); 0 = signed DR chunk
10     1    kind: 0 data, 1 catalogue, 2 index snapshot, 3 log
11     32   chunk_id
43     4    plain_len (u32, uncompressed length)
47     1    compression: 0 none, 1 zstd
48     4    cipher_len (u32, ciphertext + 16-byte tag)
52     n    cipher
```

- Bytes 0..48 are the AEAD associated data (AAD). The header fields are
  authenticated: a change to `kind`, `compression`, `plain_len` or any
  other header byte makes the decryption fail.
- `cipher_len` is not in the AAD, but `parse_framed` requires
  `cipher_len == framed length - 52`.
- `storage_hash = BLAKE3(framed bytes)`. A **chunk pointer** is
  `(chunk_id, storage_hash)`, 64 bytes. Dedup, restore and cleanup always
  name one exact copy. A bad copy uploaded under another machine's chunk ID
  harms no one else.

### Limits

| Constant | Value | File |
|---|---|---|
| `HEADER_LEN` | 48 bytes | `format.rs` |
| `PREFIX_LEN` | 52 bytes | `format.rs` |
| `TAG_LEN` | 16 bytes | `format.rs` |
| `MAX_PLAIN_LEN` | 4 MiB (4,194,304 bytes), the CDC maximum | `format.rs` |
| `MAX_FRAMED_LEN` | 5 MiB (5,242,880 bytes) | `format.rs` |
| CDC minimum / average / maximum | 256 KiB / 1 MiB / 4 MiB | `chunker.rs` |
| zstd level | 3 | `compress.rs` |
| Compression kept when | `compressed * 100 <= plain * 97` (saves at least 3%) | `compress.rs` |

### Parsing without a key

`parse_framed` checks, in this order: length at least 52, length at most
5 MiB, magic, version, kind, `plain_len` at most 4 MiB, compression flag,
`cipher_len` equal to the remaining bytes and at least 16, then the length
consistency:

- `key_id` 0: kind must be index snapshot or log, compression none, and
  `cipher_len == plain_len + 96`.
- compression none: `cipher_len - 16 == plain_len`.
- zstd: `cipher_len - 16` must be a size that the 3% rule keeps.

Trailing bytes are refused. Parsing never panics. A DR uses this to check
and index chunks it cannot read.

### Sealing

`KeyRing::seal(kind, plaintext, mode)`:

1. Refuse a plaintext over 4 MiB (`PlainTooLarge`).
2. Compute `chunk_id` with the dedup key.
3. With `CompressionMode::Auto` and a non-empty plaintext, compress with
   zstd. Keep the compressed body only if it saves at least 3%.
4. Take `key_id = current_key_id()`. Build the 48-byte header.
5. Derive `chunk_key` and `nonce` for `(key_id, chunk_id)`.
6. Encrypt the body with XChaCha20-Poly1305, AAD = header.
7. Write header, `cipher_len`, ciphertext. Compute `storage_hash`.

`KeyRing::open(framed)`:

1. `parse_framed`.
2. Look up the key for `key_id` (`UnknownKeyId` if absent).
3. Decrypt with AAD = bytes 0..48 (`Decrypt` on failure).
4. Decompress into exactly `plain_len` bytes when the flag is zstd.
5. Recompute the chunk ID from the plaintext and compare it in constant
   time with the header (`ChunkIdMismatch` on failure).

### Why the nonce is safe

The key and the nonce both come from the chunk ID and the key ID. A
different plaintext gives a different chunk ID, so a different key and
nonce. The same plaintext gives the same key, nonce, body and
ciphertext. This holds only if the body (plain or compressed) is the same
for the same plaintext. Two things make sure of this:

- zstd is pinned to 1.6.0 and built deterministically
  (`crates/soor-core/tests/zstd_build.rs` checks `ZSTD_isDeterministicBuild`).
- Agents always seal with `CompressionMode::Auto`.
  `CompressionMode::Never` exists in the API but no agent code path uses
  it.

The chunk ID check at the end of `open` also means that a forged
ciphertext must decrypt to a plaintext whose keyed hash is the header ID.
A party without the dedup key cannot make one.

### Versioning

- The chunk format version is 1 (`FORMAT_VERSION`). Any other version is
  refused with `unsupported chunk format version N`.
- The kind values 0..3 and the compression values 0..1 are fixed. Other
  values are refused.
- The test vectors and the Python reference fix the byte-exact format.

## Signed DR chunks

Source: `crates/soor-core/src/signed.rs`.

DRs write index snapshots and log chunks that everyone can read but only
that DR can write. They use the same 48-byte header, with `key_id = 0`:

```text
header (48) | cipher_len u32 = payload_len + 96 | payload | signer public key 32 | signature 64
chunk_id  = derive_key("soor v1 dr-chunk-id", public key || payload)
signature = Ed25519 over "soor v1 dr-chunk\0" || header || payload
plain_len = payload length; compression = 0
```

`open_signed` checks the frame, `key_id == 0` (`NotSigned` otherwise), the
kind (index snapshot or log only), the chunk ID and the signature
(`BadSignature`). It returns the signer as BLAKE3 of the public key. The
caller decides whether that signer may write. The largest payload is
4 MiB.

## The key file `keyfile.soor`

Source: `crates/soor-auth/src/ringfile.rs`, `crates/soor-auth/src/keyfile.rs`,
`crates/soor-auth/src/recovery.rs`.

### Format

```text
magic "SOORKEY1" | version u16 LE (1) | entry count u8
entries (101 bytes each):
  type u8 (1 passphrase, 2 recovery) | salt 16
  | m_cost KiB u32 | t_cost u32 | p u32      (LE; zero for recovery)
  | nonce 24 | wrapped 48
ring_nonce 24 | ring_len u32 LE | ring ciphertext (ring_len)
master_key_id 32

wrapped = XChaCha20-Poly1305(wrap_key, nonce, aad = "soor keyfile v1" || type, file_key)
ring    = XChaCha20-Poly1305(file_key, ring_nonce, aad = "soor keyfile v1 ring",
            repeated { key_id u32 LE | reason u8 | key 32 })
passphrase: wrap_key = Argon2id(NFC(passphrase), salt, m_cost, t_cost, p), 32 bytes
recovery:   wrap_key = blake3::derive_key("soor v1 recovery", recovery secret 32)
master_key_id = BLAKE3("soor key id" || key 1)
```

- Reason byte: 0 initial (only key 1), 1 routine, 2 compromise.
- A ring entry is 37 bytes. A ring holds 1 to 65,536 keys (`MAX_KEYS`).
  Key IDs must be unique and non-zero. Key 1 must be present and must be
  the only key with reason "initial".
- A file holds at most 255 entries (the count is one byte).
- A new file has two entries: one passphrase entry and one recovery entry.
  Its size is `11 + 2 * 101 + 28 + (37 * keys + 16) + 32` bytes.

### Argon2id cost

| Parameter | Default (`Cost::default`) |
|---|---|
| Memory | 262,144 KiB (256 MiB) |
| Passes | 3 |
| Lanes | 1 |
| Output | 32 bytes |
| Salt | 16 random bytes per entry |

The cost is stored in each entry. Unlock reads it from the file. Debug
builds use 64 KiB, 1 pass, 1 lane when `SOOR_TEST_CHEAP_KDF` is set (tests
only); release builds ignore this variable.

### Passphrase rules

- 12 to 1,024 characters (Unicode scalar values, counted before
  normalisation). Otherwise: `a passphrase has 12 to 1,024 characters`.
- The passphrase is normalised to NFC before Argon2id. The same passphrase
  typed with composed or decomposed accents gives the same key.
- From the terminal, only the trailing `\r` and `\n` are removed. Spaces
  are kept. From `SOOR_KEY_PASSPHRASE`, the value is used as is.

### The recovery code

```text
32-byte secret || first 3 bytes of BLAKE3(context || secret)
  = 35 bytes = 280 bits = 56 Crockford base32 characters
  printed as 8 groups of 7, joined by "-" (63 characters)
alphabet: 0123456789ABCDEFGHJKMNPQRSTVWXYZ
```

- Context `soor v1 key file recovery code` for the key file. Context
  `soor v1 recovery code` for the recovery admin key. A code of one kind
  fails the checksum of the other kind.
- Reading accepts lower case, dashes and spaces, and the look-alikes `I`
  and `L` for `1`, `O` for `0`.
- The 24-bit checksum catches typos before any decryption.

### Unlock

`ringfile::open(file, Passphrase | Recovery)`:

1. Parse the frame. Check magic and version, then entry bounds, ring
   bounds and that no byte follows `master_key_id`.
2. For a recovery code, decode it and check its checksum first.
3. Try each entry of the matching type. Derive the wrap key, then
   decrypt the file key. A failed decryption moves to the next entry.
4. Decrypt the ring with the file key, decode it, and check that
   `master_key_id` of key 1 equals the trailing ID.

The file key is random. All entries wrap the same file key. A new key
only re-encrypts the ring (`Opened::rewrite`); the passphrase and the
recovery code are not needed again. `Opened::with_passphrase` replaces the
passphrase entry with a new salt and keeps the recovery entry.

**Security note.** `rewrite` and `with_passphrase` keep the same file
key. A person who once unlocked any copy of the key file (or who knows the
old passphrase and holds an old copy) knows the file key. That person can
open every later key file of the repository, also after a passphrase
change or a rotation. Later key files are in the log of every DR (see
[Publish, fetch and refresh](#publish-fetch-and-refresh)). See
[Threats](#threats).

### Without unlocking

`master_key_id_of(file)` reads the repository ID without a passphrase.
The CLI and the log fold use it to match key files to repositories.

## The key ring on an agent

Source: `crates/soor-agent/src/keystore.rs`, `crates/soor-agent/src/state.rs`,
`crates/soor-agent/src/doctor.rs`.

The state directory holds:

| File | Content | Secret? |
|---|---|---|
| `keyfile.soor` | The portable key file (locked) | No (locked) |
| `ring.dpapi` | Windows: `"SOORRNG1" || ring`, DPAPI, machine scope, entropy `soor key ring` | Sealed |
| `ring.cred` | Linux, root, systemd 250 or later: `systemd-creds encrypt --name=soor-ring` (TPM2 when present, else the host key) | Sealed |
| `ring.key` | Otherwise: `"SOORRNG1" || ring` in an owner-only file | **Plaintext keys** |
| `ring.updates` | Keys delivered by rotations since the ring was sealed: `len u32 LE | sealed` repeated, each still sealed to the node key | Sealed to the node key |
| `master.key` | Raw 32-byte key from before key files; read only by `soor key import` to migrate | Plaintext |
| `node.key` | The node key seed | Plaintext |

The ring is the same `Ring::encode` bytes as in the key file, after the
magic `SOORRNG1`.

### Choice of sealing

1. Windows: DPAPI with `CRYPTPROTECT_LOCAL_MACHINE` and no UI. Any process
   on the machine can call DPAPI on the blob; the protection of
   `ring.dpapi` is the state directory ACL (SYSTEM, Administrators and the
   installing user).
2. Linux: if the process runs as root and `systemd-creds --version` is 250
   or later, the ring becomes an encrypted credential. `soor install`
   adds `LoadCredentialEncrypted=soor-ring:<state>/ring.cred` to the unit.
   systemd decrypts it into the service's `CREDENTIALS_DIRECTORY` at
   start. If `systemd-creds encrypt` fails, the agent logs
   `systemd-creds encrypt failed; keeping the key ring in an owner-only file`.
3. Other systems, or the fallback: `ring.key`, mode 0600. `soor doctor`
   reports a warning: `kept in an owner-only file (no sealing on this system)`.

`keystore::store` writes the key file and the new sealed copy (each
through a `.tmp` file and a rename), then deletes the other sealed copies,
`master.key` and `ring.updates`.

### Load order

`keystore::load`:

1. If `CREDENTIALS_DIRECTORY/soor-ring` exists (started by systemd), read
   it.
2. Else use the first of `ring.dpapi`, `ring.cred`, `ring.key` that
   exists.
3. Then open each blob in `ring.updates` with the node key and add it to
   the ring.

## Key delivery to one node

Source: `crates/soor-auth/src/delivery.rs`.

New keys and webhook secrets go to one node at a time, encrypted to its
Ed25519 node key (converted to X25519):

```text
version u8 (1) | ephemeral X25519 public 32 | nonce 24 | ciphertext
shared = X25519(ephemeral secret, recipient)       all-zero result refused
key    = blake3::derive_key("soor v1 key delivery",
           shared || ephemeral public || recipient X25519 public || node ID)
ciphertext = XChaCha20-Poly1305(key, nonce, aad = "soor v1 key delivery" || node ID, plain)
```

- The ephemeral secret and the nonce are random each time. Two seals of
  the same plaintext differ.
- The node ID is in the key derivation and in the AAD. A blob for one
  node does not open with another node's key or ID.
- A delivered master key is 37 bytes of plaintext:
  `key_id u32 LE | reason u8 | key 32`. The sealed blob is 110 bytes.

## Publish, fetch and refresh

Source: `crates/soor-dr/src/lib.rs` (`KeyPublish`, `KeyRotate`),
`crates/soor-dr/src/admin_cli.rs`, `crates/soor-log/src/cluster.rs`
(`KEY_RING_UPDATED`), `crates/soor-dr/src/service.rs` (`key_ring`),
`crates/soor-agent/src/keys.rs`, `crates/soor-agent/src/cli.rs`.

### `KeyRingUpdated` log entry

```text
repository 32   master_key_id of the key file
key_id          the key file's current key
reason          0 initial, 1 routine, 2 compromise
key_file        the locked key file
keys            repeated { node ID, sealed key (delivery format) }
```

An admin signs it. The log fold accepts it only if:

- `master_key_id_of(key_file)` equals `repository`;
- with no ring yet: `key_id == 1`, `reason == 0`, no keys;
- with a ring: same repository, and either `key_id == current` with no
  keys (a new key file for the same keys), or `key_id == current + 1` with
  reason 1 or 2.

Otherwise the fold refuses it: `the key ring update does not follow the
published key ring (another repository, or not the next key ID)`.

The fold cannot open the key file. It does not check that the file holds
the key it names. The CLI checks this before it signs.

### `soor-dr admin key-publish`

1. Read the key file. Unlock it with the passphrase
   (`SOOR_KEY_PASSPHRASE` or asked), to prove it is the right file.
2. Ask the DR for the current ring info.
3. With no published ring: the file must be at key 1. With the same
   repository: the file must be at the cluster's current key. Another
   repository: refused.
4. Sign and send `KeyRingUpdated` with no keys.

Run it again after a passphrase change, so new machines fetch the new
file.

### `soor key fetch`

The agent calls `KeyRing` with `have_key_id = u32::MAX`, takes the
published key file, checks that it belongs to the same repository as the
local ring (if one exists), unlocks it with the passphrase or the
recovery code, and stores it.

### Automatic refresh

Before each backup run (and in the daemon loop before each group run),
the agent calls `KeyRing` with its current key ID. The DR answers with the
repository, the current key ID, the published key file, and every added
key above that ID **that has a sealed copy for this agent**. The agent:

1. Refuses a different repository: `the cluster's key file belongs to
   another repository than this machine's key ring`.
2. Opens each sealed key with its node key, adds it to the ring, and
   checks that the opened key ID equals the announced one.
3. Appends the sealed blobs to `ring.updates`.
4. Replaces the local `keyfile.soor` when the published one differs.
5. Logs `alert: the cluster has newer keys that were not sent to this
   machine; run `soor key fetch`` if the cluster is still ahead.

A failure only logs `could not check the cluster for new keys`. The run
continues with the ring it has.

## Key rotation

Source: `crates/soor-dr/src/lib.rs` (`KeyRotate`),
`crates/soor-dr/src/admin_cli.rs` (`rotation`),
`crates/soor-auth/src/ringfile.rs` (`Ring::rotate`),
`crates/soor-agent/src/keys.rs` (`check_cache`).

`soor-dr admin key-rotate --key-file <file> [--compromise]`:

1. Unlock the key file with its passphrase.
2. Check the cluster has this repository and is at the same current key.
3. `Ring::rotate`: add a random key with ID `current + 1` and reason
   routine (1) or compromise (2).
4. `rewrite`: re-encrypt the ring with the same file key.
5. Seal the 37-byte new key to each approved agent that the DR lists.
6. Write the new key file to `<key file>.new`.
7. Sign and send `KeyRingUpdated`.
8. Without `--request`: rename `.new` over the old file. With
   `--request` (Quorum mode): leave `.new` until the request executes.

### What "compromise" changes

Chunk pointers include the storage hash. A chunk sealed under a new key
has a new storage hash, so it never matches an old copy in `HaveChunks`.
The only place where old copies are reused without a new seal is the
agent's file cache (unchanged files keep their old pointers). The cache
rule (`check_cache`, before each backup):

- After a routine rotation, cached pointers under the current key or the
  key just before it stay valid.
- After a compromise rotation, only pointers under the current key are
  valid.
- If the cache may hold older pointers, the agent clears all caches and
  logs `file cache dropped after a key rotation: files are read and sealed
  again with the current key`. The state file `cache-key` keeps the oldest
  key ID the cache may hold.

So after `--compromise`, every new snapshot is entirely under the new
key. Old snapshots stay under old keys until re-encryption.

### What a rotation does not change

- The dedup key and the CDC seed (from key 1).
- The file key, the passphrase and the recovery code of the key file.
- Keys already delivered.

## Re-encryption after a leak

Source: `crates/soor-agent/src/rekey.rs`, `crates/soor-store/src/store/rekey.rs`,
`crates/soor-dr/src/service.rs`, `crates/soor-dr/src/replicate.rs`.

`soor key reencrypt --dr <host:port> --dr-id <id> --admin-key <file>
[--agent <id>]... [--request]` runs on a trusted machine that has the key
ring and the admin key file.

1. For each chosen machine (default: all), open a read grant (admin
   signature over `CatalogueRead`) and list its snapshots, oldest first.
2. For each snapshot, open an upload session on the DR.
3. Walk the catalogue. For each data chunk not under the current key:
   fetch it, check that its pointer matches (`WrongCopy` otherwise), open
   it, and seal it again with the current key. A memo maps old copies to
   new copies across snapshots.
4. Rebuild every tree chunk, content list and the snapshot record (with
   `key_id` set to the current key). A database log segment is rebuilt
   the same way.
5. If the new root and record equal the old ones, abort the session (the
   snapshot is already under the current key).
6. Upload, stage the full chunk list (`StageManifest`, then
   `StageRekey`). The DR checks that every chunk is stored and that the
   list holds the new root and record. It returns `(hash, count)` of the
   sorted, deduplicated list.
7. Sign and send `SnapshotRekeyed` (snapshot ID, new root and record,
   list hash and count, key ID, staging DR). With `--request`, it becomes
   a Quorum request.
8. Each DR swaps the snapshot when the entry arrives: the staged list
   must match the hash and count; other DRs fetch the list and chunks from
   the staging DR.

After the swap, old copies are unreferenced and go through garbage
collection. **On an immutable DR, the old copies stay pinned (table
`kept_copies`) while the DR stays immutable.** The leaked key still opens
those copies on that DR.

Constants: a staged list waits at most 30 days (`REKEY_STAGED_MS`) for its
swap.

Because sealing is deterministic, a second run seals the same plaintext
to the same bytes. The DR already has them, so a rerun does not upload
them again.

## Node keys and secret files

Source: `crates/soor-core/src/node.rs`, `crates/soor-core/src/secret_file.rs`,
`crates/soor-dr/src/identity.rs`, `crates/soor-agent/src/state.rs`.

- A node key is an Ed25519 key pair. The file `node.key` holds the 32-byte
  seed. The node ID is BLAKE3 of the 32-byte public key.
- `secret_file::create` opens with `create_new` (never overwrites), mode
  0600 on Unix, writes, and calls `sync_all`. On Windows the file inherits
  the directory ACL.
- `secret_file::read` refuses any size other than 32 bytes: `secret file
  must hold exactly 32 bytes`. The DR reports `<path> is not a valid node
  key file`.
- The agent state directory is mode 0700 on Unix. On Windows `icacls`
  removes inheritance and grants full control to SYSTEM
  (`S-1-5-18`), Administrators (`S-1-5-32-544`) and the installing user.
- The node key signs TLS handshakes, signed DR chunks and DR log entries,
  and opens delivered keys and webhook secrets.

## Admin keys and admin key files

Source: `crates/soor-auth/src/keyfile.rs`, `crates/soor-dr/src/admin_cli.rs`.

```text
magic 8 | salt 16 | m_cost u32 LE | t_cost u32 LE | p u32 LE | nonce 24 | wrapped 48 | id 32
wrap_key = Argon2id(NFC(passphrase), salt, params), 32 bytes
wrapped  = XChaCha20-Poly1305(wrap_key, nonce, aad, Ed25519 seed)
id       = BLAKE3(public key)
total    = 140 bytes
```

| File | Magic | AAD | Passphrase variable |
|---|---|---|---|
| Admin key | `SOORADM1` | `soor admin key v1` | `SOOR_ADMIN_PASSPHRASE` |
| Root CA key | `SOORCA01` | `soor root ca key v1` | `SOOR_ROOT_PASSPHRASE` |
| Vendor key | `SOORVND1` | `soor vendor key v1` | (offline tooling) |
| Release key | `SOORREL1` | `soor release key v1` | (offline tooling) |

- A distinct magic and AAD keep the files from being used for each other.
  An admin key file given as a root key file fails with
  `malformed not a root CA key file`.
- Unlock checks the length (exactly 140 bytes) and the magic, decrypts,
  and checks that the seed gives the stored ID
  (`malformed key file does not match its ID`).
- `admin_of(file)` reads the admin ID without the passphrase.
- `keyfile::create` writes with `create_new` and mode 0600 on Unix.
- An admin ID is BLAKE3 of the Ed25519 public key. A passkey-only admin
  has the ID `BLAKE3("soor v1 passkey admin" || first credential ID)`.

## Signed admin actions

Source: `crates/soor-auth/src/action.rs`, `crates/soor-log/src/cluster.rs`,
`crates/soor-dr/src/admin_cli.rs`.

```text
AdminAction (protobuf, canonical encoding):
  action_type   string        the log entry type it authorises
  target        bytes
  params        32            BLAKE3 of the authorised entry's payload
  requester     32            admin ID
  nonce         16            random
  not_after_ms  u64

admin key:  Ed25519 over "soor v1 AdminAction\0" || action bytes
passkey:    WebAuthn assertion with challenge = BLAKE3("soor v1 admin-action" || action bytes)
action hash = BLAKE3(action bytes)
```

- `Action::decode` refuses any encoding that is not the canonical one
  (`malformed admin action is not canonical`). The signed bytes and the
  re-encoded bytes are always the same.
- `params` binds the action to the exact entry payload. `authorises`
  checks the type and the payload hash.
- For an admin key, the public key in the assertion must hash to
  `requester` (`the action is not signed by its requester`).
- For a passkey, the credential must be registered; its owner must be the
  requester.

### Time and replay

| Check | Value | Where |
|---|---|---|
| Lifetime the CLI asks for | 5 minutes (`LIFETIME_MS`) | `soor-dr/src/admin_cli.rs` |
| Longest lifetime | 10 minutes (`MAX_LIFETIME_MS`); `Action::new` caps it | `soor-auth/src/action.rs` |
| Admission: expired | `not_after_ms <= now` gives `the signed action has expired` | `check_fresh` |
| Admission: too long | `not_after_ms - now > 10 min + 1 s` gives `the signed action is valid for longer than 10 minutes` | `check_fresh` |
| Admission: nonce | `(requester, nonce)` used before gives `this signed action was already used` | `Cluster::admissible` |
| Admission: passkey counter | A non-zero counter not above the highest seen gives `the passkey's signature counter went back (cloned key?)` | `Cluster::admissible` |
| Fold: late entry | The entry's HLC wall time must be at most `not_after_ms + 5 min` (`SKEW_MS`) | `Cluster::authorised` |
| Fold: duplicate | The same action hash applies once (`this signed action was already applied`) | `Cluster::authorised` |

Freshness and nonces are checked by the DR that admits the action, on its
own clock. Replaying a log does not check the clock again. See
[signed-log.md](signed-log.md).

## The recovery admin key

Source: `crates/soor-auth/src/recovery.rs`, `crates/soor-dr/src/lib.rs`,
`crates/soor-log/src/cluster.rs`.

- `soor-dr admin init` makes a random Ed25519 key, puts its public key in
  `AdminsInitialized`, and prints the seed once as a 56-character code
  (context `soor v1 recovery code`).
- `soor-dr admin recover --recovery-code <code> --public-key <hex> --name <n>`
  signs a `RecoveryKeyUsed` entry with it. The fold accepts the recovery
  key only for this entry type. It adds an admin, and every admin is
  alerted.
- In Quorum mode, the recovery key may only create a request for
  `RecoveryKeyUsed`, and that request runs only after the slow track.
- `soor-dr admin rotate-recovery` (signed by an admin) replaces the public
  key and prints the new code once.

## Passkeys (WebAuthn)

Source: `crates/soor-auth/src/passkey.rs`, `crates/soor-auth/src/webauthn.rs`.

### Registration

`from_registration(attestation_object, client_data_json, rp_id, origin)`:

- Client data `type` must be `webauthn.create` and `origin` must equal the
  dashboard's configured origin.
- The attestation object is parsed with a small CBOR reader: nesting at
  most 16, arrays and maps at most 1,024 items.
- `authData`: RP ID hash = SHA-256(rp_id); the attested-credential flag
  (0x40) must be set; user present (0x01) and user verified (0x04) must
  both be set.
- The COSE key must be ES256 (-7, x and y 32 bytes each, stored as an
  uncompressed SEC1 point) or EdDSA (-8, 32 bytes). Other algorithms:
  `only ES256 and EdDSA passkeys`.
- Attestation is "none". The passkey becomes trusted only when an admin
  signs the log entry that adds it (`AdminAdded` or `UserAdded`).

### Assertion

`webauthn::verify(cred, assertion, challenge)` checks:

1. Client data `type` is `webauthn.get`.
2. Client data `challenge` (base64url) equals the expected challenge.
3. Client data `origin` equals the registered origin.
4. Authenticator data is at least 37 bytes, its RP ID hash matches, and
   the UP and UV flags are set.
5. The signature over `authenticatorData || SHA-256(clientDataJSON)` is
   valid (ES256 DER or EdDSA).

It returns the signature counter. The origin is written by the browser,
not the authenticator. It protects against phishing sites, not against
malware on the admin's machine.

## Dashboard sign-in and API tokens

Source: `crates/soor-auth/src/passkey.rs`, `crates/soor-mgmt/src/dash.rs`,
`crates/soor-mgmt/src/lib.rs`.

### Passkey sign-in

```text
challenge = BLAKE3("soor v1 dashboard sign-in" || management node ID 32
                   || not_after_ms u64 LE || nonce 16)
```

- `not_after_ms` is now plus 12 hours (`SESSION_MS`). A proof is refused
  when expired or when it is valid for longer than 12 hours.
- The nonce is one-time: the dashboard removes it at the first finish
  (`unknown or used sign-in`).
- The dashboard looks up the person in the cluster view; the passkey must
  belong to a principal (`this passkey belongs to no user of the cluster`).
- The session ID is 32 random bytes (hex) in the cookie
  `soor_session` with `HttpOnly; Secure; SameSite=Strict; Path=/`.
- The dashboard keeps the assertion as the session proof. A DR checks the
  same proof again (with the management node ID from TLS) before it logs
  a read in that person's name.
- Every 5 minutes (`RECHECK_MS`) the dashboard looks the person up again.
  A removed person is signed out. A changed role takes effect.
- Sessions live only in memory. A dashboard restart signs everyone out.

### Admin actions in the dashboard

The dashboard builds the action and its challenge. The admin's passkey
signs in the browser. A DR verifies the assertion before it logs the
entry. The dashboard never holds a signing key and cannot sign actions.

### API tokens

- `soor-mgmt token create` makes `soor_` + hex of 32 random bytes. It
  prints the token once.
- `tokens.json` stores the name, the role (viewer, auditor or admin), the
  creation time and `BLAKE3(token trimmed)` as hex. It is written through
  a `.tmp` file with mode 0600 on Unix.
- A request carries the token as `Authorization: Bearer <token>` or in the
  cookie `soor_token` (set by `POST /login`, `HttpOnly; Secure;
  SameSite=Strict`). The hash comparison is constant-time.

## The cluster CA

Source: `crates/soor-auth/src/ca.rs`, `crates/soor-auth/src/tls.rs`,
`crates/soor-dr/src/ca_cli.rs`.

| Certificate | Signed by | Key certified | Validity | Constraints |
|---|---|---|---|---|
| Root | Itself (root key) | Root key | 10 years | CA, path length 1, keyCertSign, cRLSign |
| Intermediate (one per DR) | Root key | The DR's node key | 2 years, never past the root | CA, path length 0 |
| Leaf (agents) | The DR's node key | The agent's node key | 1 year, never past the intermediate | Not a CA |

- All keys are Ed25519 (OID 1.3.101.112). Other key types are refused.
- Serials are 16 random bytes with the high bit clear.
- Renewal reminders: intermediates 60 days, leaves 30 days before expiry.
- The fingerprint that agents get is `BLAKE3(root certificate DER)`.
- SOOR checks signatures, validity times, the CA flag and the keys. Names
  and extensions are for other tools only. Who may act is decided by the
  log (membership, approvals, revocations).
- `soor-dr ca init` writes the root key file **before** it sends the root,
  so the cluster never has a root without a key holder.

TLS trust (details in [network.md](network.md)):

- DR to DR and admin commands: pinned to the node ID. The handshake
  signature is checked against the key in the certificate.
- Agent to DR: the DR presents its intermediate and the root. The agent
  accepts it when the root's BLAKE3 is the configured fingerprint, the
  intermediate is signed by it and valid now, and the DR is not removed.
- TLS 1.3 only. AES-GCM first when the CPU has AES instructions,
  ChaCha20-Poly1305 first otherwise.

## Enrollment tokens and codes

Source: `crates/soor-auth/src/token.rs`, `crates/soor-auth/src/ca.rs`,
`crates/soor-dr/src/join.rs`.

- An enrollment token is an Ed25519 key pair plus a 16-byte ID. The
  string is `soortk1-` + base32 (no padding) of `ID || seed` (48 bytes).
  The prefix and the base32 are case-insensitive.
- The log holds only the token's public key. The enrolling agent signs
  `"soor v1 enrollment token\0" || token ID || agent public key`. Each DR
  checks that signature. No DR ever sees the token seed.
- The enrollment code is 8 digits:
  `u64 LE of derive_key("soor v1 enroll code", DR ID || agent ID)[0..8] mod 10^8`.
  The DR and the agent both show it. A match proves the agent reached this
  DR.
- The DR join code is 8 digits from the join token's 16-byte secret and
  both DR node IDs (context `soor v1 join code`). A join token lasts 15
  minutes and burns after 3 wrong codes. DR1 keeps only the secret's
  hash. See [cluster.md](cluster.md).

## Release signatures and updates

Source: `crates/soor-auth/src/release.rs`, `crates/soor-agent/src/update.rs`,
`crates/soor-dr/src/admin_cli.rs`.

### Format (minisign-compatible)

```text
untrusted comment: <anything>
base64("ED" | key_id 8 | Ed25519(BLAKE2b-512(file)) 64)     ("Ed": over the file itself)
trusted comment: <text>
base64(Ed25519(signature 64 || trusted comment text) 64)
```

- Public key line: base64 of `"Ed" | key_id 8 | key 32` (42 bytes).
- A release key ID is the first 8 bytes of BLAKE3 of its public key.
- For updates, the trusted comment is exactly
  `soor-update component=<c> version=<v> platform=<os>-<arch> blake3=<hex>`.
  A signature cannot move to another component, version, platform or
  file.
- Release builds trust only the keys in `release-key.pub`. Debug builds
  also trust a fixed test key (seed `0x5e` repeated).

### Checks

- `soor-dr admin update-publish` verifies the signature and the trusted
  comment before it signs `UpdatePublished`. The log fold refuses an
  update not signed by the release key for what it names.
- An agent downloads at most the announced size (at most 512 MiB,
  `MAX_BINARY`), then checks the signature, the exact trusted comment and
  the BLAKE3 of the bytes.
- `install_staged` (the privileged start step) checks the staged file
  again, checks that the version is newer than the running one, and
  deletes the staged files whatever the result.
- Install keeps the old binary as `<exe>.prev`. Rollback is refused once
  `cluster.formats` changed since the install.

## Licences

Source: `crates/soor-auth/src/licence.rs`, `crates/soor-log/src/cluster.rs`.

- `LicenceFile { signature, payload, vendor_key_id }`. The signature is
  Ed25519 over `"soor v1 licence\0" || payload`. The payload is checked
  before it is parsed and is never re-encoded.
- A vendor key ID is the first 4 bytes (LE) of BLAKE3 of the public key.
  Lines in `vendor-keys.txt` whose ID does not match their key are
  skipped.
- Refusals: unknown vendor key, bad signature, format version 0 or above
  1, a critical feature this build does not know (known:
  `quorum_mode`, `max_workstations`, `support_tier`), another cluster ID,
  a licence ID that is not 16 bytes.
- The fold refuses a licence issued before the installed one.
- Standing: valid before `expires_ms`; grace for 30 days after; then
  expired. Expired, released or absent: the free tier (3 agents, 2 DRs,
  no Quorum mode). A lapsed licence never switches Quorum mode off.
- Debug builds also trust a test vendor key (seed `0x7e` repeated, ID
  9,999).

## Webhook signatures

Source: `crates/soor-auth/src/webhook.rs`, `crates/soor-dr/src/alerts.rs`,
`crates/soor-dr/src/admin_cli.rs`.

- Each POST carries `X-Soor-Signature: hex(HMAC-SHA256(secret, body))`.
  `verify` compares in constant time.
- The secret is 32 random bytes printed as 64 hex characters; the HMAC
  key is those 64 ASCII characters. Or the secret comes from the
  environment variable named by `--secret-env`.
- The log holds the secret sealed to each current DR node key (delivery
  format) and `BLAKE3(secret)`. A DR opens its copy and checks the hash.
  The lowest-ID member that holds the secret seals it to members that
  joined later (`AlertSecretShared`).
- HTTPS uses the operating system's root store. Plain HTTP is allowed only
  to a loopback address. Timeout: 15 seconds per POST.

## Secrets in memory and on disk

- Secrets in memory use `zeroize`: `Secret32`, `MasterKey`, the key ring,
  Argon2 output, file keys, recovery secrets, decrypted rings, seeds and
  passphrases read by the CLI (`Zeroizing<String>`). BLAKE3 hasher states
  that held key material are wiped too.
- DPAPI output is copied, then the DPAPI buffer is overwritten with zeros
  and freed.
- Secret types have redacted `Debug` output (`MasterKey(<redacted>)`,
  `NodeKey(<redacted>)`, `Ring(keys [1, 2])`).
- Secret files are created with `create_new`, so a second run never
  overwrites a key.
- Secrets in environment variables: `SOOR_KEY_PASSPHRASE`,
  `SOOR_KEY_RECOVERY`, `SOOR_ADMIN_PASSPHRASE`, `SOOR_ROOT_PASSPHRASE`.
  Use them only in automation that protects its environment.
- `soor-dr admin recover` takes the recovery code on the command line
  (`--recovery-code`). It can stay in the shell history and is visible in
  the process list while the command runs.

## What each party knows

| Party | Knows | Does not know |
|---|---|---|
| Agent | Its node key; the full key ring (all master keys) of the repository; the locked key file; its certificate; the cluster fingerprint | Admin keys; other nodes' keys; the passphrase (after setup); the root CA key |
| DR | Its node key (also its intermediate key); every framed chunk; chunk IDs, `plain_len`, kind, compression flag and `key_id` of each chunk; sizes and times of uploads; opaque series IDs; the log (admin public keys, passkey public credentials, token public keys, the locked key file, sealed keys, the licence); webhook secrets (it can open its sealed copy) | The key ring; plaintext; file names; any admin, root, recovery, release or vendor private key |
| Dashboard (`soor-mgmt`) | Its node key; API token hashes; session proofs in memory; what DRs show it (the cluster view) | Any signing key of an admin; the key ring; plaintext |
| Admin | Their admin key file and passphrase; maybe the root key file and the recovery admin code; for `soor key reencrypt` or `soor ui`, a machine with the key ring | Other admins' keys |
| Network observer | Endpoints, sizes and timing of TLS 1.3 traffic | Anything inside TLS |
| Release signer / vendor | Release key / vendor key | Any cluster key |

Note: every agent of a cluster holds the same key ring. The separation
between machines is not cryptographic. A DR serves a chunk to any
approved agent that names its exact 64-byte pointer
(`get_chunks` in `crates/soor-dr/src/service.rs`).

## Threats

| Attacker | Gets | Does not get |
|---|---|---|
| Steals a DR disk or a whole DR (no key file passphrase) | Encrypted chunks and their headers: chunk IDs, exact `plain_len` per chunk, compressed or not, key ID, kinds; the dedup pattern (which machines share which chunks); the locked key file; the log; the DR node key, so it can act as that DR until an admin removes it | Plaintext, file names, the key ring; it cannot change cluster rules (control entries need admin signatures) |
| Runs a hostile DR | It can refuse, delete or withhold chunks, or serve wrong bytes | Undetected changes: `open` checks the AEAD tag and the chunk ID; the pointer's storage hash names the exact copy |
| Watches or changes network traffic | Sizes and timing | Content; it cannot impersonate a node (TLS 1.3, pinned node IDs or the cluster root) |
| Takes over one agent | The full key ring, so every chunk it can fetch from any machine of the repository; its node key | Admin keys; the right to approve itself again after a revocation |
| Learns the key file passphrase and holds a copy of the key file | The file key and the ring at that time | Nothing more **only if** it never gets a later key file. Later key files keep the same file key and are in every DR's log and on every agent |
| Learns the recovery code of the key file | As above (opens the key file) | — |
| Steals an admin key file | Nothing without the passphrase; Argon2id at 256 MiB per guess | — |
| Steals an admin key file and its passphrase | Signs actions as that admin (within Quorum rules) until another admin removes it | The key ring (admins do not hold it by default) |
| Steals the recovery admin code | Can add an admin; every admin is alerted; in Quorum mode only after the slow track | Other actions |
| Clones a passkey | Signs as that person | Repeat use is detected when the counter is non-zero and goes back |
| Phishing site for the dashboard | Nothing: the origin and the RP ID hash are checked | — |
| Takes over the dashboard | Shows wrong data; replays nothing (nonces, proofs bound to its node ID) | Cannot sign actions; holds no keys |
| Steals an API token | The views and actions of its role on that dashboard | Admin signatures; tokens are not stored in clear |
| Steals the root CA key file and passphrase | Can issue intermediates for keys it chooses; the log still decides membership | — |
| Pushes a fake update | Nothing: signature, trusted comment and BLAKE3 must match the release key | — |
| Forges a licence | Nothing without the vendor key | — |
| Reads one webhook body | The event | The secret (HMAC) |

After a suspected key leak: revoke the leaking agent, rotate with
`--compromise`, then run `soor key reencrypt` (see
[Operations](../operations.md)). Limits of this procedure:

- Immutable DRs keep the old copies pinned while they stay immutable.
- The key file keeps its file key. Someone who knows the old passphrase
  (or the recovery code) and gets any later key file can open the new key.

## Edge cases and failure behaviour

Agent errors from the key ring show as `key: <message>`. DR admin command
errors show as `admin: <message>`. Error texts below are quoted from the
code. `soor-auth` errors of the form `Malformed(x)` print as
`malformed x`.

### Chunks: invalid or hostile input

| Case | What happens | Error text | Recovery |
|---|---|---|---|
| Framed chunk shorter than 52 bytes | Refused before any parsing | `framed chunk is truncated` | Fetch the chunk from another DR |
| Framed chunk longer than 5 MiB | Refused | `framed chunk lengths are inconsistent` | — |
| Wrong magic | Refused | `bad magic bytes` | — |
| Version not 1 | Refused | `unsupported chunk format version N` | Upgrade the reader |
| Unknown kind or compression | Refused | `unknown chunk kind N`, `unknown compression flag N` | — |
| `plain_len` above 4 MiB | Refused before any allocation | `plaintext length N exceeds the maximum chunk size` | — |
| `cipher_len` does not match, or zstd flag on a body that did not save 3%, or trailing bytes | Refused | `framed chunk lengths are inconsistent` | — |
| Any flipped byte in header or ciphertext | AEAD fails | `chunk failed authentication` | Restore uses another copy; scrubbing repairs |
| Header `key_id` not in the ring | Refused | `no key with key_id N in the key ring` | `soor key fetch` to get newer keys |
| Chunk from another repository | AEAD fails | `chunk failed authentication` | — |
| zstd body does not give exactly `plain_len` bytes | Refused | `chunk failed to decompress` | — |
| Plaintext does not match the header ID | Refused | `decrypted plaintext does not match its chunk ID` | — |
| Stored bytes are not the requested copy | Refused | `the stored bytes are not the copy that was asked for` | — |
| Sealing a plaintext above 4 MiB | Refused | `plaintext length N exceeds the maximum chunk size` | The chunker never makes one |
| Empty plaintext | Sealed without compression; ciphertext is the 16-byte tag | — | — |
| Signed chunk with `key_id` not 0 given to `open_signed` | Refused | `chunk is not a signed DR chunk` | — |
| Signed chunk with wrong kind | Refused | `expected a IndexSnapshot chunk, found ...` | — |
| Signed chunk with changed payload, ID or signature | Refused | `decrypted plaintext does not match its chunk ID` or `signed chunk has a bad signature` | — |
| OS random source fails | Key generation stops | `the operating system's random source failed` | Fix the system |

### Key file: unlock and format

| Case | What happens | Error text | Recovery |
|---|---|---|---|
| Wrong passphrase | Each passphrase entry fails | `key: wrong passphrase` (agent), `admin: key file: wrong passphrase` (DR) | Try again, or use `--recovery` |
| Passphrase under 12 or over 1,024 characters | Refused before Argon2id, also on unlock | `a passphrase has 12 to 1,024 characters` | Type the right passphrase |
| The two new passphrases differ | Refused | `key: the passphrases differ` | Run again |
| Recovery code with a typo | Checksum fails before decryption | `malformed recovery code checksum (typo?)` | Check the printed code |
| Recovery code with the wrong length | Refused | `malformed a recovery code has 56 characters` | — |
| Character outside the alphabet | Refused | `malformed recovery code character` | `I`, `L`, `O`, dashes and spaces are accepted |
| Recovery admin code given for a key file (or the reverse) | Checksum context differs | `malformed recovery code checksum (typo?)` | Use the right code |
| Valid code of another key file | Decryption fails | `wrong passphrase` | Use this file's code |
| Not a key file (wrong magic) | Refused | `malformed not a key file` | — |
| Version not 1 | Refused | `malformed key file version (a newer SOOR wrote it?)` | Upgrade SOOR |
| Truncated or extended file | Refused | `malformed key file` or `malformed key file length` | Use an intact copy |
| Ring decrypts but `master_key_id` differs | Refused | `malformed key file does not match its ID` | Use an intact copy |
| Ring ciphertext damaged | Refused after the file key opens | `malformed key file ring` | Use an intact copy |
| Ring empty, not a multiple of 37 bytes, over 65,536 keys | Refused | `malformed key ring` | — |
| Duplicate or zero key ID; key 1 not "initial" | Refused | `malformed key ring IDs` | — |
| No key 1 | Refused | `malformed key ring without key 1` | — |
| Unknown reason byte | Refused | `malformed key ring reason` | — |
| File without a passphrase entry, unlocked by passphrase | Refused | `malformed key file has no passphrase entry` | Use `--recovery` |
| More than 255 entries | Refused on write | `malformed too many key file entries` | — |
| Very large `m_cost` in an entry (damaged or hostile file) | Unlock uses the cost from the file: high memory use, or the Argon2 call fails | `malformed argon2 parameters` (if refused) | Use an intact copy |
| Unlock is slow | Argon2id at 256 MiB and 3 passes per passphrase entry tried | — | Expected |

### Key ring on the agent

| Case | What happens | Error text | Recovery |
|---|---|---|---|
| No sealed ring | Backup and key commands stop | `no master key at <state>/keyfile.soor; run `soor key init` on the first machine and `soor key import` on the others` | `soor key import` or `soor key fetch` |
| `soor key init` with a ring or key file present | Refused | `<state>/keyfile.soor already exists` | Use `import` or `fetch` |
| `soor key import` with a ring present | Refused | `<state>/keyfile.soor already exists` | — |
| `soor key import` of a raw 32-byte file | Becomes key 1 of a new key file; a new recovery code is printed | `turned the raw master key into a key file` | Store the new code |
| Crash during `soor key init` after the key file is written and before the code is printed | `keyfile.soor` exists; no recovery code was shown; maybe no sealed ring | `init` refuses again (`already exists`) | With no backups yet: delete `keyfile.soor` and run `init` again |
| Sealed copy damaged (no `SOORRNG1`) | Load fails | `key: the sealed key ring is damaged` | `soor key import --from <key file>` |
| Sealed ring bytes invalid | Load fails | `key: the sealed key ring: malformed key ring ...` | As above |
| `ring.cred` read by a non-root process outside the service | `systemd-creds decrypt` fails | `key: the key ring is sealed with systemd credentials: run this as root, or through the soor service` | Run as root |
| `ring.dpapi` found on Linux (copied state) | Refused | `key: the key ring is sealed with Windows DPAPI (machine) on another system` | Import the key file |
| DPAPI blob from another Windows machine | DPAPI fails | `key: DPAPI: <OS error>` | Import the key file |
| systemd older than 250, not root, or `systemd-creds encrypt` fails | Falls back to `ring.key` | `systemd-creds encrypt failed; keeping the key ring in an owner-only file` (log) | Upgrade systemd, run `soor key import` again as root, then `soor install` |
| New `ring.cred` while the service runs | The service keeps the credential it got at start | `run `soor install` again so the service receives the credential` | Restart the service |
| `ring.updates` damaged | Load fails | `key: the key ring updates file is damaged` | `soor key fetch` (re-seals the full ring and deletes `ring.updates`) |
| `node.key` missing or replaced while `ring.updates` exists | Delivered keys do not open | `key: malformed key delivery (not for this node, or damaged)`, or an I/O error that names `ring.updates` | `soor key fetch` |
| Delivered key with a different key under an existing ID | Refused | `key: malformed a different key with the same key ID` | Investigate; `soor key fetch` |
| Delivered key plaintext not 37 bytes or bad reason | Refused | `key: a delivered key is malformed` | — |
| DR sends key N labelled as key M | Refused | `key: the DR sent key N as key M` | Investigate the DR |
| Cluster has another repository's key file | Refresh and fetch refuse | `key: the cluster's key file belongs to another repository than this machine's key ring` | Check the cluster and the machine |
| No key file published | `soor key fetch` fails | `key: no key file is published in this cluster (`soor-dr admin key-publish`)` | Publish it |
| Machine approved after a rotation | Gets no sealed key; refresh logs `alert: the cluster has newer keys that were not sent to this machine; run `soor key fetch`` | — | `soor key fetch` |
| DR unreachable during refresh | Logs `could not check the cluster for new keys`; the run uses the ring it has | — | Automatic at the next run |
| `ring.updates` grows | One blob (110 bytes) per delivered key, until the next `store` | — | `soor key fetch` re-seals |
| Windows ACL cannot be set | Setup stops | `cannot restrict access to <path>: <message>` | Run as an administrator |

### Passphrase change and publication

| Case | What happens | Error text | Recovery |
|---|---|---|---|
| `soor key passphrase` | New passphrase entry (new salt); recovery entry and file key unchanged; ring re-sealed | `passphrase changed; copies of the old key file elsewhere still open with the old one` | — |
| Passphrase changed but not published | The next refresh replaces the local `keyfile.soor` with the published one (old passphrase), because it differs | — | Run `soor-dr admin key-publish` right after the change |
| `key-publish` of a file with rotated keys to a cluster with none | Refused | `admin: this key file already has rotated keys; publish needs the first key file` | Publish key 1's file |
| `key-publish` or `key-rotate` with an out-of-date file | Refused | `admin: the cluster's key ring is at key N, this key file at key M: use the current key file` | `soor key fetch` on an agent and use its `keyfile.soor` |
| `key-publish` of another repository | Refused | `admin: the cluster already has another repository's key file` | — |
| `key-rotate` before any publication | Refused | `admin: publish this key file first (`soor-dr admin key-publish`)` | Publish first |
| Fold gets a key ID that skips, repeats with keys, or names another repository | Entry refused | `the key ring update does not follow the published key ring (another repository, or not the next key ID)` | — |
| Fold gets a key file whose ID differs from `repository` | Entry refused | `malformed control entry` | — |

### Rotation and re-encryption

| Case | What happens | Error text | Recovery |
|---|---|---|---|
| Send fails after `<key file>.new` is written | Old file unchanged; `.new` left behind; no new key in the cluster | The send error | Run `key-rotate` again |
| Send succeeds, rename fails | Cluster at key N+1; `--key-file` still at N; `.new` holds N+1 | The I/O error | Rename `.new` over the old file |
| `--request` (Quorum mode) | `.new` stays until the request executes | `the new key file is <file>.new until the request executes; then replace <file> with it` | Replace it after execution |
| Two rotations at the same time | The second gets a key ID that is not `current + 1` | `the key ring update does not follow the published key ring ...` | Fetch the current file; rotate again if needed |
| Agent offline during a rotation | Keeps backing up under the old key (the DR accepts any key ID) | — | Gets the key at the next refresh |
| Agent cache after a rotation | Cleared when it may hold pointers below the accepted key | `file cache dropped after a key rotation: ...` (log) | Automatic; the next backup reads and seals all files |
| `.new` file permissions | Written with default permissions (the file is locked) | — | Restrict it if your policy needs that |
| A snapshot already under the current key | Session aborted, counted as unchanged | — | — |
| A fetched copy does not match its pointer | Snapshot fails | `the stored bytes are not the copy that was asked for` | Run again; check the DR |
| Earlier re-sealed copies not on the DR | Snapshot fails | `restore: copies re-sealed earlier in this run are not on the DR; run it again` | Run again |
| Staged list misses chunks | Refused | Store error `ChunksMissing` | Run again |
| Some snapshots fail | Others continue; at the end | `restore: N snapshots could not be re-encrypted; run it again` | Run again; re-sealed chunks are not uploaded twice |
| Swap not admitted within 30 days | Staged list dropped | — | Run again |
| Swap arrives at a DR without the staged list | That DR fetches the list and chunks from the staging DR | `could not swap a rekeyed snapshot yet` (log) while it waits | Automatic |
| Immutable DR | Old copies kept pinned | — | The leaked key still opens them there |
| Snapshot deleted before the swap | Staged and kept rows dropped with it | — | — |

### Admin keys, actions and passkeys

| Case | What happens | Error text | Recovery |
|---|---|---|---|
| Wrong admin key passphrase | Refused | `admin: wrong passphrase` | — |
| Admin key file given as root key file (or other type confusion) | Refused | `malformed not a root CA key file` (and the other `not a ... key file` texts) | Use the right file |
| Key file of 140 bytes with wrong trailing ID | Refused | `malformed key file does not match its ID` | — |
| `keygen` to an existing path | Refused (`create_new`) | OS "file exists" error | Choose another path |
| Admin's clock more than 5 minutes behind the DR | Action expired on arrival | `the signed action has expired` | Fix the clock |
| Admin's clock more than about 5 minutes ahead | Lifetime appears too long | `the signed action is valid for longer than 10 minutes` | Fix the clock |
| Action replayed | Nonce known | `this signed action was already used` | — |
| Same action in two DRs' logs | Applied once | `this signed action was already applied` | — |
| Entry stamped more than 5 minutes after the action expired | Ignored in the fold | `this needs a valid signature of a current admin` | Sign again |
| Removed admin signs | Not a current admin | `this needs a valid signature of a current admin` | — |
| Non-canonical action bytes | Refused | `malformed admin action is not canonical` | — |
| Public key does not hash to the requester | Refused | `the action is not signed by its requester` | — |
| Unknown passkey | Refused | `the passkey is not registered` | Register it |
| Passkey counter goes back | Refused | `the passkey's signature counter went back (cloned key?)` | Investigate; remove the passkey |
| Passkey with counter always 0 | Counter check skipped | — | — |
| Wrong origin or RP ID | Refused | `passkey assertion refused: wrong origin` / `wrong relying party` | Use the dashboard's configured address |
| No user verification | Refused | `passkey assertion refused: user presence and verification required` | Set a PIN or biometric |
| RSA or other passkey algorithm | Registration refused | `passkey assertion refused: only ES256 and EdDSA passkeys` | Use another authenticator |
| Bad CBOR (deep nesting, huge maps) | Refused | `malformed CBOR nesting`, `malformed CBOR map`, `malformed CBOR array` | — |
| Recovery code with a typo | Refused before signing | `admin: malformed recovery code checksum (typo?)` | Check the code |
| Recovery key used for another entry type | Refused by the fold | `this needs a valid signature of a current admin` | — |

### Dashboard and tokens

| Case | What happens | Error text | Recovery |
|---|---|---|---|
| Sign-in nonce reused or unknown | Refused | `unknown or used sign-in` | Start again |
| Sign-in after 12 hours | Refused | `sign-in refused: the signed action has expired` | Start again |
| Passkey of no cluster principal | Refused | `this passkey belongs to no user of the cluster` | Ask an admin to add it |
| Person removed from the log | Signed out within 5 minutes | — | — |
| Dashboard restarts | All sessions end | — | Sign in again |
| Wrong API token at `/login` | Refused | `wrong token` | — |
| No token or session on `/api/` | 401 | `sign in, or send a valid bearer token` | — |
| Request body over 1 MiB | 413 | `request body too large` | — |
| Non-admin prepares an action | Refused | `only admins sign actions` | — |

### Certificates, tokens, licences, updates, webhooks

| Case | What happens | Error text | Recovery |
|---|---|---|---|
| Certificate not yet valid or expired (clock skew) | Refused | `certificate: not valid at this time` | Fix the clock; renew (`soor-dr ca issue`) |
| Leaf outlives its intermediate | Refused | `certificate: outlives its intermediate` | Re-issue |
| Leaf marked CA / intermediate not CA | Refused | `certificate: a node certificate is not a CA` / `certificate: not a CA certificate` | — |
| Non-Ed25519 certificate | Refused | `certificate: not an Ed25519 key` | — |
| Bytes after the certificate | Refused | `certificate: trailing bytes after the certificate` | — |
| `ca init` with a root present | Refused | `admin: the cluster already has a root CA; pass --replace to make a new one` | `--replace` |
| `ca issue` with another root key | Refused | `admin: this is not the cluster's root key file` | Use the right file |
| Enrollment token malformed | Refused | `malformed enrollment token` | Copy the whole token |
| Token unknown, revoked, expired, used up, or bad signature | Refused by the fold | `the enrollment token is unknown, revoked, expired, used up or its signature is wrong` | New token |
| Update signed by an untrusted key | Refused | `update refused: malformed signed by a key this build does not trust` | — |
| Update bytes changed | Refused | `update refused: the signature does not verify` | — |
| Signature for another component, version, platform or file | Refused | `update refused: the signature names another release` | — |
| Download larger than announced, or announced over 512 MiB | Stopped | `protocol error: update larger than announced` / `protocol error: update too large` | — |
| Staged update not newer | Refused and deleted | `<v> is not newer than the running <r>` | — |
| Rollback after a formats change | Refused | `new formats were switched on since this release was installed ...` | — |
| Debug build | Trusts the test release key and the test vendor key too | — | Never deploy debug builds |
| Licence of another cluster, newer format, unknown critical feature, untrusted vendor key | Refused | `licence refused: ...` texts in `licence.rs` | Get a matching licence; upgrade the DR |
| Licence older than the installed one | Refused by the fold | `the licence is not valid for this cluster` | — |
| Licence expired | 30 days of grace, then the free tier | — | Install a new licence |
| Webhook to plain HTTP on a non-loopback address | Refused | `plain http is allowed only to a loopback address` | Use HTTPS |
| Webhook receiver slow | Stopped after 15 seconds | `timed out` | — |
| Webhook receiver answers non-2xx | Counted as failed | `the receiver answered <status>` | — |
| Webhook secret from `--secret-env` is weak | The log holds `BLAKE3(secret)`; a weak secret can be guessed offline from it | — | Use the generated secret |
| DR joined after the target was set | The lowest-ID holder seals the secret to it | — | Automatic |

### Secret files and platform differences

| Case | What happens | Error text | Recovery |
|---|---|---|---|
| `node.key` not 32 bytes | Refused | `secret file must hold exactly 32 bytes`; DR: `<path> is not a valid node key file` | Restore the file from backup; a new key is a new node |
| Second `init` | Key never overwritten (`create_new`) | OS "file exists" error | — |
| Disk full while writing a key or ring file | Write fails before the rename; the old file stays | The I/O error | Free space; run again |
| Crash between `.tmp` write and rename | Old file stays; the `.tmp` is removed at the next write | — | Run again |
| Linux without systemd 250 or not root | `ring.key`, owner-only; `soor doctor` warns | — | See the sealing rules |
| Windows | DPAPI machine scope; protection depends on the state directory ACL | — | Keep the ACL |
| Other Unix systems | `ring.key` only | — | — |
| Kernel TLS | Linux only | — | See [network.md](network.md) |
| CPU without AES instructions | ChaCha20-Poly1305 first in TLS | — | — |

For symptoms and fixes seen by users, see
[Troubleshooting](../troubleshooting.md).
