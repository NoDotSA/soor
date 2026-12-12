# Dashboard internals (`soor-mgmt`)

This document describes how the dashboard works inside. It is for
developers and security reviewers. For the commands and `mgmt.toml`, see
[`soor-mgmt` commands](../commands-soor-mgmt.md).

The code is in:

| File | What it holds |
|---|---|
| `crates/soor-mgmt/src/lib.rs` | Configuration, API tokens, DR connections, the HTTP router, response headers, TLS, the command line |
| `crates/soor-mgmt/src/dash.rs` | Passkey sessions, sign-in, passkey registration, admin actions (prepare and finish) |
| `crates/soor-mgmt/src/html.rs` | The HTML pages and the one script (`/static/soor.js`) |
| `crates/soor-mgmt/src/metrics.rs` | The Prometheus exposition (`/metrics`) |
| `crates/soor-mgmt/src/main.rs` | The `soor-mgmt` binary (calls `soor_mgmt::run`) |
| `crates/soor-auth/src/passkey.rs` | Passkey registration parsing, the sign-in challenge, sign-in proof checks |
| `crates/soor-auth/src/webauthn.rs` | WebAuthn assertion checks (ES256 and EdDSA) |
| `crates/soor-auth/src/action.rs` | Signed admin actions and their WebAuthn challenge |
| `crates/soor-server/src/main.rs` | How `soor-server` runs the dashboard next to a DR |
| `crates/soor-dr/src/control.rs`, `crates/soor-dr/src/audit.rs` | The DR side: `View`, `Submit`, `Audit` and the checks a DR makes |

`crates/soor-auth/src/token.rs` holds **enrollment tokens** for agents
(`soortk1-...`). It is not used for dashboard API tokens. Dashboard API
tokens are in `crates/soor-mgmt/src/lib.rs`.

## Trust model

The dashboard is **never the source of truth** and **holds no admin key**.

- It reads cluster state from the DRs with its own node identity. Admins
  must approve that identity first.
- It cannot sign admin actions. A browser signs each action with an
  admin's passkey. A DR checks the signature before it logs the entry.
- A compromised dashboard can show wrong data, hide data, or refuse to
  forward requests. It cannot approve machines, delete data, change
  settings or read backups.
- The dashboard never receives file names, paths or keys. The view a DR
  sends has machine IDs, host names, snapshot IDs and sizes only.

What a compromised dashboard **can** do:

- Show a false summary of an action to an admin. The admin's passkey
  signs the action bytes, not the summary text. The DR applies exactly
  what the signature covers. See [Admin actions](#admin-actions-signed-in-the-browser).
- Claim any API token name in an audit export (`token:<name>`). The DR
  cannot check dashboard tokens. See [Audit log](#audit-log).
- Keep an admin's sign-in proof and use it at the DRs to read the audit
  log in that person's name until the proof expires (12 hours).

## Dashboard identity and its approval

`soor-mgmt init --data <dir>` creates `<dir>/node.key` (an Ed25519 node
key, the same kind a DR or agent has). If the file exists, `init` loads
it and prints the same identity again. The command prints:

```text
node id:    <64 hex>
public key: <64 hex>
approve it: soor-dr admin management-approve --public-key <64 hex> --name <name> ...
```

An admin approves the public key. This writes a `ManagementApproved`
entry in the cluster log, signed by the admin. Every DR checks the
entry when it folds the log (`crates/soor-log/src/cluster.rs`):

- The node ID in the entry must be BLAKE3 of the public key. Else the
  entry is refused as malformed.
- The entry needs a valid signature of a current admin. In Quorum mode,
  the normal Quorum rules apply.

`soor-dr admin management-revoke --node <node ID>` writes
`ManagementRevoked`. A revoked dashboard is refused at once by every DR
that has the entry. A revoke for an unknown node ID is refused.

A DR accepts a caller on `View` and `Audit` when the caller's TLS node ID
is an approved, not revoked, management server, **or** a current DR
member (`Cluster::is_management`, `Cluster::is_member`). Otherwise the
DR answers `PermissionDenied` with `not an approved management server`.

## Configuration (`mgmt.toml`)

`load_config` (`crates/soor-mgmt/src/lib.rs`) reads the file with
`deny_unknown_fields`. An unknown field stops the start.

| Field | Default | Check at start |
|---|---|---|
| `listen` | `127.0.0.1:8443` | None. |
| `tls_cert`, `tls_key` | none | Both are required when `listen` is not a loopback address. Else: `tls_cert and tls_key are required when listening beyond loopback`. |
| `rp_id`, `origin` | empty | Not checked at start. Without them the passkey routes answer `404` with `passkeys need rp_id and origin in mgmt.toml`. |
| `[[cluster]] name` | required | Not checked for duplicates or characters. |
| `[[cluster.dr]] address` | required | Resolved at each request, not at start. |
| `[[cluster.dr]] node_id` | required | Must be 64 hex characters. Else: ``node ID `<value>`: 64 hex characters``. |

TLS (`tls_acceptor`): TLS 1.3 only, the `ring` provider, no client
certificates. The certificate file is a PEM chain; the key file is one
PEM private key. A bad file stops the start with `<path>: <reason>`.

### The loopback-without-TLS rule

Without TLS, the dashboard listens only on a loopback address. This is
the only plain-HTTP mode. The rule exists because:

- API tokens and session cookies travel in every request.
- Browsers treat `http://localhost` and `http://127.0.0.1` as secure
  contexts. Passkeys (WebAuthn) and `Secure` cookies work there, so a
  home user can use the dashboard on the DR host without a certificate.

The check is on the configured address only. A reverse proxy or an SSH
tunnel in front of a loopback listener is the operator's responsibility.

## How the dashboard reads cluster state

Every request opens **new** connections to the DRs. There is no
connection pool and no cache of cluster state.

The connection (`soor_dr::admin_cli::Conn::connect_as`) is gRPC over TLS
to the DR's **peer port** (default 7445). The dashboard presents its node
key as the client certificate. It pins the DR's node ID from
`mgmt.toml`; a DR with another key fails the TLS handshake.

| Setting | Value | Source |
|---|---|---|
| TCP and TLS connect timeout, per DR | 10 s | `crates/soor-dr/src/peer.rs` (`channel`) |
| Timeout for the gRPC call after the connection | none | `crates/soor-dr/src/admin_cli.rs` |
| Largest gRPC message the dashboard accepts | 8 MiB (`MAX_GRPC_MESSAGE`) | `crates/soor-proto/src/lib.rs` |

### Which DR it asks

There are three ways to pick a DR (`crates/soor-mgmt/src/lib.rs`):

| Function | Used by | Behaviour |
|---|---|---|
| `conn` | Views, requests, audit, metrics, `submit`, sign-in, session re-checks, most actions | Tries the DRs **in the order of `mgmt.toml`**. Returns the first DR whose TCP and TLS connection succeeds. If none connects: `no DR reachable (<address>: <reason>; ...)`. |
| `conns` | `agent-approve`, `agent-succeed`, `dr-approve` actions | Connects to every DR of the cluster. Skips DRs that do not resolve or connect. If none connects: `no DR reachable`. |
| `conn_to` | Finishing an action that must go to one DR | Connects to the DR at that index only. No fallback. |

Important consequences:

- **The first DR that accepts a TLS connection answers.** If its gRPC
  call then fails, the dashboard does **not** try the next DR. The page
  shows the error, for example `peer DR: not an approved management server`.
- **The dashboard never compares DRs.** If two DRs disagree (one lags in
  replication), the dashboard shows the state of the first DR in the
  list. The view carries `log_lag` (entries peers hold that this DR
  lacks) and each DR's `log_seq`, so a reader can see a lag. A DR that
  refuses agents because it lags still answers `View`.
- A down DR costs up to 10 s per request before the next DR is tried.
  With several DRs down, a page can take a multiple of 10 s.
- `GET /api/v1/clusters` and the cluster list mark a cluster
  `reachable` when a TLS connection to one DR succeeds. This does not
  mean the dashboard is approved.

### Enrollments and joins live on one DR

An agent enrolls with one DR, and a joining DR waits on one member. Only
that DR holds the waiting request. For these actions the dashboard asks
every DR (`conns`), remembers the index of the DR that has the code, and
sends the signed entry to that DR only (`conn_to`):

- `agent-approve` and `agent-succeed`: `PendingEnroll` by code. The first
  DR that returns exactly one waiting machine wins. If none:
  `no machine is waiting with that code`.
- `dr-approve`: `PendingJoin` by code. If none:
  `no DR is waiting to join with that code`. The join code goes with the
  entry; the DR checks that the signed `DrJoined` matches the waiting
  request.

The generic `POST /api/v1/clusters/{name}/submit` route always uses
`conn` (the first DR). A `DrJoined` entry sent there fails unless the
first DR is the one where the join waits.

## Sessions, cookies and API tokens

There are two kinds of caller (`Caller` in `crates/soor-mgmt/src/lib.rs`):

| Caller | How it authenticates | Sees | Role |
|---|---|---|---|
| Session | `soor_session` cookie, after a passkey sign-in | Only the cluster it signed in to | From the cluster log (viewer, auditor or admin) |
| Token | `Authorization: Bearer <token>`, or the `soor_token` cookie | Every cluster in `mgmt.toml` | From `tokens.json` (viewer, auditor or admin) |

When a request has a valid `soor_session` cookie, the session wins over a
token.

### API tokens

| Item | Value |
|---|---|
| Format | `soor_` + 64 hex characters (32 random bytes from the OS) |
| Storage | `<data>/tokens.json`: name, BLAKE3 hash (hex) of the token, `created_ms`, role. The token itself is never stored. |
| Shown | Once, by `soor-mgmt token create` (on stdout; the notice goes to stderr) |
| Roles | `viewer` (default), `auditor`, `admin`. A record without a role reads as `viewer`. |
| Check | On **every** request the file is read again and the hash compared in constant time. A revoked token stops working at once. |
| Write | To `tokens.json.tmp` (created new, mode 0600 on Unix), then renamed over `tokens.json`. |

The token is trimmed before it is hashed. The bearer prefix must be
exactly `Bearer ` (capital B, one space).

An admin token can only call `submit`, which forwards entries that admins
already signed. **A token never signs anything.**

### Cookies

| Cookie | Set by | Value | Attributes |
|---|---|---|---|
| `soor_session` | `POST /api/v1/signin/finish` | 64 hex characters (32 random bytes) | `HttpOnly; Secure; SameSite=Strict; Path=/` (no `Max-Age`: a browser-session cookie) |
| `soor_token` | `POST /login` | The API token itself | `HttpOnly; Secure; SameSite=Strict; Path=/` (no `Max-Age`) |

`POST /signout` removes the session from memory and sends
`soor_session=; Max-Age=0; Path=/`. It does **not** clear the
`soor_token` cookie.

### Session lifetime and re-checks

Sessions live in memory only (`dash::State`). A restart of `soor-mgmt`
ends every session, every pending sign-in and every prepared action.

| Item | Value | Source |
|---|---|---|
| Session lifetime | 12 hours from `signin/start` (`SESSION_MS`) | `crates/soor-auth/src/passkey.rs` |
| Idle timeout | none | |
| Re-check of the person in the cluster log | every 5 minutes (`RECHECK_MS`) | `crates/soor-mgmt/src/dash.rs` |

At a re-check, the dashboard reads the view from the first DR:

- The person is gone (user removed, admin removed, admin without
  passkeys): the session ends at once.
- The person has a new role: the session takes it.
- No DR answers: the request is treated as not signed in (redirect to
  `/signin`, or `401` for the API). The session stays in memory and works
  again when a DR answers.

Expired sessions are removed when any session is looked up.

## Passkeys

Passkeys follow WebAuthn with attestation `none`. Trust in a passkey comes
from the admin's signature on the log entry that adds it (`AdminAdded`,
`UserAdded`), not from the authenticator.

### Registration

1. The person opens `GET /register` (no sign-in needed).
2. The script calls `navigator.credentials.create` with:
   - `rp.id` = `location.hostname` (the host name in the browser's
     address bar),
   - a random 16-byte user ID and a random 32-byte challenge, made in the
     browser,
   - algorithms EdDSA (`-8`) and ES256 (`-7`),
   - `userVerification: 'required'`, `residentKey: 'preferred'`,
     `attestation: 'none'`.
3. The script posts the attestation object and the client data to
   `POST /api/v1/passkey`.
4. `soor_auth::passkey::from_registration` checks:
   - client data `type` is `webauthn.create`,
   - client data `origin` is exactly `origin` from `mgmt.toml`,
   - the RP ID hash in the authenticator data is SHA-256 of `rp_id` from
     `mgmt.toml`,
   - flag AT (attested credential data) is set,
   - flags UP and UV are both set,
   - the COSE key is EdDSA with a 32-byte `x`, or ES256 with 32-byte `x`
     and `y`.
5. The dashboard answers with one line: the base64 of a
   `WebAuthnCredential` protobuf (credential ID, algorithm, public key,
   RP ID, origin). **Nothing is stored on the dashboard.**
6. An admin adds the line to the log with `soor-dr admin add --passkey`
   or `soor-dr admin user-add --passkey`, or with the dashboard's "Add a
   user" form.

The server does not check the registration challenge. This is safe: the
registration only produces a public key, and an admin must sign the log
entry that trusts it.

The CBOR parser accepts at most 16 levels of nesting and at most 1,024
items per array or map.

### Sign-in

```text
challenge = BLAKE3("soor v1 dashboard sign-in" || management node ID (32)
                   || not_after_ms (u64, little-endian) || nonce (16))
```

1. The browser posts `{cluster}` to `POST /api/v1/signin/start`. The
   cluster must be in `mgmt.toml`, else `no cluster named <name>`.
2. The dashboard makes a 16-byte random nonce and sets
   `not_after_ms = now + 12 h`. It keeps `nonce -> (cluster, not_after)`
   in memory and answers `{nonce, not_after_ms, challenge, rp_id}`.
3. The browser calls `navigator.credentials.get` with that challenge,
   `rpId` and `userVerification: 'required'`. There is no
   `allowCredentials` list, so the authenticator must offer a
   discoverable credential.
4. The browser posts the nonce and the assertion to
   `POST /api/v1/signin/finish`.
5. The dashboard removes the nonce from memory (one use, also on
   failure). Unknown nonce: `unknown or used sign-in`.
6. It reads the view from the first DR. It finds the principal (current
   admin with passkeys, or current user) that owns the credential ID.
   None: `this passkey belongs to no user of the cluster`.
7. `soor_auth::passkey::verify_sign_in` checks:
   - `now < not_after_ms` (else `the signed action has expired`),
   - `not_after_ms <= now + 12 h` (else
     `the signed action is valid for longer than 10 minutes`; the text is
     shared with admin actions),
   - the credential is one of this principal's,
   - the WebAuthn assertion (see below) over the challenge.
8. On success the dashboard creates the session and sets the
   `soor_session` cookie. Any failure answers `401` with
   `sign-in refused: <reason>`.

The session keeps a **sign-in proof** (`SessionProof`: principal ID,
nonce, `not_after_ms`, the encoded assertion). When a signed-in person
reads the audit log, the dashboard sends the proof to the DR. The DR runs
`verify_sign_in` again with the dashboard's node ID from the TLS
connection and its own clock (`signed_in` in `crates/soor-dr/src/audit.rs`).
So a dashboard cannot invent a person, and a proof made for one dashboard
does not work through another.

The dashboard does not check or store the authenticator's signature
counter for sign-ins.

### WebAuthn assertion checks

`soor_auth::webauthn::verify` checks, in this order:

1. Client data parses as JSON and `type` is `webauthn.get`.
2. Client data `challenge` (base64url, no padding) equals the expected
   32-byte challenge.
3. Client data `origin` equals the origin stored with the credential.
4. Authenticator data is at least 37 bytes.
5. Its first 32 bytes are SHA-256 of the credential's RP ID.
6. Flags UP (`0x01`) and UV (`0x04`) are both set.
7. The signature over `authenticatorData || SHA-256(clientDataJSON)`
   verifies: ES256 (DER signature, SEC1 public key) or EdDSA (64-byte
   signature, 32-byte key). Other algorithms: `unsupported algorithm`.

It returns the signature counter. For admin actions, the DR refuses a
non-zero counter that is not higher than the last counter it saw for that
credential: `the passkey's signature counter went back (cloned key?)`.

The origin check guards against phishing sites. It does not guard
against malware on the admin's computer, because the browser writes the
origin.

## Admin actions (signed in the browser)

The dashboard cannot sign. It builds the action, the admin's passkey
signs it, and a DR checks it.

```text
action    = AdminAction { action_type, target (empty), params = BLAKE3(entry payload),
                          requester = admin ID, nonce (16 random), not_after_ms }
challenge = BLAKE3("soor v1 admin-action" || canonical protobuf of action)
```

### Prepare: `POST /api/v1/clusters/{name}/action/prepare`

1. Only a **session** may call it. A token gets `403` with
   `actions are signed by a signed-in admin's passkey`.
2. The session role must be `admin`. Else: `only admins sign actions`.
3. The dashboard builds the log entry payload from the form fields
   (table below). For actions on a waiting enrollment or join, it finds
   the DR that holds it.
4. With `as_request` set, or for `quorum` always, the entry becomes the
   payload of a `RequestCreated` entry with the given reason.
5. It makes the action with a lifetime of **10 minutes** (the largest a
   DR accepts, `MAX_LIFETIME_MS`).
6. It reads the view again and lists the credential IDs of this admin's
   passkeys (`allow`).
7. It keeps the prepared action in memory, keyed by the action bytes.
   Expired entries are dropped at each new prepare.
8. It answers `{action, challenge, summary, allow, rp_id}`. `summary` is
   the text `soor_dr::admin_cli::describe` makes from the entry.

| `action` | Log entry | Fields |
|---|---|---|
| `approve` | `RequestApproved` | `request_id` (32 hex) |
| `cancel` | `RequestCancelled` | `request_id`, `reason` |
| `object` | `RequestObjected` | `request_id`, `reason` (no button in the pages) |
| `restore` | `RestoreRequested` | `agent` (64 hex), `snapshot` (hex), `paths` (one per line; empty: all), `target` (empty: original location), `existing` (default `skip`) |
| `agent-approve` | `AgentApproved` | `code` |
| `agent-succeed` | `AgentSucceeded` | `code`, `old` (64 hex), `reason` |
| `grant` | none (a read grant for `soor ui`) | `agent` (64 hex) |
| `agent-revoke` | `AgentRevoked` | `agent`, `reason` |
| `agent-retire` | `AgentRetired` | `agent`, `reason`, `keep` (checkbox) |
| `dr-approve` | `DrJoined` | `code`, `immutable` (checkbox) |
| `dr-remove` | `DrRemoved` | `node` (64 hex), `reason` |
| `token-revoke` | `EnrollmentTokenRevoked` | `token` (hex), `reason` |
| `licence-install` | `LicenceInstalled` | `file` (base64 of the licence file) |
| `licence-release` | `LicenceReleased` | `reason`; needs an installed licence (else `no licence is installed`) |
| `user-add` | `UserAdded` | `name`, `role` (`auditor`; anything else is `viewer`), `passkey` (the line from `/register`) |
| `user-remove` | `UserRemoved` | `user` (32 hex), `reason` |
| `user-role` | `UserRoleChanged` | `user`, `role` (`auditor`; anything else is `viewer`) |
| `alert-target-remove` | `AlertTargetChanged` (removal) | `target` |
| `setting` | `SettingChanged` | `key`, `value` |
| `quorum` | `QuorumModeChanged`, always as a request | `enabled` (checkbox), `days` (default 7 if not a number), `reason`; required approvals 0 (the default formula) |
| `raw` | as given | `entry_type`, `payload` (base64). Only `AgentApproved`, `AgentRevoked`, `AgentRetired`, `SettingChanged`, `RequestCreated`, `RestoreRequested`. Else: `<type> cannot be signed from the dashboard`. |

Unknown action: `unknown action <name>`. The pages leave enrollment
tokens, alert targets (adding), key rotation and updates to the command
line, because they need secrets or files the dashboard must not see.

### Sign in the browser

The script shows `Sign: <summary>?` in a confirm box. Then it calls
`navigator.credentials.get` with the challenge, the `rp_id`,
`userVerification: 'required'` and `allowCredentials` from `allow`.

The admin's passkey signs the **challenge**, which commits to the
action bytes. The summary is only a help for the admin. A dashboard that
lies in the summary still cannot make the DR apply anything other than
the signed action.

### Finish: `POST /api/v1/clusters/{name}/action/finish`

1. The dashboard takes the prepared action out of memory (one use).
   Unknown or expired: `unknown or expired action`.
2. The action must belong to the same principal and cluster as the
   session. Else: `prepared for someone else`.
3. It wraps the assertion in an `AdminAssertion` (`signer = Webauthn`).
   **The dashboard does not verify the assertion itself.** The DR does.
4. For a `grant`, it returns `{grant, note}`: the base64 of an
   `OpenReadReq` for `soor ui`, with the note
   `valid 10 minutes: paste it into soor ui`. Nothing is logged by the
   dashboard; the DR checks and logs the read when `soor ui` uses it.
5. Otherwise it submits the entry with the one signature. It uses the
   remembered DR (enrollment, join), else the first DR. It answers
   `{seq}`.

### What the DR checks (`Control.Submit`)

`crates/soor-dr/src/control.rs` admits the entry only when all of these
hold:

1. The entry type is one admins may submit. Else
   `not an entry type admins submit`.
2. This DR is a cluster member. Else `this DR is not a cluster member`.
3. There is at least one signature. Else `no admin signature`.
4. Each signature decodes, and verifies with a **current admin's**
   passkey (`Cluster::passkey`). User passkeys never sign actions.
5. Each action covers this entry type and payload hash. Else
   `the signature is for another action`.
6. `Cluster::admissible`: the action is fresh on **this DR's clock**, its
   nonce was never used (`this signed action was already used`), and the
   passkey counter did not go back.
7. Entry gates: a `DrJoined` needs a matching waiting join and its code.
8. The entry applies to the cluster as it stands (a trial fold). Else
   `FailedPrecondition` with the fold's reason, for example
   `in Quorum mode this needs an approved request`.

Freshness (`Action::check_fresh`): the DR refuses when
`not_after_ms <= now` (`the signed action has expired`) or when
`not_after_ms - now > 10 min + 1 s` (`the signed action is valid for
longer than 10 minutes`).

### `POST /api/v1/clusters/{name}/submit`

This route forwards an entry that admins signed elsewhere (for example
with the command line). It needs role `admin` (token or session).

```json
{
  "entry_type": "AgentRevoked",
  "payload": "<base64>",
  "admin_sigs": ["<base64 AdminAssertion>", "..."],
  "setup_code": "<optional>",
  "join_code": "<optional>"
}
```

Errors: `entry_type is required`, `admin_sigs is required`,
`invalid base64`, or the DR's reason. All errors answer `400`. The DR
makes every check listed above.

## Audit log

`GET /api/v1/clusters/{name}/audit` (JSON or CSV) and
`GET /clusters/{name}/audit` (HTML) need role `auditor` or `admin`.

| Query | Meaning | Bad value |
|---|---|---|
| `from`, `to` | Time range in ms (HLC wall time). `to` 0 or missing: now. | Not a number: 0 |
| `kind` | Exact entry type | (no check) |
| `who` | Person ID (hex): readers and signers | Not hex: no filter |
| `agent` | Machine ID (hex) | Not hex: no filter |
| `format=csv` | CSV (API only) | Anything else: JSON |

The dashboard sends either the session's sign-in proof, or the token
name. The DR (`crates/soor-dr/src/audit.rs`):

- refuses a caller that is not an approved management server or member,
- re-checks the sign-in proof and needs role auditor or admin
  (`the audit log is for auditors and admins`),
- with a token name and no proof, records the reader as `token:<name>`,
- with neither: `a sign-in proof or token is required`,
- returns at most **100,000** entries (`MAX_ENTRIES`), sorted by time,
- writes an `AuditExported` entry for **every** export, also for each
  view of the HTML page.

The DR cannot check that a token name is real. A compromised dashboard
can choose any name.

CSV columns: `time_ms,dr,seq,kind,summary,signers,who,agent`. Text
fields are quoted, with `"` doubled.

## HTTP routes

All responses carry these headers (`reply` in `crates/soor-mgmt/src/lib.rs`):

```text
x-content-type-options: nosniff
content-security-policy: default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; form-action 'self'
x-frame-options: DENY
cache-control: no-store
```

There is no `Strict-Transport-Security` header and no HTTP-to-HTTPS
redirect.

The server speaks HTTP/1.1 only. Request bodies are limited to **1 MiB**
(`MAX_BODY`); larger bodies answer `413` (`request body too large`, or
`too large` on `/login`). Path segments are matched as sent; they are not
percent-decoded.

### Open routes (no sign-in)

| Method and path | Answer |
|---|---|
| `GET /static/soor.js` | The only script |
| `GET /signin` | Sign-in page; lists every cluster name in `mgmt.toml` |
| `GET /register` | Passkey registration page |
| `POST /api/v1/signin/start` | `{nonce, not_after_ms, challenge, rp_id}`; `400` on an unknown cluster |
| `POST /api/v1/signin/finish` | `{name, role, cluster}` and the session cookie; `401` on failure |
| `POST /api/v1/passkey` | `{passkey}` (the line for an admin); `400` on failure |
| `POST /signout` | `303` to `/signin`; clears the session cookie |
| `POST /login` | Form field `token`. Valid: `303` to `/` and the `soor_token` cookie. Wrong: `401` page with `wrong token`. |

The three `/api/v1/signin/*` and `/api/v1/passkey` routes answer `404`
with `passkeys need rp_id and origin in mgmt.toml` when either value is
missing, and `400` with `the body must be JSON` for a body that is not
JSON.

### Routes that need a caller

Without a valid session or token: `/api/...` answers `401` with
`sign in, or send a valid bearer token`; other paths answer `303` to
`/signin`.

A session that asks for another cluster gets `403` with
`signed in to another cluster` (for every path of the form
`/api/v1/clusters/{name}/...` or `/clusters/{name}/...`).

| Method and path | Least role | Answer | Errors |
|---|---|---|---|
| `GET /metrics` | viewer | Prometheus text (`text/plain; version=0.0.4`) for the clusters the caller may see | (a cluster without an answer shows `soor_up 0`) |
| `GET /api/v1/clusters` | viewer | `[{name, reachable}]` for **all** clusters | |
| `GET /api/v1/clusters/{name}` | viewer | The cluster view (JSON) | `502` with the reason |
| `GET /api/v1/clusters/{name}/requests` | auditor | Pending and past requests | `403`, `502` |
| `GET /api/v1/clusters/{name}/audit` | auditor | Audit entries (JSON, or CSV with `format=csv`) | `403`, `502` |
| `POST /api/v1/clusters/{name}/submit` | admin | `{seq}` | `403`, `400` |
| `POST /api/v1/clusters/{name}/action/prepare` | admin session | See above | `403` for a token, `400` |
| `POST /api/v1/clusters/{name}/action/finish` | admin session | `{seq}` or `{grant, note}` | `403` for a token, `400` |
| `GET /` | viewer | HTML list of **all** clusters | |
| `GET /clusters/{name}` | viewer | HTML cluster page; admins also get the action forms | `502` page |
| `GET /clusters/{name}/requests` | auditor | HTML requests; admins get Approve and Cancel buttons | `403`, `502` |
| `GET /clusters/{name}/audit` | auditor | HTML audit log with filters | `403`, `502` |
| anything else | viewer | `404`: `no such endpoint` (API) or `not found` (HTML) | |

A wrong role answers `403` with `your role does not allow this`.

### The cluster view (JSON)

`view_json` returns: `cluster`, `cluster_id`, `software`, `log_lag`,
`licence` (`standing`, `company`, `max_agents`, `expires_ms`,
`agents_in_use`, `agent_limit`), `key_id`, `update_version`, `drs`,
`versions`, `admins`, `agents`, `verified` (restore tests), `alerts`
(the DR sends the newest 200), `restores` (with a `progress` text such as
`3 / 10 files, 1.2 GiB / 4.0 GiB`), `users`, `snapshots`. There are no
file names, paths or keys.

## CSRF, XSS and framing

- **CSRF**: both cookies are `SameSite=Strict`, so browsers do not send
  them with requests from other sites. The JSON routes do not check
  `Content-Type` or `Origin`. Sites on the same registrable domain count
  as "same site" for browsers. Even so, a forged request cannot make a
  signed action: every action needs a passkey assertion over a challenge
  that only the signed-in admin's browser gets.
- **XSS**: every value in the HTML is escaped (`<`, `>`, `&`, `"`, `'`).
  The script writes text with `textContent` only. The CSP allows scripts
  from the dashboard's own origin only, and no inline scripts.
- **Framing**: `X-Frame-Options: DENY`.

## Rate limits and resource limits

`soor-mgmt` has **no rate limits** and **no connection limits**. It sets
no header-read or idle timeout of its own on HTTP connections.

| Item | Limit |
|---|---|
| Request body | 1 MiB |
| API token guessing | 256-bit random tokens; compare in constant time |
| Pending sign-ins (memory) | No count limit. Each lasts until its `not_after_ms` (12 h). |
| Prepared actions (memory) | No count limit. Each lasts 10 minutes. |
| Sessions (memory) | No count limit. Each lasts 12 hours. |

Each `/api/v1/signin/start` call adds one entry to memory without
sign-in. A flood of these calls grows memory for 12 hours. Put the
dashboard behind a proxy with rate limits when it faces the internet.

## Prometheus metrics

`GET /metrics` asks each visible cluster's first DR for its view, one
cluster after the other. Every family is a gauge. Label values are
escaped (`\`, `"`, newline). Scrape with a viewer token as the bearer
token.

| Metric | Labels | Meaning |
|---|---|---|
| `soor_up` | `cluster` | 1 when a DR of the cluster answered, else 0. With 0, the cluster has no other samples. |
| `soor_log_lag_entries` | `cluster` | Log entries peers hold that the answering DR lacks |
| `soor_dr_log_seq` | `cluster`, `dr` | Each DR's log length as known to the cluster |
| `soor_dr_removed` | `cluster`, `dr` | 1 for a DR removed from the cluster |
| `soor_licence_agents_in_use` | `cluster` | Approved machines (not revoked or retired) |
| `soor_licence_agent_limit` | `cluster` | Machines new approvals are held to |
| `soor_licence_expires_timestamp_seconds` | `cluster` | When the licence expires (0: none) |
| `soor_licence_standing` | `cluster`, `standing` (`valid`, `grace`, `free`) | 1 for the current standing, 0 for the others |
| `soor_key_id` | `cluster` | The key ring's current key ID |
| `soor_agent_approved` | `cluster`, `agent`, `hostname` | 1 for an approved machine, 0 for revoked or retired |
| `soor_agent_last_snapshot_timestamp_seconds` | `cluster`, `agent`, `hostname` | When the machine's newest snapshot was committed (only machines with a snapshot) |
| `soor_agent_snapshots` | `cluster`, `agent`, `hostname` | Snapshots the machine has |
| `soor_agent_last_snapshot_bytes` | `cluster`, `agent`, `hostname` | Logical size of the newest snapshot |
| `soor_agent_last_snapshot_partial` | `cluster`, `agent`, `hostname` | 1 when the newest snapshot is partial |
| `soor_agent_restore_test_ok` | `cluster`, `agent`, `hostname` | 1 when the latest restore test passed (only machines with a test) |
| `soor_agent_restore_test_timestamp_seconds` | `cluster`, `agent`, `hostname` | When the latest restore test ran |
| `soor_alerts_last_day` | `cluster`, `severity` (`info`, `warning`, `critical`) | Alerts raised in the last 24 hours, among the alerts the view carries (the newest 200) |
| `soor_restores` | `cluster`, `state` (`requested`, `running`, `done`, `failed`) | Requested restores by state |

`hostname` comes from the machine and is not trusted; it is only
escaped. Timestamps are seconds since 1970 and may have a fraction.

Example alert rules:

```text
soor_up == 0
time() - soor_agent_last_snapshot_timestamp_seconds > 2 * 86400
soor_agent_restore_test_ok == 0
soor_log_lag_entries > 1000
soor_licence_standing{standing="grace"} == 1
```

## How `soor-server` embeds the dashboard

`soor-server serve --data <DIR> [--dashboard-config <FILE>] [DR options]`
(`crates/soor-server/src/main.rs`):

1. It reads `--data`, `--dashboard-config` and `--peer-listen`. Every
   other option goes to the DR unchanged.
2. It loads the DR's node key from `DIR`. Missing: `no DR in <DIR>: run
   soor-server init --data <DIR> first`, exit code 2.
3. It runs `soor_mgmt::init` on `DIR/mgmt` (makes or loads
   `DIR/mgmt/node.key`).
4. Without `--dashboard-config`, it writes `DIR/mgmt/mgmt.toml` **once**
   if the file does not exist:

   ```toml
   listen = "127.0.0.1:8443"

   [[cluster]]
   name = "home"

   [[cluster.dr]]
   address = "127.0.0.1:<peer port>"
   node_id = "<this DR's node ID>"
   ```

   The peer port is the port of `--peer-listen` (default 7445). The host
   is always `127.0.0.1`. Later starts never overwrite the file.
5. It prints the dashboard identity and the approve command on stderr.
6. It starts `soor-mgmt serve --data DIR/mgmt --config <config>` on its
   own thread, and the DR in the foreground (on a thread with a 16 MiB
   stack).
7. If the dashboard stops (bad config, port in use), it prints
   `soor-server: the dashboard stopped (exit code <n>); the DR keeps
   running`. The DR goes on; backups do not need the dashboard. The
   process lives as long as the DR.

The dashboard connects to its own DR over the peer port with TLS, as a
separate dashboard would. Admins approve it once with
`soor-server admin management-approve`. `soor-server mgmt <command>` runs
the `soor-mgmt` command line (use `--data DIR/mgmt`).

## Edge cases and failure behaviour

### Identity and configuration

| Situation | What happens | What the user sees | Recovery |
|---|---|---|---|
| `serve` before `init` | Start stops | `soor-mgmt: <data>: <reason>; run soor-mgmt init first` | `soor-mgmt init --data <dir>` |
| Dashboard not approved | TLS connects; `View` is refused | `peer DR: not an approved management server` (`502`) | `soor-dr admin management-approve ... --public-key <key>` |
| Dashboard revoked | Same as not approved | Same | Approve a new identity, or the same key again |
| `node.key` lost or replaced | New identity; DRs refuse it; all sign-in proofs made for the old ID stop working at the DRs | `not an approved management server` | Approve the new public key; revoke the old node ID |
| `listen` not loopback, no TLS files | Start stops | `tls_cert and tls_key are required when listening beyond loopback` | Add both, or listen on `127.0.0.1` |
| Unknown field in `mgmt.toml` | Start stops | `<path>: unknown field ...` (TOML error) | Fix the field name |
| Bad `node_id` | Start stops | ``node ID `<value>`: 64 hex characters`` | Copy the ID from `soor-dr cluster status` |
| Wrong `node_id` (valid hex, other DR) | TLS pin fails for that DR | `no DR reachable (<addr>: gRPC server: transport error)` if no other DR answers | Fix the ID |
| Port in use | `serve` stops | `soor-mgmt: Address already in use ...` (with `soor-server`: also `the dashboard stopped (exit code 1); the DR keeps running`) | Free the port or change `listen` |
| Bad TLS files | Start stops | `<path>: <reason>` | Fix the PEM files |
| TLS certificate expires | The dashboard keeps serving it; browsers refuse it | Browser certificate error | Replace the files and restart (no reload) |
| Duplicate cluster names | The first one wins in every lookup | The second is never shown correctly | Use unique names |
| Cluster name with spaces, `/` or `%` | Links and path matching break (no percent-decoding) | `404` or `signed in to another cluster` | Use letters, digits and `-` |
| `soor-server` with `--peer-listen <one non-loopback address>:<port>` | The written `mgmt.toml` still uses `127.0.0.1:<port>`; the DR does not listen there | `no DR reachable (...)` | Edit `DIR/mgmt/mgmt.toml` to the real address |

### DRs down, slow or in disagreement

| Situation | What happens |
|---|---|
| First DR down | Up to 10 s, then the next DR in `mgmt.toml` order |
| All DRs down | `502` with `no DR reachable (<addr>: <reason>; ...)`; the list shows `no DR reachable`; `/metrics` shows `soor_up 0` |
| A DR accepts TCP and TLS, then hangs | The request waits; there is no call timeout |
| A DR connects but its call fails | The error is shown; no other DR is tried |
| DRs disagree (replication lag) | The first DR's state is shown; `log_lag` and `log_seq` show the lag |
| A DR's address does not resolve | `conn`: that DR counts as failed (`<addr>: <reason>`); `conns`: it is skipped |
| Network lost between prepare and finish of an action | `finish` fails with the connection error; the prepared action is gone (one use); prepare again |
| The DR holding an enrollment goes down after prepare | `finish` fails (no fallback for `conn_to`); prepare again when it is back, or approve on the command line at that DR |
| Session re-check while no DR answers | The request is treated as signed out; the session stays and works again later |

### Sign-in and passkeys

| Situation | What the user sees | Cause and recovery |
|---|---|---|
| `rp_id` or `origin` missing | `passkeys need rp_id and origin in mgmt.toml` | Set both; restart |
| Browser host differs from `rp_id` (an IP, another name) | Registration: `passkey assertion refused: wrong relying party` | The page uses the address bar host as RP ID. Open the dashboard by the `rp_id` name. |
| Origin differs (port, `http` vs `https`) | `passkey assertion refused: wrong origin` | `origin` must equal the browser origin exactly, port included |
| Authenticator without user verification | `passkey assertion refused: user presence and verification required` | Set a PIN or biometrics on the authenticator |
| RSA or other key type | `passkey assertion refused: only ES256 and EdDSA passkeys` | Use another authenticator |
| Passkey not added to the cluster yet | `sign-in refused` is not reached; `this passkey belongs to no user of the cluster` | An admin adds the line from `/register` |
| Passkey made as non-discoverable | The browser offers no passkey at sign-in | Register again on an authenticator that stores discoverable credentials |
| Same nonce used twice, or after a restart | `unknown or used sign-in` | Start the sign-in again |
| Sign-in finished after 12 h | `sign-in refused: the signed action has expired` | Start again |
| Admin removed or user removed | Session ends at the next re-check (within 5 minutes) | Expected |
| Role changed | New role within 5 minutes | Expected |
| `soor-mgmt` restarted | All sessions end; users sign in again | Expected |
| Dashboard clock ahead of the DR clock, auditor exports right after sign-in | DR refuses the proof: `sign-in: the signed action is valid for longer than 10 minutes` | The DR allows no clock tolerance for the 12-hour proof. Sync both clocks with NTP, or wait as long as the difference. |
| DR clock more than 12 h ahead | `sign-in: the signed action has expired` at the DR | Fix the clocks |

### Actions

| Situation | What the user sees | Cause and recovery |
|---|---|---|
| Token user calls an action | `actions are signed by a signed-in admin's passkey` | Sign in with a passkey |
| Viewer or auditor calls prepare | `only admins sign actions` | Expected |
| Admin without passkeys | Cannot sign in at all | Add a passkey with `soor-dr admin add --passkey` |
| More than 10 minutes between prepare and finish | `unknown or expired action` | Prepare again |
| Finish twice (double click) | Second call: `unknown or expired action` | Expected (one use) |
| Dashboard clock ahead of the DR by more than about 1 s plus the time the admin took to sign | `the signed action is valid for longer than 10 minutes` | Dashboard actions use the full 10-minute lifetime, so there is almost no tolerance. Sync clocks with NTP. |
| DR clock ahead of the dashboard by more than 10 minutes | `the signed action has expired` | Fix the clocks |
| Quorum mode on, action not sent as a request | `in Quorum mode this needs an approved request` | Tick "as a request" |
| Quorum mode change with fewer than 3 admins, without a licence, or with slow-track days outside 7 to 30 | The change is always sent as a request, and a DR does not check the inner action when it logs a request. The request is created; it fails when it runs, with `Quorum mode needs at least 3 admins`, `Quorum mode needs a licence (the free tier has none)` or `malformed control entry`. | Check the requests page; fix the cause and ask again |
| Any action sent "as a request" that cannot apply | Same: the request is logged and fails when it runs | Check the requests page |
| Licence limit reached on approve | `<n> agents in use, the free tier allows 3: install a licence` (or the licensed text) | Retire machines or install a licence |
| Cloned passkey (counter went back) | `the passkey's signature counter went back (cloned key?)` | Investigate; remove that passkey |
| Same action submitted twice | `this signed action was already used` | Expected |
| No machine waits with that code | `no machine is waiting with that code` | Check the code; enrollments wait 24 h on their DR |
| No DR waits to join with that code | `no DR is waiting to join with that code` | Join tokens last 15 minutes; make a new token |
| Grant not used within 10 minutes | `soor ui` is refused by the DR | Sign a new grant |

### Tokens

| Situation | What happens |
|---|---|
| `tokens.json` missing | No tokens; only passkey sign-in works |
| `tokens.json` corrupt or unreadable | Every token is refused (`sign in, or send a valid bearer token`); `token list` shows the JSON error |
| Two `token create` at once | Read-modify-write without a lock: one new token can be lost. Run them one after another. |
| `token create` with an existing name | `a token named <name> exists` |
| `token create` with a bad role | `role: viewer, auditor or admin` |
| `token revoke` of an unknown name | `no token named <name>`, exit code 1 |
| Token user clicks "Sign out" | The session cookie is cleared, but the `soor_token` cookie stays, so the browser is still signed in. Close the browser or clear its cookies. |
| `token list` | Prints names and creation times; it does not print roles |

### Other limits

| Situation | What happens |
|---|---|
| Body over 1 MiB (for example a big licence file) | `413 request body too large` |
| Audit export over 100,000 entries | The DR returns the oldest 100,000 of the range; narrow `from` and `to` |
| More than 200 alerts | The view carries the newest 200; `soor_alerts_last_day` counts only those |
| Very many clusters | Every page and scrape walks the clusters one after the other |
