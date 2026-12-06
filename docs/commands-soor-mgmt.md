# `soor-mgmt` commands (the dashboard)

`soor-mgmt` serves the dashboard: views of the cluster (machines,
snapshots, disks, requests, the audit log), an HTTP API with tokens,
passkey sign-in and Prometheus metrics. It reads the cluster's state from
the DRs and forwards requests that admins sign; it holds no admin key.

With `soor-server`, the dashboard runs inside `soor-server serve`, and
these commands are `soor-server mgmt <command>`, with `--data
<DR data dir>/mgmt`.

| Command | What it does |
|---|---|
| [`init`](#soor-mgmt-init) | Create the dashboard's identity |
| [`serve`](#soor-mgmt-serve) | Serve the API and the views |
| [`token create`, `list`, `revoke`](#soor-mgmt-token) | API tokens |

## `soor-mgmt init`

Creates the dashboard's identity in its data directory and prints its
public key.

```sh
soor-mgmt init --data /var/lib/soor-mgmt
```

An admin approves the key once:

```sh
soor-dr admin management-approve --dr <host:7445> --dr-id <node ID> --key admin.key --public-key <printed key> --name dashboard
```

`soor-dr admin management-revoke --node <node ID>` withdraws it.

## `soor-mgmt serve`

```sh
soor-mgmt serve --data /var/lib/soor-mgmt --config /etc/soor-mgmt/mgmt.toml
```

Runs until stopped. Run it as a service (an example unit is in
[Cluster setup](setup-cluster.md#5-the-dashboard)).

## `soor-mgmt token`

API tokens sign in to the API and the views without a passkey.

```sh
soor-mgmt token create --data <dir> --name <name> [--role viewer|auditor|admin]
soor-mgmt token list --data <dir>
soor-mgmt token revoke --data <dir> --name <name>
```

`create` prints the token **once**. Roles: `viewer` (default) sees the
state; `auditor` and `admin` also see the requests and the audit log. A
token never signs admin actions: those always need an admin key or a
passkey, and the DRs check each signature.

Sign in on the login page with the token, or send it to the API as
`Authorization: Bearer <token>`.

## `mgmt.toml`

```toml
listen = "0.0.0.0:443"
tls_cert = "/etc/soor-mgmt/fullchain.pem"
tls_key = "/etc/soor-mgmt/privkey.pem"
rp_id = "backup.example.com"
origin = "https://backup.example.com"

[[cluster]]
name = "main"

[[cluster.dr]]
address = "dr1.example.com:7445"
node_id = "<64 hex>"

[[cluster.dr]]
address = "dr2.example.com:7445"
node_id = "<64 hex>"
```

| Field | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8443` | Where the dashboard listens. |
| `tls_cert`, `tls_key` | (none) | PEM certificate chain and private key. **Required** unless `listen` is a loopback address. |
| `rp_id` | (none) | The passkey relying party: the dashboard's domain, for example `backup.example.com`. Needed for passkey sign-in. |
| `origin` | (none) | The address browsers use, for example `https://backup.example.com`. Needed for passkey sign-in. |
| `[[cluster]]` `name` | (required) | A name for the cluster in the views and URLs. |
| `[[cluster.dr]]` `address` | (required) | A DR's peer address (port 7445). List every DR; the dashboard asks the ones that answer. |
| `[[cluster.dr]]` `node_id` | (required) | That DR's node ID (64 hex). |

Unknown fields are errors. One dashboard can show several clusters (one
`[[cluster]]` each).

## Passkeys

With `rp_id`, `origin` and TLS set:

1. A person opens `https://<dashboard>/register` and registers a passkey
   (phone, security key or the computer's own).
2. The page prints one line. The person gives it to an admin.
3. The admin adds them: `soor-dr admin add --name <name> --passkey
   '<line>' ...` for an admin, or `soor-dr admin user-add --name <name>
   --role viewer --passkey '<line>' ...` for a viewer or auditor.

Admins with a passkey sign actions in the browser; the DRs check each
signature themselves.

## API and metrics

| Request | Returns |
|---|---|
| `GET /api/v1/clusters` | The cluster names, and whether a DR answers |
| `GET /api/v1/clusters/<name>` | Status, machines, snapshots |
| `GET /api/v1/clusters/<name>/requests` | Pending and past requests |
| `GET /metrics` | Prometheus metrics per cluster and machine |

Every request needs a token (`Authorization: Bearer <token>`). Metrics
contain no file names, paths or keys. A Prometheus scrape job with a
viewer token:

```yaml
scrape_configs:
  - job_name: soor
    scheme: https
    authorization:
      credentials: <viewer token>
    static_configs:
      - targets: ["backup.example.com:443"]
```
