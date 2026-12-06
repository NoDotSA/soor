# Cluster setup: several DRs and a dashboard

This guide sets up a cluster of DRs with `soor-dr` (from the `soor-dr`
package) and a separate dashboard with `soor-mgmt`. For a single home
server, [Home setup](setup-home.md) is shorter.

Examples use two DRs, `dr1.example.com` and `dr2.example.com`, and the
package defaults: data directory `/var/lib/soor-dr`, service `soor-dr`,
user `soor-dr`.

## Plan first

- **Two or more DRs** in different places: each one keeps a full copy and
  can serve every restore alone.
- **Two or more data disks per DR**: chunks are spread over the disks with
  erasure coding, so a lost disk loses nothing. `--enclosure` names the
  shelf or enclosure a disk is in, so copies do not all land in one box.
- **One time zone for the whole cluster** (`--time-zone`, default UTC):
  retention counts days in it. Every DR must use the same one.
- **Immutable DRs** (optional): a DR that never deletes backups, except by
  legal deletion. Choose this when you create or admit the DR.

## 1. The first DR

On `dr1`, after installing the package:

```sh
sudo -u soor-dr soor-dr init --data /var/lib/soor-dr       # prints the node ID
sudo -u soor-dr soor-dr cluster init --data /var/lib/soor-dr --address dr1.example.com:7445
```

Add `--immutable` to `cluster init` for an immutable first DR.

Add the data disks (each one mounted, owned by `soor-dr`, and listed in a
systemd drop-in so the service may write to it):

```sh
sudo mkdir -p /srv/disk1/soor /srv/disk2/soor
sudo chown soor-dr:soor-dr /srv/disk1/soor /srv/disk2/soor
sudo -u soor-dr soor-dr disk add --data /var/lib/soor-dr /srv/disk1/soor --enclosure shelf-a
sudo -u soor-dr soor-dr disk add --data /var/lib/soor-dr /srv/disk2/soor --enclosure shelf-a

sudo systemctl edit soor-dr
# add these lines in the editor, then save:
#   [Service]
#   ReadWritePaths=/srv/disk1/soor /srv/disk2/soor
```

To change DR options (time zone, cold export, ports), override
`ExecStart` in the same drop-in. The first, empty `ExecStart=` line clears
the package's line:

```ini
[Service]
ReadWritePaths=/srv/disk1/soor /srv/disk2/soor
ExecStart=
ExecStart=/usr/bin/soor-dr serve --data /var/lib/soor-dr --listen 0.0.0.0:7443 --data-listen 0.0.0.0:7444 --peer-listen 0.0.0.0:7445 --time-zone Asia/Riyadh
```

Start it and open the ports: 7443/tcp and 7444/tcp+udp to the agents,
7445/tcp to the other DRs and to the computers you run admin commands
from.

```sh
sudo systemctl enable --now soor-dr
sudo -u soor-dr soor-dr doctor --data /var/lib/soor-dr
```

## 2. Admins and the certificate authority

As in the home setup, with `soor-dr`:

```sh
soor-dr admin keygen --out admin.key                                       # your computer
sudo -u soor-dr soor-dr admin setup --data /var/lib/soor-dr                # dr1: one-time code
soor-dr admin init --dr dr1.example.com:7445 --dr-id <dr1 node ID> --setup <code> --key admin.key
soor-dr ca init    --dr dr1.example.com:7445 --dr-id <dr1 node ID> --key admin.key --root-out root.key
```

Store the recovery admin key (printed by `admin init`) and `root.key`
offline. Keep the `cluster_fingerprint` that `ca init` prints for the
agents.

Add more admins. Each one makes their own key and sends you its public
key, which `show-key` prints:

```sh
soor-dr admin show-key --key alice.key                       # on Alice's computer
soor-dr admin add --dr dr1.example.com:7445 --dr-id <dr1 node ID> --key admin.key --public-key <Alice's public key> --name alice
```

## 3. More DRs

On `dr2`, install the package, create the DR, but **do not** run
`cluster init`:

```sh
sudo -u soor-dr soor-dr init --data /var/lib/soor-dr
```

On `dr1` (running), create a one-time join token:

```sh
sudo -u soor-dr soor-dr cluster token --data /var/lib/soor-dr
```

On `dr2` (stopped), join with the token. It prints a join code and waits
until the code is approved; approve it from another terminal:

```sh
sudo -u soor-dr soor-dr cluster join --data /var/lib/soor-dr --token <token> --address dr2.example.com:7445
```

An admin admits `dr2` by that code (add `--immutable` for an immutable
DR). `cluster join` then prints `joined cluster <cluster ID>` and ends:

```sh
soor-dr admin approve-dr --dr dr1.example.com:7445 --dr-id <dr1 node ID> --key admin.key --code <code>
```

(On `dr1` itself, `sudo -u soor-dr soor-dr cluster approve --data
/var/lib/soor-dr --code <code>` does the same through the local admin
port.)

Issue `dr2`'s certificate with the root key, then start `dr2`:

```sh
soor-dr ca issue --dr dr1.example.com:7445 --dr-id <dr1 node ID> --key admin.key --root-key root.key
sudo systemctl enable --now soor-dr                         # on dr2
sudo -u soor-dr soor-dr cluster status --data /var/lib/soor-dr --admin 127.0.0.1:7446
```

`ca issue` without `--node` issues a certificate for every DR that has
none, or whose certificate expires within 60 days. Run it again before the
certificates expire; `soor-dr doctor` warns in time.

## 4. Machines

Each machine lists every DR in `agent.toml`. The agent connects to the
first one it can reach, in the order listed (the first is its home DR), so
backups go on when one DR is down:

```toml
config_version = 1
cluster_fingerprint = "<from ca init>"

[[dr]]
address = "dr1.example.com:7443"

[[dr]]
address = "dr2.example.com:7443"

[[folder]]
path = "/srv/app"
priority = "high"
schedule = "every 4h"
```

Then on each machine: `soor init`, `soor enroll`, and `soor key fetch`
(the first machine: `soor key init`, then an admin runs `admin
key-publish`), exactly as in [Home setup](setup-home.md#4-set-up-each-machine).
An admin approves each enrolment:

```sh
soor-dr agent approve --dr dr1.example.com:7445 --dr-id <dr1 node ID> --key admin.key --code <code>
```

### Many machines: enrolment tokens

For mass installs, an admin creates a token that approves machines at
once, without codes:

```sh
soor-dr agent token-create --dr dr1.example.com:7445 --dr-id <dr1 node ID> --key admin.key --name rollout-2026 --max-uses 50 --expires-days 7
```

Each machine then runs `soor enroll --token <token>`. Revoke the token
when the rollout is done (`agent token-revoke --token-id <id>`); machines
it approved stay approved.

## 5. The dashboard

On the dashboard server:

```sh
sudo useradd --system --user-group --home-dir /var/lib/soor-mgmt --shell /usr/sbin/nologin soor-mgmt
sudo install -d -o soor-mgmt -g soor-mgmt -m 0700 /var/lib/soor-mgmt
sudo -u soor-mgmt soor-mgmt init --data /var/lib/soor-mgmt          # prints its public key
```

An admin approves it:

```sh
soor-dr admin management-approve --dr dr1.example.com:7445 --dr-id <dr1 node ID> --key admin.key --public-key <its public key> --name dashboard
```

Write `/etc/soor-mgmt/mgmt.toml` (all fields in
[`soor-mgmt` commands](commands-soor-mgmt.md#mgmttoml)):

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
node_id = "<dr1 node ID>"

[[cluster.dr]]
address = "dr2.example.com:7445"
node_id = "<dr2 node ID>"
```

Run it as a service (`/etc/systemd/system/soor-mgmt.service`):

```ini
[Unit]
Description=SOOR dashboard
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/soor-mgmt serve --data /var/lib/soor-mgmt --config /etc/soor-mgmt/mgmt.toml
User=soor-mgmt
Group=soor-mgmt
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/soor-mgmt
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now soor-mgmt
sudo -u soor-mgmt soor-mgmt token create --data /var/lib/soor-mgmt --name ops --role admin
```

Admins with passkeys: open `https://backup.example.com/register`, register
a passkey, and give the line the page prints to an admin, who adds it:

```sh
soor-dr admin add --dr dr1.example.com:7445 --dr-id <dr1 node ID> --key admin.key --name bob --passkey '<line from /register>'
```

Viewers and auditors: `soor-dr admin user-add --name carol --role viewer
--passkey '<line>' ...`.

## 6. Optional

- **Quorum mode** (3 or more admins): `soor-dr admin quorum --dr ... --key
  admin.key --slow-track-days 7`. Then sensitive actions need
  `--request` and approvals (`admin requests`, `admin approve --id`).
- **Alerts to a webhook**: `soor-dr admin alert-target-add --id ops --url
  https://hooks.example.com/soor ...`, then `soor-dr alert test --data
  /var/lib/soor-dr`. See [Operations](operations.md#alerts).
- **Cold export** (an extra offline copy): add `--export-to <dir>` to
  `serve`, or run `soor-dr export --data /var/lib/soor-dr --to <dir>`
  while the DR is stopped.
- **A licence** for more than 3 machines or 2 DRs:
  `soor-dr admin licence-install --file <licence file> ...`.
