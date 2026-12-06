# Home setup: one server and a few machines

This guide sets up one Linux server with `soor-server` (a DR and its
dashboard in one program) and backs up your machines to it. The free
licence covers up to 3 machines and 2 DRs.

You need:

- a Linux server with systemd, reachable from your machines, with enough
  disk space for the backups (plan about 1.5 times the data, more with long
  retention);
- `soor-server` and `soor-helper` installed on it (see [Install](install.md));
- the agent installed on each machine to back up.

In the commands below, `<server>` is the server's address as your machines
reach it (a host name or an IP address).

## 1. Create the DR

Run everything on the server as root. The data directory holds the node
key and the store; this guide uses `/var/lib/soor-server`.

```sh
sudo useradd --system --user-group --home-dir /var/lib/soor-server --shell /usr/sbin/nologin soor-server
sudo mkdir -p /var/lib/soor-server
sudo chown soor-server:soor-server /var/lib/soor-server
sudo chmod 0700 /var/lib/soor-server

sudo -u soor-server soor-server init --data /var/lib/soor-server
```

`init` prints the DR's **node ID** (64 hex characters). Write it down; the
commands below call it `<node ID>`. You can show it again later with
`soor-server cluster status --data /var/lib/soor-server`.

Found the cluster with this DR as its first member. `--address` is where
other DRs would reach this one (its peer port, 7445):

```sh
sudo -u soor-server soor-server cluster init --data /var/lib/soor-server --address <server>:7445
```

### Optional: data disks

Without data disks, the store is inside the data directory. To use
separate disks (recommended: two or more, so a lost disk loses nothing),
mount each one and add it:

```sh
sudo mkdir -p /srv/disk1/soor && sudo chown soor-server:soor-server /srv/disk1/soor
sudo -u soor-server soor-server disk add --data /var/lib/soor-server /srv/disk1/soor
sudo -u soor-server soor-server disk list --data /var/lib/soor-server
```

`disk add` refuses a path on the same filesystem as the data directory or
`/` (add `--force` only for tests).

## 2. Run the DR as a service

Create `/etc/systemd/system/soor-server.service`:

```ini
[Unit]
Description=SOOR server (DR and dashboard)
After=network-online.target
Wants=network-online.target

[Service]
ExecStartPre=+/usr/local/bin/soor-server install-staged --data /var/lib/soor-server
ExecStart=/usr/local/bin/soor-server serve --data /var/lib/soor-server --listen 0.0.0.0:7443 --data-listen 0.0.0.0:7444 --peer-listen 0.0.0.0:7445
User=soor-server
Group=soor-server
AmbientCapabilities=CAP_LINUX_IMMUTABLE
CapabilityBoundingSet=CAP_LINUX_IMMUTABLE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/soor-server
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

If you added data disks, add their paths to `ReadWritePaths=` (separated
by spaces). If you installed to `/usr/bin`, change the two paths. Then:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now soor-server
sudo journalctl -u soor-server -f        # the log; Ctrl+C to stop following
```

Open the ports in the firewall for your machines: **7443/tcp**,
**7444/tcp** and **7444/udp**. Open 7445/tcp only if you add a second DR
or run admin commands from another computer. Example with `ufw`:

```sh
sudo ufw allow 7443/tcp
sudo ufw allow 7444
```

## 3. The first admin and the certificate authority

Create your admin key on the computer you will run admin commands from (it
can be the server). It asks for a passphrase:

```sh
soor-server admin keygen --out admin.key
```

On the server, get a one-time setup code from the running DR:

```sh
sudo -u soor-server soor-server admin setup --data /var/lib/soor-server
```

Use the code to make your key the first admin:

```sh
soor-server admin init --dr 127.0.0.1:7445 --dr-id <node ID> --setup <code> --key admin.key
```

`admin init` prints the **recovery admin key once**. Write it on paper or
store it offline. It is the only way back if you lose `admin.key` or its
passphrase.

Create the cluster's root certificate authority. It writes the root key
file (keep it offline, like the recovery key) and prints the
`cluster_fingerprint` that every machine needs:

```sh
soor-server ca init --dr 127.0.0.1:7445 --dr-id <node ID> --key admin.key --root-out root.key
```

From another computer, use `--dr <server>:7445` instead of
`127.0.0.1:7445`.

Check the DR:

```sh
sudo -u soor-server soor-server doctor --data /var/lib/soor-server
```

## 4. Set up each machine

### Configuration

Create `/etc/soor/agent.toml` (Windows: `C:\ProgramData\soor\agent.toml`):

```toml
config_version = 1
cluster_fingerprint = "<from ca init>"

[[dr]]
address = "<server>:7443"

[[folder]]
path = "/home"

[[folder]]
path = "/etc"
priority = "high"
```

On Windows, paths look like `path = 'C:\Users'` (single quotes, so the
backslash needs no escaping). All fields: [Agent configuration](agent-config.md).

Check it:

```sh
sudo soor config check
```

### Initialise and enrol

```sh
sudo soor init            # state directory, node key, clock check
```

On the **first machine only**, create the cluster's repository key:

```sh
sudo soor key init
```

It asks for a passphrase and prints a **recovery code once**. Store the
recovery code offline. The key file is `/var/lib/soor/keyfile.soor`
(Windows: `C:\ProgramData\soor\state\keyfile.soor`); copy it to a safe
place too. It is locked by the passphrase, so a copy is safe to keep.

Then publish the key file to the cluster, so other machines can fetch it
after they enrol. Run this where `admin.key` is, with a copy of the key
file:

```sh
soor-server admin key-publish --dr <server>:7445 --dr-id <node ID> --key admin.key --key-file keyfile.soor
```

It asks for the admin key passphrase and the key file passphrase (to check
that the file opens).

Ask the cluster to admit the machine:

```sh
sudo soor enroll
```

It prints a short code and waits. On the server (or wherever `admin.key`
is), approve it:

```sh
soor-server agent approve --dr 127.0.0.1:7445 --dr-id <node ID> --key admin.key --code <code>
```

`soor enroll` then stores the machine's certificate and ends.

On **every other machine**, after `soor init` and `soor enroll`, fetch the
published key file (it asks for the key file's passphrase):

```sh
sudo soor key fetch
```

Instead of `key fetch`, you can copy the key file and run
`sudo soor key import --from <key file>`.

### First backup and the service

```sh
sudo soor backup          # one snapshot per priority group, now
sudo soor snapshots       # list them
sudo soor install         # the service: backs up on schedule (default: daily 02:00)
sudo soor doctor          # checks everything and prints a fix for each problem
```

On Linux, `soor install` creates the user `soor`, the systemd units of the
agent and its helpers, and starts them. On Windows it installs the
services `soor` (the agent, as `NT SERVICE\soor`) and `soor-restore` (the
restore helper).

## 5. The dashboard

`soor-server serve` also runs the dashboard on `http://127.0.0.1:8443`. On
the first start it creates its identity and its configuration
`/var/lib/soor-server/mgmt/mgmt.toml`, and its log line shows the one
command that approves it, of this form:

```sh
soor-server admin management-approve --dr 127.0.0.1:7445 --dr-id <node ID> --key admin.key --public-key <dashboard key> --name dashboard
```

Then create an API token to sign in:

```sh
sudo -u soor-server soor-server mgmt token create --data /var/lib/soor-server/mgmt --name me --role admin
```

The dashboard listens on loopback only. To open it from your computer, use
an SSH tunnel:

```sh
ssh -L 8443:127.0.0.1:8443 <server>
# then open http://127.0.0.1:8443 in the browser
```

For passkey sign-in and access without a tunnel, set `listen`, `tls_cert`,
`tls_key`, `rp_id` and `origin` in `mgmt.toml` (see
[`soor-mgmt` commands](commands-soor-mgmt.md#mgmttoml)) and restart the
service.

## 6. Test a restore

A backup is only useful if it restores. Restore one folder to a new place
and compare:

```sh
sudo soor restore --snapshot latest --path /etc --target /tmp/restore-test
sudo diff -r /etc /tmp/restore-test/etc && echo same
sudo rm -rf /tmp/restore-test
```

The agent also runs a sample restore test every 7 days by itself
(`[verify]` in `agent.toml`). More in [Operations](operations.md).

## What to keep safe

| Item | Why |
|---|---|
| `admin.key` and its passphrase | Every admin action |
| The recovery admin key (printed by `admin init`) | A new admin when the admin key is lost |
| `root.key` | New DR certificates |
| The repository key file and its recovery code | **Reading the backups.** Without both, the data is lost |

Keep them in at least two places, and not only on the machines you back up.
