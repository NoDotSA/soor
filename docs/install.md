# Install

Releases are on <https://github.com/NoDotSA/soor/releases>. Every file has
a `.minisig` signature made with the SOOR release key (key ID
`A08C0BFE0ACD9B78`). Check the signature before you install anything.

## 1. Check the downloads

Install [minisign](https://jedisct1.github.io/minisign/) (Debian/Ubuntu:
`apt install minisign`; Windows: `scoop install minisign` or the release
zip). Save the public key as `release-key.pub`:

```text
untrusted comment: minisign public key A08C0BFE0ACD9B78
RWR4m80K/guMoFMqETzOW5f/kf8rj1I1CK3Ut5n/Exi/g50YzFYr0G2b
```

The same file is in the repository at `packaging/release-key.pub`. Then,
for each file you downloaded:

```sh
minisign -V -p release-key.pub -m <file>
```

`Signature and comment signature verified` means the file is exactly what
the SOOR maintainers signed. Any other output: do not install the file.

You can also check all files at once against `SHA256SUMS` (after checking
`SHA256SUMS` itself with minisign):

```sh
minisign -V -p release-key.pub -m SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
```

## 2. Which files you need

File names are `<program>-<version>-<os>-<arch>`; `<arch>` is `x86_64` or
`aarch64` (ARM64, for example a Raspberry Pi with a 64-bit system).

| You want | Linux, Debian/Ubuntu | Linux, Fedora/RHEL/SUSE | Windows |
|---|---|---|---|
| Back up this machine | `soor_<version>_<arch>.deb` | `soor-<version>-1.<arch>.rpm` | `soor-<version>-windows-x86_64.msi` |
| A DR (storage server) | `soor-dr_<version>_<arch>.deb` | `soor-dr-<version>-1.<arch>.rpm` | (Linux only) |
| A home server (DR + dashboard) | `soor-server-<version>-linux-<arch>` | same | (Linux only) |
| A separate dashboard | `soor-mgmt-<version>-linux-<arch>` | same | (Linux only) |

The `.deb` and `.rpm` names follow each system's rules (`amd64`/`arm64`
in `.deb`, `x86_64`/`aarch64` in `.rpm`).

## 3. Install

### Agent on Debian or Ubuntu

```sh
sudo apt install ./soor_<version>_amd64.deb
```

This installs `/usr/bin/soor` and `/usr/bin/soor-helper` and creates
`/etc/soor`. Continue with the agent part of [Home setup](setup-home.md#4-set-up-each-machine).

### Agent on Fedora, RHEL or SUSE

```sh
sudo dnf install ./soor-<version>-1.x86_64.rpm      # or: sudo zypper install ...
```

### Agent on Windows

Run the `.msi` (double-click, or `msiexec /i soor-<version>-windows-x86_64.msi`).
It installs `C:\Program Files\SOOR\soor.exe` and adds that folder to the
system `PATH`. Open a **new** administrator terminal after the install, so
the new `PATH` is used.

### DR on Debian, Ubuntu, Fedora, RHEL or SUSE

```sh
sudo apt install ./soor-dr_<version>_amd64.deb   # or dnf / zypper with the .rpm
```

The package installs `/usr/bin/soor-dr`, the unit
`/usr/lib/systemd/system/soor-dr.service`, creates the system user
`soor-dr` and the data directory `/var/lib/soor-dr` (mode 0700). The unit
runs:

```text
soor-dr serve --data /var/lib/soor-dr --listen 0.0.0.0:7443 --data-listen 0.0.0.0:7444 --peer-listen 0.0.0.0:7445
```

Continue with [Cluster setup](setup-cluster.md).

### Plain binaries with `install.sh`

For any Linux system with systemd, or to install `soor-server`. Put the
program files and their `.minisig` files from the release page in one
folder, then run `install.sh` from a clone of the repository (it checks
every signature before it copies anything):

```sh
git clone https://github.com/NoDotSA/soor
sudo sh soor/packaging/install.sh agent  ~/Downloads/soor-release           # soor, soor-helper
sudo sh soor/packaging/install.sh dr     ~/Downloads/soor-release           # soor-dr and its unit
sudo sh soor/packaging/install.sh server ~/Downloads/soor-release           # soor-server, soor-helper
```

The third argument is the prefix (default `/usr/local`; programs go to
`<prefix>/bin`). `install.sh` picks the file for this machine's
architecture (`uname -m`).

### From source

```sh
git clone https://github.com/NoDotSA/soor
cd soor
cargo build --release
# target/release: soor, soor-dr, soor-mgmt, soor-server, soor-helper
sudo install -m 0755 target/release/soor-server target/release/soor-helper /usr/local/bin/
```

You need Rust (`rustup` installs the pinned version by itself) and a C
compiler. Binaries you build yourself have no release signature, so they
cannot check pushed updates against your build; turn pushed updates off
for them (`auto_update = false` in `agent.toml`, `--no-auto-update` for a
DR).

## 4. Check the install

```sh
soor --version            # agent
soor-dr --version         # DR
soor-server --version     # home server
```

Keep all programs of one setup on the same version. Pushed updates (see
[Operations](operations.md#updates)) do this for you.

## Uninstall

```sh
sudo systemctl disable --now soor.service          # agent (Linux)
sudo apt remove soor                               # or soor-dr; dnf/zypper remove
```

On Windows, first stop and remove the services that `soor install` made,
in an administrator terminal, then uninstall "SOOR" in Settings → Apps:

```powershell
sc.exe stop soor
sc.exe delete soor
sc.exe delete soor-restore
```

Uninstalling keeps the configuration, the state directory and the DR data
directory. Delete them by hand only when you are sure you no longer need
the backups or the node identity.
