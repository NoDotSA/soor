# SOOR documentation

These documents describe **SOOR 0.1.2**. Check your version with
`soor --version`, `soor-dr --version` or `soor-server --version`. Options
can change before 1.0; every program prints its own help with `--help`
(for example `soor restore --help`), and that help is always right for the
version you run.

## Start here

| Document | For |
|---|---|
| [Concepts](concepts.md) | What agents, DRs, clusters, admins and keys are, and which ports SOOR uses |
| [Install](install.md) | Download, check the signatures, install the packages or binaries |
| [Home setup](setup-home.md) | One server (`soor-server`) and a few machines, command by command |
| [Cluster setup](setup-cluster.md) | Several DRs, data disks, a separate dashboard, many machines |

## Reference

| Document | For |
|---|---|
| [Agent configuration](agent-config.md) | Every field of `agent.toml` |
| [`soor` commands](commands-soor.md) | The agent: back up, restore, keys, checks |
| [`soor-dr` and `soor-server` commands](commands-soor-dr.md) | The DR: cluster, admins, certificates, agents, disks |
| [`soor-mgmt` commands](commands-soor-mgmt.md) | The dashboard server and `mgmt.toml` |
| [Operations](operations.md) | Restores, restore tests, key rotation, updates, alerts, disaster recovery |
| [Troubleshooting](troubleshooting.md) | Error messages and what to do, limits, exit codes |

## How it works

The [internals](internals/README.md) explain formats, protocols and
algorithms in detail, and list the edge cases and failure behaviour of
each part.

## Conventions in these documents

- `$` lines are commands. Lines in `<angle brackets>` are values you fill in.
- Commands that change the system run as root on Linux (`sudo`) and in an
  administrator terminal on Windows.
- A **node ID** is 64 hexadecimal characters. A **snapshot ID** is 32
  hexadecimal characters; most commands accept a unique prefix.
- Passphrases are asked for on the terminal. For scripts, each one can come
  from an environment variable instead; the commands name them
  (`SOOR_ADMIN_PASSPHRASE`, `SOOR_KEY_PASSPHRASE`, `SOOR_KEY_RECOVERY`).
