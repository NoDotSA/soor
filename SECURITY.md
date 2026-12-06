# Security

SOOR protects backups, so security reports have priority.

## Reporting a vulnerability

Please **do not** open a public issue. Report it privately through GitHub:
the repository's **Security** tab → **Report a vulnerability**
(<https://github.com/NoDotSA/soor/security/advisories/new>).

Include what you found, how to reproduce it, the versions and systems
involved, and the impact you expect. You will get an answer within a few
days. Once a fix is released the advisory is published, with credit to you
unless you prefer otherwise.

## What counts

For example:

- reading backup contents, file names or keys without the key file;
- a DR, a management or an agent accepting a forged or replayed signed
  action, update or licence;
- a restore, a helper or a pushed update writing outside where it may;
- a crash or a hang caused by data from the network or a disk.

## Supported versions

SOOR is in pre-release: fixes go into the main branch and the next
release. Once versions are released, the latest release receives security
fixes.

## Verifying releases

Every release file is signed with the SOOR release key
([packaging/release-key.pub](packaging/release-key.pub)). Check a download
with:

```sh
minisign -V -p release-key.pub -m <file>
```

Programs refuse pushed updates that this key did not sign.
