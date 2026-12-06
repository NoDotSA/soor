# Packaging and releases

Artifacts per release, for x86-64 and ARM64: `.deb`, `.rpm`, `.msi` (agent,
x86-64), plain binaries with `install.sh`, an SBOM (CycloneDX) and a
checksum list. The release workflow (`.github/workflows/release.yml`)
builds them reproducibly (`--locked`, pinned toolchain, `SOURCE_DATE_EPOCH`
from the tag's commit, paths remapped) and leaves them unsigned in a draft
release.

## Signing (offline)

Every binary is signed with the SOOR release key (key ID
`A08C0BFE0ACD9B78`), offline, with a trusted comment naming exactly what it
is; binaries refuse pushed updates whose signature or comment does not
match. The maintainers sign with their private tool, which writes
`FILE.minisig` in minisign's format:

    soor-vendor sign --key release.key --update soor 1.2.0 linux-x86_64 soor
    soor-vendor sign --key release.key soor-1.2.0-linux-x86_64.tar.gz SHA256SUMS

With `--update` the trusted comment is
`soor-update component=<c> version=<v> platform=<os>-<arch> blake3=<hex>`
(`platform` as Rust names them: `linux-x86_64`, `linux-aarch64`,
`windows-x86_64`); without it, `soor-release file=<name> blake3=<hex>`.

Anyone can check a download with the standard tool:

    minisign -V -p release-key.pub -m soor-1.2.0-linux-x86_64.tar.gz

The public key is in `crates/soor-auth/release-key.pub` (built into every
binary) and `packaging/release-key.pub` (for `install.sh`); the two files
are the same. Nightly builds are signed by a separate CI key that release
builds do not trust.

## Pushed updates

    soor-dr admin update-publish --file soor --sig soor.minisig ...   # each component and platform
    soor-dr admin set update.version 1.2.0 ...                        # start the rollout
    soor-dr admin set update.soak_days 7 ...                          # days between DRs

DRs update one at a time in node ID order, each after the previous one has
run the new release for the soak period; agents follow once every DR runs
it. A service that may not write its own binary stages the update; the
unit's `ExecStartPre=+... install-staged` installs it at restart (checked
again; never an older release). `auto_update = false` (agent) and
`soor-dr serve --no-auto-update` turn pushed updates off. `soor self
rollback` / `soor-dr rollback --data DIR` put the previous binary back, unless new formats were switched on since the update.
