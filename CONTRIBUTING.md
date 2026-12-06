# Contributing to SOOR

Thank you for helping. Bug reports, fixes, tests and documentation are all
welcome.

## Before you start

- **Security problems:** do not open an issue. Report them privately; see
  [SECURITY.md](SECURITY.md).
- **Bugs:** open an issue with the bug template. Include the version
  (`soor --version`, `soor-dr --version`), the system, and the output of
  `soor doctor` or `soor-dr doctor` (remove host names and paths you do not
  want to share).
- **Larger changes** (new features, new formats, protocol or storage
  changes): open an issue first and describe the idea. Changes to the
  on-disk, wire or chunk formats need agreement before any code, because
  every format must stay readable by later versions.

## Repository layout

| Path | What it holds |
|---|---|
| `crates/soor-core` | Chunking (FastCDC), hashing, encryption, the chunk format, catalogue types |
| `crates/soor-proto` | gRPC and protobuf definitions, protocol versions |
| `crates/soor-auth` | Identities, TLS certificates, admin signatures, key files, licences, release key |
| `crates/soor-log` | The signed cluster log, hybrid logical clock, log replication |
| `crates/soor-store` | DR storage: placement on disks, erasure coding, index, scrubbing |
| `crates/soor-lane` | The data lane client (bulk chunks over TLS or QUIC) |
| `crates/soor-dr` | The DR: services, replication, cleanup, admin commands (`soor-dr`) |
| `crates/soor-agent` | The agent: scan, backup, restore, keys, Windows service (`soor`) |
| `crates/soor-helper` | Privileged Linux helpers: change journal, snapshots, hooks, restores |
| `crates/soor-mgmt` | The dashboard and request forwarder (`soor-mgmt`) |
| `crates/soor-server` | DR and dashboard in one program (`soor-server`) |
| `docs/` | User documentation |
| `testvectors/` | Test vectors of the chunk format |
| `tools/ref/` | An independent Python implementation that checks the vectors |
| `fuzz/` | Fuzz targets (separate workspace, nightly toolchain) |
| `packaging/` | Package definitions, service unit, `install.sh`, the release public key |

## Building and testing

You need Rust (`rustup` installs the version in `rust-toolchain.toml` by
itself) and a C compiler.

```sh
cargo build
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

All four must pass before a pull request is reviewed. CI also runs
`cargo deny`, `cargo audit`, the independent test-vector check
(`tools/ref`), short fuzz runs and the ARM64 build.

Run one crate's tests while you work, and the whole workspace before you
open the pull request:

```sh
cargo test -p soor-store                 # one crate
cargo test -p soor-agent --test restore  # one test file
cargo test -p soor-dr cluster -- --nocapture
```

Some code exists only on one system (Windows: VSS, the change journal,
security descriptors, the service; Linux: fanotify, `openat2`, the
helpers). Its tests run only there. If you change it, run the tests on
that system (a VM, WSL 2 for Linux, or Windows Sandbox), and say so in the
pull request. CI runs Linux; Windows-only changes need a Windows run by
hand.

Some tests need more than a normal machine and are skipped unless asked
for:

- `SOOR_TEST_PRIVILEGED=1`: real fanotify, filesystem snapshots, the
  change journal (root on Linux; an NTFS volume on Windows).
- `SOOR_TEST_PG=postgresql://...`: a PostgreSQL server that allows
  replication connections (tests create only `soor_test_*` slots).
- `SOOR_TEST_SERVICE=1`: installs Windows services; only on a disposable
  machine (Windows Sandbox or a test VM).

### Test vectors

`testvectors/v1.json` fixes the chunk format. `tools/ref/check_vectors.py`
recomputes every vector without the Rust code:

```sh
uv run --no-project --python 3.12 --with cryptography tools/ref/check_vectors.py testvectors/v1.json
# or, with Python 3.10+ and the cryptography package installed:
python tools/ref/check_vectors.py
```

If the Rust code and the reference disagree, find which one deviates from
the format and fix that one. Never edit a vector to make a test pass.

### Fuzzing

Every parser of untrusted input has a fuzz target in `fuzz/` (nightly
toolchain, a separate workspace):

```sh
cargo install cargo-fuzz
cd fuzz
cargo fuzz list
cargo fuzz run -O framed_chunk -- -max_total_time=60
```

A new parser of disk or network data needs a fuzz target. A crash found by
fuzzing becomes a regression test before the fix. See `fuzz/README.md`.

### What CI checks

Every push and pull request runs:

| Job | Checks |
|---|---|
| fmt, clippy, test, audit, deny | Formatting, lints (warnings fail), all tests, known vulnerabilities, licences and sources of dependencies |
| test vectors | The Python reference agrees with `testvectors/v1.json` |
| fuzz | Every fuzz target for 30 seconds |
| release build (x86-64), release build (ARM64) | Release builds for both architectures |
| zstd output | Compression gives identical bytes on x86-64 and ARM64 (deduplication depends on it) |

All of them must pass before a merge. They run in parallel.

## Code rules

- No `unsafe` outside the small system-call modules that opt out with a
  `SAFETY:` comment on every block.
- No `unwrap`, `expect`, `panic` or indexing that can panic in non-test
  code: bad input from disk or the network returns an error.
- Dependencies are pinned to exact versions (`=x.y.z`); a new dependency
  needs a reason in the pull request, and must pass `cargo deny`.
- Tests leave nothing behind (temporary directories only) and do not need
  the network unless they say so.
- Comments say why, in plain short sentences.
- Errors tell the user what to do: name the file, option or command to fix
  it. `soor doctor` and `soor-dr doctor` print a fix for each check; keep
  it that way for new checks.
- New command-line options need a help text. A test checks every command
  definition (`command_line_definition_is_valid`).

## Formats and compatibility

SOOR keeps backups for years, so every format must stay readable:

- On-disk formats (chunks, segments, catalogues, key files), wire formats
  (protobuf messages, the data lane) and the signed log are versioned.
  Change them only after agreement in an issue.
- A new version reads everything older versions wrote. New formats are
  switched on only by an admin (`soor-dr admin set cluster.formats`) after
  every node runs a version that reads them.
- Protobuf: add fields, never renumber or reuse them.
- `agent.toml` has `config_version`; old files keep working.

## Documentation

When you change what users see (a command, an option, a configuration
field, an output that scripts read), update `docs/` in the same pull
request. The command's `--help` text and `docs/commands-*.md` must agree.

## Pull requests

- Keep one change per pull request, with tests for it.
- Branch from `main`. Pull requests need one approving review and all CI
  checks; review comments must be resolved before a merge.
- New commits after an approval need a new approval.
- Describe what changes for users, and how you tested it.
- Commit messages say what the change does, in one line, present tense.
- By opening a pull request you agree to the
  [Contributor License Agreement](CLA.md). It lets the project keep
  offering SOOR under its licence and under commercial terms; you keep the
  copyright in your work.

## Good first contributions

- Reproduce and narrow down a bug report; add a failing test.
- Improve an error message or a `doctor` fix text.
- Fix or extend the documentation in `docs/`.
- Add a test for a corner case (long paths, odd file names, permissions).

## Questions

Open an issue with the question. For security problems, follow
[SECURITY.md](SECURITY.md) instead.

## Licence

SOOR is under the [Business Source License 1.1](LICENSE). Contributions are
accepted under the CLA above.
