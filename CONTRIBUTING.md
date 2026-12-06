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

Some tests need more than a normal machine and are skipped unless asked
for:

- `SOOR_TEST_PRIVILEGED=1`: real fanotify, filesystem snapshots, the
  change journal (root on Linux; an NTFS volume on Windows).
- `SOOR_TEST_PG=postgresql://...`: a PostgreSQL server that allows
  replication connections (tests create only `soor_test_*` slots).
- `SOOR_TEST_SERVICE=1`: installs Windows services; only on a disposable
  machine (Windows Sandbox or a test VM).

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

## Pull requests

- Keep one change per pull request, with tests for it.
- Describe what changes for users, and how you tested it.
- Commit messages say what the change does, in one line, present tense.
- By opening a pull request you agree to the
  [Contributor License Agreement](CLA.md). It lets the project keep
  offering SOOR under its licence and under commercial terms; you keep the
  copyright in your work.

## Licence

SOOR is under the [Business Source License 1.1](LICENSE). Contributions are
accepted under the CLA above.
