# Fuzzing

Fuzz targets for every parser of untrusted input in `soor-core`. They use a
pinned nightly toolchain (`rust-toolchain.toml` in this folder) and are a
separate workspace, so the main build stays on stable.

```sh
cargo install cargo-fuzz
cd fuzz
cargo fuzz list
cargo fuzz run -O framed_chunk -- -max_total_time=60
```

`chunking` and `seal_roundtrip` need large inputs: add `-max_len=1048576`.

CI fuzzes every target for 30 seconds on each push and keeps its corpus on the
runner. A crash fails the build; the crashing input is uploaded as an artifact.
Add each crash input as a regression test before fixing it.

**Windows:** libFuzzer needs the AddressSanitizer runtime. Put the folder with
`clang_rt.asan_dynamic-x86_64.dll` on `PATH` first, e.g.
`…\VC\Tools\MSVC\<version>\bin\Hostx64\x64` from Visual Studio.
