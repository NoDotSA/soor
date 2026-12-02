//! The bundled zstd is the pinned version, built with standard flags, so
//! every agent produces the same compressed bytes for the same input.
#![allow(unsafe_code, clippy::unwrap_used)]

#[test]
fn zstd_is_the_pinned_version() {
    assert_eq!(zstd::zstd_safe::version_number(), 10600, "zstd 1.6.0");
}

#[test]
fn zstd_build_is_deterministic() {
    // SAFETY: a no-argument C function that returns a compile-time constant;
    // it touches no memory owned by Rust.
    let det = unsafe { zstd_sys::ZSTD_isDeterministicBuild() };
    assert_eq!(det, 1, "zstd was built with flags that change its output");
}

#[test]
fn compression_is_repeatable() {
    let data: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 61) as u8).collect();
    let a = soor_core::compress::compress(&data).unwrap();
    let b = soor_core::compress::compress(&data).unwrap();
    assert_eq!(a, b);
}
