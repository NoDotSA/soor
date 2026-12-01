//! Shared test helpers.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

/// Deterministic test-data generator: SplitMix64 starting from state 0,
/// each output written as 8 bytes little-endian, truncated to `len`.
pub fn splitmix64(len: usize) -> Vec<u8> {
    let mut state: u64 = 0;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        out.extend_from_slice(&(z ^ (z >> 31)).to_le_bytes());
    }
    out.truncate(len);
    out
}

/// The test master key `00 01 02 … 1f`.
pub fn test_master() -> [u8; 32] {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = i as u8;
    }
    k
}

pub fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("valid hex in test")
}

pub const MIB: usize = 1 << 20;
/// First 8 MiB of the SplitMix64 stream.
pub const R8_LEN: usize = 8 * MIB;

/// Streaming SplitMix64 reader of `len` bytes, optionally preceded by `prefix`.
pub struct SplitMixReader {
    state: u64,
    pending: Vec<u8>,
    left: u64,
}

impl SplitMixReader {
    pub fn new(prefix: &[u8], len: u64) -> Self {
        Self {
            state: 0,
            pending: prefix.iter().rev().copied().collect(),
            left: len + prefix.len() as u64,
        }
    }
}

impl std::io::Read for SplitMixReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut n = 0;
        while n < buf.len() && self.left > 0 {
            if self.pending.is_empty() {
                self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.state;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                self.pending = (z ^ (z >> 31))
                    .to_le_bytes()
                    .iter()
                    .rev()
                    .copied()
                    .collect();
            }
            buf[n] = self.pending.pop().unwrap();
            n += 1;
            self.left -= 1;
        }
        Ok(n)
    }
}
