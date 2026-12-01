//! Content-defined (FastCDC 2020) and fixed-size chunking.
//!
//! Parameters are part of the repository format and never change: changing
//! them, or upgrading the pinned `fastcdc` crate without the CDC vectors still
//! passing, breaks dedup for every existing repository.

use std::io::Read;

use fastcdc::v2020::{self, FastCDC, Normalization, StreamCDC};

use crate::keys::CTX_CDC_SEED;
use crate::{Error, MasterKey};

pub const CDC_MIN: usize = 262_144; // 256 KiB
pub const CDC_AVG: usize = 1_048_576; // 1 MiB
pub const CDC_MAX: usize = 4_194_304; // 4 MiB
pub const CDC_NORMALIZATION: Normalization = Normalization::Level1;
/// Fixed-size chunk length (database files, disk images, database log pieces).
pub const FIXED_SIZE: usize = 1_048_576;

// The crate checks these only with `debug_assert`, so check them here, at
// compile time.
const _: () = assert!(params_ok());

const fn params_ok() -> bool {
    CDC_MIN >= v2020::MINIMUM_MIN
        && CDC_MIN <= v2020::MINIMUM_MAX
        && CDC_AVG >= v2020::AVERAGE_MIN
        && CDC_AVG <= v2020::AVERAGE_MAX
        && CDC_MAX >= v2020::MAXIMUM_MIN
        && CDC_MAX <= v2020::MAXIMUM_MAX
        && CDC_MIN.is_multiple_of(2)
        && CDC_AVG.is_multiple_of(2)
        && CDC_MAX.is_multiple_of(2)
        && CDC_MIN < CDC_AVG
        && CDC_AVG < CDC_MAX
}

/// Startup check of the chunking parameters against the linked crate.
pub fn validate_cdc_params() -> Result<(), Error> {
    if params_ok() {
        Ok(())
    } else {
        Err(Error::InvalidParams(
            "CDC sizes outside fastcdc v2020 limits",
        ))
    }
}

/// Gear seed: first 8 bytes (LE) of `derive_key("soor v1 cdc-seed", key1)`.
/// 0 means "unseeded" to the crate, so it maps to 1.
pub fn cdc_seed(key1: &MasterKey) -> u64 {
    let d = key1.derive(CTX_CDC_SEED);
    let mut b = [0u8; 8];
    b.copy_from_slice(d.0.get(..8).unwrap_or(&[0; 8]));
    match u64::from_le_bytes(b) {
        0 => 1,
        s => s,
    }
}

/// One chunk's position in its input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cut {
    pub offset: usize,
    pub length: usize,
}

/// Cut points for an in-memory buffer. `seed` is the raw crate seed
/// (0 = unseeded); repositories use [`cdc_seed`].
pub fn cdc_cuts(data: &[u8], seed: u64) -> Vec<Cut> {
    if data.is_empty() {
        return Vec::new();
    }
    FastCDC::with_level_and_seed(data, CDC_MIN, CDC_AVG, CDC_MAX, CDC_NORMALIZATION, seed)
        .map(|c| Cut {
            offset: c.offset,
            length: c.length,
        })
        .collect()
}

/// Streaming CDC over a reader; yields the same cuts as [`cdc_cuts`].
pub struct CdcStream<R: Read> {
    inner: StreamCDC<R>,
}

impl<R: Read> CdcStream<R> {
    pub fn new(reader: R, seed: u64) -> Self {
        Self {
            inner: StreamCDC::with_level_and_seed(
                reader,
                CDC_MIN,
                CDC_AVG,
                CDC_MAX,
                CDC_NORMALIZATION,
                seed,
            ),
        }
    }
}

impl<R: Read> Iterator for CdcStream<R> {
    type Item = Result<(Cut, Vec<u8>), Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let item = self.inner.next()?;
        Some(match item {
            Ok(c) => usize::try_from(c.offset)
                .map(|offset| {
                    (
                        Cut {
                            offset,
                            length: c.length,
                        },
                        c.data,
                    )
                })
                .map_err(|_| Error::LengthMismatch),
            Err(fastcdc::v2020::Error::IoError(e)) => Err(Error::Io(e)),
            Err(_) => Err(Error::InvalidParams("fastcdc stream error")),
        })
    }
}

/// Fixed-size cuts at 0, 1 MiB, 2 MiB, …; the last may be shorter and is
/// never empty. An empty input has no chunks.
pub fn fixed_cuts(len: usize) -> Vec<Cut> {
    (0..len)
        .step_by(FIXED_SIZE)
        .map(|offset| Cut {
            offset,
            length: FIXED_SIZE.min(len - offset),
        })
        .collect()
}

/// Streaming fixed-size chunking over a reader.
pub struct FixedStream<R: Read> {
    reader: R,
    offset: usize,
    done: bool,
}

impl<R: Read> FixedStream<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            offset: 0,
            done: false,
        }
    }
}

impl<R: Read> Iterator for FixedStream<R> {
    type Item = Result<(Cut, Vec<u8>), Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let mut buf = Vec::with_capacity(FIXED_SIZE);
        match (&mut self.reader)
            .take(FIXED_SIZE as u64)
            .read_to_end(&mut buf)
        {
            Ok(0) => {
                self.done = true;
                None
            }
            Ok(n) => {
                if n < FIXED_SIZE {
                    self.done = true;
                }
                let cut = Cut {
                    offset: self.offset,
                    length: n,
                };
                self.offset += n;
                Some(Ok((cut, buf)))
            }
            Err(e) => {
                self.done = true;
                Some(Err(Error::Io(e)))
            }
        }
    }
}
