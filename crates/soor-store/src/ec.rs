//! Erasure coding of sealed segments.
//!
//! A sealed segment (framed chunks + index trailer, the "logical segment")
//! is zero-padded to a multiple of 4 KiB × k and split into k data shards;
//! m parity shards are computed with Reed-Solomon. With k = 1 the "parity"
//! shards are full copies (mirroring). Any k of the k + m shards rebuild
//! the segment.
//!
//! Every shard is stored self-describing:
//!
//! ```text
//! shard bytes | footer (48) | BLAKE3 of all preceding bytes (32)
//! footer = "SOORSHD1" | segment ID (16) | k u8 | m u8 | index u8 | 0 u8
//!          | shard size u32 LE | logical length u64 LE | 8 zero bytes
//! ```

use crate::Error;
use crate::segment::SegmentId;

/// Shard sizes are multiples of this.
pub const SHARD_ALIGN: usize = 4096;
pub const SHARD_MAGIC: &[u8; 8] = b"SOORSHD1";
pub const FOOTER_LEN: usize = 48;
pub const CHECKSUM_LEN: usize = 32;

/// How a segment is spread: k data shards and m parity shards.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Layout {
    pub k: u8,
    pub m: u8,
}

impl Layout {
    pub const SINGLE: Self = Self { k: 1, m: 0 };
    pub const MIRROR: Self = Self { k: 1, m: 1 };

    /// The default layout for a number of healthy disks:
    /// 1 single copy, 2–3 mirror, 4–6 2+1, 7–10 4+2, 11 and more 8+3.
    pub fn for_disks(disks: usize) -> Option<Self> {
        let (k, m) = match disks {
            0 => return None,
            1 => (1, 0),
            2..=3 => (1, 1),
            4..=6 => (2, 1),
            7..=10 => (4, 2),
            _ => (8, 3),
        };
        Some(Self { k, m })
    }

    pub fn new(k: u8, m: u8) -> Result<Self, Error> {
        if k == 0 || usize::from(k) + usize::from(m) > 255 {
            return Err(Error::Corrupt("invalid erasure coding layout"));
        }
        Ok(Self { k, m })
    }

    /// Total shards per segment.
    pub fn width(&self) -> usize {
        usize::from(self.k) + usize::from(self.m)
    }

    /// Lost shards a segment survives.
    pub fn tolerates(&self) -> usize {
        usize::from(self.m)
    }

    /// Bytes per shard for a logical segment of `len` bytes.
    pub fn shard_size(&self, len: usize) -> usize {
        let stripe = SHARD_ALIGN * usize::from(self.k);
        len.div_ceil(stripe).max(1) * SHARD_ALIGN
    }
}

/// Splits a logical segment into k + m shards (data first, then parity).
pub fn encode(layout: Layout, data: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let k = usize::from(layout.k);
    let size = layout.shard_size(data.len());
    let mut shards: Vec<Vec<u8>> = (0..k)
        .map(|i| {
            let mut s = vec![0u8; size];
            let start = (i * size).min(data.len());
            let end = ((i + 1) * size).min(data.len());
            if let (Some(dst), Some(src)) = (s.get_mut(..end - start), data.get(start..end)) {
                dst.copy_from_slice(src);
            }
            s
        })
        .collect();
    if layout.m > 0 {
        let parity = if k == 1 {
            vec![shards.first().cloned().unwrap_or_default(); usize::from(layout.m)]
        } else {
            reed_solomon_simd::encode(k, usize::from(layout.m), &shards)
                .map_err(|_| Error::Corrupt("erasure coding failed"))?
        };
        shards.extend(parity);
    }
    Ok(shards)
}

/// Fills in every missing shard (data and parity) from any k present ones.
pub fn reconstruct(layout: Layout, shards: &mut [Option<Vec<u8>>]) -> Result<(), Error> {
    let k = usize::from(layout.k);
    let m = usize::from(layout.m);
    if shards.len() != k + m {
        return Err(Error::Corrupt("wrong number of shards for the layout"));
    }
    let present = shards.iter().filter(|s| s.is_some()).count();
    if present < k {
        return Err(Error::Unrecoverable);
    }
    if present == k + m {
        return Ok(());
    }
    let size = shards
        .iter()
        .flatten()
        .map(Vec::len)
        .next()
        .ok_or(Error::Unrecoverable)?;
    if shards.iter().flatten().any(|s| s.len() != size) {
        return Err(Error::Corrupt("shards of different sizes"));
    }

    // Data shards first.
    if shards.iter().take(k).any(Option::is_none) {
        if k == 1 {
            let copy = shards.iter().flatten().next().cloned();
            if let Some(slot) = shards.first_mut() {
                *slot = copy;
            }
        } else {
            let originals: Vec<(usize, &Vec<u8>)> = shards
                .iter()
                .take(k)
                .enumerate()
                .filter_map(|(i, s)| s.as_ref().map(|s| (i, s)))
                .collect();
            let recovery: Vec<(usize, &Vec<u8>)> = shards
                .iter()
                .skip(k)
                .enumerate()
                .filter_map(|(i, s)| s.as_ref().map(|s| (i, s)))
                .collect();
            let restored = reed_solomon_simd::decode(k, m, originals, recovery)
                .map_err(|_| Error::Unrecoverable)?;
            for (i, s) in restored {
                if let Some(slot) = shards.get_mut(i) {
                    *slot = Some(s);
                }
            }
        }
    }
    // Then parity, recomputed from the now complete data.
    if shards.iter().skip(k).any(Option::is_none) {
        let data: Vec<Vec<u8>> = shards.iter().take(k).flatten().cloned().collect();
        if data.len() != k {
            return Err(Error::Unrecoverable);
        }
        let parity = if k == 1 {
            vec![data.first().cloned().unwrap_or_default(); m]
        } else {
            reed_solomon_simd::encode(k, m, &data)
                .map_err(|_| Error::Corrupt("erasure coding failed"))?
        };
        for (slot, p) in shards.iter_mut().skip(k).zip(parity) {
            if slot.is_none() {
                *slot = Some(p);
            }
        }
    }
    Ok(())
}

/// Joins the data shards back into the logical segment.
pub fn join(layout: Layout, shards: &[Option<Vec<u8>>], len: usize) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(len);
    for s in shards.iter().take(usize::from(layout.k)) {
        out.extend_from_slice(s.as_ref().ok_or(Error::Unrecoverable)?);
    }
    if out.len() < len {
        return Err(Error::Corrupt("shards shorter than the segment"));
    }
    out.truncate(len);
    Ok(out)
}

/// What a shard's footer says about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShardInfo {
    pub segment: SegmentId,
    pub layout: Layout,
    pub index: u8,
    pub shard_size: u32,
    pub logical_len: u64,
}

/// A shard as stored: bytes, footer, checksum.
pub fn shard_file(info: &ShardInfo, bytes: &[u8]) -> Result<Vec<u8>, Error> {
    if bytes.len() != info.shard_size as usize {
        return Err(Error::Corrupt("shard size does not match its footer"));
    }
    let mut f = Vec::with_capacity(bytes.len() + FOOTER_LEN + CHECKSUM_LEN);
    f.extend_from_slice(bytes);
    f.extend_from_slice(SHARD_MAGIC);
    f.extend_from_slice(&info.segment.0);
    f.extend_from_slice(&[info.layout.k, info.layout.m, info.index, 0]);
    f.extend_from_slice(&info.shard_size.to_le_bytes());
    f.extend_from_slice(&info.logical_len.to_le_bytes());
    f.extend_from_slice(&[0u8; 8]);
    let sum = blake3::hash(&f);
    f.extend_from_slice(sum.as_bytes());
    Ok(f)
}

fn arr<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    if let Some(src) = b.get(at..at + N) {
        out.copy_from_slice(src);
    }
    out
}

/// Verifies a stored shard and returns its footer and bytes.
pub fn open_shard(file: &[u8]) -> Result<(ShardInfo, &[u8]), Error> {
    if file.len() < FOOTER_LEN + CHECKSUM_LEN {
        return Err(Error::Corrupt("shard file too short"));
    }
    let (body, sum) = file.split_at(file.len() - CHECKSUM_LEN);
    if blake3::hash(body).as_bytes() != sum {
        return Err(Error::Corrupt("shard checksum mismatch"));
    }
    let (bytes, footer) = body.split_at(body.len() - FOOTER_LEN);
    let info = parse_footer(footer)?;
    if bytes.len() != info.shard_size as usize {
        return Err(Error::Corrupt("shard footer is inconsistent"));
    }
    Ok((info, bytes))
}

/// Parses a shard footer alone (without checking the shard's checksum),
/// to learn what a shard file holds without reading all of it.
pub fn parse_footer(footer: &[u8]) -> Result<ShardInfo, Error> {
    if footer.len() != FOOTER_LEN || footer.get(..8) != Some(SHARD_MAGIC.as_slice()) {
        return Err(Error::Corrupt("bad shard magic"));
    }
    let [k, m, index, zero] = arr::<4>(footer, 24);
    let info = ShardInfo {
        segment: SegmentId(arr(footer, 8)),
        layout: Layout::new(k, m)?,
        index,
        shard_size: u32::from_le_bytes(arr(footer, 28)),
        logical_len: u64::from_le_bytes(arr(footer, 32)),
    };
    if zero != 0
        || footer.get(40..48) != Some([0u8; 8].as_slice())
        || usize::from(index) >= info.layout.width()
        || info
            .layout
            .shard_size(usize::try_from(info.logical_len).unwrap_or(usize::MAX))
            != info.shard_size as usize
    {
        return Err(Error::Corrupt("shard footer is inconsistent"));
    }
    Ok(info)
}
