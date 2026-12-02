//! Erasure coding: layouts, encode/reconstruct, self-describing shards.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use soor_store::Error;
use soor_store::ec::{self, Layout, SHARD_ALIGN, ShardInfo};
use soor_store::segment::SegmentId;

fn data(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// Every subset of `0..n` with exactly `r` members.
fn subsets(n: usize, r: usize) -> Vec<Vec<usize>> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    fn go(start: usize, n: usize, r: usize, cur: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
        if cur.len() == r {
            out.push(cur.clone());
            return;
        }
        for i in start..n {
            cur.push(i);
            go(i + 1, n, r, cur, out);
            cur.pop();
        }
    }
    go(0, n, r, &mut cur, &mut out);
    out
}

const LAYOUTS: [Layout; 5] = [
    Layout { k: 1, m: 0 },
    Layout { k: 1, m: 1 },
    Layout { k: 2, m: 1 },
    Layout { k: 4, m: 2 },
    Layout { k: 8, m: 3 },
];

#[test]
fn layout_by_disk_count() {
    let got: Vec<Option<(u8, u8)>> = (0..=14)
        .map(|n| Layout::for_disks(n).map(|l| (l.k, l.m)))
        .collect();
    let want = [
        None,
        Some((1, 0)),
        Some((1, 1)),
        Some((1, 1)),
        Some((2, 1)),
        Some((2, 1)),
        Some((2, 1)),
        Some((4, 2)),
        Some((4, 2)),
        Some((4, 2)),
        Some((4, 2)),
        Some((8, 3)),
        Some((8, 3)),
        Some((8, 3)),
        Some((8, 3)),
    ];
    assert_eq!(got, want);
    for n in 1..=20 {
        assert!(
            Layout::for_disks(n).unwrap().width() <= n.max(1),
            "never wider than the disks"
        );
    }
}

#[test]
fn shard_sizes_are_aligned_and_cover_the_segment() {
    for l in LAYOUTS {
        for len in [0, 1, 4095, 4096, 4097, 8 * 4096, 64 << 20, (64 << 20) + 1] {
            let s = l.shard_size(len);
            assert!(s > 0 && s % SHARD_ALIGN == 0, "{l:?} {len}");
            assert!(s * usize::from(l.k) >= len);
            assert!(s * usize::from(l.k) < len + SHARD_ALIGN * usize::from(l.k) + 1);
        }
    }
    // 64 MiB over 8 data shards: 8 MiB each.
    assert_eq!(Layout { k: 8, m: 3 }.shard_size(64 << 20), 8 << 20);
}

#[test]
fn any_m_lost_shards_are_rebuilt() {
    for l in LAYOUTS {
        for len in [1, 5_000, 100_003] {
            let d = data(len, len as u64);
            let shards = ec::encode(l, &d).unwrap();
            assert_eq!(shards.len(), l.width());
            for lost in 0..=l.tolerates() {
                for gone in subsets(l.width(), lost) {
                    let mut s: Vec<Option<Vec<u8>>> = shards.iter().cloned().map(Some).collect();
                    for g in &gone {
                        s[*g] = None;
                    }
                    ec::reconstruct(l, &mut s).unwrap();
                    assert_eq!(
                        s.iter().cloned().map(Option::unwrap).collect::<Vec<_>>(),
                        shards,
                        "{l:?} len {len} lost {gone:?}"
                    );
                    assert_eq!(ec::join(l, &s, len).unwrap(), d);
                }
            }
        }
    }
}

#[test]
fn more_than_m_lost_is_unrecoverable() {
    for l in LAYOUTS {
        let shards = ec::encode(l, &data(9_999, 3)).unwrap();
        let mut s: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
        for slot in s.iter_mut().take(l.tolerates() + 1) {
            *slot = None;
        }
        assert!(
            matches!(ec::reconstruct(l, &mut s), Err(Error::Unrecoverable)),
            "{l:?}"
        );
    }
}

#[test]
fn mirroring_stores_full_copies() {
    let d = data(10_000, 9);
    let s = ec::encode(Layout::MIRROR, &d).unwrap();
    assert_eq!(s.len(), 2);
    assert_eq!(s[0], s[1]);
    assert_eq!(&s[0][..d.len()], d.as_slice());
    assert!(s[0][d.len()..].iter().all(|b| *b == 0), "zero padding");
}

#[test]
fn shard_files_describe_themselves() {
    let l = Layout { k: 4, m: 2 };
    let d = data(50_000, 4);
    let seg = SegmentId([7; 16]);
    for (i, bytes) in ec::encode(l, &d).unwrap().iter().enumerate() {
        let info = ShardInfo {
            segment: seg,
            layout: l,
            index: i as u8,
            shard_size: bytes.len() as u32,
            logical_len: d.len() as u64,
        };
        let file = ec::shard_file(&info, bytes).unwrap();
        assert_eq!(file.len(), bytes.len() + 48 + 32);
        let (got, body) = ec::open_shard(&file).unwrap();
        assert_eq!(got, info);
        assert_eq!(body, bytes.as_slice());

        // Any flipped byte anywhere is caught.
        for at in [
            0,
            bytes.len() - 1,
            bytes.len(),
            bytes.len() + 30,
            file.len() - 1,
        ] {
            let mut bad = file.clone();
            bad[at] ^= 1;
            assert!(ec::open_shard(&bad).is_err(), "flip at {at}");
        }
    }
    // Footer fields must agree with each other.
    let bytes = vec![0u8; 4096];
    let mut info = ShardInfo {
        segment: seg,
        layout: l,
        index: 9,
        shard_size: 4096,
        logical_len: 100,
    };
    assert!(
        ec::open_shard(&ec::shard_file(&info, &bytes).unwrap()).is_err(),
        "index out of range"
    );
    info.index = 0;
    info.logical_len = 10 * 4096 * 4;
    assert!(
        ec::open_shard(&ec::shard_file(&info, &bytes).unwrap()).is_err(),
        "length vs size"
    );
    info.logical_len = 100;
    assert!(ec::open_shard(&ec::shard_file(&info, &bytes).unwrap()).is_ok());
    assert!(
        ec::shard_file(&info, &bytes[..100]).is_err(),
        "size mismatch"
    );
    assert!(ec::open_shard(&[0u8; 50]).is_err());
}

#[test]
fn footer_layout_is_fixed() {
    let info = ShardInfo {
        segment: SegmentId([0xab; 16]),
        layout: Layout { k: 8, m: 3 },
        index: 10,
        shard_size: 4096,
        logical_len: 0x0102,
    };
    let f = ec::shard_file(&info, &[0u8; 4096]).unwrap();
    let footer = &f[4096..4096 + 48];
    let want = format!(
        "{}{}08030a00{}{}{}",
        hex(b"SOORSHD1"),
        "ab".repeat(16),
        "00100000",
        "0201000000000000",
        "00".repeat(8)
    );
    assert_eq!(hex(footer), want);
    assert_eq!(&f[4096 + 48..], blake3::hash(&f[..4096 + 48]).as_bytes());
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
