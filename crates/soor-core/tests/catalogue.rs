//! Catalogue types: canonical encoding, field numbers, validation, sealing.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;
use common::*;
use soor_core::catalogue::{
    self,
    pb::{self, ChunkRef, Entry, SnapshotRecord, Tree, entry::Type},
};
use soor_core::{KeyRing, Kind, MasterKey, format, seal::CompressionMode};

fn ring() -> KeyRing {
    KeyRing::new(MasterKey::from_bytes(test_master()))
}

fn dir(name: &[u8]) -> Entry {
    Entry {
        name: name.to_vec(),
        r#type: Type::Dir as i32,
        mode: 0o755,
        subtree: Some(
            soor_core::ChunkPtr {
                id: soor_core::ChunkId::from_bytes([0xbb; 32]),
                hash: [0xbc; 32],
            }
            .into(),
        ),
        ..Default::default()
    }
}

fn file(name: &[u8], id: u8, len: u32) -> Entry {
    Entry {
        name: name.to_vec(),
        r#type: Type::File as i32,
        size: len.into(),
        content: vec![ChunkRef {
            id: Some(soor_core::ChunkId::from_bytes([id; 32]).into()),
            plain_len: len,
            hash: vec![0xbb; 32],
            ..Default::default()
        }],
        ..Default::default()
    }
}

#[test]
fn field_numbers_are_locked() {
    // Entry{name "a", type DIR, mode 0755}: 0a 01 61 | 10 01 | 18 ed 03
    let t = Tree {
        continuation: false,
        entries: vec![Entry {
            name: b"a".to_vec(),
            r#type: Type::Dir as i32,
            mode: 0o755,
            ..Default::default()
        }],
    };
    assert_eq!(
        hex::encode(catalogue::encode_tree_unchecked(&t)),
        "0a080a0161100118ed03"
    );

    // Entry{name "f", FILE (default, omitted), size 5 (#11), content (#12) [ChunkRef{id aa.., plain_len 5}]}
    let t = Tree {
        continuation: false,
        entries: vec![file(b"f", 0xaa, 5)],
    };
    // ChunkRef = id (#1, ChunkId{id #1: 32 bytes}) + plain_len (#2) + hash (#5)
    let chunk_ref = format!("0a220a20{}10052a20{}", "aa".repeat(32), "bb".repeat(32));
    // Entry = name (#1) + size (#11) + content (#12, 0x48 = 72 bytes)
    let entry = format!("0a01665805{}{chunk_ref}", "6248");
    assert_eq!(
        hex::encode(catalogue::encode_tree_unchecked(&t)),
        format!("0a4f{entry}")
    );

    // SnapshotRecord.root = #16 (tag 0x82 0x01), a ChunkPtr
    let r = SnapshotRecord {
        snapshot_id: vec![1; 16],
        root: Some(
            soor_core::ChunkPtr {
                id: soor_core::ChunkId::from_bytes([0xcc; 32]),
                hash: [0xdd; 32],
            }
            .into(),
        ),
        ..Default::default()
    };
    assert_eq!(
        hex::encode(catalogue::encode_snapshot_record(&r)),
        format!(
            "0a10{}8201460a220a20{}1220{}",
            "01".repeat(16),
            "cc".repeat(32),
            "dd".repeat(32)
        )
    );

    // SnapshotRecord: snapshot_id #1, priority #5, partial #9, format_version #14, key_id #15
    let r = SnapshotRecord {
        snapshot_id: vec![1; 16],
        priority: 2,
        partial: true,
        format_version: 1,
        key_id: 1,
        ..Default::default()
    };
    assert_eq!(
        hex::encode(catalogue::encode_snapshot_record(&r)),
        format!("0a10{}2802480170017801", "01".repeat(16))
    );
}

#[test]
fn round_trip_all_entry_kinds() {
    let mut entries = vec![
        file(b"data.bin", 1, 1000),
        dir(b"etc"),
        Entry {
            name: b"link".to_vec(),
            r#type: Type::Symlink as i32,
            link_target: b"/etc/hosts".to_vec(),
            ..Default::default()
        },
        Entry {
            name: b"hard".to_vec(),
            r#type: Type::Hardlink as i32,
            hardlink_target: b"data.bin".to_vec(),
            ..Default::default()
        },
        Entry {
            name: b"sparse".to_vec(),
            r#type: Type::File as i32,
            sparse: true,
            size: 2 << 20,
            content: vec![
                ChunkRef {
                    hole: true,
                    plain_len: 1 << 20,
                    ..Default::default()
                },
                ChunkRef {
                    id: Some(soor_core::ChunkId::from_bytes([3; 32]).into()),
                    plain_len: 1 << 20,
                    offset: 1 << 20,
                    hole: false,
                    hash: vec![4; 32],
                },
            ],
            xattrs: vec![pb::Xattr {
                name: b"user.x".to_vec(),
                value: b"1".to_vec(),
            }],
            uid: 1001,
            gid: 1001,
            user: "ali".into(),
            group: "staff".into(),
            mtime_ns: -5,
            ..Default::default()
        },
    ];
    catalogue::sort_entries(&mut entries).unwrap();
    let tree = Tree {
        entries,
        continuation: false,
    };
    let bytes = catalogue::encode_tree(&tree).unwrap();
    assert_eq!(catalogue::decode_tree(&bytes).unwrap(), tree);
    assert_eq!(
        catalogue::encode_tree(&tree).unwrap(),
        bytes,
        "deterministic"
    );
}

#[test]
fn sort_entries_orders_by_raw_bytes_and_rejects_duplicates() {
    let mut e = vec![dir(b"b"), dir(b"B"), dir(b"a"), dir(b"\xff")];
    catalogue::sort_entries(&mut e).unwrap();
    let names: Vec<&[u8]> = e.iter().map(|e| e.name.as_slice()).collect();
    assert_eq!(names, vec![&b"B"[..], b"a", b"b", b"\xff"]);

    let mut dup = vec![dir(b"x"), file(b"x", 1, 1)];
    assert!(catalogue::sort_entries(&mut dup).is_err());
}

#[test]
fn invalid_trees_are_rejected() {
    let reject = |entries: Vec<Entry>| {
        let t = Tree {
            entries,
            continuation: false,
        };
        assert!(catalogue::encode_tree(&t).is_err(), "encode accepted {t:?}");
        let bytes = catalogue::encode_tree_unchecked(&t);
        assert!(
            catalogue::decode_tree(&bytes).is_err(),
            "decode accepted {t:?}"
        );
    };
    reject(vec![dir(b"b"), dir(b"a")]); // unsorted
    reject(vec![dir(b"a"), dir(b"a")]); // duplicate
    reject(vec![Entry {
        name: b"a".to_vec(),
        r#type: 99,
        ..Default::default()
    }]); // unknown type
    reject(vec![Entry {
        name: b"a".to_vec(),
        r#type: Type::Dir as i32,
        subtree: Some(pb::ChunkPtr {
            id: Some(pb::ChunkId { id: vec![1; 31] }),
            hash: vec![0; 32],
        }),
        ..Default::default()
    }]); // chunk ID of wrong length
    reject(vec![Entry {
        name: b"a".to_vec(),
        r#type: Type::Dir as i32,
        subtree: Some(pb::ChunkPtr {
            id: Some(pb::ChunkId { id: vec![1; 32] }),
            hash: vec![0; 31],
        }),
        ..Default::default()
    }]); // hash of wrong length
    let mut data_without_hash = file(b"a", 1, 10);
    data_without_hash.content[0].hash.clear();
    reject(vec![data_without_hash]); // data ref must name its copy
    let mut hole_with_id = file(b"a", 1, 10);
    hole_with_id.content[0].hole = true;
    reject(vec![hole_with_id]); // hole must have no id
    let mut data_without_id = file(b"a", 1, 10);
    data_without_id.content[0].id = None;
    reject(vec![data_without_id]); // data ref must have an id
}

#[test]
fn garbage_does_not_decode() {
    assert!(catalogue::decode_tree(&[0xff, 0xff, 0xff]).is_err());
    assert!(catalogue::decode_snapshot_record(&[0x0a, 0x7f]).is_err());
}

#[test]
fn oversized_tree_is_rejected() {
    // ~5 MiB of entries: over the 4 MiB chunk limit
    let entries: Vec<Entry> = (0..80_000u32)
        .map(|i| file(format!("{i:08}").as_bytes(), (i % 251) as u8, i))
        .collect();
    let t = Tree {
        entries,
        continuation: false,
    };
    assert!(catalogue::encode_tree_unchecked(&t).len() > format::MAX_PLAIN_LEN);
    assert!(matches!(
        catalogue::encode_tree(&t),
        Err(soor_core::Error::TreeTooLarge(_))
    ));
}

#[test]
fn trees_and_records_seal_as_catalogue_chunks() {
    let r = ring();
    let tree = Tree {
        continuation: false,
        entries: vec![dir(b"etc"), file(b"f", 1, 5)],
    };
    let sealed = r.seal_tree(&tree).unwrap();
    assert_eq!(
        format::parse_framed(&sealed.framed).unwrap().kind,
        Kind::Catalogue
    );
    assert_eq!(r.open_tree(&sealed.framed).unwrap(), tree);

    let rec = SnapshotRecord {
        snapshot_id: vec![7; 16],
        hostname: "web1".into(),
        folders: vec!["/home/app1".into()],
        root: Some(sealed.ptr().into()),
        format_version: 1,
        key_id: 1,
        ..Default::default()
    };
    let s = r.seal_snapshot_record(&rec).unwrap();
    assert_eq!(
        format::parse_framed(&s.framed).unwrap().kind,
        Kind::Catalogue
    );
    assert_eq!(r.open_snapshot_record(&s.framed).unwrap(), rec);
}

#[test]
fn data_chunk_is_not_accepted_as_tree() {
    let r = ring();
    let bytes = catalogue::encode_tree(&Tree {
        continuation: false,
        entries: vec![dir(b"a")],
    })
    .unwrap();
    let as_data = r.seal(Kind::Data, &bytes, CompressionMode::Auto).unwrap();
    assert!(r.open_tree(&as_data.framed).is_err());
}

#[test]
fn chunk_id_conversions() {
    let id = soor_core::ChunkId::from_bytes([9; 32]);
    let p: pb::ChunkId = id.into();
    assert_eq!(soor_core::ChunkId::try_from(&p).unwrap(), id);
    assert!(soor_core::ChunkId::try_from(&pb::ChunkId { id: vec![9; 33] }).is_err());
}
