//! Large files keep their chunk references in separate chunk-list chunks.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;
use common::*;
use soor_core::catalogue::{
    self, CHUNK_LIST_REFS,
    pb::{self, AltStream, ChunkList, ChunkRef, Entry, Tree, entry::Type},
};
use soor_core::{
    ChunkId, ChunkPtr, Error, KeyRing, Kind, MasterKey, format, seal::CompressionMode,
};
use std::collections::HashMap;

fn ring() -> KeyRing {
    KeyRing::new(MasterKey::from_bytes(test_master()))
}

/// Fixed-size style references: ref i covers [i MiB, (i+1) MiB).
fn refs(n: usize, salt: u8) -> Vec<ChunkRef> {
    (0..n)
        .map(|i| {
            let mut id = [salt; 32];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            ChunkRef {
                id: Some(ChunkId::from_bytes(id).into()),
                plain_len: MIB as u32,
                offset: (i * MIB) as u64,
                hole: false,
                hash: vec![salt; 32],
            }
        })
        .collect()
}

fn store(chunks: &[soor_core::Sealed]) -> HashMap<ChunkPtr, Vec<u8>> {
    chunks.iter().map(|s| (s.ptr(), s.framed.clone())).collect()
}

fn fetcher(m: &HashMap<ChunkPtr, Vec<u8>>) -> impl FnMut(&ChunkPtr) -> Result<Vec<u8>, Error> + '_ {
    move |id| {
        m.get(id)
            .cloned()
            .ok_or(Error::InvalidCatalogue("missing chunk"))
    }
}

#[test]
fn list_size_is_fixed() {
    assert_eq!(CHUNK_LIST_REFS, 32_768);
}

#[test]
fn new_field_numbers_are_locked() {
    // Tree.continuation = #2 (varint): 10 01
    let t = Tree {
        entries: vec![],
        continuation: true,
    };
    assert_eq!(hex::encode(catalogue::encode_tree_unchecked(&t)), "1001");

    // ChunkPtr = id (#1, ChunkId) + hash (#2)
    let ptr = |id: u8, h: u8| -> pb::ChunkPtr {
        ChunkPtr {
            id: ChunkId::from_bytes([id; 32]),
            hash: [h; 32],
        }
        .into()
    };
    let ptr_hex = |id: &str, h: &str| format!("0a220a20{}1220{}", id.repeat(32), h.repeat(32));

    // Entry.content_lists = #25 (length-delimited): tag 0xca 0x01, 0x46 = 70 bytes
    let e = Entry {
        name: b"f".to_vec(),
        content_lists: vec![ptr(0xcc, 0xee)],
        ..Default::default()
    };
    let t = Tree {
        entries: vec![e],
        continuation: false,
    };
    let entry = format!("0a0166ca0146{}", ptr_hex("cc", "ee"));
    assert_eq!(
        hex::encode(catalogue::encode_tree_unchecked(&t)),
        format!("0a4c{entry}")
    );

    // Entry.subtree = #24: tag 0xc2 0x01
    let e = Entry {
        name: b"d".to_vec(),
        r#type: Type::Dir as i32,
        subtree: Some(ptr(0xaa, 0xbb)),
        ..Default::default()
    };
    use prost::Message;
    assert_eq!(
        hex::encode(e.encode_to_vec()),
        format!("0a01641001c20146{}", ptr_hex("aa", "bb"))
    );

    // AltStream.content_lists = #4; ChunkList.refs = #1
    let a = AltStream {
        name: b"s".to_vec(),
        content: vec![],
        content_lists: vec![ptr(0xdd, 0x11)],
    };
    assert_eq!(
        hex::encode(a.encode_to_vec()),
        format!("0a01732246{}", ptr_hex("dd", "11"))
    );
    let l = ChunkList {
        refs: vec![ChunkRef {
            hole: true,
            plain_len: 7,
            ..Default::default()
        }],
    };
    assert_eq!(
        hex::encode(catalogue::encode_chunk_list(&l)),
        "0a0410072001"
    );
}

#[test]
fn small_files_stay_inline() {
    let r = ring();
    let p = r.pack_content(refs(CHUNK_LIST_REFS, 1)).unwrap();
    assert_eq!(p.content.len(), CHUNK_LIST_REFS);
    assert!(p.content_lists.is_empty());
    assert!(p.chunks.is_empty());
}

#[test]
fn large_files_use_lists_of_exactly_the_fixed_size() {
    let r = ring();
    let all = refs(2 * CHUNK_LIST_REFS + 1, 1);
    let p = r.pack_content(all.clone()).unwrap();
    assert!(p.content.is_empty());
    assert_eq!(p.content_lists.len(), 3);
    assert_eq!(p.chunks.len(), 3);
    let m = store(&p.chunks);
    for (i, s) in p.chunks.iter().enumerate() {
        assert_eq!(
            format::parse_framed(&s.framed).unwrap().kind,
            Kind::Catalogue
        );
        let list = r.open_chunk_list(&s.framed).unwrap();
        let want = if i < 2 { CHUNK_LIST_REFS } else { 1 };
        assert_eq!(list.refs.len(), want);
    }
    let back = r
        .read_content(&p.content, &p.content_lists, fetcher(&m))
        .unwrap();
    assert_eq!(back, all);
}

#[test]
fn one_changed_block_changes_only_its_list() {
    let r = ring();
    let a = refs(4 * CHUNK_LIST_REFS, 1);
    let mut b = a.clone();
    b[2 * CHUNK_LIST_REFS + 5].id = Some(ChunkId::from_bytes([0xee; 32]).into());
    let pa = r.pack_content(a).unwrap();
    let pb = r.pack_content(b).unwrap();
    let same: Vec<bool> = pa
        .content_lists
        .iter()
        .zip(&pb.content_lists)
        .map(|(x, y)| x == y)
        .collect();
    assert_eq!(same, vec![true, true, false, true]);
}

#[test]
fn a_full_list_of_worst_case_refs_fits_in_one_chunk() {
    let worst = ChunkRef {
        id: Some(ChunkId::from_bytes([0xff; 32]).into()),
        plain_len: u32::MAX,
        offset: u64::MAX,
        hole: false,
        hash: vec![0xff; 32],
    };
    let list = ChunkList {
        refs: vec![worst; CHUNK_LIST_REFS],
    };
    assert!(catalogue::encode_chunk_list(&list).len() <= format::MAX_PLAIN_LEN);
}

#[test]
fn invalid_content_layouts_are_rejected() {
    let id = || {
        pb::ChunkPtr::from(ChunkPtr {
            id: ChunkId::from_bytes([1; 32]),
            hash: [2; 32],
        })
    };
    let reject = |e: Entry| {
        let t = Tree {
            entries: vec![e],
            continuation: false,
        };
        assert!(catalogue::encode_tree(&t).is_err());
        assert!(catalogue::decode_tree(&catalogue::encode_tree_unchecked(&t)).is_err());
    };
    let base = Entry {
        name: b"f".to_vec(),
        r#type: Type::File as i32,
        ..Default::default()
    };
    // both inline refs and lists
    reject(Entry {
        content: refs(1, 1),
        content_lists: vec![id(), id()],
        ..base.clone()
    });
    // a single list is never needed: that file fits inline
    reject(Entry {
        content_lists: vec![id()],
        ..base.clone()
    });
    // too many inline refs
    reject(Entry {
        content: refs(CHUNK_LIST_REFS + 1, 1),
        ..base.clone()
    });
    // the same rules apply to alternate data streams
    reject(Entry {
        ads: vec![AltStream {
            name: b"s".to_vec(),
            content: vec![],
            content_lists: vec![id()],
        }],
        ..base
    });
}

#[test]
fn read_content_rejects_malformed_lists() {
    let r = ring();
    let seal_list = |refs: Vec<ChunkRef>| {
        r.seal(
            Kind::Catalogue,
            &catalogue::encode_chunk_list(&ChunkList { refs }),
            CompressionMode::Auto,
        )
        .unwrap()
    };
    let read = |lists: &[&soor_core::Sealed]| {
        let m: HashMap<_, _> = lists.iter().map(|s| (s.ptr(), s.framed.clone())).collect();
        let ids: Vec<pb::ChunkPtr> = lists.iter().map(|s| s.ptr().into()).collect();
        r.read_content(&[], &ids, fetcher(&m))
    };
    let full = seal_list(refs(CHUNK_LIST_REFS, 1));
    let one = seal_list(refs(1, 2));
    let short = seal_list(refs(CHUNK_LIST_REFS - 1, 3));
    let empty = seal_list(vec![]);

    assert!(read(&[&full, &one]).is_ok(), "control case");
    assert!(read(&[&short, &one]).is_err(), "non-last list must be full");
    assert!(read(&[&full, &empty]).is_err(), "empty list");
    assert!(read(&[&full]).is_err(), "single list");

    // a data chunk is not a chunk list
    let data = r.seal(Kind::Data, b"x", CompressionMode::Never).unwrap();
    assert!(r.open_chunk_list(&data.framed).is_err());

    // the fetched chunk must be the one requested
    let ids: Vec<pb::ChunkPtr> = vec![full.ptr().into(), one.ptr().into()];
    let wrong = one.framed.clone();
    assert!(r.read_content(&[], &ids, |_| Ok(wrong.clone())).is_err());
}

#[test]
fn another_copy_of_the_same_chunk_id_is_rejected() {
    // Two valid copies of one chunk list: compressed and not. Same ID,
    // different stored bytes; a reader asked for one must not accept the
    // other, or a copy planted under someone else's ID would be used.
    let r = ring();
    let bytes = catalogue::encode_chunk_list(&ChunkList {
        refs: refs(CHUNK_LIST_REFS, 4),
    });
    let packed = r
        .seal(Kind::Catalogue, &bytes, CompressionMode::Auto)
        .unwrap();
    let plain = r
        .seal(Kind::Catalogue, &bytes, CompressionMode::Never)
        .unwrap();
    assert_eq!(packed.chunk_id, plain.chunk_id);
    assert_ne!(packed.storage_hash, plain.storage_hash);
    let tail = r
        .seal(
            Kind::Catalogue,
            &catalogue::encode_chunk_list(&ChunkList { refs: refs(1, 5) }),
            CompressionMode::Auto,
        )
        .unwrap();
    let lists: Vec<pb::ChunkPtr> = vec![packed.ptr().into(), tail.ptr().into()];
    let swapped = |p: &ChunkPtr| {
        Ok(if *p == packed.ptr() {
            plain.framed.clone()
        } else {
            tail.framed.clone()
        })
    };
    assert!(matches!(
        r.read_content(&[], &lists, swapped),
        Err(Error::WrongCopy)
    ));
    let right = |p: &ChunkPtr| {
        Ok(if *p == packed.ptr() {
            packed.framed.clone()
        } else {
            tail.framed.clone()
        })
    };
    assert_eq!(
        r.read_content(&[], &lists, right).unwrap().len(),
        CHUNK_LIST_REFS + 1
    );
}

#[test]
fn inline_content_is_returned_as_is() {
    let r = ring();
    let inline = refs(3, 9);
    let got = r
        .read_content(&inline, &[], |_| {
            Err(Error::InvalidCatalogue("no fetch expected"))
        })
        .unwrap();
    assert_eq!(got, inline);
}
