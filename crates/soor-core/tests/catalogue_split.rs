//! Directories larger than one chunk are split into continuation trees.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;
use common::*;
use soor_core::catalogue::{
    self,
    pb::{ChunkRef, Entry, Tree, entry::Type},
};
use soor_core::{
    ChunkId, ChunkPtr, Error, KeyRing, Kind, MasterKey, format, seal::CompressionMode,
};
use std::collections::HashMap;

fn ring() -> KeyRing {
    KeyRing::new(MasterKey::from_bytes(test_master()))
}

fn file(i: u32) -> Entry {
    Entry {
        name: format!("file-{i:08}").into_bytes(),
        r#type: Type::File as i32,
        size: 4096,
        content: vec![ChunkRef {
            id: Some(ChunkId::from_bytes([(i % 251) as u8; 32]).into()),
            plain_len: 4096,
            hash: vec![(i % 241) as u8; 32],
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// Entry carrying a large opaque blob, to make big trees cheaply.
fn blob(i: u32, len: usize) -> Entry {
    Entry {
        name: format!("blob-{i:04}").into_bytes(),
        r#type: Type::File as i32,
        windows_sd: vec![(i % 256) as u8; len],
        ..Default::default()
    }
}

fn store(sealed: &catalogue::SealedDir) -> HashMap<ChunkPtr, Vec<u8>> {
    sealed
        .chunks
        .iter()
        .map(|s| (s.ptr(), s.framed.clone()))
        .collect()
}

fn fetcher(m: &HashMap<ChunkPtr, Vec<u8>>) -> impl FnMut(&ChunkPtr) -> Result<Vec<u8>, Error> + '_ {
    move |id| {
        m.get(id)
            .cloned()
            .ok_or(Error::InvalidCatalogue("missing chunk"))
    }
}

#[test]
fn small_directory_is_one_chunk() {
    let r = ring();
    let entries: Vec<Entry> = (0..10).rev().map(file).collect(); // unsorted input
    let sealed = r.seal_dir(entries.clone()).unwrap();
    assert_eq!(sealed.chunks.len(), 1);
    assert_eq!(sealed.chunks[0].ptr(), sealed.root);

    let mut want = entries;
    catalogue::sort_entries(&mut want).unwrap();
    let m = store(&sealed);
    assert_eq!(r.read_dir(&sealed.root, fetcher(&m)).unwrap(), want);
}

#[test]
fn large_directory_splits_and_reassembles() {
    let r = ring();
    let entries: Vec<Entry> = (0..90_000).map(file).collect(); // ~6.5 MiB encoded
    assert!(
        catalogue::encode_tree_unchecked(&Tree {
            entries: entries.clone(),
            continuation: false,
        })
        .len()
            > format::MAX_PLAIN_LEN
    );
    let sealed = r.seal_dir(entries.clone()).unwrap();
    assert!(sealed.chunks.len() >= 3, "parts plus root");
    for c in &sealed.chunks {
        let h = format::parse_framed(&c.framed).unwrap();
        assert!(h.plain_len as usize <= format::MAX_PLAIN_LEN);
    }

    let m = store(&sealed);
    let root = r.open_tree(&m[&sealed.root]).unwrap();
    assert!(
        root.continuation,
        "root of a split directory is a continuation tree"
    );
    assert!(
        root.entries
            .iter()
            .all(|e| e.name.starts_with(b"\0cont\0") && e.r#type == Type::Dir as i32)
    );
    assert_eq!(root.entries[0].name, b"\0cont\x000");

    assert_eq!(r.read_dir(&sealed.root, fetcher(&m)).unwrap(), entries);
}

#[test]
fn more_than_ten_parts_reassemble_in_numeric_order() {
    let r = ring();
    let entries: Vec<Entry> = (0..40).map(|i| blob(i, 1 << 20)).collect(); // ~3 per part
    let sealed = r.seal_dir(entries.clone()).unwrap();
    let m = store(&sealed);
    let root = r.open_tree(&m[&sealed.root]).unwrap();
    assert!(root.entries.len() > 10);
    // byte order puts "10" before "2"; reading must still follow numeric order
    let names: Vec<&[u8]> = root.entries.iter().map(|e| e.name.as_slice()).collect();
    assert_eq!(names[1], b"\0cont\x001");
    assert_eq!(names[2], b"\0cont\x0010");
    assert_eq!(r.read_dir(&sealed.root, fetcher(&m)).unwrap(), entries);
}

#[test]
fn splitting_is_deterministic() {
    let r = ring();
    let entries: Vec<Entry> = (0..12).map(|i| blob(i, 1 << 20)).collect();
    let a = r.seal_dir(entries.clone()).unwrap();
    let b = r.seal_dir(entries).unwrap();
    assert_eq!(a.root, b.root);
    let ids = |s: &catalogue::SealedDir| s.chunks.iter().map(|c| c.ptr()).collect::<Vec<_>>();
    assert_eq!(ids(&a), ids(&b));
}

#[test]
fn real_names_that_look_like_continuations_are_ordinary_entries() {
    // Only the tree's `continuation` flag marks a split tree, so a real name
    // such as a UTF-16LE Windows name decoding to these bytes is safe.
    let r = ring();
    let mut e = file(1);
    e.name = b"\0cont\x000".to_vec();
    let sealed = r.seal_dir(vec![e.clone(), file(2)]).unwrap();
    let m = store(&sealed);
    assert!(!r.open_tree(&m[&sealed.root]).unwrap().continuation);
    assert_eq!(
        r.read_dir(&sealed.root, fetcher(&m)).unwrap(),
        vec![e, file(2)]
    );
}

#[test]
fn single_entry_over_the_limit_is_refused() {
    let e = blob(0, format::MAX_PLAIN_LEN + 1);
    assert!(matches!(
        ring().seal_dir(vec![e]),
        Err(Error::EntryTooLarge(_))
    ));
}

#[test]
fn read_dir_rejects_a_chunk_that_is_not_the_requested_one() {
    let r = ring();
    let a = r.seal_dir(vec![file(1)]).unwrap();
    let b = r.seal_dir(vec![file(2)]).unwrap();
    let wrong = b.chunks[0].framed.clone();
    assert!(r.read_dir(&a.root, |_| Ok(wrong.clone())).is_err());
}

fn cont(name: &[u8], target: ChunkPtr) -> Entry {
    Entry {
        name: name.to_vec(),
        r#type: Type::Dir as i32,
        subtree: Some(target.into()),
        ..Default::default()
    }
}

/// Seals a tree without validation, as a hostile writer could.
fn seal_raw(tree: &Tree) -> soor_core::Sealed {
    ring()
        .seal(
            Kind::Catalogue,
            &catalogue::encode_tree_unchecked(tree),
            CompressionMode::Auto,
        )
        .unwrap()
}

fn cont_tree(entries: Vec<Entry>) -> Tree {
    Tree {
        entries,
        continuation: true,
    }
}

/// Seals a hand-made continuation tree pointing at `part` and reads it back.
fn read_parent(parent: Tree, part: &soor_core::Sealed) -> Result<Vec<Entry>, Error> {
    let parent = seal_raw(&parent);
    let mut m = HashMap::new();
    m.insert(parent.ptr(), parent.framed.clone());
    m.insert(part.ptr(), part.framed.clone());
    ring().read_dir(&parent.ptr(), fetcher(&m))
}

#[test]
fn malformed_split_trees_are_rejected() {
    let part = seal_raw(&Tree {
        entries: vec![file(1)],
        continuation: false,
    });
    let p = part.ptr();
    let one = |e: Entry| cont_tree(vec![e]);

    // well-formed control case
    assert!(read_parent(one(cont(b"\0cont\x000", p)), &part).is_ok());
    // numbering must start at 0 and have no gaps
    assert!(read_parent(one(cont(b"\0cont\x001", p)), &part).is_err());
    // leading zeros are not canonical
    assert!(read_parent(one(cont(b"\0cont\x0000", p)), &part).is_err());
    // non-digits, or no continuation name at all
    assert!(read_parent(one(cont(b"\0cont\x00x", p)), &part).is_err());
    assert!(read_parent(one(cont(b"plain", p)), &part).is_err());
    // a flagged tree holds only part references
    assert!(read_parent(cont_tree(vec![cont(b"\0cont\x000", p), file(9)]), &part).is_err());
    // continuation entries must be DIR with a subtree
    let mut not_dir = cont(b"\0cont\x000", p);
    not_dir.r#type = Type::File as i32;
    assert!(read_parent(one(not_dir), &part).is_err());
    let mut no_sub = cont(b"\0cont\x000", p);
    no_sub.subtree = None;
    assert!(read_parent(one(no_sub), &part).is_err());
    // an empty flagged tree is not a valid split
    assert!(read_parent(cont_tree(vec![]), &part).is_err());
}

#[test]
fn parts_must_join_in_sorted_order() {
    // two parts whose entries overlap in name order
    let p0 = seal_raw(&Tree {
        entries: vec![file(5)],
        continuation: false,
    });
    let p1 = seal_raw(&Tree {
        entries: vec![file(3)],
        continuation: false,
    });
    let parent = seal_raw(&cont_tree(vec![
        cont(b"\0cont\x000", p0.ptr()),
        cont(b"\0cont\x001", p1.ptr()),
    ]));
    let m: HashMap<_, _> = [&p0, &p1, &parent]
        .iter()
        .map(|s| (s.ptr(), s.framed.clone()))
        .collect();
    assert!(ring().read_dir(&parent.ptr(), fetcher(&m)).is_err());
}
