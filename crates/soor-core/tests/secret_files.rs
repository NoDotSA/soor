//! Node keys and development master-key files.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use soor_core::{KeyRing, MasterKey, NodeKey, secret_file};

#[test]
fn node_key_file_round_trips_and_is_never_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.key");
    let a = NodeKey::create_file(&path).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.len(), 32);
    assert_eq!(NodeKey::load_file(&path).unwrap().node_id(), a.node_id());

    let err = NodeKey::create_file(&path).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);

    let b = NodeKey::create_file(&dir.path().join("other.key")).unwrap();
    assert_ne!(a.node_id(), b.node_id());
}

#[test]
fn node_id_is_blake3_of_the_public_key() {
    // RFC 8032 test 1: seed 9d61b19d... has public key d75a9801...
    let seed: [u8; 32] =
        hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap()
            .try_into()
            .unwrap();
    let public =
        hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap();
    assert_eq!(
        NodeKey::from_seed(&seed).node_id(),
        *blake3::hash(&public).as_bytes()
    );
}

#[test]
fn master_key_file_gives_the_same_ring() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("master.key");
    let k = MasterKey::create_file(&path).unwrap();
    let id = KeyRing::new(k).chunk_id(b"hello");
    let again = KeyRing::new(MasterKey::load_file(&path).unwrap()).chunk_id(b"hello");
    assert_eq!(id, again);
    assert!(MasterKey::create_file(&path).is_err());
}

#[test]
fn wrong_length_is_invalid_data() {
    let dir = tempfile::tempdir().unwrap();
    for len in [0, 31, 33, 64] {
        let p = dir.path().join(format!("k{len}"));
        std::fs::write(&p, vec![7u8; len]).unwrap();
        assert_eq!(
            secret_file::read(&p).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        assert!(NodeKey::load_file(&p).is_err());
    }
}

#[cfg(unix)]
#[test]
fn secret_files_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("s");
    secret_file::create(&p, &[1; 32]).unwrap();
    let mode = std::fs::metadata(&p).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}
