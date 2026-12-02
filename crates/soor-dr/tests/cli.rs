//! `soor-dr init` / `serve` behaviour that does not need a running server.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use soor_dr::{Error, NodeKey};
use soor_store::store::StoreConfig;

#[test]
fn init_creates_a_node_key_once() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("dr");
    let arg = data.to_str().unwrap();
    assert_eq!(soor_dr::run_with(["soor-dr", "init", "--data", arg]), 0);
    let key = std::fs::read(NodeKey::path(&data)).unwrap();
    assert_eq!(key.len(), 32);
    assert!(data.join("index.redb").exists());

    // A second init must not replace the node's identity.
    assert_eq!(soor_dr::run_with(["soor-dr", "init", "--data", arg]), 1);
    assert_eq!(std::fs::read(NodeKey::path(&data)).unwrap(), key);
}

#[test]
fn node_id_is_stable_and_unique() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let id_a = soor_dr::init(a.path(), 0).unwrap();
    let id_b = soor_dr::init(b.path(), 0).unwrap();
    assert_ne!(id_a, id_b);
    assert_eq!(NodeKey::load(a.path()).unwrap().node_id(), id_a);
    let (_, opened) =
        soor_dr::open(a.path(), StoreConfig::default(), soor_dr::system_now()).unwrap();
    assert_eq!(opened, id_a);
}

#[test]
fn corrupt_key_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    soor_dr::init(dir.path(), 0).unwrap();
    std::fs::write(NodeKey::path(dir.path()), [0u8; 31]).unwrap();
    assert!(matches!(
        soor_dr::open(dir.path(), StoreConfig::default(), soor_dr::system_now()),
        Err(Error::BadKeyFile(_))
    ));
}

#[test]
fn serve_needs_an_initialized_directory() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        soor_dr::open(dir.path(), StoreConfig::default(), soor_dr::system_now()),
        Err(Error::NotInitialized(_))
    ));
    let arg = dir.path().to_str().unwrap();
    assert_eq!(
        soor_dr::run_with(["soor-dr", "serve", "--data", arg, "--listen", "127.0.0.1:0"]),
        1
    );
}

#[test]
fn only_loopback_without_insecure_dev() {
    let ok = ["127.0.0.1:7443", "[::1]:7443"];
    let bad = ["0.0.0.0:7443", "192.168.1.5:7443", "[::]:7443"];
    for a in ok {
        soor_dr::check_listen(a.parse().unwrap(), false).unwrap();
    }
    for a in bad {
        assert!(matches!(
            soor_dr::check_listen(a.parse().unwrap(), false),
            Err(Error::NotLoopback(_))
        ));
        soor_dr::check_listen(a.parse().unwrap(), true).unwrap();
    }
    let dir = tempfile::tempdir().unwrap();
    soor_dr::init(dir.path(), 0).unwrap();
    let arg = dir.path().to_str().unwrap();
    assert_eq!(
        soor_dr::run_with(["soor-dr", "serve", "--data", arg, "--listen", "0.0.0.0:0"]),
        1
    );
}
