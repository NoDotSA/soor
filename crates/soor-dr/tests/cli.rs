//! `soor-dr init` / `serve` behaviour that does not need a running server.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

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

#[test]
fn disks_are_added_explicitly_and_used() {
    use soor_store::disk::DiskState;
    let data = tempfile::tempdir().unwrap();
    let disk = tempfile::tempdir().unwrap();
    soor_dr::init(data.path(), 0).unwrap();
    let d = data.path().to_str().unwrap();
    let p = disk.path().to_str().unwrap();

    // Same filesystem as the data directory: refused without --force.
    assert_eq!(
        soor_dr::run_with(["soor-dr", "disk", "add", "--data", d, p]),
        1
    );
    assert!(!data.path().join("disks.toml").exists());
    assert_eq!(
        soor_dr::run_with([
            "soor-dr",
            "disk",
            "add",
            "--data",
            d,
            p,
            "--force",
            "--enclosure",
            "shelf-a"
        ]),
        0
    );
    // Adding it twice is refused.
    assert_eq!(
        soor_dr::run_with(["soor-dr", "disk", "add", "--data", d, p, "--force"]),
        1
    );

    // The data directory, which already held the store, stays a disk.
    let disks = soor_dr::disks::list(data.path(), 0).unwrap();
    assert_eq!(disks.len(), 2);
    assert_eq!(disks[0].0.path, data.path());
    assert_eq!(disks[1].0.path, disk.path());
    assert_eq!(disks[1].0.enclosure.as_deref(), Some("shelf-a"));
    assert!(
        disks
            .iter()
            .all(|(_, id, s)| id.is_some() && *s == DiskState::Healthy)
    );
    assert_eq!(
        soor_dr::run_with(["soor-dr", "disk", "list", "--data", d]),
        0
    );

    // The DR now writes buffer copies to both (mirror layout).
    let cfg = StoreConfig {
        reserve: Some(0),
        pause_at_percent: [u64::MAX; 3],
        ..StoreConfig::default()
    };
    let (dr, _) = soor_dr::open(data.path(), cfg, soor_dr::system_now()).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        dr.with_store(|s, now| {
            let framed = soor_core::KeyRing::new(soor_core::MasterKey::from_bytes([1; 32]))
                .seal(
                    soor_core::Kind::Data,
                    b"two disks",
                    soor_core::seal::CompressionMode::Never,
                )
                .unwrap()
                .framed;
            s.put_batch(&[&framed], 1, now).unwrap();
            let seg = s.open_segments()[1].unwrap();
            assert_eq!(s.buffer_paths(seg).unwrap().len(), 2);
            Ok(())
        })
        .await
        .unwrap();
    });
}

#[test]
fn a_cluster_is_founded_once() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path().to_str().unwrap();
    let node = soor_dr::init(data.path(), 0).unwrap();
    assert_eq!(
        soor_dr::run_with(["soor-dr", "cluster", "status", "--data", d]),
        0
    );
    let id = soor_dr::cluster::init(data.path(), "dr1.example:7443", 0).unwrap();
    let c = soor_dr::cluster::status(data.path(), 0).unwrap();
    assert_eq!(c.cluster_id, Some(id));
    let members: Vec<_> = c.current().collect();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].node, node);
    assert_eq!(members[0].address, "dr1.example:7443");
    // Founding again is refused.
    assert_eq!(
        soor_dr::run_with([
            "soor-dr",
            "cluster",
            "init",
            "--data",
            d,
            "--address",
            "x:1"
        ]),
        1
    );
    assert_eq!(
        soor_dr::run_with(["soor-dr", "cluster", "status", "--data", d]),
        0
    );
}
