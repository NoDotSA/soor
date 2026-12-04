//! Cold export and rebuilding a DR from it after losing every DR.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use soor_core::{ChunkPtr, KeyRing, Kind, MasterKey, seal::CompressionMode};
use soor_store::store::{CommitInput, SessionKind, StoreConfig};

fn cfg() -> StoreConfig {
    StoreConfig {
        reserve: Some(0),
        pause_at_percent: [u64::MAX; 3],
        ..StoreConfig::default()
    }
}

fn chunk(n: u32) -> (ChunkPtr, Vec<u8>) {
    let s = KeyRing::new(MasterKey::from_bytes([3; 32]))
        .seal(
            Kind::Data,
            &n.to_le_bytes().repeat(300 + n as usize),
            CompressionMode::Never,
        )
        .unwrap();
    (s.ptr(), s.framed)
}

/// A founded DR with one committed snapshot of 20 chunks.
async fn source() -> (tempfile::TempDir, [u8; 16], Vec<(ChunkPtr, Vec<u8>)>) {
    let data = tempfile::tempdir().unwrap();
    let now = soor_dr::system_now();
    soor_dr::init(data.path(), now()).unwrap();
    let cluster = soor_dr::cluster::init(data.path(), "dr1:7445", now()).unwrap();
    let (dr, _) = soor_dr::open(data.path(), cfg(), now).unwrap();
    let chunks: Vec<_> = (0..20).map(chunk).collect();
    let c2 = chunks.clone();
    dr.with_store(move |s, now| {
        let frames: Vec<&[u8]> = c2.iter().map(|(_, f)| f.as_slice()).collect();
        s.put_batch(&frames, 1, now).unwrap();
        let ptrs: Vec<ChunkPtr> = c2.iter().map(|(p, _)| *p).collect();
        let sess = s
            .open_session([0xa1; 32], SessionKind::Backup, 1, &[], None, now)
            .unwrap();
        s.pin([0xa1; 32], &sess.id, &ptrs, now).unwrap();
        s.commit(
            [0xa1; 32],
            CommitInput {
                session: sess.id,
                snapshot_id: [0x33; 16],
                snapshot_record: ptrs[0],
                root: Some(ptrs[1]),
                all_chunks: ptrs,
                partial: false,
                series_id: [0x5e; 16],
                retention: None,
                logical_bytes: 7,
            },
            now,
        )
        .unwrap();
        Ok(())
    })
    .await
    .unwrap();
    dr.close();
    (data, cluster, chunks)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dr_is_rebuilt_from_its_export() {
    let (data, cluster, chunks) = source().await;
    let export = tempfile::tempdir().unwrap();
    let now = soor_dr::system_now();
    let (dr, _) = soor_dr::open(data.path(), cfg(), now.clone()).unwrap();
    let first = dr.export_to(export.path()).await.unwrap();
    assert!(first.chunks_added >= 20, "{first:?}");
    assert_eq!(first.chunks_added, first.chunks_total);
    assert_eq!(first.manifests_added, 1);
    // Again: only what changed since, the first export's own log entry
    // (an entry and the chunk holding it).
    let second = dr.export_to(export.path()).await.unwrap();
    assert_eq!(second.chunks_added, 1);
    assert_eq!(second.manifests_added, 0);
    assert_eq!(second.log_entries_added, 1);
    dr.close();
    drop(data); // every DR is lost

    // A file damaged on the export target is refused.
    let victim = std::fs::read_dir(export.path().join("chunks"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bad = std::fs::read_dir(&victim)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let extra = victim.join("00".repeat(32));
    std::fs::copy(&bad, &extra).unwrap();

    let fresh = tempfile::tempdir().unwrap();
    soor_dr::init(fresh.path(), now()).unwrap();
    let (dr, _) = soor_dr::open(fresh.path(), cfg(), now).unwrap();
    let r = dr.recover_from(export.path()).await.unwrap();
    assert_eq!(r.snapshots, 1, "{r:?}");
    assert_eq!(r.rejected, 1, "the misnamed copy");
    assert!(r.log_entries >= 3);
    let ptrs: Vec<ChunkPtr> = chunks.iter().map(|(p, _)| *p).collect();
    let (snaps, copies, c, missing) = dr
        .with_store(move |s, _| {
            Ok((
                s.list_snapshots(None).unwrap(),
                ptrs.iter()
                    .map(|p| s.get(p).unwrap().unwrap())
                    .collect::<Vec<_>>(),
                s.cluster().unwrap(),
                s.manifests_missing().unwrap(),
            ))
        })
        .await
        .unwrap();
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].snapshot_id, [0x33; 16]);
    for ((_, f), c) in chunks.iter().zip(&copies) {
        assert_eq!(f, c, "byte-identical");
    }
    assert_eq!(c.cluster_id, Some(cluster), "the cluster ID is kept");
    let me = soor_dr::NodeKey::load(fresh.path()).unwrap().node_id();
    assert!(!c.is_member(&me), "not a member until readmitted");
    assert!(!missing, "manifests came back");
    // Its chunks are protected from collection.
    let g = dr
        .with_store(|s, now| Ok(s.collect_garbage(now + 30 * 24 * 3_600_000).unwrap()))
        .await
        .unwrap();
    assert_eq!(g.deleted_count, 0);
    dr.close();
}
