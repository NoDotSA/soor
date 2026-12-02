//! Joining DRs into a cluster and removing them, end to end on loopback.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use soor_core::catalogue::pb::NodeId;
use soor_dr::admin::AdminConn;
use soor_dr::{Listeners, cluster, peer};
use soor_proto::v1::LogFetchReq;
use soor_store::store::StoreConfig;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// A DR serving agents, peers and admin on loopback.
struct Node {
    data: tempfile::TempDir,
    peer_addr: SocketAddr,
    admin_addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
    dr: soor_dr::Dr,
}

impl Node {
    /// Initializes a data directory and binds its peer port (not serving).
    async fn prepare() -> (tempfile::TempDir, TcpListener) {
        let data = tempfile::tempdir().unwrap();
        soor_dr::init(data.path(), soor_dr::system_now()()).unwrap();
        let peers = TcpListener::bind("127.0.0.1:0").await.unwrap();
        (data, peers)
    }

    async fn start(data: tempfile::TempDir, peers: TcpListener) -> Self {
        let peer_addr = peers.local_addr().unwrap();
        let cfg = StoreConfig {
            reserve: Some(0),
            pause_at_percent: [u64::MAX; 3],
            ..StoreConfig::default()
        };
        let (dr, _) = soor_dr::open(data.path(), cfg, soor_dr::system_now()).unwrap();
        let handle = dr.clone();
        let backup = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let admin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let admin_addr = admin.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let path = data.path().to_path_buf();
        let task = tokio::spawn(async move {
            soor_dr::serve_all(
                dr,
                Listeners {
                    backup,
                    peers: Some(peers),
                    admin: Some((admin, path)),
                },
                async {
                    let _ = rx.await;
                },
            )
            .await
            .unwrap();
        });
        Self {
            data,
            peer_addr,
            admin_addr,
            stop: Some(tx),
            task: Some(task),
            dr: handle,
        }
    }

    async fn admin(&self) -> AdminConn {
        AdminConn::connect(self.data.path(), self.admin_addr)
            .await
            .unwrap()
    }

    async fn stop(mut self) -> tempfile::TempDir {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(t) = self.task.take() {
            t.await.unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        std::mem::replace(&mut self.data, dir)
    }
}

fn node_id(data: &Path) -> [u8; 32] {
    soor_dr::NodeKey::load(data).unwrap().node_id()
}

/// A founded, running DR1.
async fn founder() -> Node {
    let (data, peers) = Node::prepare().await;
    let addr = peers.local_addr().unwrap().to_string();
    cluster::init(data.path(), &addr, soor_dr::system_now()()).unwrap();
    Node::start(data, peers).await
}

/// Joins a new DR through `member`, typing `codes` (None = the right one)
/// on the member. Returns the new DR's directory and peer listener.
async fn join(
    member: &Node,
    codes: &[Option<&str>],
) -> (
    Result<[u8; 16], soor_dr::Error>,
    tempfile::TempDir,
    TcpListener,
) {
    let (data, peers) = Node::prepare().await;
    let addr = peers.local_addr().unwrap().to_string();
    let token = member.admin().await.create_token().await.unwrap().token;
    let (code_tx, code_rx) = oneshot::channel::<String>();
    let path = data.path().to_path_buf();
    let joining = tokio::spawn(async move {
        cluster::join(&path, &token, &addr, soor_dr::system_now(), move |c| {
            let _ = code_tx.send(c.to_owned());
        })
        .await
    });
    let right = code_rx.await.unwrap();
    let mut admin = member.admin().await;
    for c in codes {
        let typed = c.map_or_else(|| right.clone(), str::to_owned);
        let _ = admin.approve(&typed, false).await;
    }
    (joining.await.unwrap(), data, peers)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dr_joins_with_the_code_it_shows() {
    let dr1 = founder().await;
    let (r, data2, _peers2) = join(&dr1, &[None]).await;
    let cluster_id = r.unwrap();

    // Both DRs see the same two members.
    let c2 = cluster::status(data2.path(), 0).unwrap();
    assert_eq!(c2.cluster_id, Some(cluster_id));
    assert!(c2.is_member(&node_id(dr1.data.path())));
    assert!(c2.is_member(&node_id(data2.path())));
    let s1 = dr1.admin().await.status().await.unwrap();
    assert_eq!(s1.cluster_id, cluster_id.to_vec());
    assert_eq!(s1.members.len(), 2);
    assert!(s1.members.iter().all(|m| !m.removed));
    dr1.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn three_wrong_codes_refuse_the_join() {
    let dr1 = founder().await;
    let (r, _data2, _p) = join(
        &dr1,
        &[Some("11111111"), Some("22222222"), Some("33333333")],
    )
    .await;
    assert!(r.is_err(), "{r:?}");
    let s1 = dr1.admin().await.status().await.unwrap();
    assert_eq!(s1.members.len(), 1, "nobody was admitted");
    dr1.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_members_are_served() {
    let dr1 = founder().await;
    let dr1_id = node_id(dr1.data.path());
    let stranger = soor_core::NodeKey::from_seed(&[0x5a; 32]);
    let mut c = peer::connect(&stranger, dr1.peer_addr, dr1_id)
        .await
        .unwrap();
    let e = c
        .log_fetch(LogFetchReq {
            log_owner: Some(NodeId {
                id: dr1_id.to_vec(),
            }),
            after_seq: 0,
            limit: 0,
        })
        .await
        .unwrap_err();
    assert_eq!(e.code(), tonic::Code::PermissionDenied);
    // Pinning the wrong node ID fails at TLS.
    assert!(
        peer::connect(&stranger, dr1.peer_addr, [0; 32])
            .await
            .is_err()
    );
    dr1.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_dr_learns_it_was_removed() {
    let dr1 = founder().await;
    let (r, data2, peers2) = join(&dr1, &[None]).await;
    let cluster_id = r.unwrap();
    let dr2_id = node_id(data2.path());
    dr1.admin()
        .await
        .remove(dr2_id, "decommissioned")
        .await
        .unwrap();
    let s1 = dr1.admin().await.status().await.unwrap();
    assert!(
        s1.members
            .iter()
            .any(|m| m.node.as_ref().unwrap().id == dr2_id.to_vec() && m.removed)
    );

    // DR2 comes back and shakes hands: it is told, with the signed entry.
    let dr2 = Node::start(data2, peers2).await;
    // DR2's own key, to dial DR1 with.
    let key = Arc::new(
        soor_dr::NodeKey::load(dr2.data.path())
            .unwrap()
            .into_inner(),
    );
    let mut c = peer::connect(&key, dr1.peer_addr, node_id(dr1.data.path()))
        .await
        .unwrap();
    let reply = c
        .handshake(soor_proto::v1::Hello {
            min_version: 1,
            max_version: 1,
            node: Some(NodeId {
                id: dr2_id.to_vec(),
            }),
            role: soor_proto::v1::hello::Role::Dr as i32,
            wall_clock_ms: soor_dr::system_now()(),
            transports: vec![],
            features: vec![],
            cluster_id: cluster_id.to_vec(),
            software: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reply.removed);
    let (e, _) = soor_log::entry::Entry::open(&reply.removal).unwrap();
    assert_eq!(e.kind, soor_log::entry::types::DR_REMOVED);
    assert!(reply.heads.is_empty(), "nothing else is shared");
    dr2.stop().await;
    dr1.stop().await;
}

fn chunk(n: u32) -> (soor_core::ChunkPtr, Vec<u8>) {
    let s = soor_core::KeyRing::new(soor_core::MasterKey::from_bytes([3; 32]))
        .seal(
            soor_core::Kind::Data,
            &n.to_le_bytes().repeat(500 + n as usize),
            soor_core::seal::CompressionMode::Never,
        )
        .unwrap();
    (s.ptr(), s.framed)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_snapshot_committed_on_one_dr_reaches_the_other() {
    use soor_store::store::{CommitInput, SessionKind};
    let dr1 = founder().await;
    let (r, data2, peers2) = join(&dr1, &[None]).await;
    r.unwrap();
    let dr2 = Node::start(data2, peers2).await;

    // An agent backs up to DR1.
    let chunks: Vec<_> = (0..40).map(chunk).collect();
    let ptrs: Vec<_> = chunks.iter().map(|(p, _)| *p).collect();
    let frames: Vec<Vec<u8>> = chunks.iter().map(|(_, f)| f.clone()).collect();
    let agent = [0xa9; 32];
    let p2 = ptrs.clone();
    dr1.dr
        .with_store(move |s, now| {
            let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
            s.put_batch(&refs, 1, now).unwrap();
            let sess = s
                .open_session(agent, SessionKind::Backup, 1, &[], None, now)
                .unwrap();
            s.pin(agent, &sess.id, &p2, now).unwrap();
            s.commit(
                agent,
                CommitInput {
                    session: sess.id,
                    snapshot_id: [0x77; 16],
                    snapshot_record: p2[0],
                    root: p2[1],
                    all_chunks: p2.clone(),
                    partial: false,
                    series_id: [0x5e; 16],
                    retention: None,
                    logical_bytes: 1,
                },
                now,
            )
            .unwrap();
            Ok(())
        })
        .await
        .unwrap();
    dr1.dr.announce();

    // DR2 pulls it on the hint.
    let mut got = None;
    for _ in 0..100 {
        let snaps = dr2
            .dr
            .with_store(|s, _| Ok(s.list_snapshots(None).unwrap()))
            .await
            .unwrap();
        if !snaps.is_empty() {
            got = Some(snaps);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let snaps = got.expect("DR2 converged");
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].snapshot_id, [0x77; 16]);
    assert_eq!(snaps[0].agent, agent);
    let (manifest, copies) = dr2
        .dr
        .with_store(move |s, _| {
            let m = s.manifest(&[0x77; 16]).unwrap().unwrap();
            let c: Vec<Vec<u8>> = ptrs.iter().map(|p| s.get(p).unwrap().unwrap()).collect();
            Ok((m, c))
        })
        .await
        .unwrap();
    assert_eq!(manifest.len(), 40);
    for ((_, f), c) in chunks.iter().zip(&copies) {
        assert_eq!(f, c, "byte-identical copies");
    }
    dr2.stop().await;
    dr1.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_chunk_corrupted_on_one_dr_is_repaired_from_another() {
    use soor_store::store::{CommitInput, SessionKind};
    let dr1 = founder().await;
    let (r, data2, peers2) = join(&dr1, &[None]).await;
    r.unwrap();
    let dr2 = Node::start(data2, peers2).await;
    let chunks: Vec<_> = (100..110).map(chunk).collect();
    let ptrs: Vec<_> = chunks.iter().map(|(p, _)| *p).collect();
    let frames: Vec<Vec<u8>> = chunks.iter().map(|(_, f)| f.clone()).collect();
    let p2 = ptrs.clone();
    dr1.dr
        .with_store(move |s, now| {
            let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
            s.put_batch(&refs, 1, now).unwrap();
            let sess = s
                .open_session([0xa8; 32], SessionKind::Backup, 1, &[], None, now)
                .unwrap();
            s.pin([0xa8; 32], &sess.id, &p2, now).unwrap();
            s.commit(
                [0xa8; 32],
                CommitInput {
                    session: sess.id,
                    snapshot_id: [0x78; 16],
                    snapshot_record: p2[0],
                    root: p2[0],
                    all_chunks: p2.clone(),
                    partial: false,
                    series_id: [0x5e; 16],
                    retention: None,
                    logical_bytes: 1,
                },
                now,
            )
            .unwrap();
            Ok(())
        })
        .await
        .unwrap();
    dr1.dr.announce();
    for _ in 0..100 {
        let n = dr2
            .dr
            .with_store(|s, _| Ok(s.list_snapshots(None).unwrap().len()))
            .await
            .unwrap();
        if n == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    // DR2 (one disk, no parity) seals the copies, then one shard rots.
    let p0 = ptrs[0];
    let seg = dr2
        .dr
        .with_store(move |s, now| {
            s.maybe_seal(now + 60_000).unwrap();
            Ok(s.segment_of(&p0).unwrap().unwrap())
        })
        .await
        .unwrap();
    let shard = dr2
        .data
        .path()
        .join("soor/shards")
        .join(format!("{:02x}", seg.0[0]))
        .join(format!("{}.0", seg.hex()));
    let mut bytes = std::fs::read(&shard).unwrap();
    bytes[200] ^= 0xff;
    let _ = soor_store::disk::set_immutable(&shard, false);
    std::fs::write(&shard, &bytes).unwrap();
    let health = dr2
        .dr
        .with_store(move |s, _| Ok(s.verify_segment(seg).unwrap()))
        .await
        .unwrap();
    assert!(!health.readable, "{health:?}");

    // Repaired from DR1.
    dr2.dr.repair_soon(seg);
    let mut ok = false;
    for _ in 0..100 {
        let p = ptrs.clone();
        let good = dr2
            .dr
            .with_store(move |s, _| Ok(p.iter().all(|c| s.get(c).is_ok_and(|g| g.is_some()))))
            .await
            .unwrap();
        if good {
            ok = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(ok, "every copy readable again");
    let (copies, old) = dr2
        .dr
        .with_store(move |s, _| {
            let c: Vec<Vec<u8>> = ptrs.iter().map(|p| s.get(p).unwrap().unwrap()).collect();
            Ok((c, s.sealed_segments().unwrap().contains(&seg)))
        })
        .await
        .unwrap();
    for ((_, f), c) in chunks.iter().zip(&copies) {
        assert_eq!(f, c);
    }
    assert!(!old, "the broken segment is retired");
    dr2.stop().await;
    dr1.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn versions_are_reported_and_a_lagging_dr_refuses_agents() {
    let dr1 = founder().await;
    let (r, data2, peers2) = join(&dr1, &[None]).await;
    r.unwrap();
    let dr2 = Node::start(data2, peers2).await;
    let dr2_id = node_id(dr2.data.path());

    // DR1 recorded the release DR2 reported when it joined.
    let s1 = dr1.admin().await.status().await.unwrap();
    assert_eq!(s1.software, soor_dr::SOFTWARE);
    let v = s1
        .versions
        .iter()
        .find(|v| v.node.as_ref().unwrap().id == dr2_id.to_vec())
        .expect("DR2's release is known");
    assert_eq!((v.software.as_str(), v.agent), (soor_dr::SOFTWARE, false));

    // DR1 writes 1,500 entries stamped an hour ahead: DR2 holds them back,
    // so it stays behind and refuses agents.
    dr1.dr
        .with_store(|s, now| {
            for i in 0..1500u32 {
                s.append_log("Test", i.to_le_bytes().to_vec(), now + 3_600_000)
                    .unwrap();
            }
            Ok(())
        })
        .await
        .unwrap();
    dr1.dr.announce();
    let mut refusing = false;
    for _ in 0..100 {
        if dr2.dr.refusing_agents() {
            refusing = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(refusing, "DR2 refuses agents while far behind");
    let s2 = dr2.admin().await.status().await.unwrap();
    assert!(s2.log_lag >= 1500 && s2.refusing_agents, "{s2:?}");
    dr2.stop().await;
    dr1.stop().await;
}
