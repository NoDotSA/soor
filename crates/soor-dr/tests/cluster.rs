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
    lane_addr: SocketAddr,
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
        Self::start_with(data, peers, false).await
    }

    /// With `tls`, agents and the data lane use TLS (the node's own
    /// certificate until it has one from the cluster).
    async fn start_with(data: tempfile::TempDir, peers: TcpListener, tls: bool) -> Self {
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
        let lane = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lane_addr = lane.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let path = data.path().to_path_buf();
        let task = tokio::spawn(async move {
            soor_dr::serve_all(
                dr,
                Listeners {
                    backup,
                    agent_tls: tls,
                    data: Some(lane),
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
            lane_addr,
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
    founder_with(false).await
}

async fn founder_with(tls: bool) -> Node {
    let (data, peers) = Node::prepare().await;
    let addr = peers.local_addr().unwrap().to_string();
    cluster::init(data.path(), &addr, soor_dr::system_now()()).unwrap();
    Node::start_with(data, peers, tls).await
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
    snapshot_reaches_the_other(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn peers_pull_chunks_over_the_data_lane_with_tls() {
    snapshot_reaches_the_other(true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn on_the_data_lane_peers_only_read_and_strangers_are_refused() {
    let dr1 = founder_with(true).await;
    let (r, data2, peers2) = join(&dr1, &[None]).await;
    r.unwrap();
    let (c, framed) = chunk(1);
    dr1.dr
        .with_store(move |s, now| {
            s.put_batch(&[framed.as_slice()], 1, now).unwrap();
            Ok(())
        })
        .await
        .unwrap();
    let dr1_id = node_id(dr1.data.path());
    let lane = |key: &ed25519_dalek::SigningKey| {
        let cfg = soor_auth::tls::client_config(key, dr1_id).unwrap();
        soor_lane::Security::Tls(Arc::new(soor_auth::tls::lane_client_config(cfg)))
    };
    let at = dr1.lane_addr.to_string();
    // A member reads, but may not store.
    let member = ed25519_dalek::SigningKey::from_bytes(
        &soor_dr::NodeKey::load(data2.path())
            .unwrap()
            .into_inner()
            .seed(),
    );
    let mut l = soor_lane::Lane::connect(&at, &lane(&member), 2)
        .await
        .unwrap();
    let got = l.get(&[c]).await.unwrap();
    assert_eq!(
        soor_core::ChunkPtr::of_framed(got[0].as_ref().unwrap()).unwrap(),
        c
    );
    let (_, other) = chunk(2);
    assert!(l.put([1; 16], vec![other]).await.is_err());
    // Anyone else is turned away.
    let stranger = admin_key(77);
    assert!(
        match soor_lane::Lane::connect(&at, &lane(&stranger), 1).await {
            Err(_) => true,
            Ok(mut l) => l.get(&[c]).await.is_err(),
        }
    );
    drop(peers2);
    dr1.stop().await;
}

/// A snapshot committed on DR1 reaches DR2, its chunks over DR1's data
/// lane.
async fn snapshot_reaches_the_other(tls: bool) {
    use soor_store::store::{CommitInput, SessionKind};
    let dr1 = founder_with(tls).await;
    let (r, data2, peers2) = join(&dr1, &[None]).await;
    r.unwrap();
    let dr2 = Node::start_with(data2, peers2, tls).await;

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
                    root: Some(p2[1]),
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
    // Sent on DR1's data lane, not over gRPC.
    assert!(dr1.dr.lane_chunks().1 >= 38, "{:?}", dr1.dr.lane_chunks());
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
                    root: Some(p2[0]),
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

// ---- admins ------------------------------------------------------------------

fn admin_key(n: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[n; 32])
}

async fn control(n: &Node) -> soor_dr::admin_cli::Conn {
    soor_dr::admin_cli::Conn::connect(n.peer_addr, node_id(n.data.path()))
        .await
        .unwrap()
}

/// DR1 founded, DR2 joined (before admins), then admin 1 set up on DR1.
async fn with_admin() -> (Node, Node) {
    use soor_dr::admin_cli as cli;
    let dr1 = founder().await;
    let (r, data2, peers2) = join(&dr1, &[None]).await;
    r.unwrap();
    let dr2 = Node::start(data2, peers2).await;
    let setup = dr1.admin().await.setup_code().await.unwrap().code;
    let k = admin_key(1);
    let payload = cli::admins_initialized(&k, "first", &admin_key(99));
    let sig = cli::sign(
        &k,
        soor_log::entry::types::ADMINS_INITIALIZED,
        vec![],
        &payload,
    )
    .unwrap();
    control(&dr1)
        .await
        .submit(
            soor_log::entry::types::ADMINS_INITIALIZED,
            payload.clone(),
            vec![sig.clone()],
            &setup,
            "",
        )
        .await
        .unwrap();
    // The setup code works once, and the signed action is used up.
    assert!(
        control(&dr1)
            .await
            .submit(
                soor_log::entry::types::ADMINS_INITIALIZED,
                payload,
                vec![sig],
                &setup,
                ""
            )
            .await
            .is_err()
    );
    (dr1, dr2)
}

#[tokio::test(flavor = "multi_thread")]
async fn admins_take_over_membership() {
    use soor_dr::admin_cli as cli;
    use soor_log::entry::types;
    let (dr1, dr2) = with_admin().await;
    let s1 = dr1.admin().await.status().await.unwrap();
    assert_eq!(s1.admins.len(), 1);
    assert_eq!(s1.admins[0].name, "first");

    // DR-only membership changes are over.
    let dr2_id = node_id(dr2.data.path());
    assert!(dr1.admin().await.remove(dr2_id, "x").await.is_err());

    let k = admin_key(1);
    // A signature for another payload, or an expired one, is refused.
    let payload = cli::dr_removed(&dr2_id, "decommissioned");
    let other = cli::sign(
        &k,
        types::DR_REMOVED,
        vec![],
        &cli::dr_removed(&dr2_id, "other"),
    )
    .unwrap();
    assert!(
        control(&dr1)
            .await
            .submit(types::DR_REMOVED, payload.clone(), vec![other], "", "")
            .await
            .is_err()
    );
    let expired = {
        let id = soor_auth::action::admin_id(&k.verifying_key().to_bytes());
        let mut a =
            soor_auth::action::Action::new(types::DR_REMOVED, vec![], &payload, id, 0, 1).unwrap();
        a.not_after_ms = soor_dr::system_now()() - 1;
        prost::Message::encode_to_vec(&soor_auth::action::sign(&k, &a))
    };
    assert!(
        control(&dr1)
            .await
            .submit(types::DR_REMOVED, payload.clone(), vec![expired], "", "")
            .await
            .is_err()
    );

    // A second admin, added through DR1; the same signed action submitted
    // to DR2 once it has DR1's log is refused there.
    let k2 = admin_key(2);
    let add = cli::admin_added(&k2.verifying_key().to_bytes(), "second");
    let sig = cli::sign(&k, types::ADMIN_ADDED, vec![], &add).unwrap();
    control(&dr1)
        .await
        .submit(types::ADMIN_ADDED, add.clone(), vec![sig.clone()], "", "")
        .await
        .unwrap();
    let mut seen = false;
    for _ in 0..100 {
        let s = dr2.admin().await.status().await.unwrap();
        if s.admins.len() == 2 {
            seen = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(seen, "DR2 learned of both admins");
    assert!(
        control(&dr2)
            .await
            .submit(types::ADMIN_ADDED, add, vec![sig], "", "")
            .await
            .is_err()
    );

    // The second admin removes DR2.
    let sig = cli::sign(&k2, types::DR_REMOVED, vec![], &payload).unwrap();
    control(&dr1)
        .await
        .submit(types::DR_REMOVED, payload, vec![sig], "", "")
        .await
        .unwrap();
    let s1 = dr1.admin().await.status().await.unwrap();
    assert!(
        s1.members
            .iter()
            .any(|m| m.node.as_ref().unwrap().id == dr2_id.to_vec() && m.removed)
    );
    dr2.stop().await;
    dr1.stop().await;
}

/// Installs a test licence for 50 agents (cluster limits lifted: more DRs,
/// Quorum mode).
async fn install_licence(n: &Node, by: &ed25519_dalek::SigningKey) {
    use soor_auth::licence;
    use soor_dr::admin_cli as cli;
    use soor_log::entry::types;
    let cluster_id = n.admin().await.status().await.unwrap().cluster_id;
    let l = soor_auth::pb::Licence {
        format_version: 1,
        licence_id: vec![7; 16],
        cluster_id,
        company: "Test".into(),
        max_agents: 50,
        issued_ms: 1,
        expires_ms: i64::MAX / 2,
        ..Default::default()
    };
    let vendor = ed25519_dalek::SigningKey::from_bytes(&licence::TEST_VENDOR_SEED);
    let p = cli::licence_installed(licence::sign(&vendor, licence::TEST_VENDOR_KEY_ID, &l));
    let sig = cli::sign(by, types::LICENCE_INSTALLED, vec![], &p).unwrap();
    control(n)
        .await
        .submit(types::LICENCE_INSTALLED, p, vec![sig], "", "")
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admin_admits_a_dr_by_its_code_and_the_recovery_key_adds_an_admin() {
    use soor_dr::admin_cli as cli;
    use soor_log::entry::types;
    let (dr1, dr2) = with_admin().await;
    let k = admin_key(1);

    // DR3 asks to join; the admin signs the request matching its code. A
    // third DR needs a licence: refused on the free tier, then accepted.
    let (data3, peers3) = Node::prepare().await;
    let addr3 = peers3.local_addr().unwrap().to_string();
    let token = dr1.admin().await.create_token().await.unwrap().token;
    let (tx, rx) = oneshot::channel::<String>();
    let path = data3.path().to_path_buf();
    let joining = tokio::spawn(async move {
        cluster::join(&path, &token, &addr3, soor_dr::system_now(), move |c| {
            let _ = tx.send(c.to_owned());
        })
        .await
    });
    let code = rx.await.unwrap();
    // The old DR-only approval no longer works.
    assert!(dr1.admin().await.approve(&code, false).await.is_err());
    let mut c = control(&dr1).await;
    let mut j = c.pending_join(&code).await.unwrap();
    j.immutable = true;
    let payload = prost::Message::encode_to_vec(&j);
    let sig = cli::sign(&k, types::DR_JOINED, vec![], &payload).unwrap();
    // Wrong code: refused.
    assert!(
        c.submit(
            types::DR_JOINED,
            payload.clone(),
            vec![sig.clone()],
            "",
            "00000000"
        )
        .await
        .is_err()
    );
    let free = c
        .submit(types::DR_JOINED, payload.clone(), vec![sig], "", &code)
        .await
        .unwrap_err()
        .to_string();
    assert!(free.contains("free tier allows 2"), "{free}");
    install_licence(&dr1, &k).await;
    let sig = cli::sign(&k, types::DR_JOINED, vec![], &payload).unwrap();
    c.submit(types::DR_JOINED, payload, vec![sig], "", &code)
        .await
        .unwrap();
    joining.await.unwrap().unwrap();
    let c3 = cluster::status(data3.path(), 0).unwrap();
    let id3 = node_id(data3.path());
    assert!(c3.is_member(&id3) && c3.members[&id3].immutable);

    // The recovery key adds an admin, and only that.
    let rk = admin_key(99);
    let k5 = admin_key(5);
    let add = cli::admin_added(&k5.verifying_key().to_bytes(), "recovered");
    let sig = cli::sign(&rk, types::RECOVERY_KEY_USED, vec![], &add).unwrap();
    control(&dr1)
        .await
        .submit(types::RECOVERY_KEY_USED, add, vec![sig], "", "")
        .await
        .unwrap();
    let rm = cli::dr_removed(&node_id(dr2.data.path()), "x");
    let sig = cli::sign(&rk, types::DR_REMOVED, vec![], &rm).unwrap();
    assert!(
        control(&dr1)
            .await
            .submit(types::DR_REMOVED, rm, vec![sig], "", "")
            .await
            .is_err()
    );
    let s1 = dr1.admin().await.status().await.unwrap();
    assert_eq!(s1.admins.len(), 2);
    dr2.stop().await;
    dr1.stop().await;
}

/// Commits one snapshot on `n` and tells its peers.
async fn commit_on(n: &Node, snap: u8, base: u32, policy: Option<soor_core::retention::Policy>) {
    use soor_store::store::{CommitInput, SessionKind};
    let chunks: Vec<_> = (base..base + 5).map(chunk).collect();
    n.dr.with_store(move |s, now| {
        let frames: Vec<&[u8]> = chunks.iter().map(|(_, f)| f.as_slice()).collect();
        s.put_batch(&frames, 1, now).unwrap();
        let ptrs: Vec<_> = chunks.iter().map(|(p, _)| *p).collect();
        let sess = s
            .open_session([0xa7; 32], SessionKind::Backup, 1, &[], None, now)
            .unwrap();
        s.pin([0xa7; 32], &sess.id, &ptrs, now).unwrap();
        s.commit(
            [0xa7; 32],
            CommitInput {
                session: sess.id,
                snapshot_id: [snap; 16],
                snapshot_record: ptrs[0],
                root: Some(ptrs[0]),
                all_chunks: ptrs,
                partial: false,
                series_id: [0x5e; 16],
                retention: policy,
                logical_bytes: 1,
            },
            now,
        )
        .unwrap();
        Ok(())
    })
    .await
    .unwrap();
    n.dr.announce();
}

async fn has(n: &Node, snap: u8) -> bool {
    n.dr.with_store(move |s, _| Ok(s.has_snapshot(&[snap; 16]).unwrap()))
        .await
        .unwrap()
}

async fn wait_until(what: &str, mut f: impl AsyncFnMut() -> bool) {
    for _ in 0..150 {
        if f().await {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("timed out: {what}");
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_deletions_spare_immutable_drs_and_a_moved_dr_is_found() {
    use soor_dr::admin_cli as cli;
    use soor_log::entry::types;
    // DR1 is founded immutable; DR2 joins; then the first admin.
    let (data1, peers1) = Node::prepare().await;
    let addr = peers1.local_addr().unwrap().to_string();
    cluster::init_with(data1.path(), &addr, true, soor_dr::system_now()()).unwrap();
    let dr1 = Node::start(data1, peers1).await;
    let (r, data2, peers2) = join(&dr1, &[None]).await;
    r.unwrap();
    let dr2 = Node::start(data2, peers2).await;
    let setup = dr1.admin().await.setup_code().await.unwrap().code;
    let k = admin_key(1);
    let p = cli::admins_initialized(&k, "first", &admin_key(99));
    let sig = cli::sign(&k, types::ADMINS_INITIALIZED, vec![], &p).unwrap();
    control(&dr1)
        .await
        .submit(types::ADMINS_INITIALIZED, p, vec![sig], &setup, "")
        .await
        .unwrap();

    // A snapshot on both; the admin deletes it: DR2 does, DR1 keeps its own.
    commit_on(&dr1, 0x61, 300, None).await;
    wait_until("DR2 to replicate", async || has(&dr2, 0x61).await).await;
    let del = cli::snapshot_deleted(&[0x61; 16], "customer request");
    let sig = cli::sign(&k, types::SNAPSHOT_DELETED, vec![], &del).unwrap();
    control(&dr1)
        .await
        .submit(types::SNAPSHOT_DELETED, del, vec![sig], "", "")
        .await
        .unwrap();
    wait_until("DR2 to delete it", async || !has(&dr2, 0x61).await).await;
    assert!(has(&dr1, 0x61).await, "the immutable DR keeps it");

    // DR2 moves to another peer port; once the admin records it, DR1
    // finds it there.
    let dr2_id = node_id(dr2.data.path());
    let data2 = dr2.stop().await;
    let peers2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let new_addr = peers2.local_addr().unwrap().to_string();
    let dr2 = Node::start(data2, peers2).await;
    let key = format!("dr.{}.address", hex::encode(dr2_id));
    let set = cli::setting(&key, &new_addr);
    let sig = cli::sign(&k, types::SETTING_CHANGED, vec![], &set).unwrap();
    control(&dr1)
        .await
        .submit(types::SETTING_CHANGED, set, vec![sig], "", "")
        .await
        .unwrap();
    commit_on(&dr2, 0x62, 400, None).await;
    wait_until("DR1 to pull from DR2's new address", async || {
        has(&dr1, 0x62).await
    })
    .await;
    dr2.stop().await;
    dr1.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_retention_shrink_takes_effect_once_approved() {
    use soor_core::retention::Policy;
    use soor_dr::admin_cli as cli;
    use soor_log::entry::types;
    let (dr1, dr2) = with_admin().await;
    let long = Policy {
        keep_last: 3,
        ..Policy::default()
    };
    let short = Policy {
        keep_last: 1,
        ..Policy::default()
    };
    for (i, snap) in [0x71u8, 0x72, 0x73].iter().enumerate() {
        commit_on(&dr1, *snap, 500 + i as u32 * 10, Some(long)).await;
    }
    // The agent now asks to keep only one: refused until approved.
    commit_on(&dr1, 0x74, 540, Some(short)).await;
    let mut c = control(&dr1).await;
    let pending = c.pending_shrinks().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert!(has(&dr1, 0x72).await, "nothing dropped yet");
    let appr = cli::retention_approved(&pending[0]);
    let sig = cli::sign(
        &admin_key(1),
        types::RETENTION_SHRINK_APPROVED,
        vec![],
        &appr,
    )
    .unwrap();
    c.submit(types::RETENTION_SHRINK_APPROVED, appr, vec![sig], "", "")
        .await
        .unwrap();
    commit_on(&dr1, 0x75, 560, Some(short)).await;
    let left = dr1
        .dr
        .with_store(|s, _| Ok(s.list_snapshots(None).unwrap().len()))
        .await
        .unwrap();
    assert_eq!(left, 1, "only the newest is kept");
    assert!(
        control(&dr1)
            .await
            .pending_shrinks()
            .await
            .unwrap()
            .is_empty()
    );
    dr2.stop().await;
    dr1.stop().await;
}

/// Submits `kind` as a request signed by `by`; returns the request ID and
/// the signed submission (to try replaying it).
async fn ask(
    n: &Node,
    by: &ed25519_dalek::SigningKey,
    kind: &str,
    payload: Vec<u8>,
) -> ([u8; 16], Vec<u8>, Vec<u8>) {
    use soor_dr::admin_cli as cli;
    use soor_log::entry::types;
    let (id, req) = cli::request(kind, payload, "acceptance").unwrap();
    let sig = cli::sign(by, types::REQUEST_CREATED, vec![], &req).unwrap();
    control(n)
        .await
        .submit(
            types::REQUEST_CREATED,
            req.clone(),
            vec![sig.clone()],
            "",
            "",
        )
        .await
        .unwrap();
    (id, req, sig)
}

async fn approve_as(
    n: &Node,
    by: &ed25519_dalek::SigningKey,
    id: &[u8; 16],
) -> Result<u64, soor_dr::Error> {
    use soor_dr::admin_cli as cli;
    use soor_log::entry::types;
    let p = cli::approve(id);
    let sig = cli::sign(by, types::REQUEST_APPROVED, vec![], &p).unwrap();
    control(n)
        .await
        .submit(types::REQUEST_APPROVED, p, vec![sig], "", "")
        .await
}

async fn request_state(n: &Node, id: &[u8; 16]) -> String {
    control(n)
        .await
        .requests()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.request_id == id.to_vec())
        .map(|r| r.state)
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
async fn quorum_mode_acceptance() {
    use soor_dr::admin_cli as cli;
    use soor_log::entry::types;
    let (dr1, dr2) = with_admin().await;
    let (a, b, c) = (admin_key(1), admin_key(2), admin_key(3));
    for (k, name) in [(&b, "b"), (&c, "c")] {
        let add = cli::admin_added(&k.verifying_key().to_bytes(), name);
        let sig = cli::sign(&a, types::ADMIN_ADDED, vec![], &add).unwrap();
        control(&dr1)
            .await
            .submit(types::ADMIN_ADDED, add, vec![sig], "", "")
            .await
            .unwrap();
    }
    install_licence(&dr1, &a).await;
    // Quorum mode on: proposed by A, approved by B.
    let (q, _, _) = ask(
        &dr1,
        &a,
        types::QUORUM_MODE_CHANGED,
        cli::quorum(true, 7, 0),
    )
    .await;
    approve_as(&dr1, &b, &q).await.unwrap();
    assert_eq!(request_state(&dr1, &q).await, "executed");

    // A snapshot on both DRs.
    commit_on(&dr1, 0x81, 700, None).await;
    wait_until("DR2 to replicate", async || has(&dr2, 0x81).await).await;

    // One admin's deletion waits for the slow track...
    let del = cli::snapshot_deleted(&[0x81; 16], "customer request");
    let sig = cli::sign(&a, types::SNAPSHOT_DELETED, vec![], &del).unwrap();
    assert!(
        control(&dr1)
            .await
            .submit(types::SNAPSHOT_DELETED, del.clone(), vec![sig], "", "")
            .await
            .is_err(),
        "not directly in Quorum mode"
    );
    let (r, req, sig) = ask(&dr1, &a, types::SNAPSHOT_DELETED, del).await;
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    assert_eq!(request_state(&dr1, &r).await, "pending");
    assert!(has(&dr1, 0x81).await && has(&dr2, 0x81).await);

    // ...a captured signed request cannot be replayed, through either DR...
    for n in [&dr1, &dr2] {
        assert!(
            control(n)
                .await
                .submit(
                    types::REQUEST_CREATED,
                    req.clone(),
                    vec![sig.clone()],
                    "",
                    ""
                )
                .await
                .is_err()
        );
    }
    // ...the requester cannot approve it; one other admin's approval runs it.
    assert!(approve_as(&dr1, &a, &r).await.is_err());
    approve_as(&dr2, &c, &r).await.unwrap();
    wait_until("both DRs to delete", async || {
        !has(&dr1, 0x81).await && !has(&dr2, 0x81).await
    })
    .await;

    // Removing an admin below three is refused.
    let rm = cli::admin_removed(
        &soor_auth::action::admin_id(&c.verifying_key().to_bytes()),
        "x",
    );
    let (r, _, _) = ask(&dr1, &a, types::ADMIN_REMOVED, rm).await;
    approve_as(&dr1, &b, &r).await.unwrap();
    assert!(request_state(&dr1, &r).await.starts_with("failed"));
    assert_eq!(
        dr1.admin()
            .await
            .status()
            .await
            .unwrap()
            .admins
            .iter()
            .filter(|x| !x.removed)
            .count(),
        3
    );
    dr2.stop().await;
    dr1.stop().await;
}

// ---- the cluster CA, through the binary ----------------------------------------

async fn soor_dr_bin(args: Vec<String>) -> (bool, String) {
    tokio::task::spawn_blocking(move || {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_soor-dr"))
            .args(&args)
            .env("SOOR_ADMIN_PASSPHRASE", "a long enough passphrase")
            .env("SOOR_ROOT_PASSPHRASE", "another long passphrase")
            .env("SOOR_TEST_CHEAP_KDF", "1")
            .output()
            .unwrap();
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_ca_is_created_and_intermediates_are_issued_from_the_cli() {
    let (dr1, dr2) = with_admin().await;
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("admin.key");
    let cheap = soor_auth::keyfile::Cost {
        m_cost_kib: 64,
        t_cost: 1,
        p: 1,
    };
    let file = soor_auth::keyfile::lock(&admin_key(1), "a long enough passphrase", cheap).unwrap();
    soor_auth::keyfile::create(&key, &file).unwrap();
    let root_key = dir.path().join("root.key");
    let target = |n: &Node| {
        vec![
            "--dr".to_owned(),
            n.peer_addr.to_string(),
            "--dr-id".to_owned(),
            hex::encode(node_id(n.data.path())),
            "--yes".to_owned(),
        ]
    };
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    let mut init = s(&["ca", "init", "--key", key.to_str().unwrap()]);
    init.extend(s(&["--root-out", root_key.to_str().unwrap()]));
    init.extend(target(&dr1));
    let (ok, out) = soor_dr_bin(init.clone()).await;
    assert!(ok, "{out}");
    assert!(out.contains("cluster_fingerprint"), "{out}");
    assert_eq!(&std::fs::read(&root_key).unwrap()[..8], b"SOORCA01");
    // Both DRs got an intermediate, and DR1 now presents its own.
    let c = dr1
        .dr
        .with_store(|s, _| {
            s.cluster()
                .map_err(|e| tonic::Status::internal(e.to_string()))
        })
        .await
        .unwrap();
    assert_eq!(c.intermediates.len(), 2);
    let fp = hex::encode(soor_auth::ca::fingerprint(&c.root_ca));
    assert!(out.contains(&fp), "{out}");
    // A second root needs --replace (and the root file is not overwritten).
    let (ok, _) = soor_dr_bin(init).await;
    assert!(!ok);
    // Renewing one DR's intermediate with the root key file.
    let mut issue = s(&["ca", "issue", "--key", key.to_str().unwrap()]);
    issue.extend(s(&["--root-key", root_key.to_str().unwrap()]));
    issue.extend(s(&["--node", &hex::encode(node_id(dr2.data.path()))]));
    issue.extend(target(&dr1));
    let (ok, out) = soor_dr_bin(issue).await;
    assert!(ok, "{out}");
    assert!(out.contains("1 intermediates issued"), "{out}");
    let after = dr1
        .dr
        .with_store(|s, _| {
            s.cluster()
                .map_err(|e| tonic::Status::internal(e.to_string()))
        })
        .await
        .unwrap();
    let id2 = node_id(dr2.data.path());
    assert_ne!(after.intermediates[&id2], c.intermediates[&id2]);
    // Status lists both.
    let mut st = s(&["ca", "status"]);
    st.extend(target(&dr1).into_iter().take(4));
    let (ok, out) = soor_dr_bin(st).await;
    assert!(ok, "{out}");
    assert_eq!(out.matches("intermediate valid").count(), 2, "{out}");
    dr2.stop().await;
    dr1.stop().await;
}

/// A webhook receiver: each request's (body, signature) goes to the channel.
async fn receiver() -> (
    String,
    tokio::sync::mpsc::UnboundedReceiver<(Vec<u8>, String)>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", l.local_addr().unwrap());
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = s.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let len: usize = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse().unwrap())
                            })
                            .unwrap_or(0);
                        if body.len() >= len {
                            let sig = head
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("x-soor-signature:")
                                        .map(|v| v.trim().to_owned())
                                })
                                .unwrap_or_default();
                            let _ = tx.send((body.as_bytes().to_vec(), sig));
                            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                            break;
                        }
                    }
                }
            });
        }
    });
    (url, rx)
}

/// The next delivered alert with `summary` (others, such as fill alerts
/// of the small test disks, are skipped); `None` after `wait_ms`.
async fn next_alert(
    got: &mut tokio::sync::mpsc::UnboundedReceiver<(Vec<u8>, String)>,
    summary: &str,
    wait_ms: u64,
) -> Option<(Vec<u8>, String)> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(wait_ms);
    loop {
        let (body, sig) = tokio::time::timeout_at(deadline, got.recv()).await.ok()??;
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        if v["summary"] == summary {
            return Some((body, sig));
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn alerts_reach_webhooks_signed_and_new_drs_receive_the_secret() {
    use soor_dr::admin_cli as cli;
    use soor_log::entry::types;
    let (dr1, dr2) = with_admin().await;
    let k = admin_key(1);
    let (url, mut got) = receiver().await;
    let secret = b"a shared webhook secret";

    // Sealed only to DR1, as if DR2 joined afterwards.
    let m = control(&dr1).await.members().await.unwrap();
    let id1 = node_id(dr1.data.path());
    let first: Vec<([u8; 32], [u8; 32])> = m
        .members
        .iter()
        .filter(|x| x.node.as_ref().unwrap().id == id1.to_vec())
        .map(|x| {
            (
                x.node.as_ref().unwrap().id.as_slice().try_into().unwrap(),
                x.public_key.as_slice().try_into().unwrap(),
            )
        })
        .collect();
    let p = cli::alert_target("ops", &url, secret, "", 1, &first).unwrap();
    let sig = cli::sign(&k, types::ALERT_TARGET_CHANGED, vec![], &p).unwrap();
    control(&dr1)
        .await
        .submit(types::ALERT_TARGET_CHANGED, p, vec![sig], "", "")
        .await
        .unwrap();

    // An info alert is below the target's minimum; a warning goes out.
    dr1.dr
        .raise_alert(
            "dr.test",
            0,
            "just so you know",
            serde_json::Value::Null,
            false,
            None,
        )
        .await
        .unwrap();
    dr1.dr
        .raise_alert(
            "dr.test",
            1,
            "disk 2 is slow",
            serde_json::json!({"disk": 2}),
            false,
            None,
        )
        .await
        .unwrap();
    dr1.dr.deliver_alerts().await;
    let (body, sig) = next_alert(&mut got, "disk 2 is slow", 10_000)
        .await
        .unwrap();
    assert!(
        soor_auth::webhook::verify(secret, &body, &sig),
        "signed with the secret"
    );
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["summary"], "disk 2 is slow");
    assert_eq!(v["severity"], "warning");
    assert_eq!(v["details"]["disk"], 2);
    assert_eq!(v["source"]["node"], hex::encode(id1));
    // Delivered once: a second round sends nothing new.
    dr1.dr.deliver_alerts().await;
    assert!(next_alert(&mut got, "disk 2 is slow", 500).await.is_none());
    assert!(next_alert(&mut got, "just so you know", 1).await.is_none());

    // DR1 hands the secret to DR2; DR2's own alert then goes out from DR2.
    let id2 = node_id(dr2.data.path());
    for _ in 0..100 {
        dr2.dr.pull_all().await;
        let has = dr2
            .dr
            .with_store(move |s, _| {
                Ok(s.cluster().unwrap().alert_targets["ops"]
                    .secrets
                    .contains_key(&id2))
            })
            .await
            .unwrap();
        if has {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    dr2.dr
        .raise_alert(
            "dr.test",
            2,
            "DR2 lost a disk",
            serde_json::Value::Null,
            false,
            None,
        )
        .await
        .unwrap();
    dr2.dr.deliver_alerts().await;
    let (body, sig) = next_alert(&mut got, "DR2 lost a disk", 10_000)
        .await
        .unwrap();
    assert!(soor_auth::webhook::verify(secret, &body, &sig));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["summary"], "DR2 lost a disk");
    assert_eq!(v["source"]["node"], hex::encode(id2));

    // Test alerts through the admin service report delivery.
    let r = dr1.admin().await.test_alert("").await.unwrap();
    assert!(r.results.iter().all(|t| t.ok), "{:?}", r.results);
    dr2.stop().await;
    dr1.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_dr_doctor_checks_the_host_and_the_running_dr() {
    use soor_dr::doctor::{self, Status};
    let (dr1, dr2) = with_admin().await;
    let checks = doctor::run(dr1.data.path(), dr1.admin_addr).await;
    let find = |n: &str| checks.iter().find(|c| c.name == n).unwrap();
    assert_eq!(find("DR service").status, Status::Ok);
    assert_eq!(find("cluster").detail, "2 DR(s)");
    assert!(find("licence").detail.contains("free"), "{checks:?}");
    assert!(checks.iter().any(|c| c.name.starts_with("disk ")));
    assert!(
        !checks.iter().any(|c| c.status == Status::Fail),
        "{checks:?}"
    );
    let text = doctor::render(&checks);
    assert!(text.contains("ok   DR service: running release"), "{text}");
    dr2.stop().await;
    // A stopped DR: the service check fails, with what to do.
    let data = dr1.data.path().to_path_buf();
    let admin = dr1.admin_addr;
    let keep = dr1.stop().await;
    let checks = doctor::run(&data, admin).await;
    let svc = checks.iter().find(|c| c.name == "DR service").unwrap();
    assert_eq!(svc.status, Status::Fail);
    assert!(svc.fix.contains("start it"));
    drop(keep);
    // Not a data directory at all.
    let empty = tempfile::tempdir().unwrap();
    let checks = doctor::run(empty.path(), admin).await;
    assert_eq!(checks[0].status, Status::Fail);
}

#[tokio::test(flavor = "multi_thread")]
async fn lasting_problems_are_alerted_once_a_day() {
    use soor_dr::admin_cli as cli;
    use soor_log::entry::types;
    let (dr1, dr2) = with_admin().await;
    let k = admin_key(1);
    let raised = |n: &Node| {
        let dr = n.dr.clone();
        async move {
            dr.with_store(|s, _| {
                Ok(s.cluster()
                    .unwrap()
                    .alerts
                    .iter()
                    .filter(|a| a.kind == "cluster.licence_exceeded")
                    .count())
            })
            .await
            .unwrap()
        }
    };
    // Nothing wrong: nothing raised.
    dr1.dr.health_alerts().await;
    assert_eq!(raised(&dr1).await, 0);

    // Two agents, then a licence for one: over the limit.
    install_licence(&dr1, &k).await;
    for n in [61u8, 62] {
        let a = soor_core::NodeKey::from_seed(&[n; 32]);
        let p = prost::Message::encode_to_vec(&soor_log::pb::AgentApproved {
            node: Some(NodeId {
                id: a.node_id().to_vec(),
            }),
            public_key: a.public_key().to_vec(),
            hostname: format!("m{n}"),
            ..Default::default()
        });
        let sig = cli::sign(&k, types::AGENT_APPROVED, vec![], &p).unwrap();
        control(&dr1)
            .await
            .submit(types::AGENT_APPROVED, p, vec![sig], "", "")
            .await
            .unwrap();
    }
    let cluster_id = dr1.admin().await.status().await.unwrap().cluster_id;
    let small = soor_auth::pb::Licence {
        format_version: 1,
        licence_id: vec![8; 16],
        cluster_id,
        company: "Test".into(),
        max_agents: 1,
        issued_ms: 2,
        expires_ms: i64::MAX / 2,
        ..Default::default()
    };
    let vendor = ed25519_dalek::SigningKey::from_bytes(&soor_auth::licence::TEST_VENDOR_SEED);
    let p = cli::licence_installed(soor_auth::licence::sign(
        &vendor,
        soor_auth::licence::TEST_VENDOR_KEY_ID,
        &small,
    ));
    let sig = cli::sign(&k, types::LICENCE_INSTALLED, vec![], &p).unwrap();
    control(&dr1)
        .await
        .submit(types::LICENCE_INSTALLED, p, vec![sig], "", "")
        .await
        .unwrap();

    // Both DRs reach each other; only the lower one raises the alert, once.
    for _ in 0..50 {
        dr1.dr.pull_all().await;
        dr2.dr.pull_all().await;
        let seen = dr2
            .dr
            .with_store(|s, _| Ok(s.cluster().unwrap().agents_in_use()))
            .await
            .unwrap();
        if seen == 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    for _ in 0..2 {
        dr1.dr.health_alerts().await;
        dr2.dr.health_alerts().await;
    }
    let (n1, n2) = (raised(&dr1).await, raised(&dr2).await);
    for _ in 0..50 {
        dr1.dr.pull_all().await;
        dr2.dr.pull_all().await;
        if raised(&dr1).await == raised(&dr2).await {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(n1.max(n2), 1, "raised once, by one DR ({n1}, {n2})");
    assert_eq!(raised(&dr1).await, 1);
    assert_eq!(raised(&dr2).await, 1);
    dr2.stop().await;
    dr1.stop().await;
}
