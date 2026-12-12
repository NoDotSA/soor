//! Cluster acceptance, end to end on loopback: three DRs, two joined with
//! the code flow. An agent backs up to DR1 and the others converge; DR3 is
//! cut off and removed meanwhile, and on reconnect it is excluded before
//! it pulls anything; a chunk corrupted on DR2 is repaired from DR1.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use common::write_config;
use soor_dr::admin::AdminConn;
use soor_dr::{Listeners, cluster};
use soor_store::store::StoreConfig;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// A DR serving agents, peers and admin on loopback.
struct Node {
    data: tempfile::TempDir,
    peer_addr: SocketAddr,
    agent_addr: SocketAddr,
    admin_addr: SocketAddr,
    dr: soor_dr::Dr,
    stop: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

fn cfg(scrub_interval_ms: u64) -> StoreConfig {
    StoreConfig {
        reserve: Some(0),
        pause_at_percent: [u64::MAX; 3],
        cleanup: false,
        segment_max_age_ms: 0,
        scrub_interval_ms,
        ..StoreConfig::default()
    }
}

impl Node {
    async fn start(data: tempfile::TempDir, peers: TcpListener, cfg: StoreConfig) -> Self {
        let peer_addr = peers.local_addr().unwrap();
        let (dr, _) = soor_dr::open(data.path(), cfg, soor_dr::system_now()).unwrap();
        let backup = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let admin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let data_lane = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (agent_addr, admin_addr) = (backup.local_addr().unwrap(), admin.local_addr().unwrap());
        let (tx, rx) = oneshot::channel::<()>();
        let path = data.path().to_path_buf();
        let handle = dr.clone();
        let task = tokio::spawn(async move {
            soor_dr::serve_all(
                dr,
                Listeners {
                    backup,
                    agent_tls: false,
                    data: Some(data_lane),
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
            agent_addr,
            admin_addr,
            dr: handle,
            stop: Some(tx),
            task: Some(task),
        }
    }

    async fn admin(&self) -> AdminConn {
        AdminConn::connect(self.data.path(), self.admin_addr)
            .await
            .unwrap()
    }

    /// Stops serving; returns the data directory and the peer port, bound
    /// again for a restart on the same address.
    async fn stop(mut self) -> (tempfile::TempDir, SocketAddr) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(t) = self.task.take() {
            t.await.unwrap();
        }
        let dir = std::mem::replace(&mut self.data, tempfile::tempdir().unwrap());
        (dir, self.peer_addr)
    }

    async fn snapshots(&self) -> usize {
        self.dr
            .with_store(|s, _| Ok(s.list_snapshots(None).unwrap().len()))
            .await
            .unwrap()
    }
}

async fn fresh() -> (tempfile::TempDir, TcpListener) {
    let data = tempfile::tempdir().unwrap();
    soor_dr::init(data.path(), soor_dr::system_now()()).unwrap();
    (data, TcpListener::bind("127.0.0.1:0").await.unwrap())
}

/// Joins a new DR through `member` with the code it shows.
async fn join(member: &Node) -> (tempfile::TempDir, TcpListener) {
    let (data, peers) = fresh().await;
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
    let code = code_rx.await.unwrap();
    member.admin().await.approve(&code, false).await.unwrap();
    joining.await.unwrap().unwrap();
    (data, peers)
}

async fn control(n: &Node) -> soor_dr::admin_cli::Conn {
    let id = soor_dr::NodeKey::load(n.data.path()).unwrap().node_id();
    soor_dr::admin_cli::Conn::connect(n.peer_addr, id)
        .await
        .unwrap()
}

/// Sets up the first admin on `n` and installs a test licence (a third DR
/// needs one).
async fn admin_with_licence(n: &Node) -> ed25519_dalek::SigningKey {
    use soor_dr::admin_cli as cli;
    use soor_log::entry::types;
    let k = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let setup = n.admin().await.setup_code().await.unwrap().code;
    let p = cli::admins_initialized(
        &k,
        "first",
        &ed25519_dalek::SigningKey::from_bytes(&[99; 32]),
    );
    let sig = cli::sign(&k, types::ADMINS_INITIALIZED, vec![], &p).unwrap();
    control(n)
        .await
        .submit(types::ADMINS_INITIALIZED, p, vec![sig], &setup, "")
        .await
        .unwrap();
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
    let vendor = ed25519_dalek::SigningKey::from_bytes(&soor_auth::licence::TEST_VENDOR_SEED);
    let p = cli::licence_installed(soor_auth::licence::sign(
        &vendor,
        soor_auth::licence::TEST_VENDOR_KEY_ID,
        &l,
    ));
    let sig = cli::sign(&k, types::LICENCE_INSTALLED, vec![], &p).unwrap();
    control(n)
        .await
        .submit(types::LICENCE_INSTALLED, p, vec![sig], "", "")
        .await
        .unwrap();
    k
}

/// Joins a new DR through `member`, approved by admin `k`.
async fn admin_join(
    member: &Node,
    k: &ed25519_dalek::SigningKey,
) -> (tempfile::TempDir, TcpListener) {
    use soor_log::entry::types;
    let (data, peers) = fresh().await;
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
    let code = code_rx.await.unwrap();
    let mut c = control(member).await;
    let j = c.pending_join(&code).await.unwrap();
    let p = prost::Message::encode_to_vec(&j);
    let sig = soor_dr::admin_cli::sign(k, types::DR_JOINED, vec![], &p).unwrap();
    c.submit(types::DR_JOINED, p, vec![sig], "", &code)
        .await
        .unwrap();
    joining.await.unwrap().unwrap();
    (data, peers)
}

async fn eventually(what: &str, mut f: impl AsyncFnMut() -> bool) {
    for _ in 0..600 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

fn noise(n: usize, seed: u64) -> Vec<u8> {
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

fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let rel = p
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, std::fs::read(&p).unwrap());
            }
        }
    }
    out
}

/// Where `source` lands under a `--target` directory.
fn under(target: &Path, source: &Path) -> PathBuf {
    let rel: PathBuf = source
        .components()
        .filter_map(|c| match c {
            Component::Prefix(p) => Some(
                p.as_os_str()
                    .to_string_lossy()
                    .trim_end_matches(':')
                    .to_owned()
                    .into(),
            ),
            Component::Normal(n) => Some(n.to_os_string()),
            _ => None,
        })
        .collect();
    target.join(rel)
}

/// Runs the agent CLI on its own thread (it starts its own runtime).
fn soor(args: &[&str], input: &str) -> (i32, String) {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    let input = input.to_owned();
    std::thread::spawn(move || {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        common::soor(&refs, &input)
    })
    .join()
    .unwrap()
}

/// An agent whose state is shared by one config per DR.
struct Agent {
    dir: tempfile::TempDir,
}

impl Agent {
    fn new(drs: &[SocketAddr]) -> Self {
        let a = Self::new_without_key(drs);
        assert_eq!(soor(&["key", "init", "--config", &a.cfg(0)], "").0, 0);
        a
    }

    /// An agent set up but without a key ring yet.
    fn new_without_key(drs: &[SocketAddr]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let a = Self { dir };
        for (i, dr) in drs.iter().enumerate() {
            let sub = a.dir.path().join(format!("cfg{i}"));
            std::fs::create_dir_all(&sub).unwrap();
            let cfg = write_config(
                &sub,
                &[&dr.to_string()],
                &format!("[[folder]]\npath = {}\n", common::lit(&data)),
            );
            // Every config shares one state directory.
            let text = std::fs::read_to_string(&cfg).unwrap().replace(
                &common::lit(&sub.join("state")),
                &common::lit(&a.dir.path().join("state")),
            );
            std::fs::write(&cfg, text).unwrap();
        }
        assert_eq!(soor(&["init", "--config", &a.cfg(0), "--silent"], "").0, 0);
        a
    }

    /// A configuration naming every DR in `drs` (same state directory).
    fn cfg_all(&self, drs: &[SocketAddr]) -> String {
        let sub = self.dir.path().join("cfg-all");
        std::fs::create_dir_all(&sub).unwrap();
        let addrs: Vec<String> = drs.iter().map(ToString::to_string).collect();
        let refs: Vec<&str> = addrs.iter().map(String::as_str).collect();
        let cfg = write_config(
            &sub,
            &refs,
            &format!(
                "[[folder]]
path = {}
",
                common::lit(&self.data())
            ),
        );
        let text = std::fs::read_to_string(&cfg).unwrap().replace(
            &common::lit(&sub.join("state")),
            &common::lit(&self.dir.path().join("state")),
        );
        std::fs::write(&cfg, text).unwrap();
        cfg.to_str().unwrap().to_owned()
    }

    fn cfg(&self, dr: usize) -> String {
        self.dir
            .path()
            .join(format!("cfg{dr}"))
            .join("agent.toml")
            .to_str()
            .unwrap()
            .to_owned()
    }

    fn data(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let p = self.data().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    fn backup(&self, dr: usize) {
        let (code, out) = soor(&["backup", "--config", &self.cfg(dr)], "");
        assert_eq!(code, 0, "{out}");
    }

    /// Restores the latest snapshot from DR `dr` and compares it.
    fn restores_from(&self, dr: usize) {
        let out = tempfile::tempdir().unwrap();
        let t = out.path().to_str().unwrap();
        let (code, msg) = soor(
            &[
                "restore",
                "--snapshot",
                "latest",
                "--target",
                t,
                "--config",
                &self.cfg(dr),
            ],
            "",
        );
        assert_eq!(code, 0, "{msg}");
        assert_eq!(tree(&under(out.path(), &self.data())), tree(&self.data()));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn three_drs_converge_exclude_a_removed_one_and_repair_from_each_other() {
    // DR1 founds the cluster; DR2 and DR3 join with the code flow.
    let (data1, peers1) = fresh().await;
    cluster::init(
        data1.path(),
        &peers1.local_addr().unwrap().to_string(),
        soor_dr::system_now()(),
    )
    .unwrap();
    let dr1 = Node::start(data1, peers1, cfg(30 * 24 * 3_600_000)).await;
    let (data2, peers2) = join(&dr1).await;
    // A third DR is beyond the free tier: admins and a licence first.
    let k = admin_with_licence(&dr1).await;
    let (data3, peers3) = admin_join(&dr1, &k).await;
    let dr2 = Node::start(data2, peers2, cfg(1_000)).await;
    let dr3 = Node::start(data3, peers3, cfg(30 * 24 * 3_600_000)).await;
    let status = dr1.admin().await.status().await.unwrap();
    assert_eq!(status.members.len(), 3);

    // Back up to DR1; DR2 and DR3 converge.
    let agent = Agent::new(&[dr1.agent_addr, dr2.agent_addr, dr3.agent_addr]);
    agent.write("docs/a.txt", b"alpha");
    agent.write("bin/big.bin", &noise(600_000, 1));
    agent.backup(0);
    eventually("DR2 and DR3 to converge", async || {
        // Pull now rather than wait for the replication timer (slow under load).
        dr2.dr.pull_all().await;
        dr3.dr.pull_all().await;
        dr2.snapshots().await == 1 && dr3.snapshots().await == 1
    })
    .await;
    agent.restores_from(1);
    agent.restores_from(2);

    // DR3 is cut off; meanwhile DR1 removes it and the agent backs up again.
    let dr3_id = soor_dr::NodeKey::load(dr3.data.path()).unwrap().node_id();
    let (data3, addr3) = dr3.stop().await;
    {
        use soor_log::entry::types;
        let p = soor_dr::admin_cli::dr_removed(&dr3_id, "cut off");
        let sig = soor_dr::admin_cli::sign(&k, types::DR_REMOVED, vec![], &p).unwrap();
        control(&dr1)
            .await
            .submit(types::DR_REMOVED, p, vec![sig], "", "")
            .await
            .unwrap();
    }
    agent.write("docs/b.txt", b"beta");
    agent.backup(0);
    eventually("DR2 to get the new snapshot", async || {
        dr2.dr.pull_all().await;
        dr2.snapshots().await == 2
    })
    .await;

    // On reconnect DR3 learns it was removed before pulling anything.
    let peers3 = TcpListener::bind(addr3).await.unwrap();
    let dr3 = Node::start(data3, peers3, cfg(30 * 24 * 3_600_000)).await;
    dr3.dr.pull_all().await;
    let (removed, snaps) = dr3
        .dr
        .with_store(|s, _| {
            Ok((
                s.removal().unwrap().is_some(),
                s.list_snapshots(None).unwrap().len(),
            ))
        })
        .await
        .unwrap();
    assert!(removed, "DR3 knows it was removed");
    assert_eq!(snaps, 1, "and pulled nothing after the removal");
    dr3.stop().await;

    // A chunk rots on DR2 (one disk, no parity): its scrubber finds the
    // damage and the copies come back from DR1.
    let (seg, ptrs) = dr2
        .dr
        .with_store(|s, now| {
            s.maybe_seal(now + 60_000).unwrap();
            let seg = s
                .sealed_segments()
                .unwrap()
                .into_iter()
                .max_by_key(|g| s.chunks_in(*g).unwrap().len())
                .unwrap();
            Ok((seg, s.chunks_in(seg).unwrap()))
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
    let mid = bytes.len() / 3;
    bytes[mid] ^= 0x5a;
    let _ = soor_store::disk::set_immutable(&shard, false);
    std::fs::write(&shard, &bytes).unwrap();
    eventually("DR2 to repair the segment from DR1", async || {
        dr2.dr.pull_all().await;
        let p = ptrs.clone();
        dr2.dr
            .with_store(move |s, _| {
                Ok(p.iter()
                    .all(|c| s.segment_of(c).unwrap().is_some_and(|g| g != seg))
                    && p.iter().all(|c| s.get(c).is_ok_and(|g| g.is_some())))
            })
            .await
            .unwrap()
    })
    .await;
    agent.restores_from(1);

    dr2.stop().await;
    dr1.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restore_reads_from_every_dr_in_parallel_and_releases_its_holds() {
    let (data1, peers1) = fresh().await;
    cluster::init(
        data1.path(),
        &peers1.local_addr().unwrap().to_string(),
        soor_dr::system_now()(),
    )
    .unwrap();
    let dr1 = Node::start(data1, peers1, cfg(30 * 24 * 3_600_000)).await;
    let (data2, peers2) = join(&dr1).await;
    let dr2 = Node::start(data2, peers2, cfg(30 * 24 * 3_600_000)).await;
    let agent = Agent::new(&[dr1.agent_addr, dr2.agent_addr]);
    // Big enough that one request for its chunks is split between DRs.
    agent.write("big.bin", &noise(40_000_000, 7));
    agent.write("small.txt", b"small");
    agent.backup(0);
    eventually("DR2 to get the snapshot", async || {
        dr2.snapshots().await == 1
    })
    .await;

    let all = agent.cfg_all(&[dr1.agent_addr, dr2.agent_addr]);
    let before = (dr1.dr.lane_chunks().1, dr2.dr.lane_chunks().1);
    let out = tempfile::tempdir().unwrap();
    let t = out.path().to_str().unwrap().to_owned();
    let (code, msg) = tokio::task::spawn_blocking(move || {
        soor(
            &[
                "restore",
                "--snapshot",
                "latest",
                "--target",
                &t,
                "--config",
                &all,
            ],
            "",
        )
    })
    .await
    .unwrap();
    assert_eq!(code, 0, "{msg}");
    assert_eq!(tree(&under(out.path(), &agent.data())), tree(&agent.data()));
    assert!(dr1.dr.lane_chunks().1 > before.0, "DR1 served part of it");
    assert!(dr2.dr.lane_chunks().1 > before.1, "DR2 served part of it");
    // The holds are gone once the restore is done.
    for dr in [&dr1, &dr2] {
        let held = dr
            .dr
            .with_store(|s, now| Ok(s.held(now).unwrap().len()))
            .await
            .unwrap();
        assert_eq!(held, 0);
    }

    // With DR1 gone, DR2 alone serves the restore.
    let all = agent.cfg_all(&[dr1.agent_addr, dr2.agent_addr]);
    let _ = dr1.stop().await;
    let out = tempfile::tempdir().unwrap();
    let t = out.path().to_str().unwrap().to_owned();
    let (code, msg) = tokio::task::spawn_blocking(move || {
        soor(
            &[
                "restore",
                "--snapshot",
                "latest",
                "--target",
                &t,
                "--config",
                &all,
            ],
            "",
        )
    })
    .await
    .unwrap();
    assert_eq!(code, 0, "{msg}");
    assert_eq!(tree(&under(out.path(), &agent.data())), tree(&agent.data()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_seed_disk_is_imported_and_a_snapshot_comes_back_on_a_disk() {
    let (data1, peers1) = fresh().await;
    cluster::init(
        data1.path(),
        &peers1.local_addr().unwrap().to_string(),
        soor_dr::system_now()(),
    )
    .unwrap();
    let dr = Node::start(data1, peers1, cfg(30 * 24 * 3_600_000)).await;
    let agent = Agent::new(&[dr.agent_addr]);
    agent.write("docs/a.txt", b"alpha");
    agent.write("bin/big.bin", &noise(3_000_000, 3));
    let cfg0 = agent.cfg(0);

    // The first backup goes on a disk, not over the network.
    let seed = tempfile::tempdir().unwrap();
    let to = seed.path().to_str().unwrap().to_owned();
    let c = cfg0.clone();
    let (code, out) = tokio::task::spawn_blocking(move || {
        soor(&["seed", "export", "--config", &c, "--to", &to], "")
    })
    .await
    .unwrap();
    assert_eq!(code, 0, "{out}");
    assert_eq!(dr.snapshots().await, 0, "nothing committed yet");
    assert!(seed.path().join("seed.toml").exists());

    // A damaged chunk is found and nothing is committed.
    let files = soor_proto::disk::chunk_files(seed.path()).unwrap();
    let victim = files[0].clone();
    let good = std::fs::read(&victim).unwrap();
    let mut bad = good.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    std::fs::write(&victim, &bad).unwrap();
    let r = dr.admin().await.import_seed(seed.path()).await.unwrap();
    assert_eq!(r.damaged.len(), 1, "{r:?}");
    assert!(
        r.committed.is_empty() && !r.not_committed.is_empty(),
        "{r:?}"
    );
    assert_eq!(dr.snapshots().await, 0);
    // Repaired disk: imported and committed.
    std::fs::write(&victim, &good).unwrap();
    let r = dr.admin().await.import_seed(seed.path()).await.unwrap();
    assert!(r.damaged.is_empty() && r.not_committed.is_empty(), "{r:?}");
    assert_eq!(r.committed.len(), 1);
    assert_eq!(dr.snapshots().await, 1);

    // The next backup over the network sends only what changed.
    let c = cfg0.clone();
    let (code, out) = tokio::task::spawn_blocking(move || soor(&["backup", "--config", &c], ""))
        .await
        .unwrap();
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("uploaded 0 chunks (0 bytes)"), "{out}");

    // A restore test is logged: the cluster knows when it last passed.
    let c = cfg0.clone();
    let (code, out) =
        tokio::task::spawn_blocking(move || soor(&["verify", "--sample", "5", "--config", &c], ""))
            .await
            .unwrap();
    assert_eq!(code, 0, "{out}");
    let st = dr.admin().await.status().await.unwrap();
    assert_eq!(st.verified.len(), 1, "{st:?}");
    assert!(st.verified[0].ok && st.verified[0].level == 2);

    // Bulk restore: the DR writes the snapshot to a disk; the agent
    // restores from it without a DR.
    let snap = dr
        .dr
        .with_store(|s, _| Ok(s.list_snapshots(None).unwrap()[0].snapshot_id))
        .await
        .unwrap();
    let carry = tempfile::tempdir().unwrap();
    let w = dr
        .admin()
        .await
        .snapshot_to_disk(snap, carry.path())
        .await
        .unwrap();
    assert!(w.chunks > 0);
    let _ = dr.stop().await;
    let target = tempfile::tempdir().unwrap();
    let t = target.path().to_str().unwrap().to_owned();
    let from = carry.path().to_str().unwrap().to_owned();
    let id = hex::encode(snap);
    let (code, out) = tokio::task::spawn_blocking(move || {
        soor(
            &[
                "restore",
                "--snapshot",
                &id,
                "--from-disk",
                &from,
                "--target",
                &t,
                "--config",
                &cfg0,
            ],
            "",
        )
    })
    .await
    .unwrap();
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        tree(&under(target.path(), &agent.data())),
        tree(&agent.data())
    );
}

/// Approves `agent` (by its node key) with admin `k`.
async fn approve_agent(n: &Node, k: &ed25519_dalek::SigningKey, agent: &Agent) {
    use soor_log::entry::types;
    let nk = soor_core::NodeKey::load_file(&agent.dir.path().join("state/node.key")).unwrap();
    let p = prost::Message::encode_to_vec(&soor_log::pb::AgentApproved {
        node: Some(soor_core::catalogue::pb::NodeId {
            id: nk.node_id().to_vec(),
        }),
        public_key: nk.public_key().to_vec(),
        hostname: "test".into(),
        ..Default::default()
    });
    let sig = soor_dr::admin_cli::sign(k, types::AGENT_APPROVED, vec![], &p).unwrap();
    control(n)
        .await
        .submit(types::AGENT_APPROVED, p, vec![sig], "", "")
        .await
        .unwrap();
}

fn key_show(cfg: &str) -> serde_json::Value {
    let (code, out) = soor(&["key", "show", "--config", cfg, "--json"], "");
    assert_eq!(code, 0, "{out}");
    serde_json::from_str(out.trim()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn key_ring_info_hides_the_key_file_from_strangers() {
    use soor_dr::admin_cli as cli;
    use soor_log::entry::types;
    let (data1, peers1) = fresh().await;
    cluster::init(
        data1.path(),
        &peers1.local_addr().unwrap().to_string(),
        soor_dr::system_now()(),
    )
    .unwrap();
    let dr1 = Node::start(data1, peers1, cfg(30 * 24 * 3_600_000)).await;
    let k = admin_with_licence(&dr1).await;
    let a = Agent::new(&[dr1.agent_addr]);
    approve_agent(&dr1, &k, &a).await;
    a.write("one.txt", b"hello");
    a.backup(0);

    // Publish the key file the agent made.
    let file = std::fs::read(a.dir.path().join("state/keyfile.soor")).unwrap();
    let repo = soor_auth::ringfile::master_key_id_of(&file).unwrap();
    let p = cli::key_file_published(&repo, 1, file.clone());
    let sig = cli::sign(&k, types::KEY_RING_UPDATED, vec![], &p).unwrap();
    control(&dr1)
        .await
        .submit(types::KEY_RING_UPDATED, p, vec![sig], "", "")
        .await
        .unwrap();

    // A stranger (a throwaway identity, as admin read commands use) sees the
    // key number and the agent list, but never the locked key file.
    let info = control(&dr1).await.key_ring_info().await.unwrap();
    assert_eq!(info.repository, repo.to_vec());
    assert_eq!(info.agents.len(), 1);
    assert!(
        info.key_file.is_empty(),
        "the locked key file leaked to an unidentified caller"
    );

    // A member DR still gets the key file.
    let dr_key = soor_dr::NodeKey::load(dr1.data.path()).unwrap();
    let id = dr_key.node_id();
    let info = cli::Conn::connect_as(&dr_key.into_inner(), dr1.peer_addr, id)
        .await
        .unwrap()
        .key_ring_info()
        .await
        .unwrap();
    assert_eq!(info.key_file, file, "a member must still get the key file");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_rotation_reaches_agents_and_new_machines_fetch_the_key_file() {
    use soor_auth::ringfile::{self, Reason, Unlock};
    use soor_dr::admin_cli as cli;
    use soor_log::entry::types;
    let (data1, peers1) = fresh().await;
    cluster::init(
        data1.path(),
        &peers1.local_addr().unwrap().to_string(),
        soor_dr::system_now()(),
    )
    .unwrap();
    let dr1 = Node::start(data1, peers1, cfg(30 * 24 * 3_600_000)).await;
    let k = admin_with_licence(&dr1).await;

    let a = Agent::new(&[dr1.agent_addr]);
    approve_agent(&dr1, &k, &a).await;
    a.write("one.txt", b"before the rotation");
    a.backup(0);

    // Publish the key file the agent made.
    let key_file = a.dir.path().join("state/keyfile.soor");
    let file = std::fs::read(&key_file).unwrap();
    let mut opened = ringfile::open(&file, Unlock::Passphrase("test key passphrase")).unwrap();
    let repo = opened.ring.master_key_id();
    let p = cli::key_file_published(&repo, 1, file.clone());
    let sig = cli::sign(&k, types::KEY_RING_UPDATED, vec![], &p).unwrap();
    control(&dr1)
        .await
        .submit(types::KEY_RING_UPDATED, p.clone(), vec![sig], "", "")
        .await
        .unwrap();
    // Another repository's key file, or a skipped key ID, is refused.
    let (other, _) = ringfile::create(
        &ringfile::Ring::generate().unwrap(),
        "another passphrase",
        soor_auth::keyfile::Cost {
            m_cost_kib: 8,
            t_cost: 1,
            p: 1,
        },
    )
    .unwrap();
    let other_repo = ringfile::master_key_id_of(&other).unwrap();
    let bad = cli::key_file_published(&other_repo, 1, other);
    let sig = cli::sign(&k, types::KEY_RING_UPDATED, vec![], &bad).unwrap();
    assert!(
        control(&dr1)
            .await
            .submit(types::KEY_RING_UPDATED, bad, vec![sig], "", "")
            .await
            .is_err()
    );

    // A routine rotation: the new key goes to the approved agent.
    let info = control(&dr1).await.key_ring_info().await.unwrap();
    assert_eq!(info.repository, repo.to_vec());
    assert_eq!(info.agents.len(), 1);
    let (new_file, payload) =
        cli::rotation(&mut opened, &file, Reason::Routine, &info.agents).unwrap();
    let sig = cli::sign(&k, types::KEY_RING_UPDATED, vec![], &payload).unwrap();
    control(&dr1)
        .await
        .submit(types::KEY_RING_UPDATED, payload, vec![sig], "", "")
        .await
        .unwrap();
    assert_eq!(key_show(&a.cfg(0))["current_key_id"], 1);
    a.write("two.txt", b"after the rotation");
    a.backup(0);
    let v = key_show(&a.cfg(0));
    assert_eq!(v["current_key_id"], 2, "{v}");
    assert_eq!(v["keys"][1]["reason"], "routine");
    // The DR's copy of the key file replaced the local one.
    assert_eq!(std::fs::read(&key_file).unwrap(), new_file);
    // A routine rotation keeps the file cache (copies under key 1 still count).
    assert_eq!(
        std::fs::read_to_string(a.dir.path().join("state/cache-key")).unwrap(),
        "1"
    );
    a.restores_from(0);

    // A new machine fetches the published key file and opens it.
    let b = Agent::new_without_key(&[dr1.agent_addr]);
    approve_agent(&dr1, &k, &b).await;
    let (code, out) = soor(&["key", "fetch", "--config", &b.cfg(0)], "");
    assert_eq!(code, 0, "{out}");
    assert_eq!(key_show(&b.cfg(0))["current_key_id"], 2);

    // A compromise rotation: the agent drops its file cache.
    let info = control(&dr1).await.key_ring_info().await.unwrap();
    assert_eq!(info.agents.len(), 2);
    let (_, payload) =
        cli::rotation(&mut opened, &new_file, Reason::Compromise, &info.agents).unwrap();
    let sig = cli::sign(&k, types::KEY_RING_UPDATED, vec![], &payload).unwrap();
    control(&dr1)
        .await
        .submit(types::KEY_RING_UPDATED, payload, vec![sig], "", "")
        .await
        .unwrap();
    a.backup(0);
    assert_eq!(key_show(&a.cfg(0))["current_key_id"], 3);
    assert_eq!(
        std::fs::read_to_string(a.dir.path().join("state/cache-key")).unwrap(),
        "3"
    );
    a.restores_from(0);
    // The sealed copies survive a restart: loaded again from disk.
    let ring = soor_agent::keystore::load(&a.dir.path().join("state")).unwrap();
    assert_eq!(ring.current_key_id(), 3);
    dr1.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pushed_update_reaches_the_agent_after_every_dr_and_rolls_back() {
    use soor_auth::release;
    use soor_dr::admin_cli as cli;
    use soor_log::entry::types;
    let (data1, peers1) = fresh().await;
    cluster::init(
        data1.path(),
        &peers1.local_addr().unwrap().to_string(),
        soor_dr::system_now()(),
    )
    .unwrap();
    let dr1 = Node::start(data1, peers1, cfg(30 * 24 * 3_600_000)).await;
    let k = admin_with_licence(&dr1).await;
    let a = Agent::new(&[dr1.agent_addr]);
    approve_agent(&dr1, &k, &a).await;

    // A "binary" standing in for the installed agent.
    let exe = a.dir.path().join("soor-test-exe");
    std::fs::write(&exe, b"old binary").unwrap();
    let exe_s = exe.to_str().unwrap().to_owned();
    let update = |a: &Agent| {
        soor(
            &[
                "self",
                "update",
                "--config",
                &a.cfg(0),
                "--exe",
                &exe_s,
                "--as-version",
                "0.0.1",
            ],
            "",
        )
    };

    // The release the DR runs (so every DR is on it): signed by the test
    // release key, its comment naming component, version, platform, file.
    let new = b"new binary".repeat(300_000);
    let hash = *blake3::hash(&new).as_bytes();
    let platform = release::platform();
    let comment = release::update_comment("soor", soor_dr::SOFTWARE, &platform, &hash);
    let key = ed25519_dalek::SigningKey::from_bytes(&release::TEST_RELEASE_SEED);
    let sig = release::sign(&key, release::TEST_RELEASE_KEY_ID, &new, &comment);
    // A file the signature does not cover is refused.
    assert!(cli::update_published(b"tampered", &sig).is_err());
    let p = cli::update_published(&new, &sig).unwrap();
    // A publication naming another version than the signature does.
    let mut w = <soor_log::pb::UpdatePublished as prost::Message>::decode(p.as_slice()).unwrap();
    w.version = "9.9.9".into();
    let wrong = prost::Message::encode_to_vec(&w);
    assert!(control(&dr1).await.put_update(wrong, &new).await.is_err());
    control(&dr1)
        .await
        .put_update(p.clone(), &new)
        .await
        .unwrap();
    let s = cli::sign(&k, types::UPDATE_PUBLISHED, vec![], &p).unwrap();
    control(&dr1)
        .await
        .submit(types::UPDATE_PUBLISHED, p, vec![s], "", "")
        .await
        .unwrap();

    // Published but not pushed: nothing happens.
    let (code, out) = update(&a);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("no update due"), "{out}");
    assert_eq!(std::fs::read(&exe).unwrap(), b"old binary");

    let p = cli::setting("update.version", soor_dr::SOFTWARE);
    let s = cli::sign(&k, types::SETTING_CHANGED, vec![], &p).unwrap();
    control(&dr1)
        .await
        .submit(types::SETTING_CHANGED, p, vec![s], "", "")
        .await
        .unwrap();
    let (code, out) = update(&a);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("updated"), "{out}");
    assert_eq!(std::fs::read(&exe).unwrap(), new);

    // New formats switched on after the update: no going back.
    let set_formats = |v: &'static str| {
        let p = cli::setting("cluster.formats", v);
        let s = cli::sign(&k, types::SETTING_CHANGED, vec![], &p).unwrap();
        (p, s)
    };
    let (p, s) = set_formats("catalogue-v2");
    control(&dr1)
        .await
        .submit(types::SETTING_CHANGED, p, vec![s], "", "")
        .await
        .unwrap();
    let rollback = || {
        soor(
            &["self", "rollback", "--config", &a.cfg(0), "--exe", &exe_s],
            "",
        )
    };
    let (code, out) = rollback();
    assert_ne!(code, 0, "{out}");
    let why = release::may_roll_back(&exe, "catalogue-v2").unwrap_err();
    assert!(why.contains("new formats were switched on"), "{why}");
    assert_eq!(std::fs::read(&exe).unwrap(), new);
    // Back as it was when the update came: allowed again.
    let (p, s) = set_formats("");
    control(&dr1)
        .await
        .submit(types::SETTING_CHANGED, p, vec![s], "", "")
        .await
        .unwrap();
    let (code, out) = rollback();
    assert_eq!(code, 0, "{out}");
    assert_eq!(std::fs::read(&exe).unwrap(), b"old binary");
    dr1.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_alerts_reach_the_cluster_log_or_the_agents_own_webhook() {
    use tracing_subscriber::layer::SubscriberExt;
    let (data1, peers1) = fresh().await;
    cluster::init(
        data1.path(),
        &peers1.local_addr().unwrap().to_string(),
        soor_dr::system_now()(),
    )
    .unwrap();
    let dr1 = Node::start(data1, peers1, cfg(30 * 24 * 3_600_000)).await;
    let a = Agent::new(&[dr1.agent_addr]);
    let state = a.dir.path().join("state");

    // `alert:` log events become queued alerts.
    let sub = tracing_subscriber::registry().with(soor_agent::alerts::Layer {
        state: state.clone(),
    });
    tracing::subscriber::with_default(sub, || {
        tracing::error!(
            kind = "backup_failed",
            folder_count = 2,
            "alert: the backup failed"
        );
        tracing::info!("not an alert");
    });
    let q = soor_agent::alerts::pending(&state);
    assert_eq!(q.len(), 1);
    assert_eq!((q[0].kind.as_str(), q[0].severity), ("backup_failed", 2));
    assert_eq!(q[0].summary, "the backup failed");

    // No DR reachable: the agent's own webhook gets it, signed.
    let (url, mut got) = {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<(String, String)>();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut buf = vec![0u8; 65536];
                let mut n = 0;
                loop {
                    let r = s.read(&mut buf[n..]).await.unwrap_or(0);
                    if r == 0 {
                        break;
                    }
                    n += r;
                    let t = String::from_utf8_lossy(&buf[..n]).to_string();
                    if let Some((head, body)) = t.split_once("\r\n\r\n") {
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
                            let _ = tx.send((body.to_owned(), sig));
                            let _ = s
                                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                                .await;
                            break;
                        }
                    }
                }
            }
        });
        (url, rx)
    };
    let secret_file = a.dir.path().join("hook.secret");
    std::fs::write(&secret_file, "agent hook secret\n").unwrap();
    let hook = soor_agent::config::AgentWebhook { url, secret_file };
    let node = soor_agent::state::StateDir::open(&state)
        .unwrap()
        .node_key()
        .unwrap()
        .node_id();
    assert_eq!(
        soor_agent::alerts::deliver_offline(&hook, &state, &node)
            .await
            .unwrap(),
        1
    );
    let (body, sig) = got.recv().await.unwrap();
    assert!(soor_auth::webhook::verify(
        b"agent hook secret",
        body.as_bytes(),
        &sig
    ));
    assert!(body.contains("agent.backup_failed"), "{body}");
    // Not sent twice.
    assert_eq!(
        soor_agent::alerts::deliver_offline(&hook, &state, &node)
            .await
            .unwrap(),
        0
    );

    // Back in touch: the DR logs it, marked as delivered (no second webhook).
    let c = soor_agent::config::load(Path::new(&a.cfg(0)), soor_agent::config::Options::default())
        .config
        .unwrap();
    let sd = soor_agent::state::StateDir::open(&state).unwrap();
    let id = soor_agent::client::Identity::load(&c, &sd).unwrap();
    let mut dr = soor_agent::client::Dr::connect(&dr1.agent_addr.to_string(), &id)
        .await
        .unwrap();
    assert_eq!(soor_agent::alerts::flush(&mut dr, &state).await.unwrap(), 1);
    assert!(soor_agent::alerts::pending(&state).is_empty());
    let alerts = dr1
        .dr
        .with_store(|s, _| Ok(s.cluster().unwrap().alerts))
        .await
        .unwrap();
    let got_it = alerts
        .iter()
        .find(|x| x.summary == "the backup failed")
        .unwrap();
    assert_eq!(got_it.kind, "agent.backup_failed");
    assert_eq!(got_it.source, node);
    assert!(got_it.cluster_wide && got_it.delivered);
    dr1.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admin_browses_and_restores_another_machine_under_a_read_grant() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (data1, peers1) = fresh().await;
    cluster::init(
        data1.path(),
        &peers1.local_addr().unwrap().to_string(),
        soor_dr::system_now()(),
    )
    .unwrap();
    let dr1 = Node::start(data1, peers1, cfg(30 * 24 * 3_600_000)).await;
    let k = admin_with_licence(&dr1).await;
    let a = Agent::new(&[dr1.agent_addr]);
    approve_agent(&dr1, &k, &a).await;
    a.write("docs/report.txt", b"quarterly numbers");
    a.write("docs/sub/deep.bin", &noise(300_000, 7));
    a.backup(0);
    let node = soor_core::NodeKey::load_file(&a.dir.path().join("state/node.key"))
        .unwrap()
        .node_id();
    let dr_id = soor_dr::NodeKey::load(dr1.data.path()).unwrap().node_id();
    let ring = || {
        soor_agent::state::StateDir::open(&a.dir.path().join("state"))
            .unwrap()
            .key_ring()
            .unwrap()
    };

    // A key that is not an admin's gets no grant.
    let stranger = soor_agent::ui::Viewer::new(
        dr1.peer_addr.to_string(),
        dr1.peer_addr,
        dr_id,
        Some(ed25519_dalek::SigningKey::from_bytes(&[42; 32])),
        ring(),
    )
    .unwrap();
    assert!(stranger.grant(&node).await.is_err());

    let v = std::sync::Arc::new(
        soor_agent::ui::Viewer::new(
            dr1.peer_addr.to_string(),
            dr1.peer_addr,
            dr_id,
            Some(k.clone()),
            ring(),
        )
        .unwrap(),
    );
    let machines = v.machines().await.unwrap();
    assert!(machines.iter().any(|(n, h)| *n == node && h == "test"));
    let (fetch, snaps) = v
        .fetcher(&node, tokio::runtime::Handle::current())
        .await
        .unwrap();
    assert_eq!(snaps.len(), 1);
    let v2 = std::sync::Arc::clone(&v);
    let data = a.data();
    let restored = tokio::task::spawn_blocking(move || {
        let (root, os, folders) =
            soor_agent::ui::open_snapshot(&v2.ring, &fetch, &snaps[0]).unwrap();
        assert_eq!(folders.len(), 1);
        // The top folder, then "docs" inside it.
        let (top, _) = soor_agent::ui::list(&v2.ring, &fetch, &root, &[], os).unwrap();
        assert_eq!(top.len(), 1);
        let first = top[0].name.clone();
        let (docs_dir, _) =
            soor_agent::ui::list(&v2.ring, &fetch, &root, std::slice::from_ref(&first), os)
                .unwrap();
        let docs = docs_dir
            .iter()
            .find(|e| e.name == b"docs".to_vec() || e.name.starts_with(b"d"))
            .unwrap()
            .name
            .clone();
        let (inside, src) =
            soor_agent::ui::list(&v2.ring, &fetch, &root, &[first.clone(), docs.clone()], os)
                .unwrap();
        assert_eq!(inside.len(), 2, "report.txt and sub/");
        assert!(src.unwrap().ends_with("docs"));
        let out = tempfile::tempdir().unwrap();
        let (r, _) = soor_agent::ui::restore_into(
            &v2.ring,
            &fetch,
            &root,
            &[first, docs],
            os,
            out.path(),
            true,
        )
        .unwrap();
        assert!(r.failed.is_empty(), "{:?}", r.failed);
        assert_eq!(r.restored, 2);
        (out, data)
    })
    .await
    .unwrap();
    let (out, data) = restored;
    assert_eq!(
        tree(&under(out.path(), &data.join("docs"))),
        tree(&data.join("docs"))
    );

    // The read is in the cluster log under the admin's name.
    let admin_id = soor_auth::action::admin_id(&k.verifying_key().to_bytes());
    let me = dr_id;
    let found = dr1
        .dr
        .with_store(move |s, _| {
            let entries = s.log_entries(&me, 0, 100_000).unwrap();
            Ok(entries.iter().any(|f| {
                let (e, _) = soor_log::entry::Entry::open(f).unwrap();
                e.kind == soor_log::entry::types::CATALOGUE_BROWSED
                    && <soor_log::pb::CatalogueBrowsed as prost::Message>::decode(
                        e.payload.as_slice(),
                    )
                    .unwrap()
                    .who == admin_id.to_vec()
            }))
        })
        .await
        .unwrap();
    assert!(found);

    // A grant for one machine does not read another machine's chunks.
    let b = Agent::new(&[dr1.agent_addr]);
    approve_agent(&dr1, &k, &b).await;
    b.write("other.txt", b"someone else's data");
    b.backup(0);
    let b_root = dr1
        .dr
        .with_store(move |s, _| {
            Ok(s.list_snapshots(None)
                .unwrap()
                .into_iter()
                .find(|m| m.agent != node)
                .unwrap()
                .root)
        })
        .await
        .unwrap();
    let fetch = v
        .fetcher(&node, tokio::runtime::Handle::current())
        .await
        .unwrap()
        .0;
    let got = tokio::task::spawn_blocking(move || fetch.get(&[b_root]).unwrap())
        .await
        .unwrap();
    assert_eq!(got, vec![None], "not readable under this grant");

    // A grant that ran out mid-restore is renewed by itself (here: one
    // the DR never issued).
    let fetch = v
        .fetcher(&node, tokio::runtime::Handle::current())
        .await
        .unwrap()
        .0;
    if let soor_agent::restore::Source::Grant { grant_id, .. } = &fetch.sources[0] {
        *grant_id.lock().unwrap() = vec![0; 16];
    }
    let snaps = v.grant(&node).await.unwrap().1;
    let rec = soor_core::ChunkPtr::try_from(snaps[0].snapshot_record.as_ref().unwrap()).unwrap();
    let got = tokio::task::spawn_blocking(move || fetch.get(&[rec]).unwrap())
        .await
        .unwrap();
    assert!(got[0].is_some(), "read after renewing the grant");

    // Without an admin key: a grant signed elsewhere is pasted in.
    let pasted = std::sync::Arc::new(
        soor_agent::ui::Viewer::new(
            dr1.peer_addr.to_string(),
            dr1.peer_addr,
            dr_id,
            None,
            ring(),
        )
        .unwrap(),
    );
    assert!(
        pasted.grant(&node).await.is_err(),
        "nothing to read with yet"
    );
    let payload = prost::Message::encode_to_vec(&soor_proto::v1::CatalogueRead {
        agent: Some(soor_core::catalogue::pb::NodeId { id: node.to_vec() }),
    });
    let action = soor_auth::action::Action::new(
        "CatalogueRead",
        Vec::new(),
        &payload,
        soor_auth::action::admin_id(&k.verifying_key().to_bytes()),
        soor_agent::client::now_ms(),
        600_000,
    )
    .unwrap();
    let blob = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(prost::Message::encode_to_vec(
            &soor_proto::v1::OpenReadReq {
                grant: prost::Message::encode_to_vec(&soor_auth::action::sign(&k, &action)),
                payload,
            },
        ))
    };
    assert_eq!(pasted.paste_grant(&blob).unwrap(), node);
    assert_eq!(pasted.grant(&node).await.unwrap().1.len(), snaps.len());
    assert!(pasted.paste_grant("not a grant").is_err());

    // The viewer's pages open only with the secret it printed.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = l.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(soor_agent::ui::serve(std::sync::Arc::clone(&v), l, async {
        let _ = stopped.await;
    }));
    let get = |path: String, cookie: Option<String>| async move {
        let mut s = tokio::net::TcpStream::connect(at).await.unwrap();
        let c = cookie
            .map(|c| format!("Cookie: {c}\r\n"))
            .unwrap_or_default();
        s.write_all(
            format!("GET {path} HTTP/1.1\r\nHost: x\r\n{c}Connection: close\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut b = Vec::new();
        s.read_to_end(&mut b).await.unwrap();
        String::from_utf8_lossy(&b).to_string()
    };
    assert!(get("/".into(), None).await.starts_with("HTTP/1.1 403"));
    let r = get(format!("/?k={}", v.secret), None).await;
    assert!(r.starts_with("HTTP/1.1 303"), "{r}");
    let cookie = format!("soor_ui={}", v.secret);
    let r = get("/".into(), Some(cookie.clone())).await;
    assert!(r.contains(&hex::encode(node)), "{r}");
    let r = get(format!("/m/{}", hex::encode(node)), Some(cookie)).await;
    assert!(r.contains(&hex::encode(&snaps_id(&v, &node).await)), "{r}");
    let _ = stop.send(());
    server.await.unwrap();
    dr1.stop().await;
}

async fn snaps_id(v: &soor_agent::ui::Viewer, node: &[u8; 32]) -> Vec<u8> {
    v.grant(node).await.unwrap().1[0].snapshot_id.clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restore_requested_by_an_admin_is_carried_out_by_its_machine() {
    use soor_log::cluster::RestoreState;
    let (data1, peers1) = fresh().await;
    cluster::init(
        data1.path(),
        &peers1.local_addr().unwrap().to_string(),
        soor_dr::system_now()(),
    )
    .unwrap();
    let dr1 = Node::start(data1, peers1, cfg(30 * 24 * 3_600_000)).await;
    let k = admin_with_licence(&dr1).await;
    let a = Agent::new(&[dr1.agent_addr]);
    approve_agent(&dr1, &k, &a).await;
    a.write("ledger/2026.csv", b"a,b,c");
    a.write("ledger/notes.txt", b"keep me");
    a.backup(0);
    let node = soor_core::NodeKey::load_file(&a.dir.path().join("state/node.key"))
        .unwrap()
        .node_id();
    let snap = dr1
        .dr
        .with_store(|s, _| Ok(s.list_snapshots(None).unwrap()[0].snapshot_id))
        .await
        .unwrap();
    let out = tempfile::tempdir().unwrap();
    // The machine allows remote restores into this directory only.
    let text = std::fs::read_to_string(a.cfg(0)).unwrap();
    std::fs::write(
        a.cfg(0),
        format!(
            "remote_restore_targets = [{}]\n{text}",
            common::lit(out.path())
        ),
    )
    .unwrap();
    let only = a.data().join("ledger").join("2026.csv");
    let r1 = request_restore(
        &dr1,
        &k,
        &node,
        &snap,
        out.path().to_str().unwrap(),
        vec![only.to_string_lossy().into_owned()],
    )
    .await;
    // To the original location: refused by this machine (not allowed here).
    let r2 = request_restore(&dr1, &k, &node, &snap, "", vec![]).await;
    // Outside the directories this machine allows: refused too.
    let elsewhere = tempfile::tempdir().unwrap();
    let r3 = request_restore(
        &dr1,
        &k,
        &node,
        &snap,
        elsewhere.path().to_str().unwrap(),
        vec![],
    )
    .await;

    // A running restore's progress shows in the view, from memory only.
    {
        use soor_proto::v1::RestoreReport;
        let c =
            soor_agent::config::load(Path::new(&a.cfg(0)), soor_agent::config::Options::default())
                .config
                .unwrap();
        let st = soor_agent::state::StateDir::open(&c.state_dir.value).unwrap();
        let id = soor_agent::client::Identity::load(&c, &st).unwrap();
        let mut d = soor_agent::client::Dr::connect(&c.drs[0], &id)
            .await
            .unwrap();
        let report = |files_done, bytes_done| RestoreReport {
            request_id: r1.to_vec(),
            files_done,
            files_total: 4,
            bytes_done,
            bytes_total: 99,
            ..Default::default()
        };
        // Before it starts, a report is the start itself.
        d.rpc.report_restore(report(0, 0)).await.unwrap();
        d.rpc.report_restore(report(1, 10)).await.unwrap();
        d.rpc.report_restore(report(9, 500)).await.unwrap();
        let v = restore_views(&dr1).await;
        let rv = v.iter().find(|r| r.request_id == r1).unwrap();
        assert_eq!(
            (
                rv.state.as_str(),
                rv.files_done,
                rv.files_total,
                rv.bytes_done,
                rv.bytes_total
            ),
            ("running", 4, 4, 99, 99),
            "clamped to the totals"
        );
        assert!(rv.progress_ms > 0);
        let me = soor_dr::NodeKey::load(dr1.data.path()).unwrap().node_id();
        let started = dr1
            .dr
            .with_store(move |s, _| {
                Ok(s.log_entries(&me, 0, 100_000)
                    .unwrap()
                    .iter()
                    .filter(|f| {
                        soor_log::entry::Entry::open(f).unwrap().0.kind
                            == soor_log::entry::types::RESTORE_STARTED
                    })
                    .count())
            })
            .await
            .unwrap();
        assert_eq!(started, 1, "progress is never logged");
    }

    let c = soor_agent::config::load(Path::new(&a.cfg(0)), soor_agent::config::Options::default())
        .config
        .unwrap();
    let n = tokio::task::spawn_blocking(move || soor_agent::remote::run_once(&c))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 3);
    let f = under(out.path(), &only);
    assert_eq!(std::fs::read(&f).unwrap(), b"a,b,c");
    assert!(!under(out.path(), &a.data().join("ledger").join("notes.txt")).exists());

    let restores = dr1
        .dr
        .with_store(|s, _| Ok(s.cluster().unwrap().restores))
        .await
        .unwrap();
    match &restores[&r1].state {
        RestoreState::Finished { ok, restored, .. } => assert!(*ok && *restored == 1),
        s => panic!("{s:?}"),
    }
    let v = restore_views(&dr1).await;
    let rv = v.iter().find(|r| r.request_id == r1).unwrap();
    assert_eq!((rv.state.as_str(), rv.files_total), ("done", 0));
    match &restores[&r2].state {
        RestoreState::Finished { ok, message, .. } => {
            assert!(!ok);
            assert!(message.contains("allow_remote_original"), "{message}");
        }
        s => panic!("{s:?}"),
    }
    match &restores[&r3].state {
        RestoreState::Finished { ok, message, .. } => {
            assert!(!ok);
            assert!(message.contains("remote_restore_targets"), "{message}");
        }
        s => panic!("{s:?}"),
    }
    assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
    // Nothing left to do.
    let c = soor_agent::config::load(Path::new(&a.cfg(0)), soor_agent::config::Options::default())
        .config
        .unwrap();
    let n = tokio::task::spawn_blocking(move || soor_agent::remote::run_once(&c))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0);
    dr1.stop().await;
}

async fn restore_views(dr: &Node) -> Vec<soor_proto::v1::RestoreView> {
    let c = dr
        .dr
        .with_store(|s, _| Ok(s.cluster().unwrap()))
        .await
        .unwrap();
    dr.dr.restore_views(&c)
}

async fn request_restore(
    dr: &Node,
    k: &ed25519_dalek::SigningKey,
    node: &[u8; 32],
    snap: &[u8; 16],
    target: &str,
    paths: Vec<String>,
) -> [u8; 16] {
    use soor_dr::admin_cli as cli;
    use soor_log::entry::types;
    let (id, p) = cli::restore_requested(node, snap, &paths, target, "skip").unwrap();
    let sig = cli::sign(k, types::RESTORE_REQUESTED, vec![], &p).unwrap();
    control(dr)
        .await
        .submit(types::RESTORE_REQUESTED, p, vec![sig], "", "")
        .await
        .unwrap();
    id
}

#[tokio::test(flavor = "multi_thread")]
async fn after_a_key_leak_snapshots_are_re_sealed_and_swapped_on_every_dr() {
    use soor_auth::ringfile::{self, Reason, Unlock};
    use soor_dr::admin_cli as cli;
    use soor_log::entry::types;
    let (data1, peers1) = fresh().await;
    cluster::init(
        data1.path(),
        &peers1.local_addr().unwrap().to_string(),
        soor_dr::system_now()(),
    )
    .unwrap();
    let dr1 = Node::start(data1, peers1, cfg(30 * 24 * 3_600_000)).await;
    let (data2, peers2) = join(&dr1).await;
    let dr2 = Node::start(data2, peers2, cfg(30 * 24 * 3_600_000)).await;
    let k = admin_with_licence(&dr1).await;
    let a = Agent::new(&[dr1.agent_addr]);
    approve_agent(&dr1, &k, &a).await;
    a.write("one.txt", b"written under the leaked key");
    a.write("deep/big.bin", &noise(3_000_000, 5));
    a.backup(0);

    // The key leaks: a compromise rotation, then a backup under key 2.
    let key_file = a.dir.path().join("state/keyfile.soor");
    let file = std::fs::read(&key_file).unwrap();
    let mut opened = ringfile::open(&file, Unlock::Passphrase("test key passphrase")).unwrap();
    let repo = opened.ring.master_key_id();
    let p = cli::key_file_published(&repo, 1, file.clone());
    let sig = cli::sign(&k, types::KEY_RING_UPDATED, vec![], &p).unwrap();
    control(&dr1)
        .await
        .submit(types::KEY_RING_UPDATED, p, vec![sig], "", "")
        .await
        .unwrap();
    let info = control(&dr1).await.key_ring_info().await.unwrap();
    let (_, payload) = cli::rotation(&mut opened, &file, Reason::Compromise, &info.agents).unwrap();
    let sig = cli::sign(&k, types::KEY_RING_UPDATED, vec![], &payload).unwrap();
    control(&dr1)
        .await
        .submit(types::KEY_RING_UPDATED, payload, vec![sig], "", "")
        .await
        .unwrap();
    a.write("two.txt", b"after the rotation");
    a.backup(0);
    assert_eq!(key_show(&a.cfg(0))["current_key_id"], 2);
    eventually("DR2 to get both snapshots", async || {
        dr2.dr.pull_all().await;
        dr2.snapshots().await == 2
    })
    .await;
    let snaps = dr1
        .dr
        .with_store(|s, _| Ok(s.list_snapshots(None).unwrap()))
        .await
        .unwrap();
    let (first, second) = (snaps[0].clone(), snaps[1].clone());
    assert!(key_ids(&dr1, first.snapshot_id).await.contains(&1));

    // The job: the first snapshot is re-sealed, the second already is.
    let dr_id = soor_dr::NodeKey::load(dr1.data.path()).unwrap().node_id();
    let (peer, cfg_path, state) = (dr1.peer_addr, a.cfg(0), a.dir.path().join("state"));
    let (k2, run) = (k.clone(), move |k: ed25519_dalek::SigningKey| {
        let c =
            soor_agent::config::load(Path::new(&cfg_path), soor_agent::config::Options::default())
                .config
                .unwrap();
        let sd = soor_agent::state::StateDir::open(&state).unwrap();
        let id = soor_agent::client::Identity::load(&c, &sd).unwrap();
        let v = std::sync::Arc::new(
            soor_agent::ui::Viewer::new(
                peer.to_string(),
                peer,
                dr_id,
                Some(k),
                sd.key_ring().unwrap(),
            )
            .unwrap(),
        );
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut out = Vec::new();
        let r = soor_agent::rekey::run(&c, &id, &v, &rt, &Default::default(), &mut out).unwrap();
        (r, String::from_utf8(out).unwrap())
    });
    let run2 = run.clone();
    let (r, out) = tokio::task::spawn_blocking(move || run(k2)).await.unwrap();
    assert_eq!((r.snapshots, r.submitted, r.unchanged), (2, 1, 1), "{out}");
    assert!(r.failed.is_empty() && r.resealed > 0, "{out}");

    // DR1 swaps from the list staged on it; DR2 pulls it from DR1.
    dr1.dr.maintain(false).await.unwrap();
    let swapped = dr1
        .dr
        .with_store(move |s, _| Ok(s.snapshot(&first.snapshot_id).unwrap().unwrap()))
        .await
        .unwrap();
    assert_ne!(swapped.root, first.root);
    assert_eq!(swapped.committed_at, first.committed_at);
    assert_eq!(
        key_ids(&dr1, first.snapshot_id).await,
        [2].into_iter().collect()
    );
    eventually("DR2 to swap too", async || {
        dr2.dr.pull_all().await;
        dr2.dr
            .with_store(move |s, _| Ok(s.snapshot(&first.snapshot_id).unwrap().unwrap().root))
            .await
            .unwrap()
            == swapped.root
    })
    .await;
    assert_eq!(
        key_ids(&dr2, first.snapshot_id).await,
        [2].into_iter().collect()
    );

    // The old snapshot restores from its new copies.
    let out = tempfile::tempdir().unwrap();
    let (code, msg) = soor(
        &[
            "restore",
            "--snapshot",
            &hex::encode(first.snapshot_id),
            "--target",
            out.path().to_str().unwrap(),
            "--config",
            &a.cfg(0),
        ],
        "",
    );
    assert_eq!(code, 0, "{msg}");
    assert_eq!(
        std::fs::read(under(out.path(), &a.data().join("one.txt"))).unwrap(),
        b"written under the leaked key"
    );
    assert!(!under(out.path(), &a.data().join("two.txt")).exists());

    // Nothing references a copy under the leaked key any more (garbage
    // collection takes them; tested with the store).
    for snap in [first.snapshot_id, second.snapshot_id] {
        assert_eq!(key_ids(&dr1, snap).await, [2].into_iter().collect());
    }

    // Again: nothing left to do.
    let (r, out) = tokio::task::spawn_blocking(move || run2(k)).await.unwrap();
    assert_eq!((r.submitted, r.unchanged), (0, 2), "{out}");
    dr2.stop().await;
    dr1.stop().await;
}

/// The key IDs sealing the copies a snapshot references on `n`.
async fn key_ids(n: &Node, id: [u8; 16]) -> std::collections::BTreeSet<u32> {
    n.dr.with_store(move |s, _| {
        Ok(s.manifest(&id)
            .unwrap()
            .unwrap()
            .iter()
            .map(|p| {
                soor_core::format::parse_framed(&s.get(p).unwrap().unwrap())
                    .unwrap()
                    .key_id
            })
            .collect())
    })
    .await
    .unwrap()
}
