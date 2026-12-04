//! Enrollment end to end: a DR serving agents over TLS, the cluster CA,
//! an agent enrolling with a code, an admin approving it, backing up, and
//! what is refused (unenrolled, wrong fingerprint, revoked).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::net::SocketAddr;

use common::{lit, soor};
use ed25519_dalek::SigningKey;
use prost::Message;
use soor_auth::ca;
use soor_dr::admin_cli as cli;
use soor_log::entry::types;
use soor_store::store::StoreConfig;
use tokio::sync::oneshot;

struct Cluster {
    rt: tokio::runtime::Runtime,
    data: tempfile::TempDir,
    agent_addr: SocketAddr,
    peer_addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
    root: Vec<u8>,
    dr: soor_dr::Dr,
}

/// A second DR that is only in the log (it joined before admins existed).
fn ghost() -> soor_core::NodeKey {
    soor_core::NodeKey::from_seed(&[77; 32])
}

fn admin() -> SigningKey {
    SigningKey::from_bytes(&[1; 32])
}

impl Cluster {
    fn node(&self) -> [u8; 32] {
        soor_dr::NodeKey::load(self.data.path()).unwrap().node_id()
    }

    fn submit(&self, kind: &str, payload: Vec<u8>, setup: &str) {
        let (addr, node) = (self.peer_addr, self.node());
        let sig = cli::sign(&admin(), kind, vec![], &payload).unwrap();
        self.rt
            .block_on(async {
                cli::Conn::connect(addr, node)
                    .await
                    .unwrap()
                    .submit(kind, payload, vec![sig], setup, "")
                    .await
            })
            .unwrap();
    }

    fn pending(&self, code: &str) -> Result<Vec<Vec<u8>>, soor_dr::Error> {
        let (addr, node) = (self.peer_addr, self.node());
        self.rt.block_on(async {
            cli::Conn::connect(addr, node)
                .await
                .unwrap()
                .pending_enroll(code, false)
                .await
        })
    }

    /// A founded DR serving agents over TLS, with an admin and a root CA.
    fn start() -> Self {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let data = tempfile::tempdir().unwrap();
        let now = soor_dr::system_now();
        soor_dr::init(data.path(), now()).unwrap();
        let (peers, backup, admin_l, data_l) = rt.block_on(async {
            (
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
                tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
            )
        });
        let peer_addr = peers.local_addr().unwrap();
        let agent_addr = backup.local_addr().unwrap();
        let admin_addr = admin_l.local_addr().unwrap();
        soor_dr::cluster::init(data.path(), &peer_addr.to_string(), now()).unwrap();
        let cfg = StoreConfig {
            reserve: Some(0),
            pause_at_percent: [u64::MAX; 3],
            cleanup: false,
            ..StoreConfig::default()
        };
        let (dr, _) = soor_dr::open(data.path(), cfg, std::sync::Arc::clone(&now)).unwrap();
        let handle = dr.clone();
        let (tx, rx) = oneshot::channel::<()>();
        let path = data.path().to_path_buf();
        let task = rt.spawn(async move {
            soor_dr::serve_all(
                dr,
                soor_dr::Listeners {
                    backup,
                    agent_tls: true,
                    data: Some(data_l),
                    peers: Some(peers),
                    admin: Some((admin_l, path)),
                },
                async {
                    let _ = rx.await;
                },
            )
            .await
            .unwrap();
        });
        let mut c = Self {
            rt,
            data,
            agent_addr,
            peer_addr,
            stop: Some(tx),
            task: Some(task),
            root: Vec::new(),
            dr: handle,
        };
        // A ghost DR joins while the DR alone decides membership.
        let joined = soor_log::pb::DrJoined {
            node: Some(soor_core::catalogue::pb::NodeId {
                id: ghost().node_id().to_vec(),
            }),
            public_key: ghost().public_key().to_vec(),
            address: "127.0.0.1:1".into(),
            immutable: false,
            placement_seed_hash: vec![],
        };
        c.rt.block_on(c.dr.with_store(move |s, now| {
            s.append_log(types::DR_JOINED, joined.encode_to_vec(), now)
                .map_err(|e| tonic::Status::internal(e.to_string()))
        }))
        .unwrap();
        // The first admin.
        let dir = c.data.path().to_path_buf();
        let setup =
            c.rt.block_on(async {
                soor_dr::admin::AdminConn::connect(&dir, admin_addr)
                    .await
                    .unwrap()
                    .setup_code()
                    .await
            })
            .unwrap()
            .code;
        let p = cli::admins_initialized(&admin(), "first", &SigningKey::from_bytes(&[99; 32]));
        c.submit(types::ADMINS_INITIALIZED, p, &setup);
        // The root CA and the DR's intermediate.
        let root_key = SigningKey::from_bytes(&[50; 32]);
        let now_ms = now();
        let cluster_id = [0u8; 16];
        let root = ca::root(&root_key, &cluster_id, now_ms).unwrap();
        let dr_key = soor_dr::NodeKey::load(c.data.path())
            .unwrap()
            .into_inner()
            .public_key();
        let inter = ca::intermediate(&root_key, &root, &dr_key, &[7], now_ms).unwrap();
        let set = soor_log::pb::RootCaSet {
            root_ca_certificate: root.clone(),
            intermediates: vec![inter],
        };
        c.submit(types::ROOT_CA_SET, set.encode_to_vec(), "");
        c.root = root;
        c
    }

    fn fingerprint(&self) -> String {
        hex::encode(ca::fingerprint(&self.root))
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(t) = self.task.take() {
            let _ = self.rt.block_on(t);
        }
    }
}

/// An agent with its own state, set up against the cluster.
struct Agent {
    dir: tempfile::TempDir,
}

impl Agent {
    fn new(c: &Cluster, fingerprint: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        std::fs::create_dir(&src).unwrap();
        std::fs::write(src.join("a.txt"), b"hello enrollment").unwrap();
        let cfg = format!(
            "config_version = 1\nstate_dir = {}\ncluster_fingerprint = \"{fingerprint}\"\nsnapshot = \"off\"\n[[dr]]\naddress = \"{}\"\n[[folder]]\npath = {}\n",
            lit(&dir.path().join("state")),
            c.agent_addr,
            lit(&src)
        );
        std::fs::write(dir.path().join("agent.toml"), cfg).unwrap();
        Self { dir }
    }

    fn cfg(&self) -> String {
        self.dir
            .path()
            .join("agent.toml")
            .to_str()
            .unwrap()
            .to_owned()
    }

    fn run(&self, args: &[&str]) -> (i32, String) {
        let mut a = args.to_vec();
        let cfg = self.cfg();
        a.extend(["--config", cfg.as_str()]);
        soor(&a, "")
    }

    fn init(&self) {
        let (code, out) = self.run(&["init", "--silent"]);
        assert_eq!(code, 0, "{out}");
        let (code, out) = self.run(&["key", "init"]);
        assert_eq!(code, 0, "{out}");
    }

    /// `soor enroll --no-wait`, returning the code it printed.
    fn enroll(&self) -> String {
        let (code, out) = self.run(&["enroll", "--no-wait"]);
        assert_eq!(code, 0, "{out}");
        let line = out
            .lines()
            .find(|l| l.starts_with("enrollment code: "))
            .expect("a code");
        line.chars().filter(char::is_ascii_digit).collect()
    }
}

#[test]
fn an_agent_enrolls_with_its_code_backs_up_and_can_be_revoked() {
    let c = Cluster::start();
    let a = Agent::new(&c, &c.fingerprint());
    a.init();
    // Not enrolled: no backup.
    let (code, _) = a.run(&["backup"]);
    assert_ne!(code, 0);
    let typed = a.enroll();
    assert_eq!(typed.len(), 8);
    // The DR derives the same code; a wrong one finds nothing.
    if typed != "00000000" {
        assert!(c.pending("00000000").is_err());
    }
    let found = c.pending(&typed).unwrap();
    assert_eq!(found.len(), 1);
    let approval = soor_log::pb::AgentApproved::decode(found[0].as_slice()).unwrap();
    let node = soor_agent::state::StateDir::open(&a.dir.path().join("state"))
        .unwrap()
        .node_key()
        .unwrap()
        .node_id();
    assert_eq!(approval.node.as_ref().unwrap().id, node.to_vec());
    c.submit(types::AGENT_APPROVED, found[0].clone(), "");
    // Approved: enrolling again fetches the certificate.
    let (code, out) = a.run(&["enroll", "--no-wait"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("certificate stored"), "{out}");
    let (code, out) = a.run(&["backup"]);
    assert_eq!(code, 0, "{out}");
    // The chunks went over the TLS data lane with the agent's certificate.
    assert!(c.dr.lane_chunks().0 > 0);
    let (code, out) = a.run(&["snapshots"]);
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains("no snapshots"), "{out}");

    // Revoked: refused at once.
    let r = soor_log::pb::AgentRevoked {
        node: approval.node,
        reason: "test".into(),
    };
    c.submit(types::AGENT_REVOKED, r.encode_to_vec(), "");
    let (code, out) = a.run(&["snapshots"]);
    assert_ne!(code, 0, "{out}");
}

#[test]
fn a_dr_outside_the_cluster_root_is_not_trusted() {
    let c = Cluster::start();
    let a = Agent::new(&c, &hex::encode([0xab; 32]));
    let (code, _) = a.run(&["init", "--silent"]);
    assert_ne!(code, 0);
}

#[test]
fn a_certificate_from_another_dr_key_is_refused() {
    // An agent holding a certificate signed by a key that is not a DR's
    // intermediate (made up by the agent itself) is refused.
    let c = Cluster::start();
    let a = Agent::new(&c, &c.fingerprint());
    a.init();
    let state = soor_agent::state::StateDir::open(&a.dir.path().join("state")).unwrap();
    let nk = state.node_key().unwrap();
    let fake = SigningKey::from_bytes(&[51; 32]);
    let fake_root = ca::root(&fake, &[0; 16], soor_agent::client::now_ms()).unwrap();
    let fake_inter = ca::intermediate(
        &fake,
        &fake_root,
        &fake.verifying_key().to_bytes(),
        &[1],
        soor_agent::client::now_ms(),
    )
    .unwrap();
    let leaf = ca::leaf(
        &fake,
        &fake_inter,
        &nk.public_key(),
        &[2],
        soor_agent::client::now_ms(),
    )
    .unwrap();
    state.save_certificate(&leaf, &fake_inter).unwrap();
    let (code, _) = a.run(&["backup"]);
    assert_ne!(code, 0);
}

#[test]
fn agents_learn_removed_drs_and_refuse_them() {
    let c = Cluster::start();
    let a = Agent::new(&c, &c.fingerprint());
    a.init();
    let state = soor_agent::state::StateDir::open(&a.dir.path().join("state")).unwrap();
    assert!(state.removed_drs().unwrap().is_empty());
    // An admin removes the ghost DR; the next handshake tells the agent.
    let removed = soor_dr::admin_cli::dr_removed(&ghost().node_id(), "compromised");
    c.submit(types::DR_REMOVED, removed, "");
    let (code, out) = a.run(&["init", "--silent"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(state.removed_drs().unwrap(), vec![ghost().node_id()]);
    // Learned again: kept once.
    let (code, _) = a.run(&["init", "--silent"]);
    assert_eq!(code, 0);
    assert_eq!(state.removed_drs().unwrap().len(), 1);
    // A DR on the list is refused even though its chain is valid.
    state.add_removed_drs(&[c.node()]).unwrap();
    let (code, _) = a.run(&["init", "--silent"]);
    assert_ne!(code, 0);
}

#[test]
fn an_enrollment_token_approves_up_to_its_limit() {
    let c = Cluster::start();
    let t = soor_auth::token::Token::generate().unwrap();
    let created = soor_log::pb::EnrollmentTokenCreated {
        token_id: t.id.to_vec(),
        public_key: t.public_key().to_vec(),
        max_uses: 1,
        expires_ms: soor_agent::client::now_ms() + 3_600_000,
        default_settings: vec![],
        name: "rollout".into(),
    };
    c.submit(types::ENROLLMENT_TOKEN_CREATED, created.encode_to_vec(), "");
    let token = t.encode();
    let a = Agent::new(&c, &c.fingerprint());
    a.init();
    let (code, out) = a.run(&["enroll", "--token", token.as_str()]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("approved with the enrollment token"), "{out}");
    let (code, out) = a.run(&["backup"]);
    assert_eq!(code, 0, "{out}");
    // Used up.
    let b = Agent::new(&c, &c.fingerprint());
    b.init();
    let (code, _) = b.run(&["enroll", "--token", token.as_str()]);
    assert_ne!(code, 0);
    // A malformed or foreign token.
    let (code, _) = b.run(&["enroll", "--token", "soortk1-AAAA"]);
    assert_ne!(code, 0);
    let foreign = soor_auth::token::Token::generate().unwrap().encode();
    let (code, _) = b.run(&["enroll", "--token", foreign.as_str()]);
    assert_ne!(code, 0);
}

#[test]
fn a_successor_takes_over_the_snapshots_and_series_of_the_old_machine() {
    let c = Cluster::start();
    // The old machine, enrolled and backed up.
    let old = Agent::new(&c, &c.fingerprint());
    old.init();
    let code = old.enroll();
    let p = c.pending(&code).unwrap();
    c.submit(types::AGENT_APPROVED, p[0].clone(), "");
    assert_eq!(old.run(&["enroll", "--no-wait"]).0, 0);
    let (code, out) = old.run(&["backup"]);
    assert_eq!(code, 0, "{out}");
    let old_state = soor_agent::state::StateDir::open(&old.dir.path().join("state")).unwrap();
    let old_node = old_state.node_key().unwrap().node_id();
    // The new machine shares the master key and enrolls; the admin approves
    // it as the successor.
    let new = Agent::new(&c, &c.fingerprint());
    let (code, out) = new.run(&["init", "--silent"]);
    assert_eq!(code, 0, "{out}");
    let key = old.dir.path().join("state").join("keyfile.soor");
    let (code, out) = new.run(&["key", "import", "--from", key.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
    let code = new.enroll();
    let p = c.pending(&code).unwrap();
    let a = soor_log::pb::AgentApproved::decode(p[0].as_slice()).unwrap();
    let s = soor_log::pb::AgentSucceeded {
        old_node: Some(soor_core::catalogue::pb::NodeId {
            id: old_node.to_vec(),
        }),
        node: a.node,
        public_key: a.public_key,
        hostname: a.hostname,
        reason: "replaced".into(),
    };
    c.submit(types::AGENT_SUCCEEDED, s.encode_to_vec(), "");
    let (code, out) = new.run(&["enroll", "--no-wait"]);
    assert_eq!(code, 0, "{out}");
    let new_state = soor_agent::state::StateDir::open(&new.dir.path().join("state")).unwrap();
    assert_eq!(new_state.lineage().unwrap(), Some(old_node));
    // It sees the old machine's snapshot, and its own backup continues
    // the same series.
    let (code, out) = new.run(&["snapshots"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(out.lines().count(), 1, "{out}");
    let (code, out) = new.run(&["backup"]);
    assert_eq!(code, 0, "{out}");
    let snaps =
        c.rt.block_on(c.dr.with_store(|s, _| {
            s.list_snapshots(None)
                .map_err(|e| tonic::Status::internal(e.to_string()))
        }))
        .unwrap();
    assert_eq!(snaps.len(), 2);
    assert_eq!(snaps[0].series_id, snaps[1].series_id);
    // The old machine is revoked.
    let (code, _) = old.run(&["snapshots"]);
    assert_ne!(code, 0);
}

#[test]
fn the_data_lane_runs_over_quic_with_the_agents_certificate() {
    let c = Cluster::start();
    let a = Agent::new(&c, &c.fingerprint());
    a.init();
    let typed = a.enroll();
    let found = c.pending(&typed).unwrap();
    c.submit(types::AGENT_APPROVED, found[0].clone(), "");
    let (code, out) = a.run(&["enroll", "--no-wait"]);
    assert_eq!(code, 0, "{out}");
    let cfg = std::fs::read_to_string(a.cfg()).unwrap();
    std::fs::write(
        a.cfg(),
        format!("transport = \"quic\"\nlane_streams = 3\n{cfg}"),
    )
    .unwrap();
    std::fs::write(a.dir.path().join("src/big.bin"), vec![7u8; 3_000_000]).unwrap();
    let before = c.dr.lane_chunks();
    let (code, out) = a.run(&["backup"]);
    assert_eq!(code, 0, "{out}");
    let after = c.dr.lane_chunks();
    assert!(after.0 > before.0, "chunks went over QUIC");
    let target = tempfile::tempdir().unwrap();
    let (code, out) = a.run(&[
        "restore",
        "--snapshot",
        "latest",
        "--target",
        target.path().to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("0 failed"), "{out}");
    assert!(c.dr.lane_chunks().1 > after.1, "and came back over it");
}
