//! A DR running in-process on loopback, and config-file helpers.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use soor_store::store::StoreConfig;
use tokio::sync::oneshot;

pub struct TestDr {
    pub addr: String,
    /// Added to the DR's clock, in milliseconds.
    pub offset: Arc<AtomicI64>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    pub dir: Option<tempfile::TempDir>,
    /// The running DR (for direct store access in tests).
    pub dr: soor_dr::Dr,
}

impl TestDr {
    /// A DR that never deletes snapshots (retention off), so tests can
    /// count every snapshot they made.
    pub fn start(offset_ms: i64) -> Self {
        Self::start_in(tempfile::tempdir().unwrap(), offset_ms)
    }

    /// A DR applying retention.
    pub fn start_with_cleanup() -> Self {
        Self::start_custom(tempfile::tempdir().unwrap(), "127.0.0.1:0", |c| {
            c.cleanup = true;
        })
    }

    /// Starts a DR on an existing data directory (for restarts).
    pub fn start_in(dir: tempfile::TempDir, offset_ms: i64) -> Self {
        Self::start_on(dir, offset_ms, "127.0.0.1:0")
    }

    /// Starts a DR listening on `listen` (to come back on the same port).
    pub fn start_on(dir: tempfile::TempDir, offset_ms: i64, listen: &str) -> Self {
        Self::start_with(dir, offset_ms, listen, |_| {})
    }

    /// A DR whose store settings `f` adjusts (retention off by default).
    pub fn start_custom(
        dir: tempfile::TempDir,
        listen: &str,
        f: impl FnOnce(&mut StoreConfig),
    ) -> Self {
        Self::start_with(dir, 0, listen, f)
    }

    fn start_with(
        dir: tempfile::TempDir,
        offset_ms: i64,
        listen: &str,
        f: impl FnOnce(&mut StoreConfig),
    ) -> Self {
        let listen = listen.to_owned();
        let offset = Arc::new(AtomicI64::new(offset_ms));
        let o = Arc::clone(&offset);
        let now: soor_dr::Now = Arc::new(move || {
            (soor_agent::client::now_ms() as i64 + o.load(Ordering::SeqCst)) as u64
        });
        if !soor_dr::NodeKey::path(dir.path()).exists() {
            soor_dr::init(dir.path(), now()).unwrap();
        }
        let mut cfg = StoreConfig {
            reserve: Some(0), // independent of the host disk's fill
            pause_at_percent: [u64::MAX; 3],
            cleanup: false,
            ..StoreConfig::default()
        };
        f(&mut cfg);
        let (dr, _) = soor_dr::open(dir.path(), cfg, now).unwrap();
        let handle = dr.clone();
        let (addr_tx, addr_rx) = std::sync::mpsc::channel();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async move {
                let l = tokio::net::TcpListener::bind(listen.as_str())
                    .await
                    .unwrap();
                addr_tx.send(l.local_addr().unwrap().to_string()).unwrap();
                // With a data lane: backups and restores in tests use it
                // (falling back to gRPC as they would anywhere).
                let data = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                soor_dr::serve_all(
                    dr,
                    soor_dr::Listeners {
                        backup: l,
                        agent_tls: false,
                        data: Some(data),
                        peers: None,
                        admin: None,
                    },
                    async {
                        let _ = stop_rx.await;
                    },
                )
                .await
                .unwrap();
            });
        });
        let addr = addr_rx.recv().unwrap();
        Self {
            addr,
            offset,
            stop: Some(stop_tx),
            thread: Some(thread),
            dir: Some(dir),
            dr: handle,
        }
    }

    /// Stops the server and hands back its data directory for a restart.
    pub fn stop(mut self) -> tempfile::TempDir {
        self.halt();
        self.dir.take().unwrap()
    }

    fn halt(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
    }
}

impl Drop for TestDr {
    fn drop(&mut self) {
        self.halt();
    }
}

/// TOML string literal for a path.
pub fn lit(p: &Path) -> String {
    format!("{:?}", p.to_str().unwrap())
}

/// Writes an agent config with its state under `dir`; returns its path.
pub fn write_config(dir: &Path, drs: &[&str], folders: &str) -> PathBuf {
    let mut s = format!(
        "config_version = 1\nstate_dir = {}\ninsecure_dev = true\nsnapshot = \"off\"\n",
        lit(&dir.join("state"))
    );
    for d in drs {
        s.push_str(&format!("[[dr]]\naddress = \"{d}\"\n"));
    }
    s.push_str(folders);
    let p = dir.join("agent.toml");
    std::fs::write(&p, s).unwrap();
    p
}

/// Runs the CLI with `input` on stdin; returns (exit code, stdout).
/// What `soor key ...` reads when a test passes no input: the key file
/// passphrase, twice (new passphrases are confirmed).
pub const KEY_INPUT: &str = "test key passphrase
test key passphrase
";

pub fn soor(args: &[&str], input: &str) -> (i32, String) {
    let input = if input.is_empty() && args.first() == Some(&"key") {
        KEY_INPUT
    } else {
        input
    };
    let mut argv = vec!["soor"];
    argv.extend_from_slice(args);
    let mut out = Vec::new();
    let code = soor_agent::cli::run_io(argv, &mut input.as_bytes(), &mut out);
    (code, String::from_utf8(out).unwrap())
}
