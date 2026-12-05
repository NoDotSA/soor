//! The agent as a real Windows service, on a disposable machine (Windows
//! Sandbox or a test VM): `soor install` makes it run as `NT SERVICE\soor`
//! in Backup Operators without the restore privilege; it backs up at
//! start (VSS, change journal), and an admin's remote restore is written
//! through the on-demand `soor-restore` service. Installs and removes
//! services: run only as an administrator, on a machine made for it:
//!
//! ```text
//! set SOOR_TEST_SERVICE=1
//! winservice.exe --ignored --nocapture
//! ```
//!
//! `soor.exe` must be next to the test program (or named by `SOOR_EXE`).
#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::print_stdout
)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use soor_dr::Listeners;
use soor_store::store::StoreConfig;
use tokio::net::TcpListener;

fn soor_exe() -> PathBuf {
    if let Ok(p) = std::env::var("SOOR_EXE") {
        return PathBuf::from(p);
    }
    let next = std::env::current_exe().unwrap().with_file_name("soor.exe");
    if next.exists() {
        return next;
    }
    PathBuf::from(env!("CARGO_BIN_EXE_soor"))
}

fn run(program: &str, args: &[&str]) -> String {
    let o = Command::new(program).args(args).output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    println!("> {program} {}\n{text}", args.join(" "));
    text
}

fn step(what: &str) {
    println!("\n=== {what}");
}

fn wait(what: &str, limit: Duration, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while start.elapsed() < limit {
        if f() {
            println!("ok: {what} ({} s)", start.elapsed().as_secs());
            return;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    panic!("timed out waiting for {what}");
}

fn uninstall() {
    for s in ["soor", "soor-restore"] {
        let _ = Command::new("sc.exe").args(["stop", s]).output();
    }
    std::thread::sleep(Duration::from_secs(3));
    for s in ["soor", "soor-restore"] {
        let _ = Command::new("sc.exe").args(["delete", s]).output();
    }
}

#[test]
#[ignore = "installs Windows services: an administrator on a disposable machine, SOOR_TEST_SERVICE=1"]
fn the_service_backs_up_as_its_account_and_restores_through_the_helper() {
    use soor_dr::admin_cli as cli;
    use soor_log::entry::types;
    if std::env::var("SOOR_TEST_SERVICE").as_deref() != Ok("1") {
        println!("skipped: set SOOR_TEST_SERVICE=1 on a disposable machine");
        return;
    }
    let exe = soor_exe();
    assert!(exe.exists(), "soor.exe not found at {}", exe.display());
    uninstall();
    let base = PathBuf::from(format!(r"C:\soortest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let data = base.join("data");
    let restore = base.join("restore");
    std::fs::create_dir_all(data.join("docs")).unwrap();
    std::fs::create_dir_all(&restore).unwrap();
    std::fs::write(data.join("docs").join("a.txt"), b"alpha").unwrap();
    std::fs::write(data.join("big.bin"), vec![7u8; 3 << 20]).unwrap();
    // Readable by Administrators and SYSTEM only: the service account
    // reads it through its backup right.
    std::fs::create_dir_all(data.join("private")).unwrap();
    std::fs::write(data.join("private").join("secret.txt"), b"secret").unwrap();
    std::fs::write(data.join("protected.txt"), b"protected").unwrap();
    for (p, how) in [
        (data.join("private"), "(OI)(CI)F"),
        (data.join("protected.txt"), "F"),
    ] {
        let (sy, ba) = (format!("*S-1-5-18:{how}"), format!("*S-1-5-32-544:{how}"));
        run(
            "icacls",
            &[p.to_str().unwrap(), "/inheritance:r", "/grant:r", &sy, &ba],
        );
        run("icacls", &[p.to_str().unwrap()]);
    }
    // The originals' permissions, read with the backup right, to compare.
    soor_agent::winrestore::enable_privileges(&["SeBackupPrivilege"]);
    let sd_file = soor_agent::secattr::security_descriptor(&data.join("protected.txt"));
    let sd_dir = soor_agent::secattr::security_descriptor(&data.join("private"));
    assert!(!sd_file.is_empty() && !sd_dir.is_empty());
    std::fs::write(
        format!(r"{}\docs\a.txt:Zone.Identifier", data.display()),
        b"[ZoneTransfer]",
    )
    .unwrap();

    step("a DR on loopback, with an admin");
    let rt = tokio::runtime::Runtime::new().unwrap();
    let dr_dir = base.join("dr");
    std::fs::create_dir_all(&dr_dir).unwrap();
    soor_dr::init(&dr_dir, soor_dr::system_now()()).unwrap();
    let (dr, peer_addr, agent_addr, admin_addr) = rt.block_on(async {
        let peers = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peers.local_addr().unwrap();
        soor_dr::cluster::init(&dr_dir, &peer_addr.to_string(), soor_dr::system_now()()).unwrap();
        let cfg = StoreConfig {
            reserve: Some(0),
            pause_at_percent: [u64::MAX; 3],
            cleanup: false,
            ..StoreConfig::default()
        };
        let (dr, _) = soor_dr::open(&dr_dir, cfg, soor_dr::system_now()).unwrap();
        let backup = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let admin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lane = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (agent_addr, admin_addr) = (backup.local_addr().unwrap(), admin.local_addr().unwrap());
        let handle = dr.clone();
        let path = dr_dir.clone();
        tokio::spawn(async move {
            soor_dr::serve_all(
                dr,
                Listeners {
                    backup,
                    agent_tls: false,
                    data: Some(lane),
                    peers: Some(peers),
                    admin: Some((admin, path)),
                },
                std::future::pending(),
            )
            .await
            .unwrap();
        });
        (handle, peer_addr, agent_addr, admin_addr)
    });
    let control = || {
        let id = soor_dr::NodeKey::load(&dr_dir).unwrap().node_id();
        rt.block_on(cli::Conn::connect(peer_addr, id)).unwrap()
    };
    let k = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let setup = rt
        .block_on(async {
            soor_dr::admin::AdminConn::connect(&dr_dir, admin_addr)
                .await
                .unwrap()
                .setup_code()
                .await
        })
        .unwrap()
        .code;
    let p = cli::admins_initialized(
        &k,
        "first",
        &ed25519_dalek::SigningKey::from_bytes(&[99; 32]),
    );
    let sig = cli::sign(&k, types::ADMINS_INITIALIZED, vec![], &p).unwrap();
    rt.block_on(control().submit(types::ADMINS_INITIALIZED, p, vec![sig], &setup, ""))
        .unwrap();

    step("the machine: configuration, key, approval");
    let cfg_path = base.join("agent.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "config_version = 1\nstate_dir = {}\ninsecure_dev = true\nsnapshot = \"auto\"\nremote_restore_targets = [{}]\n[[dr]]\naddress = \"{agent_addr}\"\n[[folder]]\npath = {}\nschedule = \"every 1m\"\n",
            common::lit(&base.join("state")),
            common::lit(&restore),
            common::lit(&data)
        ),
    )
    .unwrap();
    let cfg = cfg_path.to_str().unwrap();
    assert_eq!(
        common::soor(&["init", "--config", cfg, "--silent"], "").0,
        0
    );
    assert_eq!(common::soor(&["key", "init", "--config", cfg], "").0, 0);
    let nk = soor_core::NodeKey::load_file(&base.join("state").join("node.key")).unwrap();
    let node = nk.node_id();
    let p = prost::Message::encode_to_vec(&soor_log::pb::AgentApproved {
        node: Some(soor_core::catalogue::pb::NodeId { id: node.to_vec() }),
        public_key: nk.public_key().to_vec(),
        hostname: "sandbox".into(),
        ..Default::default()
    });
    let sig = cli::sign(&k, types::AGENT_APPROVED, vec![], &p).unwrap();
    rt.block_on(control().submit(types::AGENT_APPROVED, p, vec![sig], "", ""))
        .unwrap();

    step("VSS as an administrator (is it there at all?)");
    let vss_here = match soor_agent::vss::Shadows::create(&[PathBuf::from(r"C:\")]) {
        Ok(_) => {
            println!("VSS as an administrator: ok");
            true
        }
        Err(e) => {
            println!("VSS as an administrator: {e} (not available here: not checked)");
            false
        }
    };
    run("vssadmin", &["list", "writers"]);

    step("soor install");
    let out = run(exe.to_str().unwrap(), &["install", "--config", cfg]);
    assert!(out.contains("installed and started"), "{out}");
    let qc = run("sc.exe", &["qc", "soor"]);
    assert!(
        qc.contains(r"NT SERVICE\soor"),
        "runs as its virtual account"
    );
    let privs = run("sc.exe", &["qprivs", "soor"]);
    assert!(privs.contains("SeBackupPrivilege") && !privs.contains("SeRestorePrivilege"));
    let qr = run("sc.exe", &["qc", "soor-restore"]);
    assert!(
        qr.contains("LocalSystem") && qr.contains("DEMAND_START"),
        "{qr}"
    );
    run("sc.exe", &["qprivs", "soor-restore"]);
    run("sc.exe", &["sdshow", "soor-restore"]);
    let group = soor_agent::winrestore::account_of("S-1-5-32-551").unwrap();
    let members = run("net", &["localgroup", &group]);
    assert!(members.contains(r"NT SERVICE\soor"), "in Backup Operators");
    run("icacls", &[cfg]);

    step("the service backs up at start");
    let snaps = || {
        rt.block_on(dr.with_store(|s, _| Ok(s.list_snapshots(None).unwrap())))
            .unwrap()
    };
    let log = base.join("state").join("logs").join("soor.log");
    wait(
        "a snapshot from the service",
        Duration::from_secs(300),
        || !snaps().is_empty(),
    );
    let text = std::fs::read_to_string(&log).unwrap_or_default();
    println!("--- service log ---\n{text}\n--- end ---");
    let snap = snaps()[0].snapshot_id;

    step("a remote restore through the helper");
    let target = restore.join("job");
    let (id, p) =
        cli::restore_requested(&node, &snap, &[], target.to_str().unwrap(), "skip").unwrap();
    let sig = cli::sign(&k, types::RESTORE_REQUESTED, vec![], &p).unwrap();
    rt.block_on(control().submit(types::RESTORE_REQUESTED, p, vec![sig], "", ""))
        .unwrap();
    // The service looks for requested restores every minute.
    let state = || {
        rt.block_on(dr.with_store(move |s, _| Ok(s.cluster().unwrap().restores)))
            .unwrap()
            .get(&id)
            .map(|r| format!("{:?}", r.state))
    };
    wait("the restore to finish", Duration::from_secs(300), || {
        state().is_some_and(|s| s.starts_with("Finished"))
    });
    let st = state().unwrap();
    println!("restore: {st}");
    println!(
        "--- restore helper log ---\n{}--- end ---",
        std::fs::read_to_string(base.join("restore-helper.log")).unwrap_or_default()
    );
    run(
        "powershell",
        &[
            "-NoProfile",
            "-Command",
            "Get-WinEvent -LogName Application -MaxEvents 40 | Where-Object { $_.ProviderName -match 'VSS|soor|Application Error' } | Format-List TimeCreated,ProviderName,Id,Message",
        ],
    );
    let text = std::fs::read_to_string(&log).unwrap_or_default();
    println!("--- service log ---\n{text}\n--- end ---");
    assert!(st.contains("ok: true"), "{st}");
    let restored: Vec<PathBuf> = walk(&target);
    println!("restored: {restored:?}");
    let a = restored
        .iter()
        .find(|p| p.ends_with(Path::new("docs").join("a.txt")))
        .expect("a.txt restored");
    assert_eq!(std::fs::read(a).unwrap(), b"alpha");
    assert_eq!(
        std::fs::read(format!("{}:Zone.Identifier", a.display())).unwrap(),
        b"[ZoneTransfer]"
    );
    run("icacls", &[a.to_str().unwrap()]);
    let find = |end: &Path| {
        restored
            .iter()
            .find(|p| p.ends_with(end))
            .unwrap_or_else(|| panic!("{} not restored", end.display()))
            .clone()
    };
    let protected = find(Path::new("protected.txt"));
    let secret = find(&Path::new("private").join("secret.txt"));
    let acl = run("icacls", &[protected.to_str().unwrap()]);
    run("icacls", &[secret.parent().unwrap().to_str().unwrap()]);
    let _ = acl;
    // Owner, group and DACL exactly as they were.
    for (restored, original) in [
        (protected.clone(), &sd_file),
        (secret.parent().unwrap().to_path_buf(), &sd_dir),
    ] {
        let got = soor_agent::secattr::security_descriptor(&restored);
        assert_eq!(
            hex::encode(same_but_auto_inherit(&got)),
            hex::encode(same_but_auto_inherit(original)),
            "{}: permissions as they were",
            restored.display()
        );
    }
    // Closed again as the originals were: read as a backup program does.
    assert_eq!(read_for_backup(&protected), b"protected");
    assert_eq!(read_for_backup(&secret), b"secret");
    run("sc.exe", &["query", "soor-restore"]);

    step("a second backup reads the change journal");
    // The folder's schedule is every minute.
    let before = snaps().len();
    std::fs::write(data.join("docs").join("new.txt"), b"new").unwrap();
    wait("another snapshot", Duration::from_secs(180), || {
        snaps().len() > before
    });
    let text = std::fs::read_to_string(&log).unwrap_or_default();
    println!("--- service log ---\n{text}\n--- end ---");
    let vss_ok = !text.contains("no VSS snapshot");
    let journal_ok = !text.contains("no change journal");

    step("clean up");
    uninstall();
    let _ = std::fs::remove_dir_all(&base);
    println!(
        "\nVSS as the service account: {}",
        match (vss_here, vss_ok) {
            (false, _) => "not available on this machine",
            (true, true) => "ok",
            (true, false) => "FAILED",
        }
    );
    println!(
        "change journal on the second run: {}",
        if journal_ok { "ok" } else { "FAILED" }
    );
    assert!(
        (vss_ok || !vss_here) && journal_ok,
        "see the service log above"
    );
    println!("ALL CHECKS PASSED");
}

/// A self-relative descriptor without the auto-inheritance control bits
/// (Windows sets them itself; they are not copied by setting a
/// descriptor).
fn same_but_auto_inherit(sd: &[u8]) -> Vec<u8> {
    let mut v = sd.to_vec();
    // The control word's high byte (little-endian, bytes 2 and 3).
    if let Some(c) = v.get_mut(3) {
        // SE_DACL_AUTO_INHERIT_REQ, SE_SACL_AUTO_INHERIT_REQ,
        // SE_DACL_AUTO_INHERITED, SE_SACL_AUTO_INHERITED.
        *c &= !0x0f;
    }
    v
}

/// A file's bytes read with the backup right (the test runs as an
/// administrator).
fn read_for_backup(p: &Path) -> Vec<u8> {
    use std::io::Read;
    use std::os::windows::fs::OpenOptionsExt;
    soor_agent::winrestore::enable_privileges(&["SeBackupPrivilege"]);
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(0x0200_0000) // FILE_FLAG_BACKUP_SEMANTICS
        .open(p)
        .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    let mut v = Vec::new();
    f.read_to_end(&mut v).unwrap();
    v
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}
