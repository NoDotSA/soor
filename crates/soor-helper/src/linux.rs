//! The helper programs on Linux.

use std::fs::File;
use std::io::{BufReader, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use soor_helper::journal::Journal;
use soor_helper::mountinfo::{self, Mount};
use soor_helper::scope::{self, Scope};
use soor_helper::snapshot::{self, Host};
use soor_helper::sys;

const USAGE: &str = "usage:
  soor-helper journal  --config FILE [--socket PATH] [--allow-user USER]
  soor-helper snapshot --config FILE [--socket PATH] [--allow-user USER] [--mount-dir DIR]";

struct Args {
    role: String,
    config: PathBuf,
    socket: Option<PathBuf>,
    allow: Option<u32>,
    mount_dir: PathBuf,
}

/// A user name or number from /etc/passwd.
fn uid_of(user: &str) -> Option<u32> {
    if let Ok(n) = user.parse() {
        return Some(n);
    }
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next()? == user).then_some(())?;
        f.nth(1)?.parse().ok()
    })
}

fn args() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let role = it.next().ok_or(USAGE)?;
    let mut config = None;
    let mut socket = None;
    let mut allow = None;
    let mut mount_dir = PathBuf::from("/run/soor/snapshots");
    while let Some(a) = it.next() {
        let mut val = || it.next().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--config" => config = Some(PathBuf::from(val()?)),
            "--socket" => socket = Some(PathBuf::from(val()?)),
            "--allow-user" => {
                let u = val()?;
                allow = Some(uid_of(&u).ok_or_else(|| format!("unknown user {u}"))?);
            }
            "--mount-dir" => mount_dir = PathBuf::from(val()?),
            _ => return Err(format!("unknown argument {a}\n{USAGE}")),
        }
    }
    Ok(Args {
        role,
        config: config.ok_or_else(|| format!("--config is required\n{USAGE}"))?,
        socket,
        allow,
        mount_dir,
    })
}

fn listen(path: &Path) -> Result<UnixListener, String> {
    let _ = std::fs::remove_file(path);
    let l = UnixListener::bind(path).map_err(|e| format!("{}: {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(l)
}

pub fn main() -> ExitCode {
    let a = match args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let scope = match scope::load(&a.config) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("refusing to start: {e}");
            return ExitCode::from(2);
        }
    };
    let r = match a.role.as_str() {
        "journal" => journal(&a, scope),
        "snapshot" => snapshots(&a, &scope),
        _ => Err(USAGE.to_owned()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn journal(a: &Args, scope: Scope) -> Result<(), String> {
    let listener = match &a.socket {
        Some(p) => listen(p)?,
        None => sys::systemd_listener().ok_or("no --socket and no socket from systemd")?,
    };
    let j = Journal::start(scope)?;
    eprintln!("watching {} folder(s)", j.watched().len());
    j.serve(listener, a.allow)
}

fn snapshots(a: &Args, scope: &Scope) -> Result<(), String> {
    match &a.socket {
        Some(p) => {
            let listener = listen(p)?;
            for s in listener.incoming() {
                let Ok(s) = s else { continue };
                let (scope, a_allow, dir) = (scope.clone(), a.allow, a.mount_dir.clone());
                std::thread::spawn(move || {
                    if let Err(e) = connection(&s, &scope, a_allow, &dir) {
                        eprintln!("{e}");
                    }
                });
            }
            Ok(())
        }
        None => {
            // systemd Accept=yes: the connection is standard input and
            // output.
            let stdin = std::io::stdin();
            let uid = sys::peer_uid(stdin.as_raw_fd()).map_err(|e| format!("not a socket: {e}"))?;
            if uid != 0 && Some(uid) != a.allow {
                return Err(format!("refused a connection from user {uid}"));
            }
            let mut input = stdin.lock();
            let mut out = std::io::stdout().lock();
            run_session(scope, &a.mount_dir, &mut input, &mut out)
        }
    }
}

fn connection(s: &UnixStream, scope: &Scope, allow: Option<u32>, dir: &Path) -> Result<(), String> {
    let uid = sys::peer_uid(s.as_raw_fd()).map_err(|e| e.to_string())?;
    if uid != 0 && Some(uid) != allow {
        return Err(format!("refused a connection from user {uid}"));
    }
    let mut w = s.try_clone().map_err(|e| e.to_string())?;
    let mut r = BufReader::new(s.try_clone().map_err(|e| e.to_string())?);
    run_session(scope, dir, &mut r, &mut w)
}

fn session_id() -> String {
    let mut b = [0u8; 8];
    if File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .is_err()
    {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        b = (u64::try_from(t & u128::from(u64::MAX)).unwrap_or(0) ^ u64::from(std::process::id()))
            .to_le_bytes();
    }
    hex::encode(b)
}

fn run_session(
    scope: &Scope,
    dir: &Path,
    input: &mut dyn std::io::BufRead,
    out: &mut dyn std::io::Write,
) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755));
    let id = session_id();
    let lock_path = dir.join(format!("{id}.lock"));
    let lock = File::create(&lock_path).map_err(|e| format!("{}: {e}", lock_path.display()))?;
    if !sys::try_lock(&lock).map_err(|e| e.to_string())? {
        return Err("session lock is taken".into());
    }
    let mut host = System {
        dir: dir.to_path_buf(),
    };
    for e in snapshot::remove_leftovers(&mut host, scope, dir) {
        eprintln!("removing a leftover snapshot failed: {e}");
    }
    let r = snapshot::session(&mut host, scope, dir, &id, input, out);
    drop(lock);
    let _ = std::fs::remove_file(&lock_path);
    r
}

/// The real system.
struct System {
    dir: PathBuf,
}

impl Host for System {
    fn run(&mut self, program: &str, args: &[String]) -> Result<String, String> {
        let out = std::process::Command::new(program)
            .args(args)
            .env(
                "PATH",
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            )
            .env("LC_ALL", "C")
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("{program}: {e}"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(format!(
                "{program} {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }

    fn mounts(&mut self) -> Result<Vec<Mount>, String> {
        mountinfo::current()
    }

    fn subvolume_root(&mut self, path: &Path) -> Result<PathBuf, String> {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut root = path.to_path_buf();
        while let Some(parent) = root.parent() {
            match std::fs::metadata(parent) {
                Ok(pm) if pm.dev() == m.dev() => root = parent.to_path_buf(),
                _ => break,
            }
        }
        let rm = std::fs::metadata(&root).map_err(|e| format!("{}: {e}", root.display()))?;
        // Every Btrfs subvolume root is inode 256.
        if rm.ino() != 256 {
            return Err(format!(
                "{}: could not find the Btrfs subvolume holding it",
                path.display()
            ));
        }
        Ok(root)
    }

    fn make_dir(&mut self, path: &Path) -> Result<(), String> {
        std::fs::create_dir_all(path).map_err(|e| format!("{}: {e}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    fn remove_dir(&mut self, path: &Path) {
        let _ = std::fs::remove_dir(path);
    }

    fn list(&mut self, path: &Path) -> Vec<String> {
        std::fs::read_dir(path)
            .map(|rd| {
                rd.filter_map(|e| e.ok()?.file_name().into_string().ok())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn held(&mut self, id: &str) -> bool {
        let p = self.dir.join(format!("{id}.lock"));
        let Ok(f) = std::fs::OpenOptions::new().read(true).write(true).open(&p) else {
            return false;
        };
        match sys::try_lock(&f) {
            Ok(true) => {
                let _ = std::fs::remove_file(&p);
                false
            }
            _ => true,
        }
    }
}
