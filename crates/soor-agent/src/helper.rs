//! The agent's side of the Linux helpers (see the `soor-helper` crate):
//! the change journal, filesystem snapshots and hooks, over local sockets.

use std::io::{BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use soor_helper::proto;

struct Conn {
    r: BufReader<UnixStream>,
    w: UnixStream,
}

impl Conn {
    fn open(socket: &Path, timeout: Duration) -> Result<Self, String> {
        let s = UnixStream::connect(socket).map_err(|e| format!("{}: {e}", socket.display()))?;
        s.set_read_timeout(Some(timeout))
            .map_err(|e| e.to_string())?;
        s.set_write_timeout(Some(timeout))
            .map_err(|e| e.to_string())?;
        Ok(Self {
            w: s.try_clone().map_err(|e| e.to_string())?,
            r: BufReader::new(s),
        })
    }

    fn send(&mut self, line: &str) -> Result<(), String> {
        self.w
            .write_all(format!("{line}\n").as_bytes())
            .map_err(|e| format!("helper: {e}"))
    }

    fn line(&mut self) -> Result<String, String> {
        proto::read_line(&mut self.r)
            .map_err(|e| format!("helper: {e}"))?
            .ok_or_else(|| "the helper closed the connection".to_owned())
    }
}

fn hex_paths(paths: &[&Path]) -> String {
    paths
        .iter()
        .map(|p| proto::path_hex(p))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The change journal's position, when it watches every one of `folders`.
pub fn position(socket: &Path, folders: &[&Path]) -> Result<(u64, u64), String> {
    let mut c = Conn::open(socket, Duration::from_secs(60))?;
    c.send(&format!("position {}", hex_paths(folders)))?;
    let l = c.line()?;
    match l.split(' ').collect::<Vec<_>>().as_slice() {
        ["ok", inst, seq] => Ok((
            u64::from_str_radix(inst, 16).map_err(|_| "malformed position")?,
            seq.parse().map_err(|_| "malformed position")?,
        )),
        _ => Err(l),
    }
}

/// Directories changed since a position; `None` when it cannot be answered.
pub fn changed(socket: &Path, instance: u64, seq: u64) -> Result<Option<Vec<PathBuf>>, String> {
    let mut c = Conn::open(socket, Duration::from_secs(300))?;
    c.send(&format!("changed {instance:016x} {seq}"))?;
    let mut dirs = Vec::new();
    loop {
        let l = c.line()?;
        if l == "end" {
            return Ok(Some(dirs));
        }
        if l == "gone" {
            return Ok(None);
        }
        let p = l
            .strip_prefix("dir ")
            .and_then(proto::hex_path)
            .ok_or(l.clone())?;
        dirs.push(p);
    }
}

/// Snapshots held by the snapshot helper while this lives; removed when it
/// is dropped (or if the agent dies, when the connection closes).
pub struct Snapshots {
    conn: Conn,
}

/// Snapshots, where to read each folder, and paths to leave out.
pub type Taken = (Snapshots, Vec<(PathBuf, PathBuf)>, Vec<PathBuf>);

impl Snapshots {
    pub fn take(socket: &Path, folders: &[&Path]) -> Result<Taken, String> {
        // Creating LVM snapshots can take a while.
        let mut conn = Conn::open(socket, Duration::from_secs(600))?;
        conn.send(&format!("snapshot {}", hex_paths(folders)))?;
        let mut map = Vec::new();
        let mut exclude = Vec::new();
        loop {
            let l = conn.line()?;
            let w: Vec<&str> = l.split(' ').collect();
            match w.as_slice() {
                ["ready"] => break,
                ["exclude", p] => exclude.push(proto::hex_path(p).ok_or("malformed path")?),
                ["map", a, b] => map.push((
                    proto::hex_path(a).ok_or("malformed path")?,
                    proto::hex_path(b).ok_or("malformed path")?,
                )),
                _ => return Err(l.strip_prefix("no ").unwrap_or(&l).to_owned()),
            }
        }
        Ok((Self { conn }, map, exclude))
    }

    /// Whether the snapshots are still whole (an LVM snapshot can run out
    /// of space while it is read).
    pub fn check(&mut self) -> Result<(), String> {
        self.conn.send("check")?;
        let l = self.conn.line()?;
        if l == "ok" {
            Ok(())
        } else {
            Err(l.strip_prefix("invalid ").unwrap_or(&l).to_owned())
        }
    }
}

impl Drop for Snapshots {
    fn drop(&mut self) {
        if self.conn.send("done").is_ok() {
            match self.conn.line() {
                Ok(l) if l == "removed" => {}
                Ok(l) => tracing::error!(reply = %l, "alert: removing a snapshot failed"),
                Err(e) => tracing::error!(error = %e, "alert: removing a snapshot failed"),
            }
        }
    }
}

/// A group's hooks run by the hook helper (as root, only those named in
/// the configuration). Its post hooks run at `end`, or if this is dropped
/// or the agent dies, when the connection closes.
pub struct HookSession {
    conn: Conn,
}

impl HookSession {
    /// Starts a session for a group's folders; `None` when no hook helper
    /// is installed (the agent then runs hooks itself).
    pub fn begin(socket: &Path, priority: &str, folders: &[&Path]) -> Result<Option<Self>, String> {
        let s = match UnixStream::connect(socket) {
            Ok(s) => s,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(format!("{}: {e}", socket.display())),
        };
        // Hooks may run for their whole timeout (hours at most).
        let timeout = Some(Duration::from_secs(6 * 3600));
        s.set_read_timeout(timeout).map_err(|e| e.to_string())?;
        s.set_write_timeout(timeout).map_err(|e| e.to_string())?;
        let mut conn = Conn {
            w: s.try_clone().map_err(|e| e.to_string())?,
            r: BufReader::new(s),
        };
        conn.send(&format!("begin {priority} {}", hex_paths(folders)))?;
        let l = conn.line()?;
        if l != "ok" {
            return Err(l.strip_prefix("no ").unwrap_or(&l).to_owned());
        }
        Ok(Some(Self { conn }))
    }

    /// Runs a folder's pre hook.
    pub fn pre(&mut self, folder: &Path) -> Result<(), String> {
        self.conn
            .send(&format!("pre {}", proto::path_hex(folder)))?;
        let l = self.conn.line()?;
        if l == "ok" {
            Ok(())
        } else {
            Err(l.strip_prefix("failed ").unwrap_or(&l).to_owned())
        }
    }

    /// Runs the post hooks; their failures.
    pub fn end(mut self) -> Vec<String> {
        if let Err(e) = self.conn.send("end") {
            return vec![e];
        }
        match self.conn.line() {
            Ok(l) if l == "ok" => Vec::new(),
            Ok(l) => vec![l.strip_prefix("failed ").unwrap_or(&l).to_owned()],
            Err(e) => vec![e],
        }
    }
}
