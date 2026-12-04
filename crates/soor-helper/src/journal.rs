//! The change-journal service: fanotify marks on the filesystems of the
//! configured folders, answering the agent over a Unix socket.
//!
//! Before every answer the event queue is read to the end, so a change
//! made before the agent asked is always counted. Directories are reported
//! only inside configured folders.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::Duration;

use crate::changes::Changes;
use crate::events::{self, Event};
use crate::proto;
use crate::scope::Scope;
use crate::sys;

/// Most distinct directories remembered before the journal gives up
/// (positions before that point get a full listing).
const CAP: usize = 1_000_000;

pub struct Journal {
    group: File,
    /// A descriptor on each watched folder, by filesystem ID: a directory
    /// is resolved through each (folders may be different mounts of one
    /// filesystem).
    mounts: HashMap<[u8; 8], Vec<File>>,
    watched: Vec<PathBuf>,
    changes: Changes,
    scope: Scope,
}

fn instance() -> u64 {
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
    u64::from_le_bytes(b)
}

impl Journal {
    /// Marks the filesystem of every configured folder. Folders that cannot
    /// be watched (an unsupported filesystem, a Btrfs subvolume other than
    /// the top one) are reported and answered `no`.
    pub fn start(scope: Scope) -> Result<Self, String> {
        let group = sys::fanotify_init()
            .map_err(|e| format!("fanotify (needs CAP_SYS_ADMIN and Linux 5.9 or later): {e}"))?;
        let mut j = Self {
            group,
            mounts: HashMap::new(),
            watched: Vec::new(),
            changes: Changes::new(instance(), CAP),
            scope,
        };
        for f in j.scope.folders.clone() {
            // Paths are reported as the kernel resolves them; a folder
            // reached through a symbolic link would never match.
            match std::fs::canonicalize(&f.path) {
                Ok(real) if real == f.path => {}
                Ok(_) => {
                    eprintln!(
                        "not watching {}: its path goes through a symbolic link",
                        f.path.display()
                    );
                    continue;
                }
                Err(e) => {
                    eprintln!("not watching {}: {e}", f.path.display());
                    continue;
                }
            }
            let fsid = match sys::fsid(&f.path) {
                Ok(id) => id,
                Err(e) => {
                    eprintln!("not watching {}: {e}", f.path.display());
                    continue;
                }
            };
            if !j.mounts.contains_key(&fsid)
                && let Err(e) = sys::fanotify_mark_filesystem(&j.group, &f.path)
            {
                eprintln!("not watching {}: {e}", f.path.display());
                continue;
            }
            match File::open(&f.path) {
                Ok(d) => j.mounts.entry(fsid).or_default().push(d),
                Err(e) => {
                    eprintln!("not watching {}: {e}", f.path.display());
                    continue;
                }
            }
            j.watched.push(f.path.clone());
        }
        Ok(j)
    }

    pub fn watched(&self) -> &[PathBuf] {
        &self.watched
    }

    /// Reads every queued event.
    pub fn drain(&mut self) -> Result<(), String> {
        let mut buf = vec![0u8; 1 << 16];
        loop {
            match self.group.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    let evs = events::parse(buf.get(..n).unwrap_or(&[]))
                        .unwrap_or_else(|_| vec![Event::Overflow]);
                    for e in evs {
                        match e {
                            Event::Dir(key) => self.changes.record(key),
                            Event::Overflow => self.changes.overflow(),
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(format!("reading fanotify events: {e}")),
            }
        }
    }

    /// The reply lines to one request.
    pub fn answer(&mut self, line: &str) -> Vec<String> {
        if let Err(e) = self.drain() {
            self.changes.overflow();
            return vec![format!("err {}", proto::one_line(&e))];
        }
        let words: Vec<&str> = line.split(' ').collect();
        match words.as_slice() {
            ["position", rest @ ..] if !rest.is_empty() => {
                let Some(paths) = proto::paths(rest) else {
                    return vec!["err malformed path".into()];
                };
                for p in &paths {
                    let Some(f) = self.scope.folder(p) else {
                        return vec![format!(
                            "no {} is not a configured folder",
                            proto::path_hex(p)
                        )];
                    };
                    if !self.watched.contains(&f.path) {
                        return vec![format!("no {} is not watched", proto::path_hex(p))];
                    }
                }
                let (inst, seq) = self.changes.position();
                vec![format!("ok {inst:016x} {seq}")]
            }
            ["changed", inst, seq] => {
                let (Ok(inst), Ok(seq)) = (u64::from_str_radix(inst, 16), seq.parse::<u64>())
                else {
                    return vec!["err malformed position".into()];
                };
                let Some(keys) = self.changes.since(inst, seq) else {
                    return vec!["gone".into()];
                };
                let mut out = Vec::new();
                for key in keys {
                    let (Some(fsid), Some(rest)) = (events::fsid(key), key.get(8..)) else {
                        continue;
                    };
                    let Some(fds) = self.mounts.get(&fsid) else {
                        continue;
                    };
                    let mut seen = Vec::new();
                    for fd in fds {
                        // Gone since (deleted): its parent changed too.
                        let Ok(p) = sys::path_of_handle(fd, rest) else {
                            continue;
                        };
                        if self.watched.iter().any(|w| p.starts_with(w))
                            && self.scope.covers(&p)
                            && !seen.contains(&p)
                        {
                            out.push(format!("dir {}", proto::path_hex(&p)));
                            seen.push(p);
                        }
                    }
                }
                out.push("end".into());
                out
            }
            _ => vec!["err unknown request".into()],
        }
    }

    fn client(&mut self, s: UnixStream, allow: Option<u32>) {
        let uid = sys::peer_uid(s.as_raw_fd()).unwrap_or(u32::MAX);
        if uid != 0 && Some(uid) != allow {
            eprintln!("refused a connection from user {uid}");
            return;
        }
        let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(30)));
        let Ok(mut w) = s.try_clone() else { return };
        let mut r = BufReader::new(s);
        while let Ok(Some(line)) = proto::read_line(&mut r) {
            let mut reply = self.answer(&line).join("\n");
            reply.push('\n');
            if w.write_all(reply.as_bytes()).is_err() {
                return;
            }
        }
    }

    /// Serves clients one at a time, reading events in between. Only root
    /// and `allow` (the agent's user) may ask.
    pub fn serve(mut self, listener: UnixListener, allow: Option<u32>) -> Result<(), String> {
        let fds = [self.group.as_raw_fd(), listener.as_raw_fd()];
        loop {
            let ready = sys::poll_read(&fds).map_err(|e| format!("poll: {e}"))?;
            if ready.first() == Some(&true) {
                self.drain()?;
            }
            if ready.get(1) == Some(&true) {
                match listener.accept() {
                    Ok((s, _)) => self.client(s, allow),
                    Err(e) => eprintln!("accept: {e}"),
                }
            }
        }
    }
}
