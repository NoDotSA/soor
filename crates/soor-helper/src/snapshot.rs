//! Filesystem snapshots for a backup run: LVM (classic and thin), ZFS and
//! Btrfs, chosen from the filesystem each folder is on.
//!
//! Snapshots are named `soor-<id>` with one random ID per session. A
//! session holds an exclusive lock on `<mount dir>/<id>.lock` while it
//! lives; snapshots whose session lock is not held are leftovers of a
//! helper that died and are removed when the next session starts.
//!
//! - LVM: `lvcreate --snapshot` of the logical volume (20% of the origin's
//!   size, or all free space when that does not fit; thin volumes take no
//!   size), mounted read-only under the mount directory. A classic snapshot
//!   that fills up becomes invalid; `check` reports it and the run fails.
//! - ZFS: one atomic `zfs snapshot` for all datasets, read through
//!   `<mountpoint>/.zfs/snapshot/soor-<id>`.
//! - Btrfs: `btrfs subvolume snapshot -r` of the subvolume holding the
//!   folder into `<subvolume>/.soor-snapshots/soor-<id>`; that directory
//!   is excluded from backups.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use crate::mountinfo::{self, Mount};
use crate::proto;
use crate::scope::Scope;

/// Where the helper meets the system. `System` on Linux; tests use fakes.
pub trait Host {
    /// Runs a program; its standard output, or an error with its message.
    fn run(&mut self, program: &str, args: &[String]) -> Result<String, String>;
    fn mounts(&mut self) -> Result<Vec<Mount>, String>;
    /// The root of the Btrfs subvolume holding a path.
    fn subvolume_root(&mut self, path: &Path) -> Result<PathBuf, String>;
    /// Creates a directory only root can enter (and its parents).
    fn make_dir(&mut self, path: &Path) -> Result<(), String>;
    fn remove_dir(&mut self, path: &Path);
    /// Names in a directory (empty when it does not exist).
    fn list(&mut self, path: &Path) -> Vec<String>;
    /// Whether a live session holds this ID's lock.
    fn held(&mut self, id: &str) -> bool;
}

/// Directory name for Btrfs snapshots inside a subvolume.
pub const BTRFS_DIR: &str = ".soor-snapshots";

/// How one filesystem is snapshotted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Backend {
    Btrfs {
        subvolume: PathBuf,
    },
    Zfs {
        dataset: String,
        mountpoint: PathBuf,
    },
    Lvm {
        device: String,
        mountpoint: PathBuf,
        fstype: String,
    },
}

/// One snapshot taken, and how to remove it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Taken {
    Btrfs { path: PathBuf },
    Zfs { name: String },
    Lvm { lv: String, mount: PathBuf },
}

pub fn name(id: &str) -> String {
    format!("soor-{id}")
}

fn is_id(s: &str) -> bool {
    s.len() == 16
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// The ID in a snapshot name.
fn id_of(name: &str) -> Option<&str> {
    name.strip_prefix("soor-").filter(|id| is_id(id))
}

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// The snapshot method for a folder's filesystem.
pub fn backend_of(host: &mut dyn Host, mounts: &[Mount], path: &Path) -> Result<Backend, String> {
    let m = mountinfo::containing(mounts, path)
        .ok_or_else(|| format!("{}: no mount found", path.display()))?;
    match m.fstype.as_str() {
        "btrfs" => Ok(Backend::Btrfs {
            subvolume: host.subvolume_root(path)?,
        }),
        "zfs" if m.root == Path::new("/") => Ok(Backend::Zfs {
            dataset: m.source.clone(),
            mountpoint: m.mountpoint.clone(),
        }),
        "ext2" | "ext3" | "ext4" | "xfs"
            if m.root == Path::new("/")
                && (m.source.starts_with("/dev/mapper/") || m.source.starts_with("/dev/dm-")) =>
        {
            Ok(Backend::Lvm {
                device: m.source.clone(),
                mountpoint: m.mountpoint.clone(),
                fstype: m.fstype.clone(),
            })
        }
        other => Err(format!(
            "{}: no snapshot method for {other} on {} (LVM, ZFS and Btrfs are supported)",
            path.display(),
            m.source
        )),
    }
}

/// Snapshots of one session.
pub struct Snapshots {
    id: String,
    taken: Vec<Taken>,
    /// (original folder, where to read it).
    pub map: Vec<(PathBuf, PathBuf)>,
    /// Paths of the live filesystems to leave out of backups.
    pub exclude: Vec<PathBuf>,
}

/// `vg` and `lv` names of an LVM device, and whether it is thin.
fn lv_of(host: &mut dyn Host, device: &str) -> Result<(String, String, bool), String> {
    let out = host.run(
        "lvs",
        &[
            "--noheadings".into(),
            "--separator".into(),
            "|".into(),
            "-o".into(),
            "vg_name,lv_name,lv_attr".into(),
            device.into(),
        ],
    )?;
    let line = out
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    let f: Vec<&str> = line.split('|').collect();
    match f.as_slice() {
        [vg, lv, attr] if !vg.is_empty() && !lv.is_empty() => {
            Ok(((*vg).to_owned(), (*lv).to_owned(), attr.starts_with('V')))
        }
        _ => Err(format!("{device} is not an LVM logical volume")),
    }
}

impl Snapshots {
    /// Snapshots the filesystems of `folders`, each of which must be a
    /// configured folder whose snapshots are not off.
    pub fn take(
        host: &mut dyn Host,
        scope: &Scope,
        mount_dir: &Path,
        id: &str,
        folders: &[PathBuf],
    ) -> Result<Self, String> {
        let mut snaps = Self {
            id: id.to_owned(),
            taken: Vec::new(),
            map: Vec::new(),
            exclude: Vec::new(),
        };
        match snaps.take_inner(host, scope, mount_dir, folders) {
            Ok(()) => Ok(snaps),
            Err(e) => {
                snaps.remove(host);
                Err(e)
            }
        }
    }

    fn take_inner(
        &mut self,
        host: &mut dyn Host,
        scope: &Scope,
        mount_dir: &Path,
        folders: &[PathBuf],
    ) -> Result<(), String> {
        let mounts = host.mounts()?;
        let mut plan: Vec<(PathBuf, Backend)> = Vec::new();
        for f in folders {
            let conf = scope.folder(f).filter(|c| c.snapshot).ok_or_else(|| {
                format!("{} is not a configured folder with snapshots", f.display())
            })?;
            plan.push((conf.path.clone(), backend_of(host, &mounts, &conf.path)?));
        }
        let mut backends: Vec<Backend> = Vec::new();
        for (_, b) in &plan {
            if !backends.contains(b) {
                backends.push(b.clone());
            }
        }
        let snap = name(&self.id);
        // ZFS: every dataset in one atomic command.
        let datasets: Vec<String> = backends
            .iter()
            .filter_map(|b| match b {
                Backend::Zfs { dataset, .. } => Some(format!("{dataset}@{snap}")),
                _ => None,
            })
            .collect();
        if !datasets.is_empty() {
            let mut args = vec!["snapshot".to_owned()];
            args.extend(datasets.iter().cloned());
            host.run("zfs", &args)?;
            self.taken
                .extend(datasets.into_iter().map(|name| Taken::Zfs { name }));
        }
        let mut frozen: Vec<(Backend, PathBuf)> = Vec::new();
        for (n, b) in backends.iter().enumerate() {
            let at = match b {
                Backend::Zfs { mountpoint, .. } => mountpoint.join(".zfs/snapshot").join(&snap),
                Backend::Btrfs { subvolume } => {
                    let dir = subvolume.join(BTRFS_DIR);
                    host.make_dir(&dir)?;
                    let dest = dir.join(&snap);
                    host.run(
                        "btrfs",
                        &[
                            "subvolume".into(),
                            "snapshot".into(),
                            "-r".into(),
                            s(subvolume),
                            s(&dest),
                        ],
                    )?;
                    self.taken.push(Taken::Btrfs { path: dest.clone() });
                    self.exclude.push(dir);
                    dest
                }
                Backend::Lvm { device, fstype, .. } => {
                    let (vg, lv, thin) = lv_of(host, device)?;
                    let origin = format!("{vg}/{lv}");
                    let mut args = vec![
                        "--snapshot".to_owned(),
                        "--name".into(),
                        snap.clone(),
                        "--permission".into(),
                        "r".into(),
                    ];
                    if thin {
                        args.extend(["--setactivationskip".into(), "n".into()]);
                        args.push(origin);
                        host.run("lvcreate", &args)?;
                    } else {
                        let mut first = args.clone();
                        first.extend(["--extents".into(), "20%ORIGIN".into(), origin.clone()]);
                        if host.run("lvcreate", &first).is_err() {
                            args.extend(["--extents".into(), "100%FREE".into(), origin]);
                            host.run("lvcreate", &args)?;
                        }
                    }
                    let lvname = format!("{vg}/{snap}");
                    let mount = mount_dir.join(format!("{}-{n}", self.id));
                    self.taken.push(Taken::Lvm {
                        lv: lvname,
                        mount: PathBuf::new(),
                    });
                    host.make_dir(&mount)?;
                    let mut opts = "ro,nodev,nosuid,noexec".to_owned();
                    match fstype.as_str() {
                        "xfs" => opts.push_str(",nouuid,norecovery"),
                        "ext3" | "ext4" => opts.push_str(",noload"),
                        _ => {}
                    }
                    host.run(
                        "mount",
                        &[
                            "-t".into(),
                            fstype.clone(),
                            "-o".into(),
                            opts,
                            format!("/dev/{vg}/{snap}"),
                            s(&mount),
                        ],
                    )?;
                    if let Some(Taken::Lvm { mount: m, .. }) = self.taken.last_mut() {
                        *m = mount.clone();
                    }
                    mount
                }
            };
            frozen.push((b.clone(), at));
        }
        for (folder, b) in plan {
            let Some((_, at)) = frozen.iter().find(|(fb, _)| *fb == b) else {
                continue;
            };
            let base = match &b {
                Backend::Btrfs { subvolume } => subvolume,
                Backend::Zfs { mountpoint, .. } | Backend::Lvm { mountpoint, .. } => mountpoint,
            };
            let rest = folder.strip_prefix(base).unwrap_or(Path::new(""));
            self.map.push((folder.clone(), at.join(rest)));
        }
        Ok(())
    }

    /// Whether every snapshot is still usable.
    pub fn check(&self, host: &mut dyn Host) -> Result<(), String> {
        for t in &self.taken {
            if let Taken::Lvm { lv, .. } = t {
                let out = host
                    .run(
                        "lvs",
                        &[
                            "--noheadings".into(),
                            "-o".into(),
                            "lv_attr".into(),
                            lv.clone(),
                        ],
                    )
                    .map_err(|e| format!("{lv}: {e}"))?;
                let attr = out.trim();
                // Fifth attribute: I = invalid snapshot, S = invalid and
                // suspended (it ran out of space).
                if matches!(attr.chars().nth(4), Some('I' | 'S')) || attr.is_empty() {
                    return Err(format!(
                        "the LVM snapshot {lv} became invalid (it ran out of space); give the volume group more free space"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Removes every snapshot; the errors, if any.
    pub fn remove(&mut self, host: &mut dyn Host) -> Vec<String> {
        let mut errors = Vec::new();
        for t in self.taken.drain(..).rev() {
            if let Err(e) = remove_one(host, &t) {
                errors.push(e);
            }
        }
        errors
    }
}

fn remove_one(host: &mut dyn Host, t: &Taken) -> Result<(), String> {
    match t {
        Taken::Zfs { name } => host.run("zfs", &["destroy".into(), name.clone()]).map(drop),
        Taken::Btrfs { path } => host
            .run("btrfs", &["subvolume".into(), "delete".into(), s(path)])
            .map(drop),
        Taken::Lvm { lv, mount } => {
            if !mount.as_os_str().is_empty() {
                // Not mounted if mounting failed; the removal below decides.
                let _ = host.run("umount", &[s(mount)]);
                host.remove_dir(mount);
            }
            host.run("lvremove", &["--yes".into(), lv.clone()])
                .map(drop)
        }
    }
}

/// Removes snapshots left by sessions that died (their lock is not held),
/// on the filesystems of the configured folders only.
pub fn remove_leftovers(host: &mut dyn Host, scope: &Scope, mount_dir: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    let Ok(mounts) = host.mounts() else {
        return errors;
    };
    let mut backends = Vec::new();
    for f in scope.folders.iter().filter(|f| f.snapshot) {
        if let Ok(b) = backend_of(host, &mounts, &f.path)
            && !backends.contains(&b)
        {
            backends.push(b);
        }
    }
    // Mounts of dead sessions.
    for m in &mounts {
        if let Ok(rest) = m.mountpoint.strip_prefix(mount_dir)
            && let Some(id) = rest.to_str().and_then(|r| r.split('-').next())
            && is_id(id)
            && !host.held(id)
            && let Err(e) = host.run("umount", &[s(&m.mountpoint)])
        {
            errors.push(e);
        }
    }
    for name in host.list(mount_dir) {
        if let Some(id) = name.split('-').next()
            && is_id(id)
            && !name.ends_with(".lock")
            && !host.held(id)
        {
            host.remove_dir(&mount_dir.join(&name));
        }
    }
    let mut vgs: Vec<String> = Vec::new();
    for b in &backends {
        let found: Vec<Taken> = match b {
            Backend::Btrfs { subvolume } => {
                let dir = subvolume.join(BTRFS_DIR);
                host.list(&dir)
                    .into_iter()
                    .filter(|n| id_of(n).is_some_and(|id| !host.held(id)))
                    .map(|n| Taken::Btrfs { path: dir.join(n) })
                    .collect()
            }
            Backend::Zfs { dataset, .. } => {
                let out = host
                    .run(
                        "zfs",
                        &[
                            "list".into(),
                            "-H".into(),
                            "-t".into(),
                            "snapshot".into(),
                            "-o".into(),
                            "name".into(),
                            dataset.clone(),
                        ],
                    )
                    .unwrap_or_default();
                out.lines()
                    .filter_map(|l| l.trim().split_once('@'))
                    .filter(|(ds, n)| ds == dataset && id_of(n).is_some_and(|id| !host.held(id)))
                    .map(|(ds, n)| Taken::Zfs {
                        name: format!("{ds}@{n}"),
                    })
                    .collect()
            }
            Backend::Lvm { device, .. } => {
                let Ok((vg, _, _)) = lv_of(host, device) else {
                    continue;
                };
                if vgs.contains(&vg) {
                    continue;
                }
                vgs.push(vg.clone());
                let out = host
                    .run(
                        "lvs",
                        &[
                            "--noheadings".into(),
                            "-o".into(),
                            "lv_name".into(),
                            vg.clone(),
                        ],
                    )
                    .unwrap_or_default();
                out.lines()
                    .map(str::trim)
                    .filter(|n| id_of(n).is_some_and(|id| !host.held(id)))
                    .map(|n| Taken::Lvm {
                        lv: format!("{vg}/{n}"),
                        mount: PathBuf::new(),
                    })
                    .collect()
            }
        };
        for t in found {
            if let Err(e) = remove_one(host, &t) {
                errors.push(e);
            }
        }
    }
    errors
}

/// One agent connection: takes snapshots on request, answers checks, and
/// removes them on `done`, at end of input or on any error.
pub fn session(
    host: &mut dyn Host,
    scope: &Scope,
    mount_dir: &Path,
    id: &str,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<(), String> {
    let mut snaps: Option<Snapshots> = None;
    let result = session_inner(host, scope, mount_dir, id, input, out, &mut snaps);
    if let Some(mut s) = snaps {
        for e in s.remove(host) {
            eprintln!("removing a snapshot failed: {e}");
        }
    }
    result
}

fn reply(out: &mut dyn Write, line: &str) -> Result<(), String> {
    out.write_all(line.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush())
        .map_err(|e| format!("writing to the agent: {e}"))
}

fn session_inner(
    host: &mut dyn Host,
    scope: &Scope,
    mount_dir: &Path,
    id: &str,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
    snaps: &mut Option<Snapshots>,
) -> Result<(), String> {
    loop {
        let Some(line) =
            proto::read_line(input).map_err(|e| format!("reading from the agent: {e}"))?
        else {
            return Ok(());
        };
        let words: Vec<&str> = line.split(' ').collect();
        match words.as_slice() {
            ["snapshot", rest @ ..] if snaps.is_none() && !rest.is_empty() => {
                let Some(folders) = proto::paths(rest) else {
                    reply(out, "err malformed path")?;
                    continue;
                };
                match Snapshots::take(host, scope, mount_dir, id, &folders) {
                    Ok(s) => {
                        for e in &s.exclude {
                            reply(out, &format!("exclude {}", proto::path_hex(e)))?;
                        }
                        for (orig, at) in &s.map {
                            reply(
                                out,
                                &format!("map {} {}", proto::path_hex(orig), proto::path_hex(at)),
                            )?;
                        }
                        *snaps = Some(s);
                        reply(out, "ready")?;
                    }
                    Err(e) => reply(out, &format!("no {}", proto::one_line(&e)))?,
                }
            }
            ["check"] => match snaps.as_ref().map(|s| s.check(host)) {
                Some(Ok(())) => reply(out, "ok")?,
                Some(Err(e)) => reply(out, &format!("invalid {}", proto::one_line(&e)))?,
                None => reply(out, "err no snapshot taken")?,
            },
            ["done"] => {
                let errors = snaps.take().map(|mut s| s.remove(host)).unwrap_or_default();
                if errors.is_empty() {
                    reply(out, "removed")?;
                } else {
                    reply(out, &format!("err {}", proto::one_line(&errors.join("; "))))?;
                }
                return Ok(());
            }
            _ => reply(out, "err unknown request")?,
        }
    }
}
