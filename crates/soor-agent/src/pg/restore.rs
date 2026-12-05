//! Point-in-time restore of a Postgres database cluster.
//!
//! The newest base backup before the target is written into the data
//! directory (tablespaces to the places its `tablespace_map` names). The
//! WAL needed from the base backup's start up to the target is written,
//! decrypted, as ordinary WAL files into a separate directory, and the
//! data directory is set up to recover from it (`recovery.signal`,
//! `restore_command` copying from that directory, the target). Postgres
//! replays the log itself when it starts; it needs no keys or network.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use soor_core::catalogue::pb::WalSegment;
use soor_core::{ChunkId, ChunkPtr, KeyRing};
use soor_proto::v1::SnapshotInfo;

use super::wire;
use crate::Error;
use crate::restore::{self, Fetcher, Restorer};

/// Where recovery stops.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stop {
    /// Replay everything there is.
    Latest,
    /// Unix milliseconds.
    Time(i64),
    Lsn(u64),
    Xid(u64),
    /// A restore point made with `pg_create_restore_point`.
    Name(String),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub base_snapshot: String,
    pub files: u64,
    pub wal_files: u64,
    pub start_lsn: u64,
}

fn rerr(e: impl std::fmt::Display) -> Error {
    Error::Restore(e.to_string())
}

fn ptr_of(p: Option<&soor_core::catalogue::pb::ChunkPtr>) -> Option<ChunkPtr> {
    p.and_then(|p| ChunkPtr::try_from(p).ok())
}

fn wall(s: &SnapshotInfo) -> u64 {
    s.committed_at.as_ref().map_or(0, |h| h.wall_ms)
}

/// `START WAL LOCATION: 0/5000028 (file ...)` and `START TIMELINE: 1`.
pub fn backup_label(text: &str) -> Option<(u64, u32)> {
    let mut lsn = None;
    let mut tli = None;
    for l in text.lines() {
        if let Some(v) = l.strip_prefix("START WAL LOCATION: ") {
            lsn = v.split_whitespace().next().and_then(wire::parse_lsn);
        }
        if let Some(v) = l.strip_prefix("START TIMELINE: ") {
            tli = v.trim().parse().ok();
        }
    }
    Some((lsn?, tli?))
}

/// The segments recovery needs: from `start` on, up to the stop point and
/// one more per timeline (a record may straddle it).
pub fn needed(segs: &[WalSegment], start: u64, stop: &Stop) -> Vec<usize> {
    let mut by_tli: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for (i, s) in segs.iter().enumerate() {
        if s.end_lsn > start {
            by_tli.entry(s.timeline).or_default().push(i);
        }
    }
    let mut out = Vec::new();
    for list in by_tli.values_mut() {
        list.sort_by_key(|i| segs.get(*i).map_or(0, |s| s.start_lsn));
        for &i in list.iter() {
            let Some(s) = segs.get(i) else { continue };
            out.push(i);
            let past = match stop {
                Stop::Time(t) => s.first_ms > *t,
                Stop::Lsn(l) => s.start_lsn > *l,
                _ => false,
            };
            if past {
                break;
            }
        }
    }
    out
}

/// The settings appended to `postgresql.auto.conf`.
pub fn recovery_settings(wal_dir: &Path, stop: &Stop) -> String {
    let dir = wal_dir.display().to_string().replace('\'', "''");
    let copy = if cfg!(windows) {
        format!("copy \"{dir}\\%f\" \"%p\"")
    } else {
        format!("cp \"{dir}/%f\" \"%p\"")
    };
    let mut s = format!(
        "\n# Added by soor restore: recover from the WAL it wrote.\nrestore_command = '{copy}'\n"
    );
    match stop {
        Stop::Latest => {}
        Stop::Time(ms) => {
            let t = jiff::Timestamp::from_millisecond(*ms).map_or_else(
                |_| String::new(),
                |t| t.strftime("%Y-%m-%d %H:%M:%S%.3f+00").to_string(),
            );
            s.push_str(&format!("recovery_target_time = '{t}'\n"));
        }
        Stop::Lsn(l) => s.push_str(&format!(
            "recovery_target_lsn = '{}'\n",
            wire::format_lsn(*l)
        )),
        Stop::Xid(x) => s.push_str(&format!("recovery_target_xid = '{x}'\n")),
        Stop::Name(n) => s.push_str(&format!(
            "recovery_target_name = '{}'\n",
            n.replace('\'', "''")
        )),
    }
    if *stop != Stop::Latest {
        s.push_str("recovery_target_action = 'promote'\n");
    }
    s
}

fn is_empty_dir(p: &Path) -> bool {
    fs::read_dir(p).map_or(true, |mut d| d.next().is_none())
}

/// Restores database `database_id` into `data_dir` (which must be empty or
/// missing) with its WAL in `wal_dir`.
/// The base backup a restore to `stop` starts from: the newest committed
/// before the target time (the newest for other targets).
pub fn base<'a>(
    list: &'a [SnapshotInfo],
    database_id: &[u8; 16],
    stop: &Stop,
) -> Result<&'a SnapshotInfo, Error> {
    let mut bases: Vec<&SnapshotInfo> = list
        .iter()
        .filter(|s| s.kind == 0 && s.series_id == database_id)
        .collect();
    bases.sort_by_key(|s| wall(s));
    bases
        .iter()
        .rev()
        .find(|b| match stop {
            Stop::Time(t) => i64::try_from(wall(b)).is_ok_and(|w| w <= *t),
            _ => true,
        })
        .copied()
        .ok_or_else(|| Error::Restore("no base backup of this database before the target".into()))
}

pub fn restore(
    ring: &KeyRing,
    fetch: &Fetcher,
    list: &[SnapshotInfo],
    database_id: &[u8; 16],
    stop: &Stop,
    data_dir: &Path,
    wal_dir: &Path,
) -> Result<Summary, Error> {
    if !is_empty_dir(data_dir) || !is_empty_dir(wal_dir) {
        return Err(Error::Restore(format!(
            "{} and {} must be empty or not exist",
            data_dir.display(),
            wal_dir.display()
        )));
    }
    // The base backup: the newest committed before the target time.
    let base = base(list, database_id, stop)?;
    let root = ptr_of(base.root.as_ref()).ok_or(Error::Protocol("base backup without a root"))?;

    // Its files: data/ into the data directory.
    let scratch = PathBuf::from("/");
    let mut items = restore::plan(ring, fetch, &root, &[], &restore::Target::Into(scratch))?;
    let mut tablespaces = Vec::new();
    for it in &mut items {
        let mut parts = it.source.components();
        match parts
            .next()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .as_deref()
        {
            Some("data") => it.dest = data_dir.join(parts.as_path()),
            Some("tablespaces") => tablespaces.push(it.clone()),
            _ => {}
        }
    }
    let data_items: Vec<restore::Item> = items
        .iter()
        .filter(|i| i.source.starts_with("data"))
        .cloned()
        .collect();
    let restorer = Restorer {
        ring,
        fetch,
        existing: restore::Existing::Skip,
        dry_run: false,
        stamp: String::new(),
        source_os: crate::meta::SourceOs::local(),
        numeric_ids: false,
        meta_dir: None,
        security: true,
        progress: None,
        fs: &crate::restorefs::DIRECT,
    };
    let r = restorer.run(&data_items);
    if let Some((p, why)) = r.failed.first() {
        return Err(Error::Restore(format!("{}: {why}", p.display())));
    }
    let mut files = r.restored;
    // Tablespaces where the map says.
    if !tablespaces.is_empty() {
        let map = fs::read_to_string(data_dir.join("tablespace_map")).map_err(rerr)?;
        let places: BTreeMap<String, PathBuf> = map
            .lines()
            .filter_map(|l| l.split_once(' '))
            .map(|(oid, p)| (oid.to_owned(), PathBuf::from(p)))
            .collect();
        let mut ts_items = Vec::new();
        for mut it in tablespaces {
            let mut parts = it.source.components();
            parts.next();
            let Some(oid) = parts
                .next()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
            else {
                continue;
            };
            let place = places.get(&oid).ok_or_else(|| {
                Error::Restore(format!("tablespace {oid} is not in tablespace_map"))
            })?;
            if parts.as_path().as_os_str().is_empty() && !is_empty_dir(place) {
                return Err(Error::Restore(format!(
                    "tablespace directory {} is not empty",
                    place.display()
                )));
            }
            it.dest = place.join(parts.as_path());
            ts_items.push(it);
        }
        let r = restorer.run(&ts_items);
        if let Some((p, why)) = r.failed.first() {
            return Err(Error::Restore(format!("{}: {why}", p.display())));
        }
        files += r.restored;
    }

    // The log from the base backup's start.
    let label = fs::read_to_string(data_dir.join("backup_label")).map_err(rerr)?;
    let (start, _tli) =
        backup_label(&label).ok_or_else(|| Error::Restore("unreadable backup_label".into()))?;
    let base_ms = wall(base);
    let mut seg_ptrs: Vec<ChunkPtr> = list
        .iter()
        .filter(|s| s.kind == 1 && s.database_id == database_id && wall(s) + 86_400_000 >= base_ms)
        .filter_map(|s| ptr_of(s.snapshot_record.as_ref()))
        .collect();
    seg_ptrs.sort();
    let mut segs = Vec::new();
    for (p, framed) in seg_ptrs.iter().zip(fetch.get(&seg_ptrs)?) {
        let framed = framed.ok_or_else(|| {
            Error::Restore(format!("log segment {} is missing", hex::encode(p.key())))
        })?;
        segs.push(ring.open_wal_segment(&framed)?);
    }
    fs::create_dir_all(wal_dir).map_err(rerr)?;
    let mut written: BTreeMap<String, ()> = BTreeMap::new();
    let mut firsts: BTreeMap<u32, u64> = BTreeMap::new();
    for i in needed(&segs, start, stop) {
        let Some(s) = segs.get(i) else { continue };
        let size = u64::from(s.wal_segment_size);
        if size == 0 {
            return Err(Error::Restore(
                "log segment without a WAL segment size".into(),
            ));
        }
        for h in &s.history {
            fs::write(
                wal_dir.join(format!("{:08X}.history", h.timeline)),
                &h.content,
            )
            .map_err(rerr)?;
        }
        let e = firsts.entry(s.timeline).or_insert(s.start_lsn);
        *e = (*e).min(s.start_lsn);
        let ptrs: Vec<ChunkPtr> = s
            .data
            .iter()
            .filter_map(|r| {
                let id = ChunkId::try_from(r.id.as_ref()?).ok()?;
                Some(ChunkPtr {
                    id,
                    hash: r.hash.as_slice().try_into().ok()?,
                })
            })
            .collect();
        let mut lsn = s.start_lsn;
        for (r, framed) in s.data.iter().zip(fetch.get(&ptrs)?) {
            let framed = framed.ok_or_else(|| Error::Restore("a WAL chunk is missing".into()))?;
            let plain = ring.open(&framed)?.plaintext;
            if plain.len() as u64 != u64::from(r.plain_len) {
                return Err(Error::Restore("a WAL chunk has the wrong length".into()));
            }
            let mut rest: &[u8] = &plain;
            while !rest.is_empty() {
                let name = wire::wal_file_name(s.timeline, lsn, size);
                let at = lsn % size;
                let n = usize::try_from((size - at).min(rest.len() as u64)).unwrap_or(rest.len());
                let path = wal_dir.join(&name);
                let mut f = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(false)
                    .open(&path)
                    .map_err(rerr)?;
                // Full size, zeros where the stream had not reached yet
                // (WAL readers stop there).
                if f.metadata().map_err(rerr)?.len() != size {
                    f.set_len(size).map_err(rerr)?;
                }
                f.seek(SeekFrom::Start(at)).map_err(rerr)?;
                f.write_all(rest.get(..n).unwrap_or(&[])).map_err(rerr)?;
                written.insert(name, ());
                lsn += n as u64;
                rest = rest.get(n..).unwrap_or(&[]);
            }
        }
    }
    // A timeline's first file starts with its parent's log up to the switch.
    let tlis: Vec<u32> = firsts.keys().copied().collect();
    for (i, tli) in tlis.iter().enumerate().skip(1) {
        let (Some(first), Some(parent)) =
            (firsts.get(tli), i.checked_sub(1).and_then(|j| tlis.get(j)))
        else {
            continue;
        };
        let size = segs
            .first()
            .map_or(16 << 20, |s| u64::from(s.wal_segment_size));
        let child = wal_dir.join(wire::wal_file_name(*tli, *first, size));
        let from = wal_dir.join(wire::wal_file_name(*parent, *first, size));
        if let Ok(old) = fs::read(&from) {
            let upto = usize::try_from(first % size).unwrap_or(0);
            let mut f = OpenOptions::new().write(true).open(&child).map_err(rerr)?;
            f.write_all(old.get(..upto).unwrap_or(&[])).map_err(rerr)?;
        }
    }
    fs::write(data_dir.join("recovery.signal"), b"").map_err(rerr)?;
    let _ = fs::remove_file(data_dir.join("standby.signal"));
    let mut conf = OpenOptions::new()
        .append(true)
        .create(true)
        .open(data_dir.join("postgresql.auto.conf"))
        .map_err(rerr)?;
    conf.write_all(recovery_settings(wal_dir, stop).as_bytes())
        .map_err(rerr)?;
    #[cfg(unix)]
    {
        // The WAL directory belongs to whoever owns the data directory.
        use std::os::unix::fs::MetadataExt;
        if let Ok(m) = fs::metadata(data_dir) {
            let _ = std::os::unix::fs::chown(wal_dir, Some(m.uid()), Some(m.gid()));
            for name in written.keys() {
                let _ = std::os::unix::fs::chown(wal_dir.join(name), Some(m.uid()), Some(m.gid()));
            }
        }
    }
    Ok(Summary {
        base_snapshot: hex::encode(&base.snapshot_id),
        files,
        wal_files: written.len() as u64,
        start_lsn: start,
    })
}
