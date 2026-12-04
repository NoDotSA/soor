//! Portable disks: a first backup carried to a DR (seeding), and a snapshot
//! carried from a DR to a machine (bulk restore). The layout is the cold
//! export's:
//!
//! ```text
//! chunks/<aa>/<storage hash hex>   framed chunk (encrypted); aa = first byte
//! manifests/<snapshot id hex>      sorted 64-byte chunk keys
//! seed.toml                        seeding: agent and seed session (hex)
//! commits/<snapshot id hex>.bin    seeding: the CommitReq to apply
//! snapshots/<snapshot id hex>.bin  bulk restore: the SnapshotInfo
//! ```
//!
//! Files are written to a temporary name and renamed, and never rewritten.
//! Everything on the disk is already encrypted: a lost disk reveals
//! nothing. Readers check every chunk's storage hash.

use std::io::Write;
use std::path::{Path, PathBuf};

use soor_core::ChunkPtr;

pub fn chunk_path(dir: &Path, ptr: &ChunkPtr) -> PathBuf {
    let h = hex::encode(ptr.hash);
    dir.join("chunks").join(h.get(..2).unwrap_or("00")).join(h)
}

fn write_once(path: &Path, bytes: &[u8]) -> std::io::Result<bool> {
    if path.exists() {
        return Ok(false);
    }
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    Ok(true)
}

/// Stores a framed chunk (once); its pointer.
pub fn write_chunk(dir: &Path, framed: &[u8]) -> std::io::Result<ChunkPtr> {
    let ptr = ChunkPtr::of_framed(framed)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    write_once(&chunk_path(dir, &ptr), framed)?;
    Ok(ptr)
}

/// Reads exactly this copy; `None` when the disk lacks it or holds other
/// bytes under its name (damaged).
pub fn read_chunk(dir: &Path, ptr: &ChunkPtr) -> std::io::Result<Option<Vec<u8>>> {
    match std::fs::read(chunk_path(dir, ptr)) {
        Ok(b) if soor_core::storage_hash(&b) == ptr.hash => Ok(Some(b)),
        Ok(_) => Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Every chunk file on the disk (path and bytes are read by the caller).
pub fn chunk_files(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let root = dir.join("chunks");
    if !root.is_dir() {
        return Ok(out);
    }
    for sub in std::fs::read_dir(root)? {
        let sub = sub?.path();
        if !sub.is_dir() {
            continue;
        }
        for f in std::fs::read_dir(&sub)? {
            let p = f?.path();
            if p.extension().is_none_or(|e| e != "tmp") {
                out.push(p);
            }
        }
    }
    out.sort();
    Ok(out)
}

pub fn write_manifest(dir: &Path, snapshot: &[u8; 16], chunks: &[ChunkPtr]) -> std::io::Result<()> {
    let mut keys: Vec<[u8; 64]> = chunks.iter().map(ChunkPtr::key).collect();
    keys.sort_unstable();
    keys.dedup();
    let bytes: Vec<u8> = keys.concat();
    write_once(&dir.join("manifests").join(hex::encode(snapshot)), &bytes).map(drop)
}

pub fn read_manifest(dir: &Path, snapshot: &[u8; 16]) -> std::io::Result<Vec<ChunkPtr>> {
    let b = std::fs::read(dir.join("manifests").join(hex::encode(snapshot)))?;
    if !b.len().is_multiple_of(64) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "malformed manifest",
        ));
    }
    Ok(b.chunks(64)
        .filter_map(|k| <&[u8; 64]>::try_from(k).ok())
        .map(ChunkPtr::from_key)
        .collect())
}

/// A protobuf message in `<dir>/<sub>/<id hex>.bin`.
pub fn write_message(
    dir: &Path,
    sub: &str,
    id: &[u8],
    msg: &impl prost::Message,
) -> std::io::Result<()> {
    write_once(
        &dir.join(sub).join(format!("{}.bin", hex::encode(id))),
        &msg.encode_to_vec(),
    )
    .map(drop)
}

/// Every message in `<dir>/<sub>/`, by file name order.
pub fn read_messages<M: prost::Message + Default>(
    dir: &Path,
    sub: &str,
) -> std::io::Result<Vec<M>> {
    let mut out = Vec::new();
    let d = dir.join(sub);
    if !d.is_dir() {
        return Ok(out);
    }
    let mut files: Vec<PathBuf> = std::fs::read_dir(d)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "bin"))
        .collect();
    files.sort();
    for f in files {
        let b = std::fs::read(&f)?;
        out.push(M::decode(b.as_slice()).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{}: {e}", f.display()),
            )
        })?);
    }
    Ok(out)
}

/// `seed.toml`: who seeded, and the seed session that holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seed {
    pub agent: [u8; 32],
    pub session: [u8; 16],
}

pub fn write_seed(dir: &Path, s: &Seed) -> std::io::Result<()> {
    let text = format!(
        "# A SOOR seed: import it on a DR with `soor-dr seed import`.\nagent = \"{}\"\nsession = \"{}\"\n",
        hex::encode(s.agent),
        hex::encode(s.session)
    );
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join("seed.toml"), text)
}

pub fn read_seed(dir: &Path) -> std::io::Result<Seed> {
    let text = std::fs::read_to_string(dir.join("seed.toml"))?;
    let bad = || std::io::Error::new(std::io::ErrorKind::InvalidData, "malformed seed.toml");
    let field = |k: &str| {
        text.lines()
            .find_map(|l| {
                l.strip_prefix(k)?
                    .trim_start()
                    .strip_prefix('=')
                    .map(str::trim)
            })
            .map(|v| v.trim_matches('"').to_owned())
    };
    let agent = hex::decode(field("agent").ok_or_else(bad)?).map_err(|_| bad())?;
    let session = hex::decode(field("session").ok_or_else(bad)?).map_err(|_| bad())?;
    Ok(Seed {
        agent: agent.try_into().map_err(|_| bad())?,
        session: session.try_into().map_err(|_| bad())?,
    })
}
