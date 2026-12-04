//! Turns the tar archives of a base backup into a catalogue tree, as if the
//! data directory had been scanned: `data/...` for the main archive and
//! `tablespaces/<oid>/...` for each tablespace. Files are cut in fixed-size
//! chunks (unchanged blocks dedup against the previous base backup).

use std::collections::BTreeMap;
use std::ffi::OsStr;

use soor_core::catalogue::pb::{ChunkRef, Entry, entry::Type};
use soor_core::chunker::FIXED_SIZE;
use soor_core::seal::CompressionMode;
use soor_core::{ChunkPtr, KeyRing, Kind};

use super::tar::{Event, Header, Kind as TarKind};
use crate::Error;
use crate::meta;
use crate::scan::Sink;

#[derive(Default)]
struct Node {
    entry: Option<Entry>,
    children: BTreeMap<Vec<u8>, Node>,
}

struct Open {
    path: Vec<Vec<u8>>,
    entry: Entry,
    refs: Vec<ChunkRef>,
    buf: Vec<u8>,
    offset: u64,
}

/// Totals of what was read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
}

pub struct TreeBuilder<'a> {
    ring: &'a KeyRing,
    root: Node,
    prefix: Vec<Vec<u8>>,
    open: Option<Open>,
    pub totals: Totals,
}

fn name(s: &str) -> Vec<u8> {
    meta::name_bytes(OsStr::new(s))
}

fn dir_entry(n: Vec<u8>) -> Entry {
    Entry {
        name: n,
        r#type: Type::Dir as i32,
        mode: 0o700,
        ..Entry::default()
    }
}

impl<'a> TreeBuilder<'a> {
    pub fn new(ring: &'a KeyRing) -> Self {
        Self {
            ring,
            root: Node::default(),
            prefix: Vec::new(),
            open: None,
            totals: Totals::default(),
        }
    }

    /// Where the next archive's members go (`["data"]`,
    /// `["tablespaces", "16384"]`).
    pub fn archive(&mut self, prefix: &[&str]) {
        self.prefix = prefix.iter().map(|p| name(p)).collect();
    }

    fn node(&mut self, path: &[Vec<u8>]) -> &mut Node {
        let mut n = &mut self.root;
        for c in path {
            n = n.children.entry(c.clone()).or_default();
        }
        n
    }

    fn emit_chunk(&mut self, sink: &mut dyn Sink) -> Result<(), Error> {
        let Some(o) = self.open.as_mut() else {
            return Ok(());
        };
        if o.buf.is_empty() {
            return Ok(());
        }
        let plain = std::mem::take(&mut o.buf);
        let plain_len =
            u32::try_from(plain.len()).map_err(|_| Error::Protocol("chunk too large"))?;
        let sealed = self.ring.seal(Kind::Data, &plain, CompressionMode::Auto)?;
        o.refs.push(ChunkRef {
            id: Some(sealed.chunk_id.into()),
            plain_len,
            offset: o.offset,
            hole: false,
            hash: sealed.storage_hash.to_vec(),
        });
        o.offset += u64::from(plain_len);
        sink.data(sealed, plain_len)
    }

    pub fn event(&mut self, ev: Event, sink: &mut dyn Sink) -> Result<(), Error> {
        match ev {
            Event::Start(h) => self.start(&h),
            Event::Data(d) => {
                if let Some(o) = self.open.as_mut() {
                    o.buf.extend_from_slice(&d);
                    while self
                        .open
                        .as_ref()
                        .is_some_and(|o| o.buf.len() >= FIXED_SIZE)
                    {
                        let rest = self
                            .open
                            .as_mut()
                            .map(|o| o.buf.split_off(FIXED_SIZE))
                            .unwrap_or_default();
                        self.emit_chunk(sink)?;
                        if let Some(o) = self.open.as_mut() {
                            o.buf = rest;
                        }
                    }
                }
                Ok(())
            }
            Event::End => {
                self.emit_chunk(sink)?;
                if let Some(mut o) = self.open.take() {
                    let packed = self.ring.pack_content(o.refs)?;
                    for c in packed.chunks {
                        sink.catalogue(c)?;
                    }
                    o.entry.content = packed.content;
                    o.entry.content_lists = packed.content_lists;
                    self.totals.files += 1;
                    self.totals.bytes += o.entry.size;
                    self.node(&o.path).entry = Some(o.entry);
                }
                Ok(())
            }
        }
    }

    fn start(&mut self, h: &Header) -> Result<(), Error> {
        // The archive's top directory takes the owner of its first member
        // (Postgres must own its data directory).
        let prefix = self.prefix.clone();
        if !prefix.is_empty() {
            let node = self.node(&prefix);
            if node.entry.is_none()
                && let Some(n) = prefix.last()
            {
                let mut e = dir_entry(n.clone());
                e.uid = h.uid;
                e.gid = h.gid;
                e.user = h.user.clone();
                e.group = h.group.clone();
                node.entry = Some(e);
            }
        }
        let mut path = self.prefix.clone();
        for c in h.path.split('/').filter(|c| !c.is_empty() && *c != ".") {
            if c == ".." {
                return Err(Error::Protocol("a base backup path leaves its directory"));
            }
            path.push(name(c));
        }
        let Some(last) = path.last().cloned() else {
            return Ok(());
        };
        let mut e = Entry {
            name: last,
            mode: h.mode,
            uid: h.uid,
            gid: h.gid,
            user: h.user.clone(),
            group: h.group.clone(),
            mtime_ns: h.mtime_s.saturating_mul(1_000_000_000),
            ..Entry::default()
        };
        match h.kind {
            TarKind::Dir => {
                e.r#type = Type::Dir as i32;
                self.node(&path).entry = Some(e);
            }
            TarKind::Symlink => {
                e.r#type = Type::Symlink as i32;
                e.link_target = h.link.as_bytes().to_vec();
                self.node(&path).entry = Some(e);
            }
            TarKind::File => {
                e.r#type = Type::File as i32;
                e.size = h.size;
                self.open = Some(Open {
                    path,
                    entry: e,
                    refs: Vec::new(),
                    buf: Vec::new(),
                    offset: 0,
                });
            }
            // Postgres sends no hard links or devices.
            TarKind::Hardlink | TarKind::Other => {}
        }
        Ok(())
    }

    /// Seals every directory, bottom-up; the root tree.
    pub fn finish(mut self, sink: &mut dyn Sink) -> Result<(ChunkPtr, Totals), Error> {
        let root = std::mem::take(&mut self.root);
        let mut totals = self.totals;
        let entries = Self::seal_children(self.ring, root.children, sink, &mut totals)?;
        let sealed = self.ring.seal_dir(entries)?;
        for c in sealed.chunks {
            sink.catalogue(c)?;
        }
        Ok((sealed.root, totals))
    }

    fn seal_children(
        ring: &KeyRing,
        children: BTreeMap<Vec<u8>, Node>,
        sink: &mut dyn Sink,
        totals: &mut Totals,
    ) -> Result<Vec<Entry>, Error> {
        let mut out = Vec::new();
        for (n, node) in children {
            let mut e = node.entry.unwrap_or_else(|| dir_entry(n.clone()));
            if e.r#type == Type::Dir as i32 {
                let entries = Self::seal_children(ring, node.children, sink, totals)?;
                let sealed = ring.seal_dir(entries)?;
                for c in sealed.chunks {
                    sink.catalogue(c)?;
                }
                e.subtree = Some(sealed.root.into());
                totals.dirs += 1;
            }
            out.push(e);
        }
        Ok(out)
    }
}
