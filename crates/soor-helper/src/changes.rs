//! Which directories changed, by position.
//!
//! Every change event bumps a sequence number and stamps the directory it
//! names (by its filesystem handle, resolved to a path only when asked: a
//! later rename is then already reflected). A position is (instance,
//! sequence): the instance is chosen at start, so positions from before a
//! restart are unknown. Lost events (a queue overflow, too many distinct
//! directories) raise the floor: older positions cannot be answered and the
//! agent lists everything once.

use std::collections::HashMap;

pub struct Changes {
    instance: u64,
    seq: u64,
    floor: u64,
    dirs: HashMap<Vec<u8>, u64>,
    cap: usize,
}

impl Changes {
    /// At most `cap` distinct directories are remembered.
    pub fn new(instance: u64, cap: usize) -> Self {
        Self {
            instance,
            seq: 0,
            floor: 0,
            dirs: HashMap::new(),
            cap,
        }
    }

    /// A change in the directory with this handle.
    pub fn record(&mut self, key: Vec<u8>) {
        self.seq += 1;
        self.dirs.insert(key, self.seq);
        if self.dirs.len() > self.cap {
            self.overflow();
        }
    }

    /// Events were lost.
    pub fn overflow(&mut self) {
        self.seq += 1;
        self.floor = self.seq;
        self.dirs.clear();
    }

    pub fn position(&self) -> (u64, u64) {
        (self.instance, self.seq)
    }

    /// Handles of directories that changed after a position, or `None`
    /// when that position cannot be answered. A directory that changed
    /// again later is still included (over-reporting is safe).
    pub fn since(&self, instance: u64, seq: u64) -> Option<Vec<&[u8]>> {
        if instance != self.instance || seq < self.floor || seq > self.seq {
            return None;
        }
        Some(
            self.dirs
                .iter()
                .filter(|(_, s)| **s > seq)
                .map(|(k, _)| k.as_slice())
                .collect(),
        )
    }

    /// Number of directories remembered.
    pub fn len(&self) -> usize {
        self.dirs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.dirs.is_empty()
    }
}
