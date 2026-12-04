//! Retention policies and the series a snapshot belongs to.
//!
//! A **series** is one snapshot group of one agent: its priority and its
//! effective retention policy. The DR sees only an opaque 16-byte series
//! ID:
//!
//! ```text
//! series_id = first 16 bytes of keyed_hash(id_key,
//!     "soor v1 series" || agent_id (32) || priority (1) || canonical policy (25))
//! canonical policy = keep_last, hourly, daily, weekly, monthly, yearly as u32 LE
//!                    || keep_forever (1 byte, 0 or 1)
//! ```

use crate::catalogue::pb::RetentionPolicy;
use crate::keys::KeyRing;

const CTX_SERIES: &[u8] = b"soor v1 series";
const CTX_DATABASE: &[u8] = b"soor v1 database";

/// Length of the canonical policy bytes.
pub const CANONICAL_LEN: usize = 6 * 4 + 1;

/// A retention policy: the newest `keep_last` snapshots, plus the newest
/// snapshot of each of the most recent `hourly` hours, `daily` days, and so
/// on, that have one. `keep_forever` keeps everything.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Policy {
    pub keep_last: u32,
    pub hourly: u32,
    pub daily: u32,
    pub weekly: u32,
    pub monthly: u32,
    pub yearly: u32,
    pub keep_forever: bool,
}

impl Policy {
    /// The default for a priority (0 high, 1 normal, 2 low).
    pub fn default_for(priority: u8) -> Self {
        let (hourly, daily, weekly, monthly, yearly) = match priority {
            0 => (48, 30, 12, 24, 7),
            1 => (0, 14, 8, 12, 0),
            _ => (0, 7, 4, 3, 0),
        };
        Self {
            keep_last: 1,
            hourly,
            daily,
            weekly,
            monthly,
            yearly,
            keep_forever: false,
        }
    }

    fn counts(&self) -> [u32; 6] {
        [
            self.keep_last,
            self.hourly,
            self.daily,
            self.weekly,
            self.monthly,
            self.yearly,
        ]
    }

    pub fn canonical_bytes(&self) -> [u8; CANONICAL_LEN] {
        let mut out = [0u8; CANONICAL_LEN];
        for (chunk, v) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.counts()) {
            *chunk = v.to_le_bytes();
        }
        out[CANONICAL_LEN - 1] = u8::from(self.keep_forever);
        out
    }

    /// Whether this policy keeps less than `other` in any way.
    pub fn keeps_less_than(&self, other: &Self) -> bool {
        if self.keep_forever {
            return false;
        }
        other.keep_forever
            || self
                .counts()
                .iter()
                .zip(other.counts())
                .any(|(a, b)| *a < b)
    }

    /// A policy keeping everything either keeps.
    pub fn union(&self, other: &Self) -> Self {
        Self {
            keep_last: self.keep_last.max(other.keep_last),
            hourly: self.hourly.max(other.hourly),
            daily: self.daily.max(other.daily),
            weekly: self.weekly.max(other.weekly),
            monthly: self.monthly.max(other.monthly),
            yearly: self.yearly.max(other.yearly),
            keep_forever: self.keep_forever || other.keep_forever,
        }
    }
}

impl From<RetentionPolicy> for Policy {
    fn from(p: RetentionPolicy) -> Self {
        Self {
            keep_last: p.keep_last,
            hourly: p.hourly,
            daily: p.daily,
            weekly: p.weekly,
            monthly: p.monthly,
            yearly: p.yearly,
            keep_forever: p.keep_forever,
        }
    }
}

impl From<Policy> for RetentionPolicy {
    fn from(p: Policy) -> Self {
        Self {
            keep_last: p.keep_last,
            hourly: p.hourly,
            daily: p.daily,
            weekly: p.weekly,
            monthly: p.monthly,
            yearly: p.yearly,
            keep_forever: p.keep_forever,
        }
    }
}

impl KeyRing {
    /// The series ID of an agent's snapshot group.
    pub fn series_id(&self, agent: &[u8; 32], priority: u8, policy: &Policy) -> [u8; 16] {
        let h = self.id_hash(&[CTX_SERIES, agent, &[priority], &policy.canonical_bytes()]);
        let mut out = [0u8; 16];
        out.copy_from_slice(&h[..16]);
        out
    }

    /// The ID of a database whose log an agent streams (by its lineage and
    /// the database's replication slot name).
    pub fn database_id(&self, lineage: &[u8; 32], slot: &str) -> [u8; 16] {
        let h = self.id_hash(&[CTX_DATABASE, lineage, slot.as_bytes()]);
        let mut out = [0u8; 16];
        out.copy_from_slice(&h[..16]);
        out
    }
}
