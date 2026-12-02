//! Running out of space: never delete backups to make room.
//!
//! Fill is measured against the usable space (capacity of the healthy
//! disks less the reserve kept for rebuilds and cleanup). New uploads stop
//! by priority as the DR fills: low at 90 %, normal at 95 %, high at 100 %.
//! Agents queue locally until space returns (cleanup, tighter retention,
//! more disks).

use std::path::Path;

use super::{Error, Store, reserve_bytes};
use crate::disk::{Disk, Space};

/// Default fill (percent of usable space) at which uploads of each
/// priority stop.
pub const PAUSE_AT_PERCENT: [u64; 3] = [100, 95, 90];
/// Fill levels that raise an alert.
pub const ALERT_AT_PERCENT: [u64; 2] = [70, 85];

/// Reports a disk's space; replaceable to simulate full disks.
pub type SpaceProbe = Box<dyn Fn(&Path) -> std::io::Result<Space> + Send + Sync>;

/// How full the DR is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fill {
    /// Capacity of the healthy disks.
    pub total: u64,
    pub available: u64,
    pub reserve: u64,
    /// Used bytes as a share of the usable space, in percent (100 when
    /// nothing is usable).
    pub percent: u64,
}

impl Fill {
    /// Whether new uploads of `priority` (0 high, 1 normal, 2 low) pause
    /// at these thresholds.
    pub fn pauses(&self, priority: u8, at_percent: &[u64; 3]) -> bool {
        let at = at_percent.get(usize::from(priority)).copied().unwrap_or(90);
        self.percent >= at
    }

    /// The highest alert level reached (0, 70 or 85).
    pub fn alert(&self) -> u64 {
        ALERT_AT_PERCENT
            .iter()
            .rev()
            .find(|a| self.percent >= **a)
            .copied()
            .unwrap_or(0)
    }
}

impl Store {
    /// Replaces how disk space is measured (tests and simulations).
    pub fn set_space_probe(&mut self, probe: SpaceProbe) {
        self.probe = Some(probe);
    }

    pub(super) fn space_of(&self, d: &Disk) -> Result<Space, Error> {
        match &self.probe {
            Some(p) => Ok(p(&d.config.path)?),
            None => {
                use crate::disk::ShardStore;
                d.store.space()
            }
        }
    }

    /// How full the healthy disks are.
    pub fn fill(&self) -> Result<Fill, Error> {
        let mut caps = Vec::new();
        let mut available = 0u64;
        for d in self.disks.healthy() {
            let s = self.space_of(d)?;
            caps.push(s.total);
            available += s.available.min(s.total);
        }
        let total: u64 = caps.iter().sum();
        let reserve = self.cfg.reserve.unwrap_or_else(|| reserve_bytes(&caps));
        let usable = total.saturating_sub(reserve);
        let used = total - available;
        let percent = if usable == 0 {
            100
        } else {
            u64::try_from(u128::from(used) * 100 / u128::from(usable)).unwrap_or(u64::MAX)
        };
        Ok(Fill {
            total,
            available,
            reserve,
            percent,
        })
    }

    /// Refuses new data of `priority` while the DR is too full for it.
    pub(super) fn check_room(&self, priority: u8) -> Result<(), Error> {
        if self.fill()?.pauses(priority, &self.cfg.pause_at_percent) {
            return Err(Error::Full);
        }
        Ok(())
    }
}
