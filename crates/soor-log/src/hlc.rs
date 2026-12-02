//! Hybrid logical clock (Kulkarni et al.). Orders events across DRs: a DR
//! that reads a peer's event moves its own clock past it, so reactions always
//! sort after their causes. Total order: `(wall_ms, logical, node)`.

/// A message whose wall time is more than this far ahead of our clock is
/// rejected (clock attack or broken clock).
pub const MAX_AHEAD_MS: u64 = 300_000;

/// One HLC timestamp. Field order gives the total order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hlc {
    pub wall_ms: u64,
    pub logical: u32,
    pub node: [u8; 32],
}

/// A message's HLC is too far in the future.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("remote clock is {ahead_ms} ms ahead (limit {MAX_AHEAD_MS} ms)")]
pub struct ClockAhead {
    pub ahead_ms: u64,
}

/// The clock of one node. Callers pass the physical time so tests and
/// replays are deterministic.
#[derive(Clone, Debug)]
pub struct Clock {
    wall_ms: u64,
    logical: u32,
    node: [u8; 32],
}

impl Clock {
    pub fn new(node: [u8; 32]) -> Self {
        Self {
            wall_ms: 0,
            logical: 0,
            node,
        }
    }

    /// Resumes after a restart from the last timestamp issued, so the clock
    /// never runs backwards even if the wall clock did.
    pub fn restore(node: [u8; 32], last: Hlc) -> Self {
        Self {
            wall_ms: last.wall_ms,
            logical: last.logical,
            node,
        }
    }

    /// The latest timestamp issued, without advancing the clock.
    pub fn last(&self) -> Hlc {
        self.stamp()
    }

    fn stamp(&self) -> Hlc {
        Hlc {
            wall_ms: self.wall_ms,
            logical: self.logical,
            node: self.node,
        }
    }

    /// A local or send event.
    pub fn tick(&mut self, now_ms: u64) -> Hlc {
        let wall = self.wall_ms.max(now_ms);
        self.logical = if wall == self.wall_ms {
            self.logical.saturating_add(1)
        } else {
            0
        };
        self.wall_ms = wall;
        self.stamp()
    }

    /// A receive event for remote timestamp `m`.
    pub fn observe(&mut self, m: &Hlc, now_ms: u64) -> Result<Hlc, ClockAhead> {
        let ahead_ms = m.wall_ms.saturating_sub(now_ms);
        if ahead_ms > MAX_AHEAD_MS {
            return Err(ClockAhead { ahead_ms });
        }
        let wall = self.wall_ms.max(m.wall_ms).max(now_ms);
        self.logical = match (wall == self.wall_ms, wall == m.wall_ms) {
            (true, true) => self.logical.max(m.logical).saturating_add(1),
            (true, false) => self.logical.saturating_add(1),
            (false, true) => m.logical.saturating_add(1),
            (false, false) => 0,
        };
        self.wall_ms = wall;
        Ok(self.stamp())
    }
}
