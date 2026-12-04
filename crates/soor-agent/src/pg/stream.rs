//! Continuous WAL streaming from a physical replication slot.
//!
//! Streaming starts where the slot says the server still keeps WAL (its
//! restart position), which is exactly what was last confirmed: a position
//! is confirmed to the server only after the segment holding it is
//! committed on a DR, so nothing is lost if the agent dies in between (it
//! is sent again). A timeline switch ends the stream; the new timeline's
//! history file is fetched and streaming continues on it.

use std::time::{Duration, Instant};

use postgres_protocol::message::backend::Message;

use super::conn::{Conn, Rows, error_of};
use super::conninfo::ConnInfo;
use super::wire;

/// WAL ready to be stored: `data` is the log from `start_lsn` to `end_lsn`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Segment {
    pub timeline: u32,
    pub start_lsn: u64,
    pub end_lsn: u64,
    pub first_ms: i64,
    pub last_ms: i64,
    pub data: Vec<u8>,
    /// Timeline history files received since the previous segment.
    pub history: Vec<(u32, Vec<u8>)>,
}

/// The database cluster being streamed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct System {
    pub system_identifier: u64,
    pub wal_segment_size: u64,
}

pub struct Streamer {
    conn: Conn,
    slot: String,
    pub system: System,
    timeline: u32,
    /// Next LSN expected from the server.
    pos: u64,
    /// Last position confirmed to the server.
    confirmed: u64,
    /// Latest position the server reported.
    pub server_lsn: u64,
    pending: Segment,
    since: Option<Instant>,
    /// The slot did not exist and was created: WAL before it is missing.
    pub created_slot: bool,
}

fn one(rows: &[Rows], col: &str) -> Option<String> {
    rows.first()?.first(col).map(str::to_owned)
}

/// `16MB` -> bytes.
fn size(s: &str) -> Option<u64> {
    let s = s.trim();
    let digits = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let n: u64 = s.get(..digits)?.parse().ok()?;
    let mul = match s.get(digits..)?.trim() {
        "" | "B" => 1,
        "kB" => 1 << 10,
        "MB" => 1 << 20,
        "GB" => 1 << 30,
        _ => return None,
    };
    n.checked_mul(mul)
}

/// A replication slot name Postgres accepts (lowercase, digits, `_`).
pub fn valid_slot(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

impl Streamer {
    /// Connects, makes sure the slot exists and starts streaming from it.
    pub async fn start(ci: &ConnInfo, slot: &str) -> Result<Self, String> {
        if !valid_slot(slot) {
            return Err(format!("`{slot}` is not a valid replication slot name"));
        }
        let mut conn = Conn::connect(ci, true).await?;
        if conn.server_major().is_some_and(|v| v < 15) {
            return Err("WAL streaming needs PostgreSQL 15 or later".into());
        }
        let id = conn.query("IDENTIFY_SYSTEM").await?;
        let system_identifier = one(&id, "systemid")
            .and_then(|s| s.parse().ok())
            .ok_or("IDENTIFY_SYSTEM: no system identifier")?;
        let current_tli: u32 = one(&id, "timeline")
            .and_then(|s| s.parse().ok())
            .ok_or("IDENTIFY_SYSTEM: no timeline")?;
        let server_lsn = one(&id, "xlogpos")
            .and_then(|s| wire::parse_lsn(&s))
            .unwrap_or(0);
        let seg = conn.query("SHOW wal_segment_size").await?;
        let wal_segment_size = seg
            .first()
            .and_then(|r| r.rows.first())
            .and_then(|r| r.first())
            .and_then(|v| v.as_deref())
            .and_then(size)
            .ok_or("could not read wal_segment_size")?;
        let mut created_slot = false;
        let mut read = conn.query(&format!("READ_REPLICATION_SLOT {slot}")).await?;
        if one(&read, "restart_lsn").is_none() {
            conn.query(&format!(
                "CREATE_REPLICATION_SLOT {slot} PHYSICAL RESERVE_WAL"
            ))
            .await?;
            created_slot = true;
            read = conn.query(&format!("READ_REPLICATION_SLOT {slot}")).await?;
        }
        if one(&read, "slot_type").as_deref() != Some("physical") {
            return Err(format!("replication slot {slot} is not a physical slot"));
        }
        let start = one(&read, "restart_lsn")
            .and_then(|s| wire::parse_lsn(&s))
            .ok_or("the replication slot has no restart position")?;
        let timeline = one(&read, "restart_tli")
            .and_then(|s| s.parse().ok())
            .unwrap_or(current_tli);
        let mut s = Self {
            conn,
            slot: slot.to_owned(),
            system: System {
                system_identifier,
                wal_segment_size,
            },
            timeline,
            pos: start,
            confirmed: start,
            server_lsn,
            pending: Segment::default(),
            since: None,
            created_slot,
        };
        s.begin().await?;
        Ok(s)
    }

    async fn begin(&mut self) -> Result<(), String> {
        self.conn
            .start_query(&format!(
                "START_REPLICATION SLOT {} PHYSICAL {} TIMELINE {}",
                self.slot,
                wire::format_lsn(self.pos),
                self.timeline
            ))
            .await?;
        loop {
            match self.conn.recv().await? {
                // CopyBothResponse (see `Conn::recv`).
                Message::CopyOutResponse(_) => return Ok(()),
                Message::ErrorResponse(e) => return Err(error_of(&e)),
                _ => {}
            }
        }
    }

    /// The position up to which WAL is stored (confirmed to the server).
    pub fn confirmed(&self) -> u64 {
        self.confirmed
    }

    /// Tells the server WAL up to `lsn` is safely stored; it may release it.
    pub async fn confirm(&mut self, lsn: u64) -> Result<(), String> {
        self.confirmed = self.confirmed.max(lsn);
        let msg = wire::status_update(
            self.pos,
            self.confirmed,
            crate::client::now_ms().cast_signed(),
        );
        self.conn.copy_data(&msg).await
    }

    fn take(&mut self) -> Segment {
        self.since = None;
        std::mem::take(&mut self.pending)
    }

    /// The next segment: once WAL has waited `flush_after`, or `max_bytes`
    /// have arrived. `None` when the server ended the stream for good.
    pub async fn next(
        &mut self,
        flush_after: Duration,
        max_bytes: usize,
    ) -> Result<Segment, String> {
        loop {
            if !self.pending.data.is_empty()
                && (self.pending.data.len() >= max_bytes
                    || self.since.is_some_and(|t| t.elapsed() >= flush_after))
            {
                return Ok(self.take());
            }
            let wait = self
                .since
                .map_or(flush_after, |t| flush_after.saturating_sub(t.elapsed()));
            let msg =
                match tokio::time::timeout(wait.max(Duration::from_millis(10)), self.conn.recv())
                    .await
                {
                    Ok(m) => m?,
                    Err(_) => continue,
                };
            match msg {
                Message::CopyData(d) => match wire::parse(d.data())? {
                    wire::Msg::XLogData {
                        start,
                        end,
                        send_ms,
                        data,
                    } => {
                        self.server_lsn = self.server_lsn.max(end);
                        if data.is_empty() {
                            continue;
                        }
                        if start != self.pos {
                            return Err(format!(
                                "WAL arrived at {} but {} was expected",
                                wire::format_lsn(start),
                                wire::format_lsn(self.pos)
                            ));
                        }
                        if self.pending.data.is_empty() {
                            self.pending.timeline = self.timeline;
                            self.pending.start_lsn = start;
                            self.pending.first_ms = send_ms;
                            self.since = Some(Instant::now());
                        }
                        self.pending.data.extend_from_slice(data);
                        self.pos = start + data.len() as u64;
                        self.pending.end_lsn = self.pos;
                        self.pending.last_ms = send_ms;
                    }
                    wire::Msg::Keepalive {
                        end,
                        send_ms,
                        reply,
                    } => {
                        self.server_lsn = self.server_lsn.max(end);
                        if !self.pending.data.is_empty() {
                            self.pending.last_ms = self.pending.last_ms.max(send_ms);
                        }
                        if reply {
                            let msg = wire::status_update(
                                self.pos,
                                self.confirmed,
                                crate::client::now_ms().cast_signed(),
                            );
                            self.conn.copy_data(&msg).await?;
                        }
                    }
                },
                Message::CopyDone => {
                    // End of this timeline: what came so far is one
                    // segment; then the next timeline.
                    self.conn.copy_done().await?;
                    let rows = self.conn.results_until_ready().await?;
                    let next_tli: u32 = rows
                        .first()
                        .and_then(|r| r.rows.first())
                        .and_then(|r| r.first())
                        .and_then(|v| v.as_deref())
                        .and_then(|v| v.parse().ok())
                        .ok_or("the stream ended without a next timeline")?;
                    let next_pos = rows
                        .first()
                        .and_then(|r| r.rows.first())
                        .and_then(|r| r.get(1))
                        .and_then(|v| v.as_deref())
                        .and_then(wire::parse_lsn)
                        .ok_or("the stream ended without a next position")?;
                    let hist = self
                        .conn
                        .query(&format!("TIMELINE_HISTORY {next_tli}"))
                        .await?;
                    let content = hist
                        .first()
                        .and_then(|r| r.first("content"))
                        .unwrap_or("")
                        .as_bytes()
                        .to_vec();
                    let seg = self.take();
                    self.timeline = next_tli;
                    self.pos = next_pos;
                    self.pending.history.push((next_tli, content));
                    self.begin().await?;
                    if !seg.data.is_empty() {
                        let mut seg = seg;
                        // History goes with the first segment of the new
                        // timeline.
                        seg.history.clear();
                        return Ok(seg);
                    }
                }
                Message::ErrorResponse(e) => return Err(error_of(&e)),
                _ => {}
            }
        }
    }
}
