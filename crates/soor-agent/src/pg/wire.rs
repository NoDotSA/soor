//! Replication stream messages (inside CopyData) and log positions.

/// Seconds from the Unix epoch to Postgres's (2000-01-01).
const PG_EPOCH_S: i64 = 946_684_800;

/// `X/Y` (hex high and low 32 bits).
pub fn parse_lsn(s: &str) -> Option<u64> {
    let (hi, lo) = s.trim().split_once('/')?;
    let hi = u64::from_str_radix(hi, 16).ok()?;
    let lo = u64::from_str_radix(lo, 16).ok()?;
    (hi <= u64::from(u32::MAX) && lo <= u64::from(u32::MAX)).then_some((hi << 32) | lo)
}

pub fn format_lsn(lsn: u64) -> String {
    format!("{:X}/{:X}", lsn >> 32, lsn & 0xffff_ffff)
}

/// Postgres microseconds since 2000 -> Unix milliseconds.
pub fn pg_time_to_unix_ms(us: i64) -> i64 {
    us.div_euclid(1000) + PG_EPOCH_S * 1000
}

pub fn unix_ms_to_pg_time(ms: i64) -> i64 {
    (ms - PG_EPOCH_S * 1000).saturating_mul(1000)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Msg<'a> {
    /// WAL bytes starting at `start`.
    XLogData {
        start: u64,
        end: u64,
        send_ms: i64,
        data: &'a [u8],
    },
    /// The server's position; answer at once when `reply`.
    Keepalive { end: u64, send_ms: i64, reply: bool },
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

pub fn parse(b: &[u8]) -> Result<Msg<'_>, String> {
    let bad = || "malformed replication message".to_owned();
    match b.first() {
        Some(b'w') => Ok(Msg::XLogData {
            start: u64_at(b, 1).ok_or_else(bad)?,
            end: u64_at(b, 9).ok_or_else(bad)?,
            send_ms: pg_time_to_unix_ms(u64_at(b, 17).ok_or_else(bad)?.cast_signed()),
            data: b.get(25..).ok_or_else(bad)?,
        }),
        Some(b'k') => Ok(Msg::Keepalive {
            end: u64_at(b, 1).ok_or_else(bad)?,
            send_ms: pg_time_to_unix_ms(u64_at(b, 9).ok_or_else(bad)?.cast_signed()),
            reply: *b.get(17).ok_or_else(bad)? != 0,
        }),
        Some(t) => Err(format!("unknown replication message {:?}", char::from(*t))),
        None => Err(bad()),
    }
}

/// A standby status update: written, flushed (safe to release), applied.
pub fn status_update(written: u64, flushed: u64, now_ms: i64) -> Vec<u8> {
    let mut v = Vec::with_capacity(34);
    v.push(b'r');
    v.extend_from_slice(&written.to_be_bytes());
    v.extend_from_slice(&flushed.to_be_bytes());
    v.extend_from_slice(&flushed.to_be_bytes());
    v.extend_from_slice(&unix_ms_to_pg_time(now_ms).to_be_bytes());
    v.push(0);
    v
}

/// The WAL file name holding `lsn` (`TTTTTTTTXXXXXXXXYYYYYYYY`).
pub fn wal_file_name(timeline: u32, lsn: u64, segment_size: u64) -> String {
    let seg = lsn / segment_size.max(1);
    let per_id = 0x1_0000_0000 / segment_size.max(1);
    format!("{timeline:08X}{:08X}{:08X}", seg / per_id, seg % per_id)
}

/// The timeline and first LSN of a WAL file name, if it is one.
pub fn parse_wal_file_name(name: &str, segment_size: u64) -> Option<(u32, u64)> {
    if name.len() != 24 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let tli = u32::from_str_radix(name.get(0..8)?, 16).ok()?;
    let hi = u64::from_str_radix(name.get(8..16)?, 16).ok()?;
    let lo = u64::from_str_radix(name.get(16..24)?, 16).ok()?;
    let per_id = 0x1_0000_0000 / segment_size.max(1);
    Some((tli, (hi * per_id + lo) * segment_size))
}
