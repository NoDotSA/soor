//! When snapshot groups run.
//!
//! A group runs whenever any of its folders' schedules is due. Times are in
//! the local time zone (the cluster time zone does not exist yet).
//! `every <n>` counts from the previous start; `daily` and cron fire at
//! wall-clock times. A run still busy when the next one is due causes that
//! one to be skipped, not queued.

use std::str::FromStr;

use jiff::tz::TimeZone;
use jiff::{Timestamp, ZonedDateTime};

use crate::config::Schedule;

fn zoned(ms: u64, tz: &TimeZone) -> Option<ZonedDateTime> {
    let ts = Timestamp::from_millisecond(i64::try_from(ms).ok()?).ok()?;
    Some(ts.to_zoned_datetime(tz.clone()))
}

fn millis(z: &ZonedDateTime) -> Option<u64> {
    u64::try_from(z.timestamp().as_millisecond()).ok()
}

/// The first time strictly after `after_ms` the schedule fires.
pub fn next_after(s: &Schedule, after_ms: u64, tz: &TimeZone) -> Option<u64> {
    match s {
        Schedule::Every { seconds } => after_ms.checked_add(seconds.checked_mul(1000)?),
        Schedule::Daily { hour, minute } => {
            let cron = croner::Cron::from_str(&format!("{minute} {hour} * * *")).ok()?;
            millis(
                &cron
                    .find_next_occurrence(&zoned(after_ms, tz)?, false)
                    .ok()?,
            )
        }
        Schedule::Cron { expr } => {
            let cron = croner::Cron::from_str(expr).ok()?;
            millis(
                &cron
                    .find_next_occurrence(&zoned(after_ms, tz)?, false)
                    .ok()?,
            )
        }
    }
}

/// When a group runs next. A group that never ran runs right away.
pub fn group_next(
    schedules: &[&Schedule],
    last_start: Option<u64>,
    now: u64,
    tz: &TimeZone,
) -> u64 {
    let Some(last) = last_start else {
        return now;
    };
    schedules
        .iter()
        .filter_map(|s| next_after(s, last, tz))
        .min()
        .unwrap_or(u64::MAX)
}

/// Runs that came due while a run started at `start` was still busy until
/// `end` (all of them are skipped).
pub fn missed(schedules: &[&Schedule], start: u64, end: u64, tz: &TimeZone) -> u32 {
    let mut n = 0u32;
    let mut t = start;
    while let Some(next) = schedules.iter().filter_map(|s| next_after(s, t, tz)).min() {
        if next >= end || n >= 10_000 {
            break;
        }
        n += 1;
        t = next;
    }
    n
}

/// Consecutive skipped runs before an alert.
pub const SKIP_ALERT: u32 = 3;

/// Longest wait between retries when no DR is reachable.
pub const MAX_BACKOFF_MS: u64 = 15 * 60 * 1000;

/// Delay before retry number `failures` (from 1): `base` doubling each
/// time, at most 15 minutes.
pub fn backoff_ms(base: u64, failures: u32) -> u64 {
    base.checked_shl(failures.saturating_sub(1).min(20))
        .map_or(MAX_BACKOFF_MS, |d| d.min(MAX_BACKOFF_MS))
}
