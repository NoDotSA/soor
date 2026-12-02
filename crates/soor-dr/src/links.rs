//! Bandwidth between DRs: `<data>/links.toml`, applied by the puller to
//! what it pulls.
//!
//! ```toml
//! [[link]]
//! peer = "*"              # or a peer's node ID (hex); the first match wins
//! rate = "unlimited"      # outside every window
//! [[link.window]]
//! days = "mon-fri"        # mon, tue, ...; ranges and lists ("sat,sun")
//! from = "08:00"
//! to = "18:00"            # may wrap past midnight
//! rate = "2Gbit"          # Kbit/Mbit/Gbit per second, KB/MB/GB per second, or "unlimited"
//! ```
//!
//! Times are in the DR's time zone. Pending snapshots are pulled by
//! priority weights: high 6, normal 3, low 1.

use std::path::Path;

use jiff::ZonedDateTime;
use jiff::civil::Weekday;
use serde::Deserialize;

use crate::Error;

const FILE: &str = "links.toml";
/// Turns each priority (high, normal, low) gets in one round.
pub const WEIGHTS: [u32; 3] = [6, 3, 1];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    #[serde(default)]
    link: Vec<RawLink>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLink {
    peer: String,
    #[serde(default = "unlimited")]
    rate: String,
    #[serde(default)]
    window: Vec<RawWindow>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWindow {
    days: String,
    from: String,
    to: String,
    rate: String,
}

fn unlimited() -> String {
    "unlimited".to_owned()
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Window {
    days: [bool; 7],
    from_min: u32,
    to_min: u32,
    rate: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Link {
    peer: Option<[u8; 32]>,
    rate: Option<u64>,
    windows: Vec<Window>,
}

/// The configured links; empty: unlimited everywhere.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Links {
    links: Vec<Link>,
}

/// Bytes per second; `None` is unlimited.
pub fn parse_rate(s: &str) -> Option<Option<u64>> {
    let s = s.trim();
    if s.eq_ignore_ascii_case("unlimited") {
        return Some(None);
    }
    let split = s.find(|c: char| !c.is_ascii_digit() && c != '.')?;
    let (num, unit) = s.split_at(split);
    let n: f64 = num.parse().ok()?;
    let per_sec = match unit.trim() {
        "Kbit" => n * 1e3 / 8.0,
        "Mbit" => n * 1e6 / 8.0,
        "Gbit" => n * 1e9 / 8.0,
        "KB" => n * 1e3,
        "MB" => n * 1e6,
        "GB" => n * 1e9,
        _ => return None,
    };
    (per_sec >= 1.0 && per_sec.is_finite()).then_some(Some(per_sec as u64))
}

fn day(s: &str) -> Option<usize> {
    ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
        .iter()
        .position(|d| d.eq_ignore_ascii_case(s.trim()))
}

fn parse_days(s: &str) -> Option<[bool; 7]> {
    let mut out = [false; 7];
    for part in s.split(',') {
        match part.split_once('-') {
            Some((a, b)) => {
                let (a, b) = (day(a)?, day(b)?);
                let mut d = a;
                loop {
                    *out.get_mut(d)? = true;
                    if d == b {
                        break;
                    }
                    d = (d + 1) % 7;
                }
            }
            None => *out.get_mut(day(part)?)? = true,
        }
    }
    Some(out)
}

fn parse_hhmm(s: &str) -> Option<u32> {
    let (h, m) = s.trim().split_once(':')?;
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    (h <= 24 && m < 60 && h * 60 + m <= 24 * 60).then_some(h * 60 + m)
}

fn weekday_index(w: Weekday) -> usize {
    match w {
        Weekday::Monday => 0,
        Weekday::Tuesday => 1,
        Weekday::Wednesday => 2,
        Weekday::Thursday => 3,
        Weekday::Friday => 4,
        Weekday::Saturday => 5,
        Weekday::Sunday => 6,
    }
}

impl Window {
    fn covers(&self, wd: usize, minute: u32) -> bool {
        if self.from_min <= self.to_min {
            self.days.get(wd).copied().unwrap_or(false)
                && minute >= self.from_min
                && minute < self.to_min
        } else {
            // Wraps midnight: the evening part counts for its own day, the
            // morning part for the day before.
            let prev = (wd + 6) % 7;
            (self.days.get(wd).copied().unwrap_or(false) && minute >= self.from_min)
                || (self.days.get(prev).copied().unwrap_or(false) && minute < self.to_min)
        }
    }
}

impl Links {
    pub fn parse(text: &str) -> Result<Self, String> {
        let raw: RawFile = toml::from_str(text).map_err(|e| e.to_string())?;
        let mut links = Vec::new();
        for l in raw.link {
            let peer = if l.peer == "*" {
                None
            } else {
                let mut id = [0u8; 32];
                hex::decode_to_slice(&l.peer, &mut id)
                    .map_err(|_| format!("peer `{}` is not \"*\" or a node ID", l.peer))?;
                Some(id)
            };
            let rate = parse_rate(&l.rate).ok_or_else(|| format!("bad rate `{}`", l.rate))?;
            let mut windows = Vec::new();
            for w in l.window {
                windows.push(Window {
                    days: parse_days(&w.days).ok_or_else(|| format!("bad days `{}`", w.days))?,
                    from_min: parse_hhmm(&w.from)
                        .ok_or_else(|| format!("bad time `{}`", w.from))?,
                    to_min: parse_hhmm(&w.to).ok_or_else(|| format!("bad time `{}`", w.to))?,
                    rate: parse_rate(&w.rate).ok_or_else(|| format!("bad rate `{}`", w.rate))?,
                });
            }
            links.push(Link {
                peer,
                rate,
                windows,
            });
        }
        Ok(Self { links })
    }

    /// `<data>/links.toml`, or unlimited links when there is none.
    pub fn load(data: &Path) -> Result<Self, Error> {
        let p = data.join(FILE);
        match std::fs::read_to_string(&p) {
            Ok(t) => Self::parse(&t).map_err(|e| Error::Config(p, e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(Error::Io(p, e)),
        }
    }

    /// The pull rate from `peer` at `at` (bytes per second; `None`
    /// unlimited).
    pub fn rate(&self, peer: &[u8; 32], at: &ZonedDateTime) -> Option<u64> {
        let link = self
            .links
            .iter()
            .find(|l| l.peer.is_none_or(|p| p == *peer))?;
        let wd = weekday_index(at.weekday());
        let minute =
            u32::from(at.hour().unsigned_abs()) * 60 + u32::from(at.minute().unsigned_abs());
        link.windows
            .iter()
            .find(|w| w.covers(wd, minute))
            .map_or(link.rate, |w| w.rate)
    }
}

/// Paces a pull to a rate: call [`Pace::took`] with each payload's size.
pub struct Pace {
    rate: Option<u64>,
    start: std::time::Instant,
    bytes: u64,
}

impl Pace {
    pub fn new(rate: Option<u64>) -> Self {
        Self {
            rate,
            start: std::time::Instant::now(),
            bytes: 0,
        }
    }

    /// Accounts `n` bytes; sleeps while ahead of the rate.
    pub async fn took(&mut self, n: u64) {
        let Some(rate) = self.rate else { return };
        self.bytes += n;
        let due = std::time::Duration::from_secs_f64(self.bytes as f64 / rate as f64);
        let elapsed = self.start.elapsed();
        if due > elapsed {
            tokio::time::sleep(due - elapsed).await;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use jiff::tz::TimeZone;

    fn at(s: &str) -> ZonedDateTime {
        // e.g. "2026-12-07T09:00" (a Monday)
        let dt: jiff::civil::DateTime = s.parse().unwrap();
        dt.to_zoned_datetime(TimeZone::UTC).unwrap()
    }

    #[tokio::test]
    async fn the_pace_holds_the_rate() {
        let start = std::time::Instant::now();
        let mut p = Pace::new(Some(1_000_000));
        for _ in 0..3 {
            p.took(100_000).await;
        }
        assert!(start.elapsed() >= std::time::Duration::from_millis(280));
        let start = std::time::Instant::now();
        let mut free = Pace::new(None);
        free.took(u64::MAX / 2).await;
        assert!(start.elapsed() < std::time::Duration::from_millis(100));
    }

    #[test]
    fn rates_parse() {
        assert_eq!(parse_rate("unlimited"), Some(None));
        assert_eq!(parse_rate("2Gbit"), Some(Some(250_000_000)));
        assert_eq!(parse_rate("100MB"), Some(Some(100_000_000)));
        assert_eq!(parse_rate("1.5Mbit"), Some(Some(187_500)));
        assert_eq!(parse_rate("fast"), None);
        assert_eq!(parse_rate("2 Tbit"), None);
    }

    #[test]
    fn windows_pick_the_rate() {
        let l = Links::parse(
            r#"
[[link]]
peer = "*"
rate = "unlimited"
[[link.window]]
days = "mon-fri"
from = "08:00"
to = "18:00"
rate = "2Gbit"
[[link.window]]
days = "sat,sun"
from = "22:00"
to = "06:00"
rate = "10MB"
"#,
        )
        .unwrap();
        let p = [1; 32];
        assert_eq!(
            l.rate(&p, &at("2026-12-07T09:00")),
            Some(250_000_000),
            "Monday"
        );
        assert_eq!(l.rate(&p, &at("2026-12-07T19:00")), None, "evening");
        assert_eq!(
            l.rate(&p, &at("2026-12-12T23:30")),
            Some(10_000_000),
            "Saturday night"
        );
        assert_eq!(
            l.rate(&p, &at("2026-12-13T05:00")),
            Some(10_000_000),
            "Sunday early"
        );
        assert_eq!(
            l.rate(&p, &at("2026-12-14T05:00")),
            Some(10_000_000),
            "after Sunday night"
        );
        assert_eq!(l.rate(&p, &at("2026-12-14T07:00")), None, "Monday early");
    }

    #[test]
    fn the_first_matching_link_wins() {
        let id = "ab".repeat(32);
        let l = Links::parse(&format!(
            "[[link]]\npeer = \"{id}\"\nrate = \"1MB\"\n[[link]]\npeer = \"*\"\nrate = \"5MB\"\n"
        ))
        .unwrap();
        assert_eq!(
            l.rate(&[0xab; 32], &at("2026-12-07T09:00")),
            Some(1_000_000)
        );
        assert_eq!(
            l.rate(&[0x01; 32], &at("2026-12-07T09:00")),
            Some(5_000_000)
        );
        assert_eq!(
            Links::default().rate(&[1; 32], &at("2026-12-07T09:00")),
            None
        );
        assert!(Links::parse("[[link]]\npeer = \"x\"\n").is_err());
        assert!(Links::parse("[[link]]\npeer = \"*\"\nspeed = 1\n").is_err());
    }
}
