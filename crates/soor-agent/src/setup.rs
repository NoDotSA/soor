//! `soor init`: node key, state directory and the clock check.

use std::io::{BufRead, Write};

use soor_proto::v1::hello_reply::SkewVerdict;

use crate::Error;
use crate::client::{self, Dr};
use crate::config::Config;
use crate::state::StateDir;

/// Local and DR time as seen at the handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClockCheck {
    pub dr: String,
    pub local_ms: u64,
    pub dr_ms: u64,
    /// DR minus local.
    pub skew_ms: i64,
    pub verdict: SkewVerdict,
}

/// Handshakes with the first reachable DR and reports the clocks.
pub async fn clock_check(cfg: &Config, id: &client::Identity) -> Result<ClockCheck, Error> {
    let mut dr = Dr::connect_first(&cfg.drs, id).await?;
    let local_ms = client::now_ms();
    let r = dr.handshake(local_ms).await?;
    Ok(ClockCheck {
        dr: dr.address,
        local_ms,
        dr_ms: r.wall_clock_ms,
        skew_ms: r.skew_ms,
        verdict: SkewVerdict::try_from(r.skew).unwrap_or(SkewVerdict::Refuse),
    })
}

/// Local wall-clock time for display.
pub fn local_time(ms: u64) -> String {
    let ts = i64::try_from(ms)
        .ok()
        .and_then(|ms| jiff::Timestamp::from_millisecond(ms).ok());
    match ts {
        Some(t) => t
            .to_zoned_datetime(jiff::tz::TimeZone::system())
            .strftime("%Y-%m-%d %H:%M:%S%.3f %:z")
            .to_string(),
        None => format!("{ms} ms since 1970"),
    }
}

pub const NTP_HINT: &str = if cfg!(windows) {
    "enable time sync: `w32tm /config /syncfromflags:manual /manualpeerlist:pool.ntp.org /update` then `w32tm /resync`"
} else {
    "enable time sync: `timedatectl set-ntp true`"
};

/// Prints the clock check and decides whether setup may continue. A
/// refused skew always fails; otherwise the user confirms unless `silent`.
pub fn judge_clock(
    c: &ClockCheck,
    silent: bool,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let verdict = match c.verdict {
        SkewVerdict::Ok => "ok",
        SkewVerdict::Warn => "large",
        SkewVerdict::Refuse => "too large",
    };
    let _ = writeln!(out, "home DR:     {}", c.dr);
    let _ = writeln!(out, "local time:  {}", local_time(c.local_ms));
    let _ = writeln!(out, "DR time:     {}", local_time(c.dr_ms));
    let _ = writeln!(out, "difference:  {} ms ({verdict})", c.skew_ms);
    if c.verdict != SkewVerdict::Ok {
        let _ = writeln!(out, "warning: {NTP_HINT}");
    }
    if c.verdict == SkewVerdict::Refuse {
        return Err(Error::ClockRefused { skew_ms: c.skew_ms });
    }
    if silent {
        return Ok(());
    }
    let _ = write!(out, "Are both times correct? [y/N] ");
    let _ = out.flush();
    let mut answer = String::new();
    let _ = input.read_line(&mut answer);
    if matches!(answer.trim(), "y" | "Y" | "yes" | "Yes") {
        Ok(())
    } else {
        Err(Error::ClockNotConfirmed)
    }
}

/// Result of `soor init`.
pub struct Init {
    pub node_id: [u8; 32],
    pub created: bool,
    pub master_key: bool,
}

/// Creates the state directory and node key (kept if present).
pub fn init_state(cfg: &Config) -> Result<(StateDir, Init), Error> {
    let state = StateDir::prepare(&cfg.state_dir.value)?;
    let (key, created) = state.ensure_node_key()?;
    let master_key = state.master_key_path().exists();
    Ok((
        state,
        Init {
            node_id: key.node_id(),
            created,
            master_key,
        },
    ))
}
