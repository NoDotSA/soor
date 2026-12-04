//! fanotify event records, as read from the notification descriptor of a
//! group set up with `FAN_REPORT_DIR_FID` (kernel 5.9+): each event carries
//! the handle of the directory it concerns.
//!
//! Layout (little-endian on every Linux target we build): `event_len` u32,
//! `vers` u8, reserved u8, `metadata_len` u16, `mask` u64, `fd` i32, `pid`
//! i32; then information records of `info_type` u8, pad u8, `len` u16,
//! fsid 8 bytes, `handle_bytes` u32, `handle_type` i32 and the handle.

/// `FANOTIFY_METADATA_VERSION`.
pub const VERSION: u8 = 3;
/// `FAN_Q_OVERFLOW`.
pub const Q_OVERFLOW: u64 = 0x4000;
/// `FAN_EVENT_INFO_TYPE_FID`, `_DFID_NAME`, `_DFID`.
const INFO_FID: u8 = 1;
const INFO_DFID_NAME: u8 = 2;
const INFO_DFID: u8 = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A change in a directory: key = fsid (8) || handle type (4, LE) ||
    /// handle bytes.
    Dir(Vec<u8>),
    /// The kernel dropped events.
    Overflow,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// The fsid of a directory key.
pub fn fsid(key: &[u8]) -> Option<[u8; 8]> {
    key.get(..8)?.try_into().ok()
}

/// The events in one read. An event this code does not understand is
/// reported as an overflow: the agent then lists everything, which is never
/// wrong.
pub fn parse(buf: &[u8]) -> Result<Vec<Event>, String> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < buf.len() {
        let ev = buf.get(at..).unwrap_or(&[]);
        let len = u32_at(ev, 0).ok_or("truncated fanotify event")? as usize;
        if len < 24 || len > ev.len() {
            return Err("malformed fanotify event".into());
        }
        let ev = ev.get(..len).unwrap_or(&[]);
        if ev.get(4) != Some(&VERSION) {
            return Err(format!("unknown fanotify version {:?}", ev.get(4)));
        }
        let meta = usize::from(u16_at(ev, 6).ok_or("truncated fanotify event")?);
        let mask = u64_at(ev, 8).ok_or("truncated fanotify event")?;
        at += len;
        if mask & Q_OVERFLOW != 0 {
            out.push(Event::Overflow);
            continue;
        }
        let mut found = false;
        let mut i = meta;
        while i < len {
            let rec = ev.get(i..).unwrap_or(&[]);
            let rlen = usize::from(u16_at(rec, 2).ok_or("truncated fanotify record")?);
            if rlen < 4 || rlen > rec.len() {
                return Err("malformed fanotify record".into());
            }
            let rec = rec.get(..rlen).unwrap_or(&[]);
            match rec.first().copied() {
                Some(INFO_DFID | INFO_DFID_NAME) => {
                    let hb = u32_at(rec, 12).ok_or("truncated fanotify handle")? as usize;
                    let key: Vec<u8> = [
                        rec.get(4..12).ok_or("truncated fanotify handle")?,
                        rec.get(16..20).ok_or("truncated fanotify handle")?,
                        rec.get(20..20 + hb).ok_or("truncated fanotify handle")?,
                    ]
                    .concat();
                    out.push(Event::Dir(key));
                    found = true;
                }
                Some(INFO_FID) => {}
                _ => {}
            }
            i += rlen;
        }
        if !found {
            out.push(Event::Overflow);
        }
    }
    Ok(out)
}
