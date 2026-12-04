//! A base backup over the replication protocol (`BASE_BACKUP`, PostgreSQL
//! 15+ format): a fast checkpoint, the WAL it needs included, the tablespace
//! map as a file. Its archives arrive as one copy stream.

use postgres_protocol::message::backend::Message;

use super::conn::{Conn, Rows, error_of};
use super::wire;

/// One piece of the copy stream.
pub enum Part<'a> {
    /// The next archive begins: `base.tar` or `<tablespace oid>.tar`.
    Archive {
        name: &'a str,
    },
    Data(&'a [u8]),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseInfo {
    pub start_lsn: u64,
    pub end_lsn: u64,
    pub timeline: u32,
}

/// Where an archive's members go in the snapshot tree.
pub fn archive_prefix(name: &str) -> Option<Vec<String>> {
    let stem = name.strip_suffix(".tar")?;
    if stem == "base" {
        return Some(vec!["data".into()]);
    }
    stem.parse::<u32>()
        .ok()
        .map(|oid| vec!["tablespaces".into(), oid.to_string()])
}

fn position(r: &Rows) -> Result<(u64, u32), String> {
    let lsn = r
        .rows
        .first()
        .and_then(|row| row.first())
        .and_then(|v| v.as_deref())
        .and_then(wire::parse_lsn)
        .ok_or("base backup: no position")?;
    let tli = r
        .rows
        .first()
        .and_then(|row| row.get(1))
        .and_then(|v| v.as_deref())
        .and_then(|v| v.parse().ok())
        .ok_or("base backup: no timeline")?;
    Ok((lsn, tli))
}

/// Takes a base backup, handing each piece to `each` as it arrives.
pub async fn run(
    c: &mut Conn,
    label: &str,
    mut each: impl FnMut(Part<'_>) -> Result<(), String>,
) -> Result<BaseInfo, String> {
    if c.server_major().is_some_and(|v| v < 15) {
        return Err("base backups need PostgreSQL 15 or later".into());
    }
    let label = label.replace('\'', "''");
    c.start_query(&format!(
        "BASE_BACKUP (LABEL '{label}', CHECKPOINT 'fast', WAL true, WAIT true, MANIFEST 'no', TABLESPACE_MAP true)"
    ))
    .await?;
    let mut sets: Vec<Rows> = Vec::new();
    let mut err = None;
    loop {
        match c.recv().await? {
            Message::RowDescription(d) => {
                let mut cols = Vec::new();
                let mut f = d.fields();
                while let Ok(Some(col)) = fallible_iterator::FallibleIterator::next(&mut f) {
                    cols.push(col.name().to_owned());
                }
                sets.push(Rows {
                    columns: cols,
                    rows: Vec::new(),
                });
            }
            Message::DataRow(r) => {
                let row = Conn::row(&r)?;
                if let Some(s) = sets.last_mut() {
                    s.rows.push(row);
                }
            }
            Message::CopyData(d) => {
                let b = d.data();
                match b.first() {
                    Some(b'n') => {
                        let rest = b.get(1..).unwrap_or(&[]);
                        let end = rest.iter().position(|x| *x == 0).unwrap_or(rest.len());
                        let name = std::str::from_utf8(rest.get(..end).unwrap_or(&[]))
                            .map_err(|_| "base backup: archive name is not UTF-8")?;
                        each(Part::Archive { name })?;
                    }
                    Some(b'd') => each(Part::Data(b.get(1..).unwrap_or(&[])))?,
                    // Progress and manifest: not used.
                    _ => {}
                }
            }
            Message::ErrorResponse(e) => err = Some(error_of(&e)),
            Message::ReadyForQuery(_) => break,
            _ => {}
        }
    }
    if let Some(e) = err {
        return Err(format!("base backup failed: {e}"));
    }
    // Start position, tablespaces, end position.
    let (start_lsn, timeline) = position(sets.first().ok_or("base backup: no start")?)?;
    let (end_lsn, _) = position(sets.last().ok_or("base backup: no end")?)?;
    Ok(BaseInfo {
        start_lsn,
        end_lsn,
        timeline,
    })
}
