//! A streaming reader for the tar archives `BASE_BACKUP` sends (ustar,
//! with GNU long names and pax path records handled).

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Hardlink,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub path: String,
    pub kind: Kind,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub user: String,
    pub group: String,
    pub mtime_s: i64,
    pub size: u64,
    pub link: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Start(Header),
    Data(Vec<u8>),
    /// The current member's data is complete.
    End,
}

/// Feed bytes in; take events out.
#[derive(Default)]
pub struct Reader {
    buf: Vec<u8>,
    /// Bytes of the current member still to come, and its padding.
    left: u64,
    pad: u64,
    long_name: Option<String>,
    long_link: Option<String>,
    /// Collecting a GNU long name / pax record body.
    meta: Option<(u8, Vec<u8>, u64)>,
    finished: bool,
}

fn octal(field: &[u8]) -> Result<u64, String> {
    // Large values use base-256 (first byte 0x80).
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        let mut v: u64 = 0;
        for (i, b) in field.iter().enumerate() {
            let b = if i == 0 { b & 0x7f } else { *b };
            v = v
                .checked_mul(256)
                .and_then(|v| v.checked_add(u64::from(b)))
                .ok_or("tar number too large")?;
        }
        return Ok(v);
    }
    let s: String = field
        .iter()
        .take_while(|b| **b != 0)
        .map(|b| char::from(*b))
        .collect();
    let s = s.trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| format!("bad tar number `{s}`"))
}

fn text(field: &[u8]) -> String {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(field.get(..end).unwrap_or(&[])).into_owned()
}

fn field(h: &[u8], at: usize, len: usize) -> &[u8] {
    h.get(at..at + len).unwrap_or(&[])
}

/// `path` from pax records (`<len> path=<value>\n`).
fn pax_path(body: &[u8], key: &str) -> Option<String> {
    let s = String::from_utf8_lossy(body);
    s.split('\n').find_map(|rec| {
        let (_, kv) = rec.split_once(' ')?;
        let (k, v) = kv.split_once('=')?;
        (k == key).then(|| v.to_owned())
    })
}

impl Reader {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the end-of-archive marker was seen.
    pub fn finished(&self) -> bool {
        self.finished
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<Event>, String> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            if self.left > 0 {
                if self.buf.is_empty() {
                    break;
                }
                let n = usize::try_from(self.left.min(self.buf.len() as u64)).unwrap_or(0);
                let chunk: Vec<u8> = self.buf.drain(..n).collect();
                self.left -= n as u64;
                if let Some((_, body, _)) = self.meta.as_mut() {
                    body.extend_from_slice(&chunk);
                } else {
                    out.push(Event::Data(chunk));
                }
                if self.left == 0 {
                    self.end_member(&mut out);
                }
                continue;
            }
            if self.pad > 0 {
                let n = usize::try_from(self.pad.min(self.buf.len() as u64)).unwrap_or(0);
                if n == 0 {
                    break;
                }
                self.buf.drain(..n);
                self.pad -= n as u64;
                continue;
            }
            if self.buf.len() < 512 {
                break;
            }
            let h: Vec<u8> = self.buf.drain(..512).collect();
            if h.iter().all(|b| *b == 0) {
                self.finished = true;
                continue;
            }
            let size = octal(field(&h, 124, 12))?;
            let typ = h.get(156).copied().unwrap_or(0);
            self.left = size;
            self.pad = (512 - size % 512) % 512;
            match typ {
                b'L' | b'K' | b'x' | b'g' => {
                    self.meta = Some((typ, Vec::new(), size));
                    if size == 0 {
                        self.end_member(&mut out);
                    }
                    continue;
                }
                _ => {}
            }
            let mut path = text(field(&h, 0, 100));
            let prefix = text(field(&h, 345, 155));
            if &h.get(257..262).unwrap_or(&[])[..] == b"ustar" && !prefix.is_empty() {
                path = format!("{prefix}/{path}");
            }
            if let Some(l) = self.long_name.take() {
                path = l;
            }
            let mut link = text(field(&h, 157, 100));
            if let Some(l) = self.long_link.take() {
                link = l;
            }
            let kind = match typ {
                b'0' | 0 | b'7' => Kind::File,
                b'5' => Kind::Dir,
                b'2' => Kind::Symlink,
                b'1' => Kind::Hardlink,
                _ => Kind::Other,
            };
            if kind != Kind::File {
                // Only regular files carry data here.
                self.left = if kind == Kind::Other { size } else { 0 };
                self.pad = if kind == Kind::Other { self.pad } else { 0 };
            }
            out.push(Event::Start(Header {
                path: path.trim_end_matches('/').to_owned(),
                kind: kind.clone(),
                mode: u32::try_from(octal(field(&h, 100, 8))? & 0o7777).unwrap_or(0),
                uid: u32::try_from(octal(field(&h, 108, 8))?).unwrap_or(0),
                gid: u32::try_from(octal(field(&h, 116, 8))?).unwrap_or(0),
                user: text(field(&h, 265, 32)),
                group: text(field(&h, 297, 32)),
                mtime_s: i64::try_from(octal(field(&h, 136, 12))?).unwrap_or(0),
                size: if kind == Kind::File { size } else { 0 },
                link,
            }));
            if self.left == 0 {
                out.push(Event::End);
            }
        }
        Ok(out)
    }

    fn end_member(&mut self, out: &mut Vec<Event>) {
        match self.meta.take() {
            Some((b'L', body, _)) => self.long_name = Some(text(&body)),
            Some((b'K', body, _)) => self.long_link = Some(text(&body)),
            Some((b'x', body, _)) => {
                if let Some(p) = pax_path(&body, "path") {
                    self.long_name = Some(p);
                }
                if let Some(p) = pax_path(&body, "linkpath") {
                    self.long_link = Some(p);
                }
            }
            Some(_) => {}
            None => out.push(Event::End),
        }
    }
}
