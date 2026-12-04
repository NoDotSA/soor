//! Connection strings, as libpq writes them: `key=value` pairs
//! (`host=/var/run/postgresql user=soor_backup`) or a URI
//! (`postgresql://user:password@host:port/dbname?sslmode=require`).

use std::path::PathBuf;

/// How TLS is used (`sslmode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SslMode {
    Disable,
    /// TLS when the server offers it (libpq's default).
    Prefer,
    /// TLS without checking the certificate (as libpq).
    Require,
    /// TLS with the certificate checked against `sslrootcert` and the
    /// host name.
    VerifyFull,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ConnInfo {
    /// A host name, or a directory holding the Unix socket.
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: Option<String>,
    pub dbname: String,
    pub sslmode: SslMode,
    pub sslrootcert: Option<PathBuf>,
}

impl std::fmt::Debug for ConnInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the password.
        f.debug_struct("ConnInfo")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("dbname", &self.dbname)
            .field("sslmode", &self.sslmode)
            .finish_non_exhaustive()
    }
}

impl ConnInfo {
    /// Whether `host` names a Unix socket directory.
    pub fn is_socket(&self) -> bool {
        self.host.starts_with('/')
    }

    /// The Unix socket path (`<dir>/.s.PGSQL.<port>`).
    pub fn socket_path(&self) -> PathBuf {
        PathBuf::from(&self.host).join(format!(".s.PGSQL.{}", self.port))
    }
}

fn percent_decode(s: &str) -> Result<String, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b.get(i) {
            Some(b'%') => {
                let h = b
                    .get(i + 1..i + 3)
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                    .ok_or("bad %-escape in the connection string")?;
                out.push(h);
                i += 3;
            }
            Some(c) => {
                out.push(*c);
                i += 1;
            }
            None => break,
        }
    }
    String::from_utf8(out).map_err(|_| "connection string is not UTF-8".to_owned())
}

fn set(c: &mut ConnInfo, key: &str, val: String) -> Result<(), String> {
    match key {
        "host" | "hostaddr" => c.host = val,
        "port" => c.port = val.parse().map_err(|_| format!("bad port `{val}`"))?,
        "user" => c.user = val,
        "password" => c.password = Some(val),
        "dbname" => c.dbname = val,
        "sslmode" => {
            c.sslmode = match val.as_str() {
                "disable" => SslMode::Disable,
                "allow" | "prefer" => SslMode::Prefer,
                "require" | "verify-ca" => SslMode::Require,
                "verify-full" => SslMode::VerifyFull,
                other => return Err(format!("unknown sslmode `{other}`")),
            }
        }
        "sslrootcert" => c.sslrootcert = Some(PathBuf::from(val)),
        // Accepted and ignored.
        "application_name" | "connect_timeout" | "options" | "replication" => {}
        other => return Err(format!("unknown connection setting `{other}`")),
    }
    Ok(())
}

/// Parses a connection string. Unset values take libpq's defaults: host
/// `/var/run/postgresql` (`localhost` on Windows), port 5432, the database
/// named like the user.
pub fn parse(s: &str) -> Result<ConnInfo, String> {
    let mut c = ConnInfo {
        host: if cfg!(windows) {
            "localhost".into()
        } else {
            "/var/run/postgresql".into()
        },
        port: 5432,
        user: String::new(),
        password: None,
        dbname: String::new(),
        sslmode: SslMode::Prefer,
        sslrootcert: None,
    };
    let s = s.trim();
    if let Some(rest) = s
        .strip_prefix("postgresql://")
        .or_else(|| s.strip_prefix("postgres://"))
    {
        let (main, query) = rest.split_once('?').unwrap_or((rest, ""));
        let (auth_host, db) = main.split_once('/').unwrap_or((main, ""));
        let (auth, hostport) = match auth_host.rsplit_once('@') {
            Some((a, h)) => (Some(a), h),
            None => (None, auth_host),
        };
        if let Some(a) = auth {
            let (u, p) = match a.split_once(':') {
                Some((u, p)) => (u, Some(p)),
                None => (a, None),
            };
            c.user = percent_decode(u)?;
            c.password = p.map(percent_decode).transpose()?;
        }
        if !hostport.is_empty() {
            let (h, p) = if let Some(v6) = hostport.strip_prefix('[') {
                let (h, rest) = v6.split_once(']').ok_or("bad IPv6 host")?;
                (h.to_owned(), rest.strip_prefix(':'))
            } else {
                match hostport.rsplit_once(':') {
                    Some((h, p)) => (h.to_owned(), Some(p)),
                    None => (hostport.to_owned(), None),
                }
            };
            if !h.is_empty() {
                c.host = percent_decode(&h)?;
            }
            if let Some(p) = p {
                c.port = p.parse().map_err(|_| format!("bad port `{p}`"))?;
            }
        }
        if !db.is_empty() {
            c.dbname = percent_decode(db)?;
        }
        for kv in query.split('&').filter(|kv| !kv.is_empty()) {
            let (k, v) = kv.split_once('=').ok_or("bad URI parameter")?;
            set(&mut c, k, percent_decode(v)?)?;
        }
    } else {
        // key=value, values optionally in single quotes with \' and \\.
        let mut chars = s.chars().peekable();
        loop {
            while chars.peek().is_some_and(|c| c.is_whitespace()) {
                chars.next();
            }
            if chars.peek().is_none() {
                break;
            }
            let mut key = String::new();
            while let Some(&ch) = chars.peek() {
                if ch == '=' || ch.is_whitespace() {
                    break;
                }
                key.push(ch);
                chars.next();
            }
            while chars.peek().is_some_and(|c| c.is_whitespace()) {
                chars.next();
            }
            if chars.next() != Some('=') {
                return Err(format!("expected `=` after `{key}`"));
            }
            while chars.peek().is_some_and(|c| c.is_whitespace()) {
                chars.next();
            }
            let mut val = String::new();
            if chars.peek() == Some(&'\'') {
                chars.next();
                loop {
                    match chars.next() {
                        Some('\\') => val.push(chars.next().ok_or("unterminated quote")?),
                        Some('\'') => break,
                        Some(ch) => val.push(ch),
                        None => return Err("unterminated quote".into()),
                    }
                }
            } else {
                while let Some(&ch) = chars.peek() {
                    if ch.is_whitespace() {
                        break;
                    }
                    val.push(ch);
                    chars.next();
                }
            }
            set(&mut c, &key, val)?;
        }
    }
    if c.user.is_empty() {
        return Err("the connection string needs a user".into());
    }
    if c.dbname.is_empty() {
        c.dbname = c.user.clone();
    }
    Ok(c)
}
