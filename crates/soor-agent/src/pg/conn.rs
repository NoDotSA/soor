//! A connection to a Postgres server speaking the frontend/backend protocol
//! (version 3): TLS, password, MD5 and SCRAM-SHA-256 logins, simple queries
//! and, on replication connections, the replication commands and their
//! copy streams.

use std::sync::Arc;

use bytes::BytesMut;
use fallible_iterator::FallibleIterator;
use postgres_protocol::authentication::sasl::{ChannelBinding, ScramSha256};
use postgres_protocol::message::{backend, frontend};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::conninfo::{ConnInfo, SslMode};

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// One result set of a simple query (text values).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rows {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
}

impl Rows {
    /// The value of a column in the first row.
    pub fn first(&self, column: &str) -> Option<&str> {
        let i = self.columns.iter().position(|c| c == column)?;
        self.rows.first()?.get(i)?.as_deref()
    }
}

pub struct Conn {
    io: Box<dyn Io>,
    buf: BytesMut,
    /// Server parameters (`server_version`, ...).
    pub params: Vec<(String, String)>,
}

fn io_err(e: impl std::fmt::Display) -> String {
    format!("postgres: {e}")
}

/// The text of an error or notice response.
fn error_text(fields: backend::ErrorFields<'_>) -> String {
    let mut fields = fields;
    let (mut severity, mut code, mut message) = (String::new(), String::new(), String::new());
    while let Ok(Some(f)) = fields.next() {
        let v = String::from_utf8_lossy(f.value_bytes()).into_owned();
        match f.type_() {
            b'S' => severity = v,
            b'C' => code = v,
            b'M' => message = v,
            _ => {}
        }
    }
    format!("{severity} {code}: {message}")
}

/// Accepts any server certificate (`sslmode=require`, as libpq).
#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn tls_config(ci: &ConnInfo) -> Result<rustls::ClientConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(io_err)?;
    if ci.sslmode == SslMode::VerifyFull {
        let path = ci
            .sslrootcert
            .as_ref()
            .ok_or("sslmode=verify-full needs sslrootcert")?;
        let pem = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut roots = rustls::RootCertStore::empty();
        for c in rustls::pki_types::pem::PemObject::pem_slice_iter(&pem) {
            let c: rustls::pki_types::CertificateDer<'static> =
                c.map_err(|e| format!("{}: {e}", path.display()))?;
            roots.add(c).map_err(io_err)?;
        }
        Ok(builder.with_root_certificates(roots).with_no_client_auth())
    } else {
        Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
            .with_no_client_auth())
    }
}

impl Conn {
    /// Connects and logs in. A replication connection (`replication=true`)
    /// accepts the replication commands.
    pub async fn connect(ci: &ConnInfo, replication: bool) -> Result<Self, String> {
        let io: Box<dyn Io> = if ci.is_socket() {
            #[cfg(unix)]
            {
                let p = ci.socket_path();
                Box::new(
                    tokio::net::UnixStream::connect(&p)
                        .await
                        .map_err(|e| format!("{}: {e}", p.display()))?,
                )
            }
            #[cfg(not(unix))]
            {
                return Err("Unix sockets are not available on this system".into());
            }
        } else {
            let mut tcp = tokio::net::TcpStream::connect((ci.host.as_str(), ci.port))
                .await
                .map_err(|e| format!("{}:{}: {e}", ci.host, ci.port))?;
            let _ = tcp.set_nodelay(true);
            if ci.sslmode == SslMode::Disable {
                Box::new(tcp)
            } else {
                let mut b = BytesMut::new();
                frontend::ssl_request(&mut b);
                tcp.write_all(&b).await.map_err(io_err)?;
                let mut answer = [0u8; 1];
                tcp.read_exact(&mut answer).await.map_err(io_err)?;
                match answer[0] {
                    b'S' => {
                        let name = rustls::pki_types::ServerName::try_from(ci.host.clone())
                            .map_err(io_err)?;
                        let tls = tokio_rustls::TlsConnector::from(Arc::new(tls_config(ci)?))
                            .connect(name, tcp)
                            .await
                            .map_err(|e| format!("TLS with {}: {e}", ci.host))?;
                        Box::new(tls)
                    }
                    _ if ci.sslmode == SslMode::Prefer => Box::new(tcp),
                    _ => return Err(format!("{} does not offer TLS", ci.host)),
                }
            }
        };
        let mut c = Self {
            io,
            buf: BytesMut::new(),
            params: Vec::new(),
        };
        c.login(ci, replication).await?;
        Ok(c)
    }

    async fn send(&mut self, b: &[u8]) -> Result<(), String> {
        self.io.write_all(b).await.map_err(io_err)?;
        self.io.flush().await.map_err(io_err)
    }

    /// The next message from the server. A CopyBothResponse (`W`, which
    /// the protocol crate does not know) is returned as a CopyOutResponse:
    /// their bodies are the same, and only replication streams send it.
    pub async fn recv(&mut self) -> Result<backend::Message, String> {
        loop {
            if self.buf.first() == Some(&b'W') {
                if let Some(t) = self.buf.first_mut() {
                    *t = b'H';
                }
            }
            if let Some(m) = backend::Message::parse(&mut self.buf).map_err(io_err)? {
                return Ok(m);
            }
            let n = self.io.read_buf(&mut self.buf).await.map_err(io_err)?;
            if n == 0 {
                return Err("postgres closed the connection".into());
            }
        }
    }

    async fn login(&mut self, ci: &ConnInfo, replication: bool) -> Result<(), String> {
        let mut params = vec![
            ("user", ci.user.as_str()),
            ("database", ci.dbname.as_str()),
            ("application_name", "soor"),
            ("client_encoding", "UTF8"),
        ];
        if replication {
            params.push(("replication", "true"));
        }
        let mut b = BytesMut::new();
        frontend::startup_message(params, &mut b).map_err(io_err)?;
        self.send(&b).await?;
        let password = || {
            ci.password.as_deref().ok_or_else(|| {
                "the server asks for a password; put it in the connection string".to_owned()
            })
        };
        let mut scram: Option<ScramSha256> = None;
        loop {
            let mut b = BytesMut::new();
            match self.recv().await? {
                backend::Message::AuthenticationOk => {}
                backend::Message::AuthenticationCleartextPassword => {
                    frontend::password_message(password()?.as_bytes(), &mut b).map_err(io_err)?;
                    self.send(&b).await?;
                }
                backend::Message::AuthenticationMd5Password(body) => {
                    let h = postgres_protocol::authentication::md5_hash(
                        ci.user.as_bytes(),
                        password()?.as_bytes(),
                        body.salt(),
                    );
                    frontend::password_message(h.as_bytes(), &mut b).map_err(io_err)?;
                    self.send(&b).await?;
                }
                backend::Message::AuthenticationSasl(body) => {
                    let mut mechs = body.mechanisms();
                    let mut found = false;
                    while let Ok(Some(m)) = mechs.next() {
                        found |= m == "SCRAM-SHA-256";
                    }
                    if !found {
                        return Err("the server offers no SCRAM-SHA-256 login".into());
                    }
                    let s = ScramSha256::new(password()?.as_bytes(), ChannelBinding::unsupported());
                    frontend::sasl_initial_response("SCRAM-SHA-256", s.message(), &mut b)
                        .map_err(io_err)?;
                    self.send(&b).await?;
                    scram = Some(s);
                }
                backend::Message::AuthenticationSaslContinue(body) => {
                    let s = scram.as_mut().ok_or("unexpected SCRAM message")?;
                    s.update(body.data()).map_err(io_err)?;
                    frontend::sasl_response(s.message(), &mut b).map_err(io_err)?;
                    self.send(&b).await?;
                }
                backend::Message::AuthenticationSaslFinal(body) => {
                    scram
                        .as_mut()
                        .ok_or("unexpected SCRAM message")?
                        .finish(body.data())
                        .map_err(|e| format!("the server's SCRAM proof is wrong: {e}"))?;
                }
                backend::Message::ParameterStatus(p) => {
                    if let (Ok(k), Ok(v)) = (p.name(), p.value()) {
                        self.params.push((k.to_owned(), v.to_owned()));
                    }
                }
                backend::Message::BackendKeyData(_) | backend::Message::NoticeResponse(_) => {}
                backend::Message::ReadyForQuery(_) => return Ok(()),
                backend::Message::ErrorResponse(e) => return Err(error_text(e.fields())),
                _ => return Err("unexpected message while logging in".into()),
            }
        }
    }

    /// The server's major version (`server_version` 17.2 -> 17).
    pub fn server_major(&self) -> Option<u32> {
        let v = self.params.iter().find(|(k, _)| k == "server_version")?;
        v.1.split(['.', ' ']).next()?.parse().ok()
    }

    /// Sends a query (or replication command) and starts reading its reply.
    pub async fn start_query(&mut self, q: &str) -> Result<(), String> {
        let mut b = BytesMut::new();
        frontend::query(q, &mut b).map_err(io_err)?;
        self.send(&b).await
    }

    /// Runs a query (or replication command without a copy stream); every
    /// result set.
    pub async fn query(&mut self, q: &str) -> Result<Vec<Rows>, String> {
        self.start_query(q).await?;
        self.results_until_ready().await
    }

    /// Reads result sets until the server is ready again.
    pub async fn results_until_ready(&mut self) -> Result<Vec<Rows>, String> {
        let mut out = Vec::new();
        let mut err = None;
        loop {
            match self.recv().await? {
                backend::Message::RowDescription(d) => {
                    let mut cols = Vec::new();
                    let mut f = d.fields();
                    while let Ok(Some(c)) = f.next() {
                        cols.push(c.name().to_owned());
                    }
                    out.push(Rows {
                        columns: cols,
                        rows: Vec::new(),
                    });
                }
                backend::Message::DataRow(r) => {
                    let row = Self::row(&r)?;
                    if let Some(last) = out.last_mut() {
                        last.rows.push(row);
                    }
                }
                backend::Message::ErrorResponse(e) => err = Some(error_text(e.fields())),
                backend::Message::ReadyForQuery(_) => {
                    return match err {
                        Some(e) => Err(e),
                        None => Ok(out),
                    };
                }
                _ => {}
            }
        }
    }

    /// A data row's values as text.
    pub fn row(r: &backend::DataRowBody) -> Result<Vec<Option<String>>, String> {
        let buf = r.buffer();
        let mut out = Vec::new();
        let mut it = r.ranges();
        while let Some(range) = it.next().map_err(io_err)? {
            out.push(
                range.map(|rg| String::from_utf8_lossy(buf.get(rg).unwrap_or(&[])).into_owned()),
            );
        }
        Ok(out)
    }

    /// Sends one CopyData message.
    pub async fn copy_data(&mut self, data: &[u8]) -> Result<(), String> {
        let mut b = BytesMut::new();
        frontend::CopyData::new(data).map_err(io_err)?.write(&mut b);
        self.send(&b).await
    }

    /// Ends this side of a copy stream.
    pub async fn copy_done(&mut self) -> Result<(), String> {
        let mut b = BytesMut::new();
        frontend::copy_done(&mut b);
        self.send(&b).await
    }

    /// Says goodbye.
    pub async fn close(mut self) {
        let mut b = BytesMut::new();
        frontend::terminate(&mut b);
        let _ = self.send(&b).await;
    }
}

/// The text of an error response (for callers reading copy streams).
pub fn error_of(e: &backend::ErrorResponseBody) -> String {
    error_text(e.fields())
}
