//! The data lane's client: chunks to and from a DR over N parallel streams
//! (TLS on TCP, switched to kernel TLS where the system has it), outside
//! gRPC. Any failure falls back to gRPC for the rest of the run.

use std::collections::VecDeque;
use std::sync::Arc;

use soor_core::ChunkPtr;
use soor_proto::lane::{self, Frame, Type};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, BufWriter, ReadHalf, WriteHalf};
use tokio::net::TcpStream;

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// How to secure lane connections.
#[derive(Clone)]
pub enum Security {
    Tls(Arc<rustls::ClientConfig>),
    /// Development: plaintext, naming this node in the first 32 bytes.
    InsecureDev([u8; 32]),
}

struct Stream {
    r: BufReader<ReadHalf<Box<dyn Io>>>,
    w: BufWriter<WriteHalf<Box<dyn Io>>>,
    /// Whether kernel TLS carries it.
    kernel: bool,
    /// Bytes sent on it so far.
    sent: u64,
}

/// A stream is replaced after this many bytes: rustls in user space renews
/// its keys after a few hundred gigabytes, which a kernel TLS peer cannot
/// follow.
const STREAM_BYTES: u64 = 64 << 30;

/// What a batch of PUTs came to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PutOutcome {
    pub stored: usize,
    pub rejected: usize,
    /// The DR is out of space.
    pub full: bool,
}

pub struct Lane {
    streams: Vec<Option<Stream>>,
    addr: String,
    sec: Security,
    /// QUIC: the endpoint and connection the streams belong to.
    quic: Option<(quinn::Endpoint, quinn::Connection)>,
}

fn err(e: impl std::fmt::Display) -> String {
    format!("data lane: {e}")
}

async fn open(addr: &str, sec: &Security) -> Result<Stream, String> {
    let tcp = tokio::time::timeout(std::time::Duration::from_secs(10), TcpStream::connect(addr))
        .await
        .map_err(|_| err("connect timed out"))?
        .map_err(err)?;
    let _ = tcp.set_nodelay(true);
    let (io, kernel): (Box<dyn Io>, bool) = match sec {
        Security::InsecureDev(node) => {
            let mut tcp = tcp;
            tcp.write_all(node).await.map_err(err)?;
            (Box::new(tcp), false)
        }
        Security::Tls(cfg) => {
            let name = rustls::pki_types::ServerName::try_from("soor-dr").map_err(err)?;
            let tls = tokio_rustls::TlsConnector::from(Arc::clone(cfg))
                .connect(name, tcp)
                .await
                .map_err(err)?;
            kernel_tls(tls)?
        }
    };
    let (r, w) = tokio::io::split(io);
    let mut s = Stream {
        r: BufReader::with_capacity(1 << 20, r),
        w: BufWriter::with_capacity(1 << 20, w),
        kernel,
        sent: 0,
    };
    match lane::read(&mut s.r).await.map_err(err)? {
        Some(f) if f.kind == Type::Ready => Ok(s),
        Some(f) if f.kind == Type::Error => Err(err(String::from_utf8_lossy(&f.body))),
        _ => Err(err("no READY from the DR")),
    }
}

fn kernel_tls(
    tls: tokio_rustls::client::TlsStream<TcpStream>,
) -> Result<(Box<dyn Io>, bool), String> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        if soor_auth::ktls::available() {
            let (tcp, conn) = tls.into_inner();
            let secrets = conn.dangerous_extract_secrets().map_err(err)?;
            soor_auth::ktls::enable(tcp.as_raw_fd(), &secrets).map_err(err)?;
            return Ok((Box::new(tcp), true));
        }
        Ok((Box::new(tls), false))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok((Box::new(tls), false))
    }
}

/// Puts frames on one stream, at most a window unacknowledged; one status
/// per frame, in order.
async fn put_on(
    s: &mut Stream,
    session: [u8; 16],
    frames: Vec<Vec<u8>>,
) -> Result<Vec<u8>, String> {
    let mut inflight: VecDeque<([u8; 64], usize)> = VecDeque::new();
    let mut bytes = 0usize;
    let mut out = Vec::with_capacity(frames.len());
    for f in frames {
        let key = lane::key_of(&f).ok_or_else(|| err("frame names no chunk"))?;
        let len = f.len();
        lane::write(&mut s.w, &Frame::new(Type::Put, session, f))
            .await
            .map_err(err)?;
        inflight.push_back((key, len));
        bytes += len;
        while inflight.len() >= lane::WINDOW_CHUNKS || bytes >= lane::WINDOW_BYTES {
            s.w.flush().await.map_err(err)?;
            let a = lane::read(&mut s.r).await.map_err(err)?;
            take_ack(a, &mut inflight, &mut bytes, &mut out)?;
        }
    }
    s.w.flush().await.map_err(err)?;
    while !inflight.is_empty() {
        let a = lane::read(&mut s.r).await.map_err(err)?;
        take_ack(a, &mut inflight, &mut bytes, &mut out)?;
    }
    Ok(out)
}

fn take_ack(
    a: Option<Frame>,
    inflight: &mut VecDeque<([u8; 64], usize)>,
    bytes: &mut usize,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let a = a.ok_or_else(|| err("the DR closed the stream"))?;
    if a.kind == Type::Error {
        return Err(err(String::from_utf8_lossy(&a.body)));
    }
    let (key, len) = inflight.pop_front().ok_or_else(|| err("unexpected ACK"))?;
    if a.kind != Type::Ack || a.body.len() != 65 || a.body.get(..64) != Some(&key[..]) {
        return Err(err("ACK does not match the chunk sent"));
    }
    *bytes -= len;
    out.push(a.body.get(64).copied().unwrap_or(lane::REJECTED));
    Ok(())
}

impl Lane {
    /// Opens `n` streams to `addr` (host:port of the data lane).
    pub async fn connect(addr: &str, sec: &Security, n: usize) -> Result<Self, String> {
        let mut streams = Vec::new();
        for _ in 0..n.max(1) {
            streams.push(Some(open(addr, sec).await?));
        }
        Ok(Self {
            streams,
            addr: addr.to_owned(),
            sec: sec.clone(),
            quic: None,
        })
    }

    /// Opens `n` streams on one QUIC connection to `addr`.
    pub async fn connect_quic(addr: &str, sec: &Security, n: usize) -> Result<Self, String> {
        let Security::Tls(cfg) = sec else {
            return Err(err("QUIC needs TLS"));
        };
        let target = tokio::net::lookup_host(addr)
            .await
            .map_err(err)?
            .next()
            .ok_or_else(|| err("no address"))?;
        let local: std::net::SocketAddr = if target.is_ipv6() {
            "[::]:0".parse().map_err(err)?
        } else {
            "0.0.0.0:0".parse().map_err(err)?
        };
        let crypto =
            quinn::crypto::rustls::QuicClientConfig::try_from((**cfg).clone()).map_err(err)?;
        let mut cc = quinn::ClientConfig::new(Arc::new(crypto));
        cc.transport_config(Arc::new(quic_transport()));
        let mut ep = quinn::Endpoint::client(local).map_err(err)?;
        ep.set_default_client_config(cc);
        let conn = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            ep.connect(target, "soor-dr").map_err(err)?,
        )
        .await
        .map_err(|_| err("QUIC connect timed out"))?
        .map_err(err)?;
        let mut streams = Vec::new();
        for _ in 0..n.max(1) {
            let (send, recv) = conn.open_bi().await.map_err(err)?;
            let io: Box<dyn Io> = Box::new(tokio::io::join(recv, send));
            let (r, w) = tokio::io::split(io);
            streams.push(Some(Stream {
                r: BufReader::with_capacity(1 << 20, r),
                w: BufWriter::with_capacity(1 << 20, w),
                kernel: false,
                sent: 0,
            }));
        }
        Ok(Self {
            streams,
            addr: addr.to_owned(),
            sec: sec.clone(),
            quic: Some((ep, conn)),
        })
    }

    /// Whether this lane runs over QUIC.
    pub fn is_quic(&self) -> bool {
        self.quic.is_some()
    }

    /// Streams, and how many run on kernel TLS.
    pub fn streams(&self) -> (usize, usize) {
        let k = self.streams.iter().flatten().filter(|s| s.kernel).count();
        (self.streams.len(), k)
    }

    /// Uploads framed chunks for a session, spread over the streams.
    pub async fn put(
        &mut self,
        session: [u8; 16],
        frames: Vec<Vec<u8>>,
    ) -> Result<PutOutcome, String> {
        let n = self.streams.len();
        let mut parts: Vec<Vec<Vec<u8>>> = vec![Vec::new(); n];
        for (i, f) in frames.into_iter().enumerate() {
            if let Some(p) = parts.get_mut(i % n) {
                p.push(f);
            }
        }
        let mut tasks = tokio::task::JoinSet::new();
        for (i, part) in parts.into_iter().enumerate() {
            if part.is_empty() {
                continue;
            }
            if self.quic.is_none()
                && self
                    .streams
                    .get(i)
                    .and_then(Option::as_ref)
                    .is_some_and(|s| s.sent > STREAM_BYTES)
            {
                let fresh = open(&self.addr, &self.sec).await?;
                if let Some(slot) = self.streams.get_mut(i) {
                    *slot = Some(fresh);
                }
            }
            let mut s = self
                .streams
                .get_mut(i)
                .and_then(Option::take)
                .ok_or_else(|| err("stream lost"))?;
            s.sent += part.iter().map(|f| f.len() as u64).sum::<u64>();
            tasks.spawn(async move {
                let r = put_on(&mut s, session, part).await;
                (i, s, r)
            });
        }
        let mut outcome = PutOutcome::default();
        let mut failed = None;
        while let Some(j) = tasks.join_next().await {
            let (i, s, r) = j.map_err(err)?;
            if let Some(slot) = self.streams.get_mut(i) {
                *slot = Some(s);
            }
            match r {
                Ok(statuses) => {
                    for st in statuses {
                        match st {
                            lane::STORED => outcome.stored += 1,
                            lane::FULL => outcome.full = true,
                            _ => outcome.rejected += 1,
                        }
                    }
                }
                Err(e) => failed = Some(e),
            }
        }
        match failed {
            Some(e) => Err(e),
            None => Ok(outcome),
        }
    }

    /// Fetches chunks by key, in order; `None` for chunks the DR lacks.
    /// Large requests are spread over the streams.
    pub async fn get(&mut self, ids: &[ChunkPtr]) -> Result<Vec<Option<Vec<u8>>>, String> {
        let n = self
            .streams
            .len()
            .clamp(1, ids.len().div_ceil(GET_SPREAD).max(1));
        let per = ids.len().div_ceil(n).max(1);
        let mut tasks = tokio::task::JoinSet::new();
        for (i, part) in ids.chunks(per).enumerate() {
            let mut s = self
                .streams
                .get_mut(i)
                .and_then(Option::take)
                .ok_or_else(|| err("stream lost"))?;
            let part = part.to_vec();
            tasks.spawn(async move {
                let r = get_on(&mut s, &part).await;
                (i, s, r)
            });
        }
        let mut parts: Vec<Option<Vec<Option<Vec<u8>>>>> = vec![None; ids.chunks(per).len()];
        let mut failed = None;
        while let Some(j) = tasks.join_next().await {
            let (i, s, r) = j.map_err(err)?;
            if let Some(slot) = self.streams.get_mut(i) {
                *slot = Some(s);
            }
            match r {
                Ok(got) => {
                    if let Some(p) = parts.get_mut(i) {
                        *p = Some(got);
                    }
                }
                Err(e) => failed = Some(e),
            }
        }
        if let Some(e) = failed {
            return Err(e);
        }
        Ok(parts.into_iter().flatten().flatten().collect())
    }
}

/// Chunks per stream below which a GET stays on fewer streams.
const GET_SPREAD: usize = 64;

/// Fetches chunks on one stream, in order.
async fn get_on(s: &mut Stream, ids: &[ChunkPtr]) -> Result<Vec<Option<Vec<u8>>>, String> {
    let mut out = Vec::with_capacity(ids.len());
    for part in ids.chunks(soor_proto::MAX_HAVE_IDS) {
        let body: Vec<u8> = part.iter().flat_map(ChunkPtr::key).collect();
        lane::write(&mut s.w, &Frame::new(Type::Get, [0; 16], body))
            .await
            .map_err(err)?;
        s.w.flush().await.map_err(err)?;
        for id in part {
            let f = lane::read(&mut s.r)
                .await
                .map_err(err)?
                .ok_or_else(|| err("the DR closed the stream"))?;
            let key = id.key();
            match f.kind {
                Type::Chunk if f.body.get(..64) == Some(&key[..]) => {
                    out.push(Some(f.body.get(64..).unwrap_or(&[]).to_vec()));
                }
                Type::Missing if f.body == key => out.push(None),
                Type::Error => return Err(err(String::from_utf8_lossy(&f.body))),
                _ => return Err(err("reply does not match the chunk asked for")),
            }
        }
    }
    Ok(out)
}

/// QUIC flow-control windows for bulk transfer (as the DR's).
fn quic_transport() -> quinn::TransportConfig {
    let mut t = quinn::TransportConfig::default();
    t.max_concurrent_bidi_streams(quinn::VarInt::from_u32(0));
    t.max_concurrent_uni_streams(quinn::VarInt::from_u32(0));
    t.stream_receive_window(quinn::VarInt::from_u32(16 << 20));
    t.receive_window(quinn::VarInt::from_u32(256 << 20));
    t.send_window(256 << 20);
    t.keep_alive_interval(Some(std::time::Duration::from_secs(10)));
    t
}
