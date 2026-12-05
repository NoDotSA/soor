//! The data lane's server: chunks in and out over TLS on TCP (switched to
//! kernel TLS where the system has it), outside gRPC. See
//! `soor_proto::lane` for the frames.

use std::sync::Arc;

use soor_proto::lane::{self, Frame, Type};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tonic::Status;

use crate::service::{Caller, Dr, Upload, store_group};

/// Chunks stored per batch (one write and sync each), as on the control
/// lane.
const BATCH_CHUNKS: usize = 64;
const BATCH_BYTES: usize = 16 << 20;

/// One stream's batch waiting to be stored with others.
pub struct Job {
    upload: Upload,
    reply: tokio::sync::oneshot::Sender<Result<Vec<u8>, String>>,
}

/// Most chunks, and bytes, stored in one group.
const GROUP_CHUNKS: usize = 1024;
const GROUP_BYTES: usize = 256 << 20;

/// Stores the batches of all data lane streams in groups: whatever is
/// waiting when the store is free goes in one write (group commit).
pub async fn ingest(dr: Dr, mut rx: mpsc::Receiver<Job>) {
    while let Some(first) = rx.recv().await {
        let mut chunks = first.upload.frames.len();
        let mut bytes: usize = first.upload.frames.iter().map(Vec::len).sum();
        let mut jobs = vec![first];
        while chunks < GROUP_CHUNKS && bytes < GROUP_BYTES {
            match rx.try_recv() {
                Ok(j) => {
                    chunks += j.upload.frames.len();
                    bytes += j.upload.frames.iter().map(Vec::len).sum::<usize>();
                    jobs.push(j);
                }
                Err(_) => break,
            }
        }
        let (data, replies): (Vec<_>, Vec<_>) =
            jobs.into_iter().map(|j| (j.upload, j.reply)).unzip();
        let results = dr
            .with_store(move |s, now| Ok(store_group(s, &data, now)))
            .await;
        match results {
            Ok(rs) => {
                for (r, reply) in rs.into_iter().zip(replies) {
                    let _ = reply.send(r.map_err(|s| s.message().to_owned()));
                }
            }
            Err(e) => {
                for reply in replies {
                    let _ = reply.send(Err(e.message().to_owned()));
                }
            }
        }
    }
}

/// The ingest task's queue (started on first use).
fn ingest_queue(dr: &Dr) -> mpsc::Sender<Job> {
    dr.ingest
        .get_or_init(|| {
            let (tx, rx) = mpsc::channel(256);
            tokio::spawn(ingest(dr.clone(), rx));
            tx
        })
        .clone()
}

/// How a connection is secured.
#[derive(Clone)]
pub enum Security {
    /// TLS with the node's certificates.
    Tls(Arc<rustls::ServerConfig>),
    /// Development only: plaintext, the client names its node in its first
    /// 32 bytes.
    InsecureDev,
}

/// Serves the data lane on `listener` until the task is dropped.
pub async fn serve(dr: Dr, listener: TcpListener, sec: Security) {
    loop {
        let Ok((tcp, _)) = listener.accept().await else {
            continue;
        };
        let _ = tcp.set_nodelay(true);
        let (dr, sec) = (dr.clone(), sec.clone());
        tokio::spawn(async move {
            if let Err(e) = connection(dr, tcp, sec).await {
                tracing::debug!(error = %e, "data lane connection ended");
            }
        });
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

async fn connection(dr: Dr, tcp: TcpStream, sec: Security) -> Result<(), String> {
    let (io, caller): (Box<dyn Io>, Caller) = match sec {
        Security::InsecureDev => {
            let mut tcp = tcp;
            let mut node = [0u8; 32];
            tokio::io::AsyncReadExt::read_exact(&mut tcp, &mut node)
                .await
                .map_err(|e| e.to_string())?;
            (Box::new(tcp), Caller::Header(Ok(node)))
        }
        Security::Tls(cfg) => {
            let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
            let tls =
                tokio::time::timeout(std::time::Duration::from_secs(10), acceptor.accept(tcp))
                    .await
                    .map_err(|_| "TLS handshake timed out".to_owned())?
                    .map_err(|e| e.to_string())?;
            let chain: Vec<Vec<u8>> = tls
                .get_ref()
                .1
                .peer_certificates()
                .map(|c| c.iter().map(|d| d.as_ref().to_vec()).collect())
                .unwrap_or_default();
            (kernel_tls(tls), Caller::Tls(chain))
        }
    };
    let who = match who(&dr, caller).await {
        Ok(w) => w,
        Err(s) => {
            let mut io = io;
            let _ = lane::write(
                &mut io,
                &Frame::new(Type::Error, [0; 16], s.message().as_bytes().to_vec()),
            )
            .await;
            return Err(s.message().to_owned());
        }
    };
    serve_io(dr, who, io, true).await
}

/// Who a lane connection serves: an enrolled agent, or a peer DR (which
/// only reads).
#[derive(Clone, Copy)]
enum Who {
    Agent([u8; 32]),
    Peer,
}

/// An enrolled agent, else a current member of the cluster (by the node
/// key its certificate proves).
async fn who(dr: &Dr, caller: Caller) -> Result<Who, Status> {
    let leaf = match &caller {
        Caller::Tls(chain) => chain.first().cloned(),
        Caller::Header(_) => None,
    };
    match dr.enrolled(caller).await {
        Ok(a) => Ok(Who::Agent(a)),
        Err(e) => {
            let Some(node) = leaf
                .as_deref()
                .and_then(|l| soor_auth::tls::node_of(&rustls::pki_types::CertificateDer::from(l)))
            else {
                return Err(e);
            };
            let member = dr
                .with_store(move |s, _| {
                    Ok(s.cluster()
                        .map_err(crate::service::store_status)?
                        .is_member(&node))
                })
                .await?;
            if member { Ok(Who::Peer) } else { Err(e) }
        }
    }
}

/// Serves frames on one stream: a TCP connection (which says `READY`
/// first) or a QUIC stream (which starts with the client's frames).
async fn serve_io(dr: Dr, who: Who, io: Box<dyn Io>, ready: bool) -> Result<(), String> {
    let (r, w) = tokio::io::split(io);
    let mut w = BufWriter::new(w);
    if ready {
        lane::write(&mut w, &Frame::new(Type::Ready, [0; 16], Vec::new()))
            .await
            .map_err(|e| e.to_string())?;
        w.flush().await.map_err(|e| e.to_string())?;
    }
    // Frames are read ahead so PUTs can be stored in batches.
    let (tx, mut rx) = mpsc::channel::<Frame>(lane::WINDOW_CHUNKS * 2);
    let reader = tokio::spawn(async move {
        let mut r = BufReader::with_capacity(1 << 20, r);
        while let Ok(Some(f)) = lane::read(&mut r).await {
            if tx.send(f).await.is_err() {
                break;
            }
        }
    });
    let result = serve_frames(&dr, who, &mut rx, &mut w).await;
    reader.abort();
    if let Err(e) = &result {
        let _ = lane::write(
            &mut w,
            &Frame::new(Type::Error, [0; 16], e.as_bytes().to_vec()),
        )
        .await;
        let _ = w.flush().await;
    }
    result
}

/// Hands the connection to kernel TLS when the system can; otherwise keeps
/// rustls in user space.
fn kernel_tls(tls: tokio_rustls::server::TlsStream<TcpStream>) -> Box<dyn Io> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        if soor_auth::ktls::available() {
            let (tcp, conn) = tls.into_inner();
            let fd = tcp.as_raw_fd();
            match conn.dangerous_extract_secrets() {
                Ok(secrets) => match soor_auth::ktls::enable(fd, &secrets) {
                    Ok(()) => return Box::new(tcp),
                    Err(e) => tracing::warn!(error = %e, "kernel TLS could not be switched on"),
                },
                Err(e) => tracing::warn!(error = %e, "kernel TLS: no traffic keys"),
            }
            // The keys are gone: this connection cannot continue.
            return Box::new(Broken);
        }
        Box::new(tls)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Box::new(tls)
    }
}

/// A connection that failed its switch to kernel TLS.
#[cfg(target_os = "linux")]
struct Broken;

#[cfg(target_os = "linux")]
impl AsyncRead for Broken {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::Error::other("kernel TLS failed")))
    }
}

#[cfg(target_os = "linux")]
impl AsyncWrite for Broken {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Ready(Err(std::io::Error::other("kernel TLS failed")))
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

fn msg(s: &Status) -> String {
    s.message().to_owned()
}

async fn serve_frames<W: AsyncWrite + Unpin>(
    dr: &Dr,
    who: Who,
    rx: &mut mpsc::Receiver<Frame>,
    w: &mut W,
) -> Result<(), String> {
    let mut next: Option<Frame> = None;
    loop {
        let f = match next.take() {
            Some(f) => f,
            None => match rx.recv().await {
                Some(f) => f,
                None => return Ok(()),
            },
        };
        match f.kind {
            Type::Put => {
                let Who::Agent(agent) = who else {
                    return Err("peers only read on the data lane".into());
                };
                // This PUT and those already waiting for the same session.
                let session = f.session;
                let mut bodies = vec![f.body];
                let mut bytes = bodies.iter().map(Vec::len).sum::<usize>();
                while bodies.len() < BATCH_CHUNKS && bytes < BATCH_BYTES {
                    match rx.try_recv() {
                        Ok(g) if g.kind == Type::Put && g.session == session => {
                            bytes += g.body.len();
                            bodies.push(g.body);
                        }
                        Ok(g) => {
                            next = Some(g);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                // Hashed here, on this stream's task: streams hash in
                // parallel; the ingest task only writes.
                let upload = Upload::new(agent, session, bodies);
                let keys: Vec<[u8; 64]> = upload
                    .ptrs
                    .iter()
                    .zip(&upload.frames)
                    .map(|(p, b)| {
                        p.map(|p| p.key())
                            .or_else(|| lane::key_of(b))
                            .unwrap_or([0; 64])
                    })
                    .collect();
                let (reply, wait) = tokio::sync::oneshot::channel();
                ingest_queue(dr)
                    .send(Job { upload, reply })
                    .await
                    .map_err(|_| "the DR is shutting down".to_owned())?;
                let statuses = wait
                    .await
                    .map_err(|_| "the DR is shutting down".to_owned())??;
                let stored = statuses.iter().filter(|st| **st == lane::STORED).count() as u64;
                dr.lane_in
                    .fetch_add(stored, std::sync::atomic::Ordering::Relaxed);
                for (k, st) in keys.iter().zip(statuses) {
                    let mut body = k.to_vec();
                    body.push(st);
                    lane::write(w, &Frame::new(Type::Ack, session, body))
                        .await
                        .map_err(|e| e.to_string())?;
                }
                w.flush().await.map_err(|e| e.to_string())?;
            }
            Type::Get => {
                if f.body.len() % 64 != 0 || f.body.len() / 64 > soor_proto::MAX_HAVE_IDS {
                    return Err("malformed GET".into());
                }
                for k in f.body.chunks(64) {
                    let key: [u8; 64] = k.try_into().map_err(|_| "malformed GET".to_owned())?;
                    let ptr = soor_core::ChunkPtr::from_key(&key);
                    let got = dr
                        .with_store(move |s, _| s.get(&ptr).map_err(crate::service::store_status))
                        .await
                        .map_err(|s| msg(&s))?;
                    let frame = match got {
                        Some(framed) => {
                            dr.lane_out
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let mut body = key.to_vec();
                            body.extend_from_slice(&framed);
                            Frame::new(Type::Chunk, f.session, body)
                        }
                        None => Frame::new(Type::Missing, f.session, key.to_vec()),
                    };
                    lane::write(w, &frame).await.map_err(|e| e.to_string())?;
                }
                w.flush().await.map_err(|e| e.to_string())?;
            }
            _ => return Err("unexpected frame".into()),
        }
    }
}

/// QUIC flow-control windows for bulk transfer.
pub fn quic_transport() -> quinn::TransportConfig {
    let mut t = quinn::TransportConfig::default();
    t.max_concurrent_bidi_streams(quinn::VarInt::from_u32(64));
    t.max_concurrent_uni_streams(quinn::VarInt::from_u32(0));
    t.stream_receive_window(quinn::VarInt::from_u32(16 << 20));
    t.receive_window(quinn::VarInt::from_u32(256 << 20));
    t.send_window(256 << 20);
    t.keep_alive_interval(Some(std::time::Duration::from_secs(10)));
    t
}

/// A QUIC endpoint for the data lane on `addr` (UDP), with the node's
/// certificates.
pub fn quic_endpoint(
    cfg: rustls::ServerConfig,
    addr: std::net::SocketAddr,
) -> Result<quinn::Endpoint, String> {
    let crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(cfg).map_err(|e| e.to_string())?;
    let mut sc = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    sc.transport_config(Arc::new(quic_transport()));
    quinn::Endpoint::server(sc, addr).map_err(|e| e.to_string())
}

/// Serves the data lane over QUIC: each bidirectional stream works like one
/// TCP connection.
pub async fn serve_quic(dr: Dr, endpoint: quinn::Endpoint) {
    while let Some(incoming) = endpoint.accept().await {
        let dr = dr.clone();
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else { return };
            let chain: Vec<Vec<u8>> = conn
                .peer_identity()
                .and_then(|i| {
                    i.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
                        .ok()
                })
                .map(|c| c.iter().map(|d| d.as_ref().to_vec()).collect())
                .unwrap_or_default();
            let who = match who(&dr, Caller::Tls(chain)).await {
                Ok(w) => w,
                Err(s) => {
                    conn.close(quinn::VarInt::from_u32(1), s.message().as_bytes());
                    return;
                }
            };
            while let Ok((send, recv)) = conn.accept_bi().await {
                let dr = dr.clone();
                tokio::spawn(async move {
                    let io: Box<dyn Io> = Box::new(tokio::io::join(recv, send));
                    if let Err(e) = serve_io(dr, who, io, false).await {
                        tracing::debug!(error = %e, "data lane stream ended");
                    }
                });
            }
        });
    }
}
