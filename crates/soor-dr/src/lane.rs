//! The data lane's server: chunks in and out over TLS on TCP (switched to
//! kernel TLS where the system has it), outside gRPC. See
//! `soor_proto::lane` for the frames.

use std::sync::Arc;

use soor_proto::lane::{self, Frame, Type};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tonic::Status;

use crate::service::{Caller, Dr, store_statuses};

/// Chunks stored per batch (one write and sync each), as on the control
/// lane.
const BATCH_CHUNKS: usize = 64;
const BATCH_BYTES: usize = 16 << 20;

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
    let agent = match dr.enrolled(caller).await {
        Ok(a) => a,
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
    let (r, w) = tokio::io::split(io);
    let mut w = BufWriter::new(w);
    lane::write(&mut w, &Frame::new(Type::Ready, [0; 16], Vec::new()))
        .await
        .map_err(|e| e.to_string())?;
    w.flush().await.map_err(|e| e.to_string())?;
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
    let result = serve_frames(&dr, agent, &mut rx, &mut w).await;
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
    agent: [u8; 32],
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
                let keys: Vec<[u8; 64]> = bodies
                    .iter()
                    .map(|b| lane::key_of(b).unwrap_or([0; 64]))
                    .collect();
                let statuses = dr
                    .with_store(move |s, now| store_statuses(s, agent, &session, &bodies, now))
                    .await
                    .map_err(|s| msg(&s))?;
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
