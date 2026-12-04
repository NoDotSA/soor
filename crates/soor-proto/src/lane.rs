//! The data lane: bulk chunk transfer outside gRPC, over TLS on TCP (kernel
//! TLS where available) or QUIC streams.
//!
//! Every frame is `type u8 | session_id 16 | priority u8 | len u32 (big
//! endian) | body`. On one stream frames are answered in order:
//!
//! - `PUT` (body: a framed chunk) -> `ACK` (body: the chunk's 64-byte key
//!   and a status byte: stored, rejected or full);
//! - `GET` (body: up to 10,000 chunk keys) -> one `CHUNK` (key + framed
//!   chunk) or `MISSING` (key) per key, in request order;
//! - `ERROR` (body: text) ends the stream;
//! - `READY` is the server's first frame: the stream is set up (kernel TLS
//!   switched on), the client may send.
//!
//! The session must belong to the node of the client's certificate; DRs
//! fetching from each other use an all-zero session.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// ALPN protocol name of the data lane.
pub const ALPN: &[u8] = b"soor-data/1";
/// Default data lane port (TCP and UDP).
pub const DEFAULT_PORT: u16 = 7444;
/// Header length.
pub const HEADER: usize = 22;
/// Largest body: a GET of the most keys, or a chunk with its key.
pub const MAX_BODY: usize = crate::MAX_FRAMED_ON_WIRE + 64 + 1024;
/// At most this many PUTs, and bytes, unacknowledged per stream.
pub const WINDOW_CHUNKS: usize = 64;
pub const WINDOW_BYTES: usize = 64 << 20;
/// Transports in `HelloReply.data_transports`.
pub const TRANSPORT_TCP: u32 = 1;
pub const TRANSPORT_QUIC: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Type {
    Put = 1,
    Ack = 2,
    Get = 3,
    Chunk = 4,
    Missing = 5,
    Error = 6,
    Ready = 7,
}

impl Type {
    pub fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            1 => Self::Put,
            2 => Self::Ack,
            3 => Self::Get,
            4 => Self::Chunk,
            5 => Self::Missing,
            6 => Self::Error,
            7 => Self::Ready,
            _ => return None,
        })
    }
}

/// `ACK` statuses.
pub const STORED: u8 = 0;
pub const REJECTED: u8 = 1;
pub const FULL: u8 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub kind: Type,
    pub session: [u8; 16],
    pub priority: u8,
    pub body: Vec<u8>,
}

impl Frame {
    pub fn new(kind: Type, session: [u8; 16], body: Vec<u8>) -> Self {
        Self {
            kind,
            session,
            priority: 0,
            body,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(HEADER + self.body.len());
        v.push(self.kind as u8);
        v.extend_from_slice(&self.session);
        v.push(self.priority);
        v.extend_from_slice(
            &u32::try_from(self.body.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        v.extend_from_slice(&self.body);
        v
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LaneError {
    #[error("data lane: {0}")]
    Io(#[from] std::io::Error),
    #[error("data lane: malformed frame: {0}")]
    Malformed(&'static str),
}

/// Reads one frame; `None` at a clean end of stream.
pub async fn read<R: AsyncRead + Unpin + ?Sized>(r: &mut R) -> Result<Option<Frame>, LaneError> {
    let mut h = [0u8; HEADER];
    let mut got = 0;
    while got < HEADER {
        let n = r.read(h.get_mut(got..).unwrap_or(&mut [])).await?;
        if n == 0 {
            return if got == 0 {
                Ok(None)
            } else {
                Err(LaneError::Malformed("stream ended inside a header"))
            };
        }
        got += n;
    }
    let kind = Type::from_u8(h[0]).ok_or(LaneError::Malformed("unknown frame type"))?;
    let mut session = [0u8; 16];
    session.copy_from_slice(h.get(1..17).unwrap_or(&[0; 16]));
    let priority = h[17];
    let len = u32::from_be_bytes([h[18], h[19], h[20], h[21]]) as usize;
    if len > MAX_BODY {
        return Err(LaneError::Malformed("frame too large"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok(Some(Frame {
        kind,
        session,
        priority,
        body,
    }))
}

pub async fn write<W: AsyncWrite + Unpin + ?Sized>(w: &mut W, f: &Frame) -> Result<(), LaneError> {
    w.write_all(&f.encode()).await?;
    Ok(())
}

/// The key a framed chunk claims (its chunk ID from the header and the
/// storage hash of the bytes), as `ACK` names it; `None` when the frame is
/// too short to name a chunk.
pub fn key_of(framed: &[u8]) -> Option<[u8; 64]> {
    let id: [u8; 32] = framed.get(11..43)?.try_into().ok()?;
    let ptr = soor_core::ChunkPtr {
        id: soor_core::ChunkId::from_bytes(id),
        hash: soor_core::storage_hash(framed),
    };
    Some(ptr.key())
}
