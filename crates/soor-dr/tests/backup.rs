//! The Backup service end to end over real gRPC on loopback.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use soor_core::catalogue::pb::{ChunkId as PbChunkId, ChunkPtr as PbChunkPtr, NodeId as PbNodeId};
use soor_core::{ChunkId, ChunkPtr, KeyRing, Kind, MasterKey, seal::CompressionMode};
use soor_dr::{Dr, Error, Now};
use soor_proto::v1::backup_client::BackupClient;
use soor_proto::v1::hello::Role;
use soor_proto::v1::hello_reply::SkewVerdict;
use soor_proto::v1::{
    CommitReq, GetChunksReq, HaveChunksReq, Hello, ListSnapshotsReq, ManifestPart, OpenSessionReq,
    PutChunk, SessionRef,
};
use soor_proto::{MAX_GRPC_MESSAGE, errors};
use soor_store::store::StoreConfig;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tonic::metadata::{AsciiMetadataValue, MetadataValue};
use tonic::service::Interceptor;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::Channel;
use tonic::{Code, Request, Status};

const T0: u64 = 1_700_000_000_000;
const AGENT: [u8; 32] = [0xa1; 32];
const OTHER: [u8; 32] = [0xa2; 32];

struct Server {
    addr: SocketAddr,
    dr: Dr,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<Result<(), Error>>,
}

impl Server {
    async fn start(dir: &Path, clock: &Arc<AtomicU64>) -> Self {
        let c = Arc::clone(clock);
        let now: Now = Arc::new(move || c.load(Ordering::SeqCst));
        if !soor_dr::NodeKey::path(dir).exists() {
            soor_dr::init(dir, now()).unwrap();
        }
        let (dr, _) = soor_dr::open(
            dir,
            StoreConfig {
                reserve: Some(0), // independent of the host disk's fill
                pause_at_percent: [u64::MAX; 3],
                ..StoreConfig::default()
            },
            now,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(soor_dr::serve(dr.clone(), listener, async {
            let _ = rx.await;
        }));
        Self {
            addr,
            dr,
            stop: Some(tx),
            task,
        }
    }

    async fn stop(mut self) {
        let _ = self.stop.take().unwrap().send(());
        self.task.await.unwrap().unwrap();
        // `serve` closed the store, so the index file is free again.
        drop(self.dr);
    }
}

#[derive(Clone)]
struct As(Option<AsciiMetadataValue>);

impl Interceptor for As {
    fn call(&mut self, mut req: Request<()>) -> Result<Request<()>, Status> {
        if let Some(v) = &self.0 {
            req.metadata_mut().insert("soor-node-id", v.clone());
        }
        Ok(req)
    }
}

type Client = BackupClient<InterceptedService<Channel, As>>;

async fn client(addr: SocketAddr, agent: Option<[u8; 32]>) -> Client {
    let ch = Channel::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let md = agent.map(|a| MetadataValue::try_from(hex::encode(a)).unwrap());
    BackupClient::with_interceptor(ch, As(md))
        .max_decoding_message_size(MAX_GRPC_MESSAGE)
        .max_encoding_message_size(MAX_GRPC_MESSAGE)
}

fn clock() -> Arc<AtomicU64> {
    Arc::new(AtomicU64::new(T0))
}

fn chunk(n: u32) -> (ChunkPtr, Vec<u8>) {
    let s = KeyRing::new(MasterKey::from_bytes([3; 32]))
        .seal(
            Kind::Data,
            &n.to_le_bytes().repeat(300),
            CompressionMode::Never,
        )
        .unwrap();
    (s.ptr(), s.framed)
}

fn pb(ids: &[ChunkPtr]) -> Vec<PbChunkPtr> {
    ids.iter().map(|c| (*c).into()).collect()
}

fn soor_error(s: &Status) -> Option<&str> {
    s.metadata()
        .get(errors::METADATA_KEY)
        .and_then(|v| v.to_str().ok())
}

fn hello(agent: [u8; 32], wall: u64) -> Hello {
    Hello {
        min_version: 1,
        max_version: 1,
        node: Some(PbNodeId { id: agent.to_vec() }),
        role: Role::Agent as i32,
        wall_clock_ms: wall,
        transports: vec![],
        features: vec![],
        cluster_id: vec![],
        software: String::new(),
    }
}

async fn open(c: &mut Client, priority: u32) -> Vec<u8> {
    c.open_session(OpenSessionReq {
        priority,
        resume_session_id: vec![],
        kind: 0,
        database_id: vec![],
    })
    .await
    .unwrap()
    .into_inner()
    .session_id
}

async fn put(c: &mut Client, session: &[u8], frames: Vec<Vec<u8>>) -> (u64, Vec<PbChunkId>) {
    let msgs: Vec<PutChunk> = frames
        .into_iter()
        .map(|framed| PutChunk {
            framed,
            priority: 0,
            session_id: session.to_vec(),
        })
        .collect();
    let r = c
        .put_chunks(tokio_stream::iter(msgs))
        .await
        .unwrap()
        .into_inner();
    (r.accepted, r.rejected)
}

async fn missing(c: &mut Client, session: &[u8], ids: &[ChunkPtr]) -> Vec<u32> {
    c.have_chunks(HaveChunksReq {
        chunks: pb(ids),
        session_id: session.to_vec(),
    })
    .await
    .unwrap()
    .into_inner()
    .missing_idx
}

async fn fetch(c: &mut Client, ids: &[ChunkPtr]) -> Vec<(ChunkPtr, Option<Vec<u8>>)> {
    let mut s = c
        .get_chunks(GetChunksReq { chunks: pb(ids) })
        .await
        .unwrap()
        .into_inner();
    let mut out = Vec::new();
    while let Some(g) = s.message().await.unwrap() {
        let id = ChunkPtr::try_from(g.chunk.as_ref().unwrap()).unwrap();
        out.push((id, (!g.missing).then_some(g.framed)));
    }
    out
}

fn commit_req(session: &[u8], snapshot: u8, all: &[ChunkPtr]) -> CommitReq {
    CommitReq {
        snapshot_record: Some(all[0].into()),
        root: Some(all[1].into()),
        all_chunks: pb(all),
        session_id: session.to_vec(),
        snapshot_id: vec![snapshot; 16],
        partial: false,
        logical_bytes: 12_345,
        series_id: vec![0x5e; 16],
        retention: None,
    }
}

#[tokio::test]
async fn handshake_negotiates_and_judges_skew() {
    let dir = tempfile::tempdir().unwrap();
    let clk = clock();
    let srv = Server::start(dir.path(), &clk).await;
    let mut c = client(srv.addr, Some(AGENT)).await;

    let r = c
        .handshake(hello(AGENT, T0 - 200))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(r.version, 1);
    assert_eq!(r.wall_clock_ms, T0);
    assert_eq!(r.skew_ms, 200);
    assert_eq!(r.skew, SkewVerdict::Ok as i32);

    let r = c
        .handshake(hello(AGENT, T0 + 5_000))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(r.skew_ms, -5_000);
    assert_eq!(r.skew, SkewVerdict::Warn as i32);

    let mut old = hello(AGENT, T0);
    old.min_version = 2;
    old.max_version = 3;
    let e = c.handshake(old).await.unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition);
    assert_eq!(soor_error(&e), Some(errors::VERSION_MISMATCH));

    let e = c.handshake(hello(OTHER, T0)).await.unwrap_err();
    assert_eq!(e.code(), Code::PermissionDenied);

    let mut dr = hello(AGENT, T0);
    dr.role = Role::Dr as i32;
    assert_eq!(
        c.handshake(dr).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    srv.stop().await;
}

#[tokio::test]
async fn refused_clock_blocks_sessions_until_fixed() {
    let dir = tempfile::tempdir().unwrap();
    let clk = clock();
    let srv = Server::start(dir.path(), &clk).await;
    let mut c = client(srv.addr, Some(AGENT)).await;

    let r = c
        .handshake(hello(AGENT, T0 + 301_000))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(r.skew, SkewVerdict::Refuse as i32);
    let e = c.open_session(OpenSessionReq::default()).await.unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition);
    assert_eq!(soor_error(&e), Some(errors::SKEW_REFUSED));

    // Other agents are unaffected.
    let mut o = client(srv.addr, Some(OTHER)).await;
    open(&mut o, 1).await;

    c.handshake(hello(AGENT, T0)).await.unwrap();
    open(&mut c, 1).await;
    srv.stop().await;
}

#[tokio::test]
async fn caller_identity_is_required() {
    let dir = tempfile::tempdir().unwrap();
    let clk = clock();
    let srv = Server::start(dir.path(), &clk).await;
    let mut c = client(srv.addr, None).await;
    let e = c.open_session(OpenSessionReq::default()).await.unwrap_err();
    assert_eq!(e.code(), Code::Unauthenticated);
    let e = c.handshake(hello(AGENT, T0)).await.unwrap_err();
    assert_eq!(e.code(), Code::Unauthenticated);
    srv.stop().await;
}

#[tokio::test]
async fn upload_dedup_commit_list_fetch() {
    let dir = tempfile::tempdir().unwrap();
    let clk = clock();
    let srv = Server::start(dir.path(), &clk).await;
    let mut c = client(srv.addr, Some(AGENT)).await;
    let s = open(&mut c, 1).await;

    let chunks: Vec<_> = (0..100).map(chunk).collect();
    let ids: Vec<ChunkPtr> = chunks.iter().map(|c| c.0).collect();
    assert_eq!(
        missing(&mut c, &s, &ids).await,
        (0..100).collect::<Vec<u32>>()
    );

    // More than one write batch in one stream; a repeat inside the stream
    // is accepted once per frame but stored once.
    let mut frames: Vec<Vec<u8>> = chunks.iter().map(|c| c.1.clone()).collect();
    frames.push(chunks[0].1.clone());
    let (accepted, rejected) = put(&mut c, &s, frames).await;
    assert_eq!(accepted, 101);
    assert!(rejected.is_empty());
    assert!(missing(&mut c, &s, &ids).await.is_empty());

    // A second agent finds everything already stored.
    let mut o = client(srv.addr, Some(OTHER)).await;
    let so = open(&mut o, 1).await;
    assert!(missing(&mut o, &so, &ids).await.is_empty());

    let resp = c
        .commit_snapshot(commit_req(&s, 7, &ids))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.snapshot_id, vec![7; 16]);
    let at = resp.committed_at.unwrap();
    assert_eq!(at.wall_ms, T0);

    let list = c
        .list_snapshots(ListSnapshotsReq { agent: None })
        .await
        .unwrap()
        .into_inner()
        .snapshots;
    assert_eq!(list.len(), 1);
    let snap = &list[0];
    assert_eq!(snap.snapshot_id, vec![7; 16]);
    assert_eq!(snap.agent.as_ref().unwrap().id, AGENT.to_vec());
    assert_eq!(snap.priority, 1);
    assert_eq!(snap.logical_bytes, 12_345);
    assert_eq!(snap.root.as_ref(), Some(&ids[1].into()));
    assert!(!snap.partial);

    // The other agent sees none of it and may not ask for it.
    let other_list = o
        .list_snapshots(ListSnapshotsReq { agent: None })
        .await
        .unwrap()
        .into_inner()
        .snapshots;
    assert!(other_list.is_empty());
    let e = o
        .list_snapshots(ListSnapshotsReq {
            agent: Some(PbNodeId { id: AGENT.to_vec() }),
        })
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::PermissionDenied);

    // The commit closed the session.
    let e = c
        .have_chunks(HaveChunksReq {
            chunks: pb(&ids[..1]),
            session_id: s.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(soor_error(&e), Some(errors::SESSION_UNKNOWN));

    let unknown = chunk(9_999).0;
    let got = fetch(&mut c, &[ids[3], unknown, ids[50]]).await;
    assert_eq!(got.len(), 3);
    assert_eq!(got[0], (ids[3], Some(chunks[3].1.clone())));
    assert_eq!(got[1], (unknown, None));
    assert_eq!(got[2], (ids[50], Some(chunks[50].1.clone())));
    srv.stop().await;
}

#[tokio::test]
async fn commit_needs_every_chunk() {
    let dir = tempfile::tempdir().unwrap();
    let clk = clock();
    let srv = Server::start(dir.path(), &clk).await;
    let mut c = client(srv.addr, Some(AGENT)).await;
    let s = open(&mut c, 0).await;
    let (a, b, absent) = (chunk(1), chunk(2), chunk(3));
    put(&mut c, &s, vec![a.1.clone(), b.1.clone()]).await;

    let e = c
        .commit_snapshot(commit_req(&s, 1, &[a.0, b.0, absent.0]))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::FailedPrecondition);
    assert_eq!(soor_error(&e), Some(errors::CHUNKS_MISSING));

    let mut bad = commit_req(&s, 1, &[a.0, b.0]);
    bad.snapshot_id = vec![1; 15];
    assert_eq!(
        c.commit_snapshot(bad).await.unwrap_err().code(),
        Code::InvalidArgument
    );

    // The failed commits left the session open.
    c.commit_snapshot(commit_req(&s, 1, &[a.0, b.0]))
        .await
        .unwrap();
    srv.stop().await;
}

#[tokio::test]
async fn bad_requests_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let clk = clock();
    let srv = Server::start(dir.path(), &clk).await;
    let mut c = client(srv.addr, Some(AGENT)).await;
    let s = open(&mut c, 1).await;

    let ids = vec![chunk(1).0; soor_proto::MAX_HAVE_IDS + 1];
    let e = c
        .have_chunks(HaveChunksReq {
            chunks: pb(&ids),
            session_id: s.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(soor_error(&e), Some(errors::TOO_MANY_IDS));
    let e = c
        .get_chunks(GetChunksReq { chunks: pb(&ids) })
        .await
        .unwrap_err();
    assert_eq!(soor_error(&e), Some(errors::TOO_MANY_IDS));

    // HaveChunks and PutChunks need a session.
    let e = c
        .have_chunks(HaveChunksReq {
            chunks: pb(&ids[..1]),
            session_id: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::InvalidArgument);

    // A frame with a broken header is rejected by ID; the good one is
    // stored. (Ciphertext damage is invisible to a DR without the key.)
    let (good, mut tampered) = (chunk(1), chunk(2));
    tampered.1[0] ^= 1;
    let (accepted, rejected) = put(&mut c, &s, vec![good.1.clone(), tampered.1]).await;
    assert_eq!(accepted, 1);
    assert_eq!(rejected, pb_ids(&[tampered.0.id]));

    // Garbage too short to name a chunk fails the stream.
    let e = c
        .put_chunks(tokio_stream::iter(vec![PutChunk {
            framed: vec![1, 2, 3],
            priority: 0,
            session_id: s.clone(),
        }]))
        .await
        .unwrap_err();
    assert_eq!(soor_error(&e), Some(errors::CHUNK_INVALID));

    // Another agent cannot use, abort or commit this session.
    let mut o = client(srv.addr, Some(OTHER)).await;
    let e = o
        .have_chunks(HaveChunksReq {
            chunks: pb(&[good.0]),
            session_id: s.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(soor_error(&e), Some(errors::SESSION_UNKNOWN));
    let e = o
        .abort_session(SessionRef {
            session_id: s.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(soor_error(&e), Some(errors::SESSION_UNKNOWN));

    // Session limits: eight backup sessions per agent (one per snapshot
    // group); one is open already.
    for p in [0, 2, 0, 1, 2, 0, 1] {
        open(&mut c, p).await;
    }
    let e = c
        .open_session(OpenSessionReq {
            priority: 1,
            ..OpenSessionReq::default()
        })
        .await
        .unwrap_err();
    assert_eq!(soor_error(&e), Some(errors::SESSION_LIMIT));
    c.abort_session(SessionRef { session_id: s }).await.unwrap();
    open(&mut c, 1).await;
    srv.stop().await;
}

#[tokio::test]
async fn everything_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let clk = clock();
    let chunks: Vec<_> = (0..10).map(chunk).collect();
    let ids: Vec<ChunkPtr> = chunks.iter().map(|c| c.0).collect();

    let srv = Server::start(dir.path(), &clk).await;
    let mut c = client(srv.addr, Some(AGENT)).await;
    let s1 = open(&mut c, 1).await;
    put(
        &mut c,
        &s1,
        chunks[..6].iter().map(|c| c.1.clone()).collect(),
    )
    .await;
    c.commit_snapshot(commit_req(&s1, 1, &ids[..6]))
        .await
        .unwrap();
    let s2 = open(&mut c, 1).await;
    put(
        &mut c,
        &s2,
        chunks[6..].iter().map(|c| c.1.clone()).collect(),
    )
    .await;
    srv.stop().await;

    clk.fetch_add(60_000, Ordering::SeqCst);
    let srv = Server::start(dir.path(), &clk).await;
    let mut c = client(srv.addr, Some(AGENT)).await;
    let list = c
        .list_snapshots(ListSnapshotsReq::default())
        .await
        .unwrap()
        .into_inner()
        .snapshots;
    assert_eq!(list.len(), 1);
    let got = fetch(&mut c, &ids).await;
    for ((id, framed), (want_id, want)) in got.iter().zip(&chunks) {
        assert_eq!(id, want_id);
        assert_eq!(framed.as_ref(), Some(want));
    }

    // The open session resumes, and its uploads still count.
    let resumed = c
        .open_session(OpenSessionReq {
            priority: 1,
            resume_session_id: s2.clone(),
            kind: 0,
            database_id: vec![],
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resumed.session_id, s2);
    assert!(missing(&mut c, &s2, &ids).await.is_empty());
    let resp = c
        .commit_snapshot(commit_req(&s2, 2, &ids))
        .await
        .unwrap()
        .into_inner();
    let first = list[0].committed_at.clone().unwrap();
    let second = resp.committed_at.unwrap();
    assert!((second.wall_ms, second.logical) > (first.wall_ms, first.logical));
    srv.stop().await;
}

#[tokio::test]
async fn agent_killed_mid_upload_resumes_after_dr_restart() {
    let dir = tempfile::tempdir().unwrap();
    let clk = clock();
    let chunks: Vec<_> = (0..100).map(chunk).collect();
    let ids: Vec<ChunkPtr> = chunks.iter().map(|c| c.0).collect();

    let srv = Server::start(dir.path(), &clk).await;
    let mut c = client(srv.addr, Some(AGENT)).await;
    let s = open(&mut c, 1).await;
    put(
        &mut c,
        &s,
        chunks[..30].iter().map(|c| c.1.clone()).collect(),
    )
    .await;

    // A second upload dies part-way: 70 chunks are sent, then the stream
    // breaks before it ends.
    let (tx, rx) = tokio::sync::mpsc::channel::<PutChunk>(128);
    let mut c2 = c.clone();
    let call = tokio::spawn(async move {
        c2.put_chunks(tokio_stream::wrappers::ReceiverStream::new(rx))
            .await
    });
    for (_, framed) in &chunks[30..] {
        tx.send(PutChunk {
            framed: framed.clone(),
            priority: 0,
            session_id: s.clone(),
        })
        .await
        .unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    call.abort();
    drop(tx);
    let _ = call.await;
    srv.stop().await;

    // The agent comes back to a restarted DR, resumes its session and
    // re-sends whatever was not acknowledged.
    let srv = Server::start(dir.path(), &clk).await;
    let mut c = client(srv.addr, Some(AGENT)).await;
    let resumed = c
        .open_session(OpenSessionReq {
            priority: 1,
            resume_session_id: s.clone(),
            kind: 0,
            database_id: vec![],
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resumed.session_id, s);
    let miss = missing(&mut c, &s, &ids).await;
    assert!(
        miss.iter().all(|i| *i >= 30),
        "acknowledged chunks were lost"
    );
    let frames = miss.iter().map(|i| chunks[*i as usize].1.clone()).collect();
    put(&mut c, &s, frames).await;
    assert!(missing(&mut c, &s, &ids).await.is_empty());
    c.commit_snapshot(commit_req(&s, 1, &ids)).await.unwrap();
    srv.stop().await;
}

#[tokio::test]
async fn maintenance_seals_segments_and_expires_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let clk = clock();
    let srv = Server::start(dir.path(), &clk).await;
    let mut c = client(srv.addr, Some(AGENT)).await;
    let s = open(&mut c, 1).await;
    let (ptr, framed) = chunk(1);
    put(&mut c, &s, vec![framed]).await;

    // Whether the uploaded chunk's segment is sealed (the DR's own log
    // entries live in segments of their own).
    let sealed = || async {
        srv.dr
            .with_store(move |st, _| {
                let seg = st.segment_of(&ptr).unwrap().unwrap();
                Ok(st.sealed_segments().unwrap().contains(&seg))
            })
            .await
            .unwrap()
    };
    assert!(!sealed().await);
    clk.fetch_add(30_000, Ordering::SeqCst);
    srv.dr.maintain(false).await.unwrap();
    assert!(sealed().await);

    clk.fetch_add(soor_store::store::BACKUP_SESSION_MS, Ordering::SeqCst);
    srv.dr.maintain(true).await.unwrap();
    let e = c
        .have_chunks(HaveChunksReq {
            chunks: pb(&[chunk(1).0]),
            session_id: s,
        })
        .await
        .unwrap_err();
    assert_eq!(soor_error(&e), Some(errors::SESSION_UNKNOWN));
    srv.stop().await;
}

#[tokio::test]
async fn one_stream_one_session_and_wire_size_limit() {
    let dir = tempfile::tempdir().unwrap();
    let clk = clock();
    let srv = Server::start(dir.path(), &clk).await;
    let mut c = client(srv.addr, Some(AGENT)).await;
    let s1 = open(&mut c, 0).await;
    let s2 = open(&mut c, 1).await;

    let msg = |framed: Vec<u8>, session: &[u8]| PutChunk {
        framed,
        priority: 0,
        session_id: session.to_vec(),
    };
    let e = c
        .put_chunks(tokio_stream::iter(vec![
            msg(chunk(1).1, &s1),
            msg(chunk(2).1, &s2),
        ]))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::InvalidArgument);

    // Later messages may leave the session empty.
    let (accepted, _) = {
        let r = c
            .put_chunks(tokio_stream::iter(vec![
                msg(chunk(3).1, &s1),
                msg(chunk(4).1, &[]),
            ]))
            .await
            .unwrap()
            .into_inner();
        (r.accepted, r.rejected)
    };
    assert_eq!(accepted, 2);

    // A frame over the wire limit is rejected by the ID in its header.
    let (big_id, mut big) = chunk(5);
    big.resize(soor_proto::MAX_FRAMED_ON_WIRE + 1, 0);
    let (accepted, rejected) = put(&mut c, &s1, vec![big, chunk(6).1]).await;
    assert_eq!(accepted, 1);
    assert_eq!(rejected, pb_ids(&[big_id.id]));
    srv.stop().await;
}

#[tokio::test]
async fn manifests_are_staged_in_parts_before_the_commit() {
    let dir = tempfile::tempdir().unwrap();
    let clk = clock();
    let srv = Server::start(dir.path(), &clk).await;
    let mut c = client(srv.addr, Some(AGENT)).await;
    let s = open(&mut c, 1).await;
    let chunks: Vec<_> = (0..30).map(chunk).collect();
    let ids: Vec<ChunkPtr> = chunks.iter().map(|c| c.0).collect();
    put(&mut c, &s, chunks.iter().map(|c| c.1.clone()).collect()).await;

    let part = |ids: &[ChunkPtr], reset: bool, session: &[u8]| ManifestPart {
        session_id: session.to_vec(),
        chunks: pb(ids),
        reset,
    };
    // Something staged by an earlier, crashed run is dropped by the reset.
    c.stage_manifest(tokio_stream::iter(vec![part(&ids[25..], false, &s)]))
        .await
        .unwrap();
    c.stage_manifest(tokio_stream::iter(vec![
        part(&ids[..10], true, &s),
        part(&ids[10..20], false, &[]),
    ]))
    .await
    .unwrap();
    let mut req = commit_req(&s, 4, &ids);
    req.all_chunks = vec![];
    c.commit_snapshot(req).await.unwrap();
    let manifest = srv
        .dr
        .with_store(|st, _| Ok(st.manifest(&[4; 16]).unwrap().unwrap()))
        .await
        .unwrap();
    let mut want = ids[..20].to_vec();
    want.sort();
    assert_eq!(manifest, want);
    srv.stop().await;
}

#[tokio::test]
async fn staging_is_checked() {
    let dir = tempfile::tempdir().unwrap();
    let clk = clock();
    let srv = Server::start(dir.path(), &clk).await;
    let mut c = client(srv.addr, Some(AGENT)).await;
    let s1 = open(&mut c, 0).await;
    let s2 = open(&mut c, 1).await;
    let part = |n: usize, session: &[u8]| ManifestPart {
        session_id: session.to_vec(),
        chunks: pb(&vec![chunk(1).0; n]),
        reset: false,
    };

    let e = c
        .stage_manifest(tokio_stream::iter(vec![part(
            soor_proto::MAX_HAVE_IDS + 1,
            &s1,
        )]))
        .await
        .unwrap_err();
    assert_eq!(soor_error(&e), Some(errors::TOO_MANY_IDS));
    let e = c
        .stage_manifest(tokio_stream::iter(vec![part(1, &s1), part(1, &s2)]))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::InvalidArgument);
    let e = c
        .stage_manifest(tokio_stream::iter(vec![part(1, &[])]))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::InvalidArgument);

    let mut o = client(srv.addr, Some(OTHER)).await;
    let e = o
        .stage_manifest(tokio_stream::iter(vec![part(1, &s1)]))
        .await
        .unwrap_err();
    assert_eq!(soor_error(&e), Some(errors::SESSION_UNKNOWN));
    srv.stop().await;
}

/// Chunk IDs as the DR reports rejected frames.
fn pb_ids(ids: &[ChunkId]) -> Vec<PbChunkId> {
    ids.iter().map(|c| (*c).into()).collect()
}

#[tokio::test]
async fn a_hostile_agent_cannot_poison_dedup() {
    let dir = tempfile::tempdir().unwrap();
    let clk = clock();
    let srv = Server::start(dir.path(), &clk).await;
    let (real, framed) = chunk(7);
    let mut bad = framed.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x55;
    let bad_ptr = ChunkPtr::of_framed(&bad).unwrap();
    assert_eq!(bad_ptr.id, real.id);

    // The attacker, holding the cluster key, uploads garbage under the ID.
    let mut evil = client(srv.addr, Some(OTHER)).await;
    let se = open(&mut evil, 1).await;
    assert_eq!(put(&mut evil, &se, vec![bad.clone()]).await.0, 1);

    // The honest agent asks for its exact copy: missing, so it uploads it.
    let mut c = client(srv.addr, Some(AGENT)).await;
    let s = open(&mut c, 1).await;
    assert_eq!(missing(&mut c, &s, &[real]).await, [0]);
    assert_eq!(put(&mut c, &s, vec![framed.clone()]).await.0, 1);
    assert!(missing(&mut c, &s, &[real]).await.is_empty());

    // Each pointer gets exactly its own copy back.
    let got = fetch(&mut c, &[real, bad_ptr]).await;
    assert_eq!(got[0], (real, Some(framed)));
    assert_eq!(got[1], (bad_ptr, Some(bad)));
    srv.stop().await;
}

#[tokio::test]
async fn agents_cannot_upload_dr_written_chunk_kinds() {
    let dir = tempfile::tempdir().unwrap();
    let clk = clock();
    let srv = Server::start(dir.path(), &clk).await;
    let mut c = client(srv.addr, Some(AGENT)).await;
    let s = open(&mut c, 1).await;
    let ring = KeyRing::new(MasterKey::from_bytes([3; 32]));
    let index = ring
        .seal(Kind::IndexSnapshot, b"index", CompressionMode::Never)
        .unwrap();
    let log = ring
        .seal(Kind::Log, b"log", CompressionMode::Never)
        .unwrap();
    let (accepted, rejected) = put(
        &mut c,
        &s,
        vec![index.framed.clone(), chunk(1).1, log.framed.clone()],
    )
    .await;
    assert_eq!(accepted, 1);
    assert_eq!(rejected, pb_ids(&[index.chunk_id, log.chunk_id]));
    assert_eq!(missing(&mut c, &s, &[index.ptr(), log.ptr()]).await, [0, 1]);
    srv.stop().await;
}
