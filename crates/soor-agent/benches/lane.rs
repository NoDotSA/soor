//! Data lane throughput: sealed 1 MiB chunks pushed to a DR over 1, 4 and
//! 16 streams, and over gRPC for comparison.
//!
//! `cargo bench -p soor-agent --bench lane` runs against an in-process DR
//! on loopback (its disk included). `SOOR_BENCH_MB` sets the amount
//! (default 512). `SOOR_BENCH_DR=host:port` measures a DR started with
//! `soor-dr serve --insecure-dev` instead (a dedicated test machine across
//! the link to be measured; the data lane is found through its handshake).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use std::time::Instant;

use soor_agent::client::{Dr, Identity};
use soor_agent::lane::{Lane, Security};
use soor_core::seal::CompressionMode;
use soor_core::{KeyRing, Kind, MasterKey};
use soor_proto::v1::{OpenSessionReq, PutChunk};

fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

async fn session(d: &mut Dr) -> [u8; 16] {
    d.rpc
        .open_session(OpenSessionReq {
            priority: 1,
            resume_session_id: vec![],
            kind: 0,
            database_id: vec![],
        })
        .await
        .unwrap()
        .into_inner()
        .session_id
        .try_into()
        .unwrap()
}

fn rate(bytes: usize, secs: f64) -> String {
    format!(
        "{:.2} Gbit/s ({:.0} MB/s)",
        bytes as f64 * 8.0 / secs / 1e9,
        bytes as f64 / secs / 1e6
    )
}

/// Chunks unique to one run (a DR stores each copy once).
fn chunks(ring: &KeyRing, mb: usize, run: u64) -> Vec<Vec<u8>> {
    (0..mb)
        .map(|i| {
            ring.seal(
                Kind::Data,
                &noise(1 << 20, run * 1_000_000 + i as u64),
                CompressionMode::Never,
            )
            .unwrap()
            .framed
        })
        .collect()
}

fn main() {
    let mb: usize = std::env::var("SOOR_BENCH_MB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(512);
    let rt = tokio::runtime::Runtime::new().unwrap();
    // The DR: given, or in-process on loopback.
    let (addr, _keep) = match std::env::var("SOOR_BENCH_DR") {
        Ok(a) => (a, None),
        Err(_) => {
            let dir = tempfile::tempdir().unwrap();
            let now = soor_dr::system_now();
            soor_dr::init(dir.path(), now()).unwrap();
            let cfg = soor_store::store::StoreConfig {
                reserve: Some(0),
                pause_at_percent: [u64::MAX; 3],
                ..soor_store::store::StoreConfig::default()
            };
            let (dr, _) = soor_dr::open(dir.path(), cfg, now).unwrap();
            let (l, data) = rt.block_on(async {
                (
                    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
                    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
                )
            });
            let addr = l.local_addr().unwrap().to_string();
            rt.spawn(soor_dr::serve_all(
                dr,
                soor_dr::Listeners {
                    backup: l,
                    agent_tls: false,
                    data: Some(data),
                    peers: None,
                    admin: None,
                },
                std::future::pending(),
            ));
            (addr, Some(dir))
        }
    };
    let ring = KeyRing::new(MasterKey::from_bytes([9; 32]));
    let me = [0xbe; 32];
    println!("data lane benchmark: {mb} MiB of sealed 1 MiB chunks per run to {addr}");
    rt.block_on(async {
        let mut d = Dr::connect(&addr, &Identity::insecure_dev(me))
            .await
            .unwrap();
        d.handshake(soor_agent::client::now_ms()).await.unwrap();
        let port = d.lane_port.expect("the DR has a data lane");
        let host = addr.rsplit_once(':').map_or(addr.as_str(), |(h, _)| h);
        let lane_addr = format!("{host}:{port}");
        let mut run = 0;
        for streams in [1usize, 4, 16] {
            run += 1;
            let frames = chunks(&ring, mb, run);
            let bytes: usize = frames.iter().map(Vec::len).sum();
            let sid = session(&mut d).await;
            let mut lane = Lane::connect(&lane_addr, &Security::InsecureDev(me), streams)
                .await
                .unwrap();
            let t = Instant::now();
            let o = lane.put(sid, frames).await.unwrap();
            let secs = t.elapsed().as_secs_f64();
            assert_eq!(o.stored, mb);
            println!("  data lane, {streams:>2} streams: {}", rate(bytes, secs));
        }
        run += 1;
        let frames = chunks(&ring, mb, run);
        let bytes: usize = frames.iter().map(Vec::len).sum();
        let sid = session(&mut d).await;
        let t = Instant::now();
        for part in frames.chunks(32) {
            let msgs: Vec<PutChunk> = part
                .iter()
                .map(|f| PutChunk {
                    framed: f.clone(),
                    priority: 0,
                    session_id: sid.to_vec(),
                })
                .collect();
            d.rpc.put_chunks(tokio_stream::iter(msgs)).await.unwrap();
        }
        println!(
            "  gRPC PutChunks:         {}",
            rate(bytes, t.elapsed().as_secs_f64())
        );
    });
}
