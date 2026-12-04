//! The data lane's protocol: chunks put for a session and fetched back,
//! refused for another agent's session, missing chunks reported.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use common::TestDr;
use soor_agent::client::{Dr, Identity};
use soor_agent::lane::{Lane, Security};
use soor_core::seal::CompressionMode;
use soor_core::{KeyRing, Kind, MasterKey};
use soor_proto::v1::OpenSessionReq;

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

#[test]
fn chunks_go_out_and_come_back_on_several_streams() {
    let dr = TestDr::start(0);
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let me = [7u8; 32];
        let mut d = Dr::connect(&dr.addr, &Identity::insecure_dev(me))
            .await
            .unwrap();
        d.handshake(soor_agent::client::now_ms()).await.unwrap();
        let port = d.lane_port.expect("the DR announces its data lane");
        let addr = format!("127.0.0.1:{port}");
        let sid = session(&mut d).await;
        let mut lane = Lane::connect(&addr, &Security::InsecureDev(me), 4)
            .await
            .unwrap();
        assert_eq!(lane.streams().0, 4);

        let ring = KeyRing::new(MasterKey::from_bytes([3; 32]));
        let sealed: Vec<_> = (0..200u32)
            .map(|i| {
                ring.seal(
                    Kind::Data,
                    &i.to_le_bytes().repeat(5000),
                    CompressionMode::Never,
                )
                .unwrap()
            })
            .collect();
        let frames: Vec<Vec<u8>> = sealed.iter().map(|s| s.framed.clone()).collect();
        let o = lane.put(sid, frames.clone()).await.unwrap();
        assert_eq!((o.stored, o.rejected, o.full), (200, 0, false));
        // Again: already there, still stored.
        assert_eq!(lane.put(sid, frames).await.unwrap().stored, 200);

        let mut ids: Vec<_> = sealed.iter().map(|s| s.ptr()).collect();
        let absent = ring
            .seal(Kind::Data, b"never sent", CompressionMode::Never)
            .unwrap();
        ids.push(absent.ptr());
        let got = lane.get(&ids).await.unwrap();
        for (g, s) in got.iter().zip(&sealed) {
            assert_eq!(g.as_deref(), Some(s.framed.as_slice()));
        }
        assert_eq!(got[200], None, "missing");

        // A chunk of a kind agents may not write is rejected, not stored.
        let log = ring.seal(Kind::Log, b"x", CompressionMode::Never).unwrap();
        let o = lane.put(sid, vec![log.framed]).await.unwrap();
        assert_eq!(o.rejected, 1);

        // Another agent cannot use this session.
        let mut other = Lane::connect(&addr, &Security::InsecureDev([8; 32]), 1)
            .await
            .unwrap();
        assert!(
            other
                .put(sid, vec![sealed[0].framed.clone()])
                .await
                .is_err()
        );
    });
}
