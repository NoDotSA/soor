//! Wire format: field numbers, version negotiation and clock-skew rules.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use prost::Message;
use soor_core::catalogue::pb::RetentionPolicy;
use soor_proto::v1::{
    CommitReq, GetChunksReq, GotChunk, HaveChunksReq, ManifestPart, OpenSessionReq, PutChunk,
    SnapshotInfo, hello_reply::SkewVerdict,
};
use soor_proto::{
    MAX_FRAMED_ON_WIRE, MAX_GRPC_MESSAGE, MAX_HAVE_IDS, PROTOCOL_MAX, PROTOCOL_MIN, negotiate,
    skew_verdict,
};

#[test]
fn limits() {
    assert_eq!(MAX_HAVE_IDS, 10_000);
    assert_eq!(MAX_FRAMED_ON_WIRE, 5 * 1024 * 1024);
    assert_eq!(MAX_GRPC_MESSAGE, 8 * 1024 * 1024);
    const { assert!(PROTOCOL_MIN <= PROTOCOL_MAX) };
}

fn ptr(b: u8) -> soor_core::catalogue::pb::ChunkPtr {
    soor_core::ChunkPtr {
        id: soor_core::ChunkId::from_bytes([b; 32]),
        hash: [b ^ 0xff; 32],
    }
    .into()
}

/// A ChunkPtr's encoding: id (#1, ChunkId) + hash (#2), 70 bytes.
fn ptr_hex(b: u8) -> String {
    format!(
        "460a220a20{}1220{}",
        format!("{b:02x}").repeat(32),
        format!("{:02x}", b ^ 0xff).repeat(32)
    )
}

#[test]
fn commit_req_field_numbers() {
    // session_id #4, snapshot_id #5, partial #6, logical_bytes #7,
    // snapshot_record #8, root #9, all_chunks #10 (1-3 reserved),
    // series_id #11, retention #12 (RetentionPolicy fields 1-7)
    let r = CommitReq {
        session_id: vec![4; 16],
        snapshot_id: vec![5; 16],
        partial: true,
        logical_bytes: 7,
        snapshot_record: Some(ptr(1)),
        root: Some(ptr(2)),
        all_chunks: vec![ptr(3)],
        series_id: vec![0x11; 16],
        retention: Some(RetentionPolicy {
            keep_last: 1,
            hourly: 2,
            daily: 3,
            weekly: 4,
            monthly: 5,
            yearly: 6,
            keep_forever: true,
        }),
    };
    let want = format!(
        "2210{}2a10{}3001380742{}4a{}52{}5a10{}620e{}",
        "04".repeat(16),
        "05".repeat(16),
        ptr_hex(1),
        ptr_hex(2),
        ptr_hex(3),
        "11".repeat(16),
        "0801100218032004280530063801"
    );
    assert_eq!(hex::encode(r.encode_to_vec()), want);
}

#[test]
fn session_and_chunk_messages_field_numbers() {
    let o = OpenSessionReq {
        priority: 1,
        resume_session_id: vec![9; 2],
        kind: 2,
        database_id: vec![8],
    };
    assert_eq!(hex::encode(o.encode_to_vec()), "0801120209091802220108");

    // session_id #2, chunks #3
    let h = HaveChunksReq {
        session_id: vec![1],
        chunks: vec![ptr(0xaa)],
    };
    assert_eq!(
        hex::encode(h.encode_to_vec()),
        format!("1201011a{}", ptr_hex(0xaa))
    );

    let p = PutChunk {
        framed: vec![0xff],
        priority: 2,
        session_id: vec![3],
    };
    assert_eq!(hex::encode(p.encode_to_vec()), "0a01ff10021a0103");

    // session_id #1, reset #3, chunks #4
    let m = ManifestPart {
        session_id: vec![4],
        reset: true,
        chunks: vec![ptr(0xbb)],
    };
    assert_eq!(
        hex::encode(m.encode_to_vec()),
        format!("0a0104180122{}", ptr_hex(0xbb))
    );

    // GetChunksReq.chunks #2; GotChunk framed #2, missing #3, chunk #4
    let g = GetChunksReq {
        chunks: vec![ptr(0xcc)],
    };
    assert_eq!(
        hex::encode(g.encode_to_vec()),
        format!("12{}", ptr_hex(0xcc))
    );
    let got = GotChunk {
        framed: vec![0xff],
        missing: true,
        chunk: Some(ptr(0xdd)),
    };
    assert_eq!(
        hex::encode(got.encode_to_vec()),
        format!("1201ff180122{}", ptr_hex(0xdd))
    );

    // SnapshotInfo.root #8
    let i = SnapshotInfo {
        root: Some(ptr(0xee)),
        ..Default::default()
    };
    assert_eq!(
        hex::encode(i.encode_to_vec()),
        format!("42{}", ptr_hex(0xee))
    );
}

#[test]
fn version_negotiation() {
    assert_eq!(negotiate((1, 3), (2, 5)).unwrap(), 3);
    assert_eq!(negotiate((1, 1), (1, 1)).unwrap(), 1);
    assert_eq!(negotiate((2, 4), (1, 2)).unwrap(), 2);
    assert!(negotiate((1, 2), (3, 4)).is_err()); // max(mins) > min(maxes)
    assert!(negotiate((3, 2), (1, 4)).is_err()); // nonsense range
}

#[test]
fn clock_skew_thresholds() {
    assert_eq!(skew_verdict(0), SkewVerdict::Ok);
    assert_eq!(skew_verdict(999), SkewVerdict::Ok);
    assert_eq!(skew_verdict(-999), SkewVerdict::Ok);
    assert_eq!(skew_verdict(1_000), SkewVerdict::Warn);
    assert_eq!(skew_verdict(-300_000), SkewVerdict::Warn);
    assert_eq!(skew_verdict(300_000), SkewVerdict::Warn);
    assert_eq!(skew_verdict(300_001), SkewVerdict::Refuse);
    assert_eq!(skew_verdict(i64::MIN), SkewVerdict::Refuse);
}

#[test]
fn generated_services_exist() {
    // compile-time check that client and server code is generated
    fn _client(_: soor_proto::v1::backup_client::BackupClient<tonic::transport::Channel>) {}
    fn _server<T: soor_proto::v1::backup_server::Backup>(
        _: soor_proto::v1::backup_server::BackupServer<T>,
    ) {
    }
}
