//! Wire format: field numbers, version negotiation and clock-skew rules.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use prost::Message;
use soor_core::ChunkId;
use soor_proto::v1::{
    CommitReq, HaveChunksReq, ManifestPart, OpenSessionReq, PutChunk, hello_reply::SkewVerdict,
};
use soor_proto::{
    MAX_FRAMED_ON_WIRE, MAX_GRPC_MESSAGE, MAX_HAVE_IDS, PROTOCOL_MAX, PROTOCOL_MIN, negotiate,
    skew_verdict,
};

fn id(b: u8) -> soor_core::catalogue::pb::ChunkId {
    ChunkId::from_bytes([b; 32]).into()
}

#[test]
fn limits() {
    assert_eq!(MAX_HAVE_IDS, 10_000);
    assert_eq!(MAX_FRAMED_ON_WIRE, 5 * 1024 * 1024);
    assert_eq!(MAX_GRPC_MESSAGE, 8 * 1024 * 1024);
    const { assert!(PROTOCOL_MIN <= PROTOCOL_MAX) };
}

#[test]
fn commit_req_field_numbers() {
    // snapshot_record #1, root #2, all_chunks #3, session_id #4,
    // snapshot_id #5, partial #6, logical_bytes #7
    let r = CommitReq {
        snapshot_record: Some(id(1)),
        root: Some(id(2)),
        all_chunks: vec![id(3)],
        session_id: vec![4; 16],
        snapshot_id: vec![5; 16],
        partial: true,
        logical_bytes: 7,
    };
    let c = |b: u8| format!("220a20{}", format!("{b:02x}").repeat(32));
    let want = format!(
        "0a{}12{}1a{}2210{}2a10{}30013807",
        c(1),
        c(2),
        c(3),
        "04".repeat(16),
        "05".repeat(16)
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

    let h = HaveChunksReq {
        ids: vec![id(0xaa)],
        session_id: vec![1],
    };
    assert_eq!(
        hex::encode(h.encode_to_vec()),
        format!("0a220a20{}120101", "aa".repeat(32))
    );

    let p = PutChunk {
        framed: vec![0xff],
        priority: 2,
        session_id: vec![3],
    };
    assert_eq!(hex::encode(p.encode_to_vec()), "0a01ff10021a0103");

    let m = ManifestPart {
        session_id: vec![4],
        ids: vec![id(0xbb)],
        reset: true,
    };
    assert_eq!(
        hex::encode(m.encode_to_vec()),
        format!("0a010412220a20{}1801", "bb".repeat(32))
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
