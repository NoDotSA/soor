//! Log entries (signed chunks) and the membership they describe.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use prost::Message;
use soor_core::NodeKey;
use soor_core::catalogue::pb::NodeId;
use soor_log::cluster::{Cluster, Refused};
use soor_log::entry::{Entry, Error, types};
use soor_log::hlc::Hlc;
use soor_log::pb;

fn key(n: u8) -> NodeKey {
    NodeKey::from_seed(&[n; 32])
}

fn entry(k: &NodeKey, seq: u64, wall: u64, kind: &str, payload: Vec<u8>) -> Entry {
    Entry {
        dr_id: k.node_id(),
        seq,
        hlc: Hlc {
            wall_ms: wall,
            logical: 0,
            node: k.node_id(),
        },
        kind: kind.to_owned(),
        payload,
        admin_sigs: Vec::new(),
    }
}

fn genesis(k: &NodeKey) -> Entry {
    let g = pb::ClusterGenesis {
        cluster_id: vec![0xc1; 16],
        founder: Some(NodeId {
            id: k.node_id().to_vec(),
        }),
        founder_public_key: k.public_key().to_vec(),
        founder_address: "dr1:7443".into(),
        founder_immutable: false,
    };
    entry(k, 1, 100, types::CLUSTER_GENESIS, g.encode_to_vec())
}

fn joined(by: &NodeKey, seq: u64, wall: u64, new: &NodeKey) -> Entry {
    let j = pb::DrJoined {
        node: Some(NodeId {
            id: new.node_id().to_vec(),
        }),
        public_key: new.public_key().to_vec(),
        address: "dr2:7443".into(),
        immutable: true,
        placement_seed_hash: vec![0; 32],
    };
    entry(by, seq, wall, types::DR_JOINED, j.encode_to_vec())
}

fn removed(by: &NodeKey, seq: u64, wall: u64, who: &NodeKey) -> Entry {
    let r = pb::DrRemoved {
        node: Some(NodeId {
            id: who.node_id().to_vec(),
        }),
        reason: "test".into(),
    };
    entry(by, seq, wall, types::DR_REMOVED, r.encode_to_vec())
}

#[test]
fn an_entry_round_trips_and_names_its_copy() {
    let k = key(1);
    let e = entry(&k, 7, 1234, "SomethingNew", b"payload".to_vec());
    let sealed = e.seal(&k).unwrap();
    let (back, ptr) = Entry::open(&sealed.framed).unwrap();
    assert_eq!(back, e, "unknown types are kept");
    assert_eq!(ptr, sealed.ptr());
}

#[test]
fn only_the_log_owner_can_sign_its_entries() {
    let e = entry(&key(1), 1, 1, types::GC_COMPLETED, vec![]);
    assert!(matches!(e.seal(&key(2)), Err(Error::WrongSigner)));
    // A forged entry claiming DR1's log, signed by DR2.
    let mut forged = e.clone();
    forged.dr_id = key(2).node_id();
    let sealed = forged.seal(&key(2)).unwrap();
    let (back, _) = Entry::open(&sealed.framed).unwrap();
    assert_eq!(back.dr_id, key(2).node_id(), "it is DR2's own log entry");
    // Tampering breaks the signature.
    let mut bad = e.seal(&key(1)).unwrap().framed;
    let n = bad.len();
    bad[n - 120] ^= 1;
    assert!(Entry::open(&bad).is_err());
}

#[test]
fn sequence_numbers_start_at_one() {
    let k = key(1);
    let e = entry(&k, 0, 1, types::GC_COMPLETED, vec![]);
    assert!(Entry::open(&e.seal(&k).unwrap().framed).is_err());
}

#[test]
fn membership_follows_genesis_joins_and_removals() {
    let (a, b, c) = (key(1), key(2), key(3));
    let entries = vec![
        genesis(&a),
        joined(&a, 2, 200, &b),
        joined(&b, 1, 300, &c), // a member may add members
        removed(&a, 3, 400, &c),
    ];
    let cl = Cluster::from_entries(&entries);
    assert_eq!(cl.cluster_id, Some([0xc1; 16]));
    assert!(cl.is_member(&a.node_id()) && cl.is_member(&b.node_id()));
    assert!(!cl.is_member(&c.node_id()), "removed");
    assert!(cl.members[&b.node_id()].immutable);
    assert_eq!(cl.current().count(), 2);
}

#[test]
fn only_members_change_membership() {
    let (a, b, c) = (key(1), key(2), key(3));
    let mut cl = Cluster::default();
    cl.apply(&genesis(&a)).unwrap();
    assert_eq!(cl.apply(&joined(&c, 1, 150, &b)), Err(Refused::NotAMember));
    assert_eq!(cl.apply(&genesis(&b)), Err(Refused::SecondGenesis));
    cl.apply(&joined(&a, 2, 200, &b)).unwrap();
    cl.apply(&removed(&a, 3, 300, &b)).unwrap();
    // A removed DR can no longer add anyone.
    assert_eq!(cl.apply(&joined(&b, 1, 400, &c)), Err(Refused::NotAMember));
}

#[test]
fn genesis_must_name_its_signer() {
    let (a, b) = (key(1), key(2));
    let g = pb::ClusterGenesis {
        cluster_id: vec![1; 16],
        founder: Some(NodeId {
            id: b.node_id().to_vec(),
        }),
        founder_public_key: b.public_key().to_vec(),
        founder_address: String::new(),
        founder_immutable: false,
    };
    let e = entry(&a, 1, 1, types::CLUSTER_GENESIS, g.encode_to_vec());
    assert_eq!(Cluster::default().apply(&e), Err(Refused::BadGenesis));
}
