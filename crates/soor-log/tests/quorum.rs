//! Quorum mode in the cluster fold: requests, approvals, the slow track
//! across DRs, cancels, the admin floor, the recovery key.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ed25519_dalek::SigningKey;
use prost::Message;
use soor_auth::action::{self, Action, admin_id};
use soor_core::NodeKey;
use soor_core::catalogue::pb::NodeId;
use soor_log::cluster::{Cluster, Refused, RequestState};
use soor_log::entry::{Entry, types};
use soor_log::hlc::Hlc;
use soor_log::pb;

const T: u64 = 1_700_000_000_000;
const DAY: u64 = 86_400_000;

fn dr(n: u8) -> NodeKey {
    NodeKey::from_seed(&[n; 32])
}

fn admin(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn id_of(k: &SigningKey) -> [u8; 32] {
    admin_id(&k.verifying_key().to_bytes())
}

fn entry(
    by: &NodeKey,
    wall: u64,
    kind: &str,
    payload: Vec<u8>,
    signer: Option<&SigningKey>,
) -> Entry {
    let admin_sigs = signer
        .map(|k| {
            let a = Action::new(kind, vec![], &payload, id_of(k), wall, 600_000).unwrap();
            vec![action::sign(k, &a).encode_to_vec()]
        })
        .unwrap_or_default();
    Entry {
        dr_id: by.node_id(),
        seq: 1,
        hlc: Hlc {
            wall_ms: wall,
            logical: 0,
            node: by.node_id(),
        },
        kind: kind.to_owned(),
        payload,
        admin_sigs,
    }
}

fn node(k: &NodeKey) -> Option<NodeId> {
    Some(NodeId {
        id: k.node_id().to_vec(),
    })
}

fn added(k: &SigningKey, name: &str) -> Vec<u8> {
    pb::AdminAdded {
        admin_id: id_of(k).to_vec(),
        public_key: k.verifying_key().to_bytes().to_vec(),
        passkeys: vec![],
        name: name.into(),
    }
    .encode_to_vec()
}

/// DRs 1 and 2, admins 10, 11, 12 (recovery key 99).
fn three_admins() -> Cluster {
    let mut c = Cluster::default();
    let g = pb::ClusterGenesis {
        cluster_id: vec![1; 16],
        founder: node(&dr(1)),
        founder_public_key: dr(1).public_key().to_vec(),
        founder_address: "dr1".into(),
        founder_immutable: false,
    };
    c.apply(&entry(
        &dr(1),
        T,
        types::CLUSTER_GENESIS,
        g.encode_to_vec(),
        None,
    ))
    .unwrap();
    let j = pb::DrJoined {
        node: node(&dr(2)),
        public_key: dr(2).public_key().to_vec(),
        address: "dr2".into(),
        immutable: false,
        placement_seed_hash: vec![],
    };
    c.apply(&entry(
        &dr(1),
        T + 1,
        types::DR_JOINED,
        j.encode_to_vec(),
        None,
    ))
    .unwrap();
    let i = pb::AdminsInitialized {
        first_admin_public_key: admin(10).verifying_key().to_bytes().to_vec(),
        first_admin_name: "a".into(),
        recovery_public_key: admin(99).verifying_key().to_bytes().to_vec(),
        root_ca_certificate: vec![],
    };
    c.apply(&entry(
        &dr(1),
        T + 2,
        types::ADMINS_INITIALIZED,
        i.encode_to_vec(),
        Some(&admin(10)),
    ))
    .unwrap();
    for (n, w) in [(11u8, 3u64), (12, 4)] {
        c.apply(&entry(
            &dr(1),
            T + w,
            types::ADMIN_ADDED,
            added(&admin(n), "x"),
            Some(&admin(10)),
        ))
        .unwrap();
    }
    c
}

fn request(id: u8, kind: &str, payload: Vec<u8>) -> Vec<u8> {
    pb::RequestCreated {
        request_id: vec![id; 16],
        entry_type: kind.into(),
        payload,
        reason: "because".into(),
    }
    .encode_to_vec()
}

fn approve(id: u8) -> Vec<u8> {
    pb::RequestApproved {
        request_id: vec![id; 16],
    }
    .encode_to_vec()
}

fn executed(id: u8) -> Vec<u8> {
    pb::RequestExecuted {
        request_id: vec![id; 16],
    }
    .encode_to_vec()
}

fn cancel(id: u8) -> Vec<u8> {
    pb::RequestCancelled {
        request_id: vec![id; 16],
        reason: "no".into(),
    }
    .encode_to_vec()
}

fn quorum_on(c: &mut Cluster, wall: u64) {
    if c.licence.is_none() {
        c.apply(&entry(
            &dr(1),
            wall,
            types::LICENCE_INSTALLED,
            installed(licence_file(0, 9)),
            Some(&admin(10)),
        ))
        .unwrap();
    }
    let q = pb::QuorumModeChanged {
        enabled: true,
        slow_track_days: 7,
        required_approvals: 0,
    };
    let r = request(1, types::QUORUM_MODE_CHANGED, q.encode_to_vec());
    c.apply(&entry(
        &dr(1),
        wall,
        types::REQUEST_CREATED,
        r,
        Some(&admin(10)),
    ))
    .unwrap();
    c.apply(&entry(
        &dr(1),
        wall + 1,
        types::REQUEST_APPROVED,
        approve(1),
        Some(&admin(11)),
    ))
    .unwrap();
    assert!(c.quorum.is_some(), "on with one other admin's approval");
}

fn deletion(snap: u8) -> Vec<u8> {
    pb::SnapshotDeleted {
        snapshot_id: vec![snap; 16],
        reason: "r".into(),
        request_id: vec![],
    }
    .encode_to_vec()
}

fn ask(c: &mut Cluster, wall: u64, id: u8, kind: &str, payload: Vec<u8>, by: u8) {
    c.apply(&entry(
        &dr(1),
        wall,
        types::REQUEST_CREATED,
        request(id, kind, payload),
        Some(&admin(by)),
    ))
    .unwrap();
}

#[test]
fn quorum_mode_needs_three_admins_and_an_approval() {
    let mut c = three_admins();
    let q = pb::QuorumModeChanged {
        enabled: true,
        slow_track_days: 7,
        required_approvals: 0,
    };
    // Never directly.
    assert_eq!(
        c.apply(&entry(
            &dr(1),
            T + 10,
            types::QUORUM_MODE_CHANGED,
            q.encode_to_vec(),
            Some(&admin(10))
        )),
        Err(Refused::NeedsQuorum)
    );
    quorum_on(&mut c, T + 11);
    assert_eq!(c.required_approvals(), 1);
}

#[test]
fn a_deletion_waits_unless_another_admin_approves() {
    let mut c = three_admins();
    quorum_on(&mut c, T + 10);
    assert_eq!(
        c.apply(&entry(
            &dr(1),
            T + 20,
            types::SNAPSHOT_DELETED,
            deletion(5),
            Some(&admin(10))
        )),
        Err(Refused::NeedsQuorum),
        "not directly"
    );
    ask(&mut c, T + 21, 2, types::SNAPSHOT_DELETED, deletion(5), 10);
    assert!(!c.deletions.contains_key(&[5; 16]), "waits");
    // The requester cannot approve its own request.
    assert!(
        c.apply(&entry(
            &dr(1),
            T + 22,
            types::REQUEST_APPROVED,
            approve(2),
            Some(&admin(10))
        ))
        .is_err()
    );
    c.apply(&entry(
        &dr(2),
        T + 23,
        types::REQUEST_APPROVED,
        approve(2),
        Some(&admin(12)),
    ))
    .unwrap();
    assert!(
        c.deletions.contains_key(&[5; 16]),
        "requester and one other: at once"
    );
    assert!(matches!(
        c.requests[&[2; 16]].state,
        RequestState::Executed(_)
    ));
}

#[test]
fn the_slow_track_needs_every_dr_past_the_deadline_and_no_earlier_cancel() {
    let mut c = three_admins();
    quorum_on(&mut c, T + 10);
    let start = T + 20;
    ask(&mut c, start, 3, types::SNAPSHOT_DELETED, deletion(6), 10);
    let due = start + 7 * DAY;
    // Before the deadline a DR saying so does not count.
    assert!(
        c.apply(&entry(
            &dr(1),
            due - 1,
            types::REQUEST_EXECUTED,
            executed(3),
            None
        ))
        .is_err()
    );
    // Only DR1 past it: DR2, maybe cut off holding a cancel, has not spoken.
    c.apply(&entry(
        &dr(1),
        due,
        types::REQUEST_EXECUTED,
        executed(3),
        None,
    ))
    .unwrap();
    assert!(!c.deletions.contains_key(&[6; 16]));
    c.apply(&entry(
        &dr(2),
        due + 5,
        types::REQUEST_EXECUTED,
        executed(3),
        None,
    ))
    .unwrap();
    assert!(c.deletions.contains_key(&[6; 16]), "every member past it");

    // Cancelled before its deadline: never runs.
    ask(&mut c, start, 4, types::SNAPSHOT_DELETED, deletion(7), 10);
    c.apply(&entry(
        &dr(2),
        due - 10,
        types::REQUEST_CANCELLED,
        cancel(4),
        Some(&admin(11)),
    ))
    .unwrap();
    for d in [1, 2] {
        let _ = c.apply(&entry(
            &dr(d),
            due + 10,
            types::REQUEST_EXECUTED,
            executed(4),
            None,
        ));
    }
    assert!(!c.deletions.contains_key(&[7; 16]));
    assert!(matches!(
        c.requests[&[4; 16]].state,
        RequestState::Cancelled(_)
    ));

    // A cancel after the deadline is too late.
    ask(
        &mut c,
        start + 1,
        5,
        types::SNAPSHOT_DELETED,
        deletion(8),
        10,
    );
    assert!(
        c.apply(&entry(
            &dr(1),
            due + 100,
            types::REQUEST_CANCELLED,
            cancel(5),
            Some(&admin(11))
        ))
        .is_err()
    );
}

#[test]
fn admins_never_drop_below_three_and_the_target_only_objects() {
    let mut c = three_admins();
    quorum_on(&mut c, T + 10);
    let rm = pb::AdminRemoved {
        admin_id: id_of(&admin(12)).to_vec(),
        reason: "r".into(),
    }
    .encode_to_vec();
    ask(&mut c, T + 20, 6, types::ADMIN_REMOVED, rm, 10);
    // The target may object, but not approve or cancel.
    let obj = pb::RequestObjected {
        request_id: vec![6; 16],
        note: "please no".into(),
    }
    .encode_to_vec();
    c.apply(&entry(
        &dr(1),
        T + 21,
        types::REQUEST_OBJECTED,
        obj,
        Some(&admin(12)),
    ))
    .unwrap();
    assert_eq!(c.requests[&[6; 16]].objections.len(), 1);
    assert!(
        c.apply(&entry(
            &dr(1),
            T + 22,
            types::REQUEST_APPROVED,
            approve(6),
            Some(&admin(12))
        ))
        .is_err()
    );
    assert!(
        c.apply(&entry(
            &dr(1),
            T + 23,
            types::REQUEST_CANCELLED,
            cancel(6),
            Some(&admin(12))
        ))
        .is_err()
    );
    // Approved, but it would leave two admins: refused.
    c.apply(&entry(
        &dr(1),
        T + 24,
        types::REQUEST_APPROVED,
        approve(6),
        Some(&admin(11)),
    ))
    .unwrap();
    assert!(matches!(
        c.requests[&[6; 16]].state,
        RequestState::Failed(_)
    ));
    assert!(c.is_admin(&id_of(&admin(12))));
}

#[test]
fn recovery_key_requests_wait_the_slow_track() {
    let mut c = three_admins();
    quorum_on(&mut c, T + 10);
    ask(
        &mut c,
        T + 20,
        7,
        types::RECOVERY_KEY_USED,
        added(&admin(20), "r"),
        99,
    );
    assert!(c.requests[&[7; 16]].slow_only);
    assert!(
        c.apply(&entry(
            &dr(1),
            T + 21,
            types::REQUEST_APPROVED,
            approve(7),
            Some(&admin(11))
        ))
        .is_err()
    );
    // An admin cannot use the recovery path.
    let r = request(8, types::RECOVERY_KEY_USED, added(&admin(21), "r"));
    assert!(
        c.apply(&entry(
            &dr(1),
            T + 22,
            types::REQUEST_CREATED,
            r,
            Some(&admin(10))
        ))
        .is_err()
    );
    let due = T + 20 + 7 * DAY;
    for d in [1, 2] {
        c.apply(&entry(
            &dr(d),
            due,
            types::REQUEST_EXECUTED,
            executed(7),
            None,
        ))
        .unwrap();
    }
    assert!(c.is_admin(&id_of(&admin(20))));
}

#[test]
fn a_removed_requesters_requests_are_cancelled_and_stale_ones_expire() {
    let mut c = three_admins();
    // Outside Quorum mode, requests still work (slow track 7 days).
    ask(&mut c, T + 20, 9, types::SNAPSHOT_DELETED, deletion(9), 11);
    let rm = pb::AdminRemoved {
        admin_id: id_of(&admin(11)).to_vec(),
        reason: "left".into(),
    }
    .encode_to_vec();
    c.apply(&entry(
        &dr(1),
        T + 21,
        types::ADMIN_REMOVED,
        rm,
        Some(&admin(10)),
    ))
    .unwrap();
    assert!(matches!(
        c.requests[&[9; 16]].state,
        RequestState::Cancelled(_)
    ));

    // Nobody acts: it expires after the slow track plus 7 days.
    ask(
        &mut c,
        T + 30,
        10,
        types::SNAPSHOT_DELETED,
        deletion(10),
        10,
    );
    let set = pb::SettingChanged {
        key: "cluster.links".into(),
        value: String::new(),
    };
    c.apply(&entry(
        &dr(1),
        T + 30 + 15 * DAY,
        types::SETTING_CHANGED,
        set.encode_to_vec(),
        Some(&admin(10)),
    ))
    .unwrap();
    assert_eq!(c.requests[&[10; 16]].state, RequestState::Expired);
}

#[test]
fn a_captured_request_cannot_be_replayed() {
    let mut c = three_admins();
    quorum_on(&mut c, T + 10);
    let e = entry(
        &dr(1),
        T + 20,
        types::REQUEST_CREATED,
        request(11, types::SNAPSHOT_DELETED, deletion(11)),
        Some(&admin(10)),
    );
    c.apply(&e).unwrap();
    // The same signed request again, in another DR's log.
    let mut again = e.clone();
    again.dr_id = dr(2).node_id();
    again.hlc.wall_ms += 1;
    assert!(c.apply(&again).is_err());
}

fn legal(ids: &[u8], reference: &str) -> Vec<u8> {
    pb::LegalDeletion {
        snapshot_ids: ids.iter().map(|i| vec![*i; 16]).collect(),
        reference: reference.into(),
        reason: "court order".into(),
    }
    .encode_to_vec()
}

#[test]
fn legal_deletions_wait_a_day_and_are_capped() {
    let mut c = three_admins();
    let start = T + 20;
    c.apply(&entry(
        &dr(1),
        start,
        types::LEGAL_DELETION,
        legal(&[1, 2], "case-1"),
        Some(&admin(10)),
    ))
    .unwrap();
    assert_eq!(c.legal[&[1; 16]].0, start + DAY, "effective after 24 hours");
    // A reference is required.
    assert!(
        c.apply(&entry(
            &dr(1),
            start + 1,
            types::LEGAL_DELETION,
            legal(&[3], " "),
            Some(&admin(10))
        ))
        .is_err()
    );
    // At most 10 snapshots a day.
    let nine: Vec<u8> = (10..19).collect();
    assert_eq!(
        c.apply(&entry(
            &dr(1),
            start + 2,
            types::LEGAL_DELETION,
            legal(&nine, "case-2"),
            Some(&admin(10))
        )),
        Err(Refused::OverCap)
    );
    let eight: Vec<u8> = (10..18).collect();
    c.apply(&entry(
        &dr(1),
        start + 3,
        types::LEGAL_DELETION,
        legal(&eight, "case-2"),
        Some(&admin(10)),
    ))
    .unwrap();
    // The next day there is room again.
    c.apply(&entry(
        &dr(1),
        start + DAY + 10,
        types::LEGAL_DELETION,
        legal(&[30], "case-3"),
        Some(&admin(10)),
    ))
    .unwrap();
}

#[test]
fn in_quorum_mode_a_legal_deletion_needs_approval_never_the_slow_track() {
    let mut c = three_admins();
    quorum_on(&mut c, T + 10);
    assert_eq!(
        c.apply(&entry(
            &dr(1),
            T + 20,
            types::LEGAL_DELETION,
            legal(&[4], "case"),
            Some(&admin(10))
        )),
        Err(Refused::NeedsQuorum)
    );
    ask(
        &mut c,
        T + 21,
        20,
        types::LEGAL_DELETION,
        legal(&[4], "case"),
        10,
    );
    let due = T + 21 + 7 * DAY;
    for d in [1, 2] {
        c.apply(&entry(
            &dr(d),
            due,
            types::REQUEST_EXECUTED,
            executed(20),
            None,
        ))
        .unwrap();
    }
    assert!(!c.legal.contains_key(&[4; 16]), "not by the slow track");
    ask(
        &mut c,
        due + 1,
        21,
        types::LEGAL_DELETION,
        legal(&[5], "case"),
        10,
    );
    c.apply(&entry(
        &dr(1),
        due + 2,
        types::REQUEST_APPROVED,
        approve(21),
        Some(&admin(11)),
    ))
    .unwrap();
    assert!(c.legal.contains_key(&[5; 16]));
}

fn licence_file(issued_offset: i64, id: u8) -> Vec<u8> {
    use soor_auth::licence;
    let l = soor_auth::pb::Licence {
        format_version: 1,
        licence_id: vec![id; 16],
        cluster_id: vec![1; 16],
        company: "Example".into(),
        max_agents: 50,
        issued_ms: 1_700_000_000_000 + issued_offset,
        expires_ms: 1_800_000_000_000,
        features: vec![],
        replaces_licence_id: vec![],
        replaces_cluster_id: vec![],
    };
    let k = SigningKey::from_bytes(&licence::TEST_VENDOR_SEED);
    licence::sign(&k, licence::TEST_VENDOR_KEY_ID, &l)
}

fn installed(file: Vec<u8>) -> Vec<u8> {
    pb::LicenceInstalled { licence_file: file }.encode_to_vec()
}

#[test]
fn licences_install_replace_and_release() {
    let mut c = three_admins();
    c.apply(&entry(
        &dr(1),
        T + 10,
        types::LICENCE_INSTALLED,
        installed(licence_file(10, 1)),
        Some(&admin(10)),
    ))
    .unwrap();
    assert_eq!(c.licence.as_ref().unwrap().licence.max_agents, 50);
    // An older licence cannot replace a newer one; garbage is refused.
    assert_eq!(
        c.apply(&entry(
            &dr(1),
            T + 11,
            types::LICENCE_INSTALLED,
            installed(licence_file(0, 2)),
            Some(&admin(10))
        )),
        Err(Refused::BadLicence)
    );
    assert!(
        c.apply(&entry(
            &dr(1),
            T + 12,
            types::LICENCE_INSTALLED,
            installed(vec![1, 2, 3]),
            Some(&admin(10))
        ))
        .is_err()
    );
    c.apply(&entry(
        &dr(1),
        T + 13,
        types::LICENCE_INSTALLED,
        installed(licence_file(20, 3)),
        Some(&admin(10)),
    ))
    .unwrap();
    assert_eq!(c.licence.as_ref().unwrap().licence.licence_id, vec![3; 16]);

    let release = |id: u8| {
        pb::LicenceReleased {
            cluster_id: vec![1; 16],
            licence_id: vec![id; 16],
            time_ms: T,
            reason: "moving".into(),
        }
        .encode_to_vec()
    };
    // Only the licence in force.
    assert!(
        c.apply(&entry(
            &dr(1),
            T + 14,
            types::LICENCE_RELEASED,
            release(1),
            Some(&admin(10))
        ))
        .is_err()
    );
    // In Quorum mode, a release is a request.
    quorum_on(&mut c, T + 15);
    assert_eq!(
        c.apply(&entry(
            &dr(1),
            T + 20,
            types::LICENCE_RELEASED,
            release(3),
            Some(&admin(10))
        )),
        Err(Refused::NeedsQuorum)
    );
    ask(&mut c, T + 21, 30, types::LICENCE_RELEASED, release(3), 10);
    c.apply(&entry(
        &dr(1),
        T + 22,
        types::REQUEST_APPROVED,
        approve(30),
        Some(&admin(11)),
    ))
    .unwrap();
    assert!(c.licence.as_ref().unwrap().released);
}

fn quorum_request(c: &mut Cluster, wall: u64, id: u8) {
    let q = pb::QuorumModeChanged {
        enabled: true,
        slow_track_days: 7,
        required_approvals: 0,
    };
    ask(
        c,
        wall,
        id,
        types::QUORUM_MODE_CHANGED,
        q.encode_to_vec(),
        10,
    );
    c.apply(&entry(
        &dr(1),
        wall + 1,
        types::REQUEST_APPROVED,
        approve(id),
        Some(&admin(11)),
    ))
    .unwrap();
}

fn approved(n: u8) -> Vec<u8> {
    let k = NodeKey::from_seed(&[n; 32]);
    pb::AgentApproved {
        node: node(&k),
        public_key: k.public_key().to_vec(),
        hostname: format!("h{n}"),
        ..Default::default()
    }
    .encode_to_vec()
}

#[test]
fn the_free_tier_and_the_licence_limit_new_approvals_only() {
    let mut c = three_admins();
    // Free tier: no Quorum mode, three agents.
    quorum_request(&mut c, T + 10, 30);
    assert!(c.quorum.is_none());
    assert!(matches!(
        c.requests[&[30; 16]].state,
        RequestState::Failed(_)
    ));
    for n in 0..soor_log::cluster::FREE_AGENTS {
        c.apply(&entry(
            &dr(1),
            T + 20 + u64::from(n),
            types::AGENT_APPROVED,
            approved(100 + u8::try_from(n).unwrap()),
            Some(&admin(10)),
        ))
        .unwrap();
    }
    assert_eq!(c.agents_in_use(), soor_log::cluster::FREE_AGENTS);
    let one_more = entry(
        &dr(1),
        T + 30,
        types::AGENT_APPROVED,
        approved(120),
        Some(&admin(10)),
    );
    assert!(matches!(c.apply(&one_more), Err(Refused::LicenceLimit(_))));
    // Re-approving an agent in use adds none.
    c.apply(&entry(
        &dr(1),
        T + 31,
        types::AGENT_APPROVED,
        approved(100),
        Some(&admin(11)),
    ))
    .unwrap();
    // A retired agent stops counting at once.
    let retired = pb::AgentRetired {
        node: node(&NodeKey::from_seed(&[101; 32])),
        keep_snapshots: false,
        ..Default::default()
    };
    c.apply(&entry(
        &dr(1),
        T + 32,
        types::AGENT_RETIRED,
        retired.encode_to_vec(),
        Some(&admin(10)),
    ))
    .unwrap();
    assert_eq!(c.agents_in_use(), soor_log::cluster::FREE_AGENTS - 1);
    c.apply(&entry(
        &dr(1),
        T + 33,
        types::AGENT_APPROVED,
        approved(120),
        Some(&admin(11)),
    ))
    .unwrap();
    assert_eq!(c.agents_in_use(), soor_log::cluster::FREE_AGENTS);
    // A successor replaces one: allowed at the limit.
    let next = NodeKey::from_seed(&[121; 32]);
    let s = pb::AgentSucceeded {
        old_node: node(&NodeKey::from_seed(&[102; 32])),
        node: node(&next),
        public_key: next.public_key().to_vec(),
        hostname: "new".into(),
        ..Default::default()
    };
    c.apply(&entry(
        &dr(1),
        T + 34,
        types::AGENT_SUCCEEDED,
        s.encode_to_vec(),
        Some(&admin(10)),
    ))
    .unwrap();
    assert_eq!(c.agents_in_use(), soor_log::cluster::FREE_AGENTS);

    // A licence for 50 (expires at 1_800_000_000_000): approvals go on and
    // Quorum mode may be switched on.
    c.apply(&entry(
        &dr(1),
        T + 40,
        types::LICENCE_INSTALLED,
        installed(licence_file(0, 5)),
        Some(&admin(10)),
    ))
    .unwrap();
    c.apply(&entry(
        &dr(1),
        T + 41,
        types::AGENT_APPROVED,
        approved(130),
        Some(&admin(10)),
    ))
    .unwrap();
    assert_eq!(c.limits(T + 41).max_agents, 50);
    assert_eq!(c.limits(T + 41).max_drs, None);
    quorum_request(&mut c, T + 50, 31);
    assert!(c.quorum.is_some());

    // Within the 30-day grace the licence still counts; after it the free
    // tier applies to new approvals, and Quorum mode stays on.
    let expiry = 1_800_000_000_000;
    let grace = c.limits(expiry + DAY);
    assert_eq!(grace.standing, Some(soor_auth::licence::Standing::Grace));
    assert_eq!(grace.max_agents, 50);
    c.apply(&entry(
        &dr(1),
        expiry + DAY,
        types::AGENT_APPROVED,
        approved(131),
        Some(&admin(10)),
    ))
    .unwrap();
    let late = expiry + 31 * DAY;
    assert_eq!(c.limits(late).max_agents, soor_log::cluster::FREE_AGENTS);
    assert!(c.limits(late).standing.is_none());
    assert!(c.quorum.is_some());
    assert!(c.may_approve_agent(late).is_err());
}

#[test]
fn an_update_publication_needs_the_release_key_and_matching_names() {
    use soor_auth::release;
    let mut c = three_admins();
    let file = b"binary";
    let hash = *blake3::hash(file).as_bytes();
    let key = SigningKey::from_bytes(&release::TEST_RELEASE_SEED);
    let comment = release::update_comment("soor", "2.0.0", "linux-x86_64", &hash);
    let publish = |version: &str, sig: String| {
        pb::UpdatePublished {
            component: "soor".into(),
            version: version.into(),
            platform: "linux-x86_64".into(),
            blake3: hash.to_vec(),
            size: file.len() as u64,
            signature: sig,
        }
        .encode_to_vec()
    };
    let good = release::sign(&key, release::TEST_RELEASE_KEY_ID, file, &comment);
    // Another version than the signed one, or another signer: refused.
    assert_eq!(
        c.apply(&entry(
            &dr(1),
            T + 10,
            types::UPDATE_PUBLISHED,
            publish("3.0.0", good.clone()),
            Some(&admin(10))
        )),
        Err(Refused::BadRelease)
    );
    let other = release::sign(&admin(5), [1; 8], file, &comment);
    assert_eq!(
        c.apply(&entry(
            &dr(1),
            T + 11,
            types::UPDATE_PUBLISHED,
            publish("2.0.0", other),
            Some(&admin(10))
        )),
        Err(Refused::BadRelease)
    );
    c.apply(&entry(
        &dr(1),
        T + 12,
        types::UPDATE_PUBLISHED,
        publish("2.0.0", good),
        Some(&admin(10)),
    ))
    .unwrap();
    assert_eq!(c.updates.len(), 1);
}

fn rekeyed(snap: u8, chunks: u64) -> Vec<u8> {
    let p = |n: u8| soor_core::catalogue::pb::ChunkPtr {
        id: Some(soor_core::catalogue::pb::ChunkId { id: vec![n; 32] }),
        hash: vec![n; 32],
    };
    pb::SnapshotRekeyed {
        snapshot_id: vec![snap; 16],
        root: Some(p(1)),
        snapshot_record: Some(p(2)),
        manifest_hash: vec![3; 32],
        manifest_chunks: chunks,
        key_id: 2,
        staged_on: dr(1).node_id().to_vec(),
    }
    .encode_to_vec()
}

#[test]
fn a_rekey_swap_is_an_admin_action_and_a_quorum_action() {
    let mut c = three_admins();
    // Not signed by an admin, or malformed: refused.
    assert!(
        c.apply(&entry(
            &dr(1),
            T + 10,
            types::SNAPSHOT_REKEYED,
            rekeyed(5, 9),
            None
        ))
        .is_err()
    );
    assert!(
        c.apply(&entry(
            &dr(1),
            T + 11,
            types::SNAPSHOT_REKEYED,
            rekeyed(5, 0),
            Some(&admin(10))
        ))
        .is_err()
    );
    c.apply(&entry(
        &dr(1),
        T + 12,
        types::SNAPSHOT_REKEYED,
        rekeyed(5, 9),
        Some(&admin(10)),
    ))
    .unwrap();
    let r = c.rekeys[&[5; 16]];
    assert_eq!(
        (r.manifest_chunks, r.key_id, r.staged_on),
        (9, 2, dr(1).node_id())
    );

    // In Quorum mode it goes through a request another admin approves.
    quorum_on(&mut c, T + 20);
    assert!(c.is_quorum_action(types::SNAPSHOT_REKEYED, &rekeyed(6, 9)));
    assert!(
        c.apply(&entry(
            &dr(1),
            T + 30,
            types::SNAPSHOT_REKEYED,
            rekeyed(6, 9),
            Some(&admin(10))
        ))
        .is_err()
    );
    ask(
        &mut c,
        T + 31,
        40,
        types::SNAPSHOT_REKEYED,
        rekeyed(6, 9),
        10,
    );
    assert!(!c.rekeys.contains_key(&[6; 16]));
    c.apply(&entry(
        &dr(1),
        T + 32,
        types::REQUEST_APPROVED,
        approve(40),
        Some(&admin(11)),
    ))
    .unwrap();
    assert!(c.rekeys.contains_key(&[6; 16]), "carried out once approved");
}
