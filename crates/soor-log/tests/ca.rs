//! The cluster CA in the fold: the root, DR intermediates, agent approval,
//! agent certificates and revocation.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ed25519_dalek::SigningKey;
use prost::Message;
use soor_auth::action::{self, Action, admin_id};
use soor_auth::ca;
use soor_core::NodeKey;
use soor_core::catalogue::pb::NodeId;
use soor_log::cluster::{Cluster, Refused};
use soor_log::entry::{Entry, types};
use soor_log::hlc::Hlc;
use soor_log::pb;

const T: u64 = 1_700_000_000_000;

fn dr(n: u8) -> NodeKey {
    NodeKey::from_seed(&[n; 32])
}

/// The same key as `dr(n)`, for signing certificates.
fn dr_signing(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn admin() -> SigningKey {
    SigningKey::from_bytes(&[10; 32])
}

fn root_key() -> SigningKey {
    SigningKey::from_bytes(&[50; 32])
}

fn agent() -> SigningKey {
    SigningKey::from_bytes(&[60; 32])
}

fn entry(by: &NodeKey, wall: u64, kind: &str, payload: Vec<u8>, signed: bool) -> Entry {
    let admin_sigs = if signed {
        let k = admin();
        let a = Action::new(
            kind,
            vec![],
            &payload,
            admin_id(&k.verifying_key().to_bytes()),
            wall,
            600_000,
        )
        .unwrap();
        vec![action::sign(&k, &a).encode_to_vec()]
    } else {
        vec![]
    };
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

fn node_id(id: [u8; 32]) -> Option<NodeId> {
    Some(NodeId { id: id.to_vec() })
}

fn intermediate(root: &[u8], n: u8, wall: u64) -> Vec<u8> {
    ca::intermediate(&root_key(), root, &dr(n).public_key(), &[n], wall).unwrap()
}

/// DRs 1 and 2, one admin, a root CA and an intermediate for DR 1.
fn cluster() -> (Cluster, Vec<u8>) {
    let mut c = Cluster::default();
    let g = pb::ClusterGenesis {
        cluster_id: vec![1; 16],
        founder: node_id(dr(1).node_id()),
        founder_public_key: dr(1).public_key().to_vec(),
        founder_address: "dr1".into(),
        founder_immutable: false,
    };
    c.apply(&entry(
        &dr(1),
        T,
        types::CLUSTER_GENESIS,
        g.encode_to_vec(),
        false,
    ))
    .unwrap();
    let j = pb::DrJoined {
        node: node_id(dr(2).node_id()),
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
        false,
    ))
    .unwrap();
    let root = ca::root(&root_key(), &[1; 16], T).unwrap();
    let i = pb::AdminsInitialized {
        first_admin_public_key: admin().verifying_key().to_bytes().to_vec(),
        first_admin_name: "a".into(),
        recovery_public_key: [99; 32].to_vec(),
        root_ca_certificate: root.clone(),
    };
    c.apply(&entry(
        &dr(1),
        T + 2,
        types::ADMINS_INITIALIZED,
        i.encode_to_vec(),
        true,
    ))
    .unwrap();
    let issued = pb::CertificateIssued {
        node: node_id(dr(1).node_id()),
        serial: vec![1],
        not_after_ms: 0,
        certificate: intermediate(&root, 1, T + 3),
    };
    c.apply(&entry(
        &dr(1),
        T + 3,
        types::CERTIFICATE_ISSUED,
        issued.encode_to_vec(),
        true,
    ))
    .unwrap();
    (c, root)
}

fn approve(c: &mut Cluster, wall: u64) -> Result<(), Refused> {
    let a = pb::AgentApproved {
        node: node_id(*blake3::hash(&agent().verifying_key().to_bytes()).as_bytes()),
        public_key: agent().verifying_key().to_bytes().to_vec(),
        hostname: "web1".into(),
        policy: vec![],
        ..Default::default()
    };
    c.apply(&entry(
        &dr(1),
        wall,
        types::AGENT_APPROVED,
        a.encode_to_vec(),
        true,
    ))
}

fn agent_node() -> [u8; 32] {
    *blake3::hash(&agent().verifying_key().to_bytes()).as_bytes()
}

fn leaf(c: &Cluster, by: u8, wall: u64) -> Vec<u8> {
    ca::leaf(
        &dr_signing(by),
        &c.intermediates[&dr(by).node_id()],
        &agent().verifying_key().to_bytes(),
        &[0x20, by],
        wall,
    )
    .unwrap()
}

#[test]
fn intermediates_need_the_root_and_an_admin() {
    let (mut c, root) = cluster();
    assert!(c.intermediates.contains_key(&dr(1).node_id()));
    // Not admin-signed: read as an agent certificate, which it is not.
    let p = pb::CertificateIssued {
        node: node_id(dr(2).node_id()),
        serial: vec![2],
        not_after_ms: 0,
        certificate: intermediate(&root, 2, T + 10),
    };
    assert!(
        c.apply(&entry(
            &dr(2),
            T + 10,
            types::CERTIFICATE_ISSUED,
            p.encode_to_vec(),
            false
        ))
        .is_err()
    );
    // Signed by another root.
    let other = ca::root(&SigningKey::from_bytes(&[51; 32]), &[1; 16], T).unwrap();
    let bad = ca::intermediate(
        &SigningKey::from_bytes(&[51; 32]),
        &other,
        &dr(2).public_key(),
        &[2],
        T + 11,
    )
    .unwrap();
    let p = pb::CertificateIssued {
        certificate: bad,
        ..p.clone()
    };
    assert!(matches!(
        c.apply(&entry(
            &dr(1),
            T + 11,
            types::CERTIFICATE_ISSUED,
            p.encode_to_vec(),
            true
        )),
        Err(Refused::BadCertificate(_))
    ));
    // For a node that is not a DR.
    let p = pb::CertificateIssued {
        node: node_id(agent_node()),
        serial: vec![3],
        not_after_ms: 0,
        certificate: ca::intermediate(
            &root_key(),
            &root,
            &agent().verifying_key().to_bytes(),
            &[3],
            T + 12,
        )
        .unwrap(),
    };
    assert!(
        c.apply(&entry(
            &dr(1),
            T + 12,
            types::CERTIFICATE_ISSUED,
            p.encode_to_vec(),
            true
        ))
        .is_err()
    );
}

#[test]
fn an_agent_needs_approval_and_a_chain() {
    let (mut c, _) = cluster();
    let now = T + 100;
    let cert = leaf(&c, 1, now);
    let inter = c.intermediates[&dr(1).node_id()].clone();
    // A certificate is not enough without the admin's approval.
    assert!(c.check_agent(&cert, &inter, now).is_err());
    let issued = pb::CertificateIssued {
        node: node_id(agent_node()),
        serial: vec![0x20, 1],
        not_after_ms: 0,
        certificate: cert.clone(),
    };
    assert_eq!(
        c.apply(&entry(
            &dr(1),
            now,
            types::CERTIFICATE_ISSUED,
            issued.encode_to_vec(),
            false
        )),
        Err(Refused::NotApproved)
    );
    approve(&mut c, now + 1).unwrap();
    assert_eq!(c.check_agent(&cert, &inter, now + 2), Ok(agent_node()));
    c.apply(&entry(
        &dr(1),
        now + 2,
        types::CERTIFICATE_ISSUED,
        issued.encode_to_vec(),
        false,
    ))
    .unwrap();
    assert_eq!(c.issued[&agent_node()].by, dr(1).node_id());
    // DR 2 has no intermediate yet: it cannot issue.
    assert!(
        c.apply(&entry(
            &dr(2),
            now + 3,
            types::CERTIFICATE_ISSUED,
            issued.encode_to_vec(),
            false
        ))
        .is_err()
    );
}

#[test]
fn revocation_and_removal_end_access() {
    let (mut c, _) = cluster();
    let now = T + 100;
    approve(&mut c, now).unwrap();
    let cert = leaf(&c, 1, now);
    let inter = c.intermediates[&dr(1).node_id()].clone();
    assert!(c.check_agent(&cert, &inter, now + 1).is_ok());
    // The certificate revoked: refused, the approval stays.
    let r = pb::CertificateRevoked {
        node: node_id(agent_node()),
        serial: vec![0x20, 1],
        reason: "laptop lost".into(),
    };
    c.apply(&entry(
        &dr(1),
        now + 2,
        types::CERTIFICATE_REVOKED,
        r.encode_to_vec(),
        true,
    ))
    .unwrap();
    assert!(c.check_agent(&cert, &inter, now + 3).is_err());
    let cert2 = ca::leaf(
        &dr_signing(1),
        &inter,
        &agent().verifying_key().to_bytes(),
        &[0x21],
        now + 3,
    )
    .unwrap();
    assert!(c.check_agent(&cert2, &inter, now + 4).is_ok());
    // The agent revoked.
    let r = pb::AgentRevoked {
        node: node_id(agent_node()),
        reason: "retired".into(),
    };
    c.apply(&entry(
        &dr(1),
        now + 5,
        types::AGENT_REVOKED,
        r.encode_to_vec(),
        true,
    ))
    .unwrap();
    assert!(c.check_agent(&cert2, &inter, now + 6).is_err());
    approve(&mut c, now + 7).unwrap();
    assert!(c.check_agent(&cert2, &inter, now + 8).is_ok());
    // The issuing DR removed: its intermediate goes, its certificates too.
    let d = pb::DrRemoved {
        node: node_id(dr(1).node_id()),
        reason: "compromised".into(),
    };
    c.apply(&entry(
        &dr(2),
        now + 9,
        types::DR_REMOVED,
        d.encode_to_vec(),
        true,
    ))
    .unwrap();
    assert!(c.intermediates.is_empty());
    assert!(c.check_agent(&cert2, &inter, now + 10).is_err());
}

#[test]
fn a_presented_intermediate_is_not_trusted() {
    let (mut c, root) = cluster();
    let now = T + 100;
    approve(&mut c, now).unwrap();
    // DR 2 makes itself an intermediate with a key that is not the root's.
    let fake_root = SigningKey::from_bytes(&[52; 32]);
    let fake = ca::root(&fake_root, &[1; 16], T).unwrap();
    let fake_inter = ca::intermediate(&fake_root, &fake, &dr(2).public_key(), &[9], now).unwrap();
    let cert = ca::leaf(
        &dr_signing(2),
        &fake_inter,
        &agent().verifying_key().to_bytes(),
        &[1],
        now,
    )
    .unwrap();
    assert!(c.check_agent(&cert, &fake_inter, now + 1).is_err());
    // Even a real-looking one is ignored until the log has it.
    let real = intermediate(&root, 2, now);
    let cert = ca::leaf(
        &dr_signing(2),
        &real,
        &agent().verifying_key().to_bytes(),
        &[1],
        now,
    )
    .unwrap();
    assert!(c.check_agent(&cert, &real, now + 1).is_err());
}

#[test]
fn a_new_root_replaces_intermediates_and_needs_quorum_only_to_replace() {
    let (c, _) = cluster();
    assert!(!Cluster::default().is_quorum_action(types::ROOT_CA_SET, &[]));
    assert!(c.is_quorum_action(types::ROOT_CA_SET, &[]));
    let mut c2 = c.clone();
    let nk = SigningKey::from_bytes(&[53; 32]);
    let now = T + 200;
    let root = ca::root(&nk, &[1; 16], now).unwrap();
    let i1 = ca::intermediate(&nk, &root, &dr(1).public_key(), &[1], now).unwrap();
    let i2 = ca::intermediate(&nk, &root, &dr(2).public_key(), &[2], now).unwrap();
    let set = pb::RootCaSet {
        root_ca_certificate: root.clone(),
        intermediates: vec![i1, i2.clone()],
    };
    c2.apply(&entry(
        &dr(1),
        now,
        types::ROOT_CA_SET,
        set.encode_to_vec(),
        true,
    ))
    .unwrap();
    assert_eq!(c2.root_ca, root);
    assert_eq!(c2.intermediates.len(), 2);
    // Two intermediates for one DR.
    let dup = pb::RootCaSet {
        root_ca_certificate: root,
        intermediates: vec![i2.clone(), i2],
    };
    assert!(
        c.clone()
            .apply(&entry(
                &dr(1),
                now + 1,
                types::ROOT_CA_SET,
                dup.encode_to_vec(),
                true
            ))
            .is_err()
    );
}

// ---- enrollment tokens, retiring and replacing agents ------------------------

fn token_created(t: &soor_auth::token::Token, max_uses: u32, expires_ms: u64) -> Vec<u8> {
    pb::EnrollmentTokenCreated {
        token_id: t.id.to_vec(),
        public_key: t.public_key().to_vec(),
        max_uses,
        expires_ms,
        default_settings: vec![],
        name: "rollout".into(),
    }
    .encode_to_vec()
}

fn token_approval(
    t: &soor_auth::token::Token,
    agent: &SigningKey,
    sign_with: &soor_auth::token::Token,
) -> Vec<u8> {
    let pk = agent.verifying_key().to_bytes();
    pb::AgentApproved {
        node: node_id(*blake3::hash(&pk).as_bytes()),
        public_key: pk.to_vec(),
        hostname: "host".into(),
        policy: vec![],
        token_id: t.id.to_vec(),
        token_signature: sign_with.sign(&pk).to_vec(),
    }
    .encode_to_vec()
}

#[test]
fn tokens_admit_agents_up_to_their_limit_per_dr() {
    let (mut c, _) = cluster();
    let t = soor_auth::token::Token::generate().unwrap();
    let now = T + 100;
    c.apply(&entry(
        &dr(1),
        now,
        types::ENROLLMENT_TOKEN_CREATED,
        token_created(&t, 2, now + 1_000),
        true,
    ))
    .unwrap();
    let agents: Vec<SigningKey> = (70..76).map(|n| SigningKey::from_bytes(&[n; 32])).collect();
    // Signed by another key: refused.
    let other = soor_auth::token::Token::generate().unwrap();
    assert_eq!(
        c.apply(&entry(
            &dr(1),
            now + 1,
            types::AGENT_APPROVED,
            token_approval(&t, &agents[0], &other),
            false
        )),
        Err(Refused::BadToken)
    );
    // Two uses on DR 1, a third refused there; DR 2 may still use it (its
    // own count): the bounded overshoot.
    for (i, a) in agents[..2].iter().enumerate() {
        c.apply(&entry(
            &dr(1),
            now + 2 + i as u64,
            types::AGENT_APPROVED,
            token_approval(&t, a, &t),
            false,
        ))
        .unwrap();
    }
    assert!(
        c.apply(&entry(
            &dr(1),
            now + 5,
            types::AGENT_APPROVED,
            token_approval(&t, &agents[2], &t),
            false
        ))
        .is_err()
    );
    c.apply(&entry(
        &dr(2),
        now + 6,
        types::AGENT_APPROVED,
        token_approval(&t, &agents[3], &t),
        false,
    ))
    .unwrap();
    let tok = &c.tokens[&t.id];
    assert_eq!(tok.total_uses(), 3);
    assert!(!tok.usable_by(&dr(2).node_id(), now + 7));
    // An agent already known never re-enters with a token.
    assert!(
        c.apply(&entry(
            &dr(2),
            now + 8,
            types::AGENT_APPROVED,
            token_approval(&t, &agents[0], &t),
            false
        ))
        .is_err()
    );
    // Expired.
    let t2 = soor_auth::token::Token::generate().unwrap();
    c.apply(&entry(
        &dr(1),
        now + 9,
        types::ENROLLMENT_TOKEN_CREATED,
        token_created(&t2, 5, now + 20),
        true,
    ))
    .unwrap();
    assert!(
        c.apply(&entry(
            &dr(1),
            now + 30,
            types::AGENT_APPROVED,
            token_approval(&t2, &agents[4], &t2),
            false
        ))
        .is_err()
    );
    // Revoked.
    let t3 = soor_auth::token::Token::generate().unwrap();
    c.apply(&entry(
        &dr(1),
        now + 31,
        types::ENROLLMENT_TOKEN_CREATED,
        token_created(&t3, 5, now + 10_000),
        true,
    ))
    .unwrap();
    let rev = pb::EnrollmentTokenRevoked {
        token_id: t3.id.to_vec(),
        reason: "leaked".into(),
    };
    c.apply(&entry(
        &dr(1),
        now + 32,
        types::ENROLLMENT_TOKEN_REVOKED,
        rev.encode_to_vec(),
        true,
    ))
    .unwrap();
    assert!(
        c.apply(&entry(
            &dr(1),
            now + 33,
            types::AGENT_APPROVED,
            token_approval(&t3, &agents[5], &t3),
            false
        ))
        .is_err()
    );
    // A token string round-trips.
    let back = soor_auth::token::Token::decode(&t.encode()).unwrap();
    assert_eq!((back.id, back.public_key()), (t.id, t.public_key()));
    assert!(soor_auth::token::Token::decode("soortk1-AAAA").is_err());
}

#[test]
fn a_successor_inherits_the_lineage_and_retired_agents_are_revoked() {
    let (mut c, _) = cluster();
    let now = T + 100;
    approve(&mut c, now).unwrap();
    let old = agent_node();
    let new_key = SigningKey::from_bytes(&[61; 32]);
    let new_pk = new_key.verifying_key().to_bytes();
    let new = *blake3::hash(&new_pk).as_bytes();
    let s = pb::AgentSucceeded {
        old_node: node_id(old),
        node: node_id(new),
        public_key: new_pk.to_vec(),
        hostname: "web1-new".into(),
        reason: "hardware replaced".into(),
    };
    c.apply(&entry(
        &dr(1),
        now + 1,
        types::AGENT_SUCCEEDED,
        s.encode_to_vec(),
        true,
    ))
    .unwrap();
    assert!(c.approved_agent(&old).is_none());
    assert!(c.approved_agent(&new).is_some());
    assert_eq!(c.lineage_of(&new), old);
    let mut members = c.lineage_members(&old);
    members.sort_unstable();
    let mut want = vec![old, new];
    want.sort_unstable();
    assert_eq!(members, want);
    // Its successor replaced in turn: still the same lineage.
    let third = SigningKey::from_bytes(&[62; 32]).verifying_key().to_bytes();
    let s2 = pb::AgentSucceeded {
        old_node: node_id(new),
        node: node_id(*blake3::hash(&third).as_bytes()),
        public_key: third.to_vec(),
        hostname: "web1-3".into(),
        reason: "again".into(),
    };
    c.apply(&entry(
        &dr(1),
        now + 2,
        types::AGENT_SUCCEEDED,
        s2.encode_to_vec(),
        true,
    ))
    .unwrap();
    assert_eq!(c.lineage_of(blake3::hash(&third).as_bytes()), old);
    // Retired with its snapshots kept.
    let r = pb::AgentRetired {
        node: node_id(*blake3::hash(&third).as_bytes()),
        reason: "decommissioned".into(),
        keep_snapshots: true,
    };
    c.apply(&entry(
        &dr(1),
        now + 3,
        types::AGENT_RETIRED,
        r.encode_to_vec(),
        true,
    ))
    .unwrap();
    assert!(c.approved_agent(blake3::hash(&third).as_bytes()).is_none());
    assert_eq!(c.kept_agents(), vec![*blake3::hash(&third).as_bytes()]);
    // Unknown agents cannot be retired or succeeded.
    let r = pb::AgentRetired {
        node: node_id([9; 32]),
        reason: "x".into(),
        keep_snapshots: false,
    };
    assert!(
        c.apply(&entry(
            &dr(1),
            now + 4,
            types::AGENT_RETIRED,
            r.encode_to_vec(),
            true
        ))
        .is_err()
    );
}
