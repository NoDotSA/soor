//! Admins in the cluster fold: the first admin, admin-signed control
//! entries bound to their payload, duplicates, expiry slack, removal, the
//! recovery key and passkeys.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ed25519_dalek::SigningKey;
use prost::Message;
use soor_auth::action::{self, Action, admin_id};
use soor_auth::pb::{AdminAssertion, WebAuthnAssertion, WebAuthnCredential, admin_assertion};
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

fn admin(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn id_of(k: &SigningKey) -> [u8; 32] {
    admin_id(&k.verifying_key().to_bytes())
}

/// An entry in `by`'s log at `wall`, signed by `signers` (Ed25519 admins).
fn entry(by: &NodeKey, wall: u64, kind: &str, payload: Vec<u8>, signers: &[&SigningKey]) -> Entry {
    let admin_sigs = signers
        .iter()
        .map(|k| {
            let a = Action::new(kind, vec![], &payload, id_of(k), wall, 600_000).unwrap();
            action::sign(k, &a).encode_to_vec()
        })
        .collect();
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

fn genesis(founder: &NodeKey) -> Entry {
    let g = pb::ClusterGenesis {
        cluster_id: vec![1; 16],
        founder: Some(NodeId {
            id: founder.node_id().to_vec(),
        }),
        founder_public_key: founder.public_key().to_vec(),
        founder_address: "dr1".into(),
        founder_immutable: false,
    };
    entry(founder, T, types::CLUSTER_GENESIS, g.encode_to_vec(), &[])
}

fn init(
    by: &NodeKey,
    wall: u64,
    first: &SigningKey,
    recovery: &SigningKey,
    signer: &SigningKey,
) -> Entry {
    let p = pb::AdminsInitialized {
        first_admin_public_key: first.verifying_key().to_bytes().to_vec(),
        first_admin_name: "first".into(),
        recovery_public_key: recovery.verifying_key().to_bytes().to_vec(),
        root_ca_certificate: vec![],
    };
    entry(
        by,
        wall,
        types::ADMINS_INITIALIZED,
        p.encode_to_vec(),
        &[signer],
    )
}

fn joined_payload(new: &NodeKey) -> Vec<u8> {
    pb::DrJoined {
        node: Some(NodeId {
            id: new.node_id().to_vec(),
        }),
        public_key: new.public_key().to_vec(),
        address: "dr2".into(),
        immutable: false,
        placement_seed_hash: vec![],
    }
    .encode_to_vec()
}

fn removed_payload(who: &NodeKey) -> Vec<u8> {
    pb::DrRemoved {
        node: Some(NodeId {
            id: who.node_id().to_vec(),
        }),
        reason: "r".into(),
    }
    .encode_to_vec()
}

fn added_payload(k: &SigningKey) -> Vec<u8> {
    pb::AdminAdded {
        admin_id: id_of(k).to_vec(),
        public_key: k.verifying_key().to_bytes().to_vec(),
        passkeys: vec![],
        name: "second".into(),
    }
    .encode_to_vec()
}

/// A cluster founded by DR 1 with admin 10 (recovery key 99).
fn with_admin() -> Cluster {
    let mut c = Cluster::default();
    c.apply(&genesis(&dr(1))).unwrap();
    c.apply(&init(&dr(1), T + 1, &admin(10), &admin(99), &admin(10)))
        .unwrap();
    c
}

#[test]
fn the_first_admin_ends_dr_only_membership_changes() {
    let mut c = Cluster::default();
    c.apply(&genesis(&dr(1))).unwrap();
    // Before admins, a member DR adds DR 2 on its own.
    c.apply(&entry(
        &dr(1),
        T + 1,
        types::DR_JOINED,
        joined_payload(&dr(2)),
        &[],
    ))
    .unwrap();
    assert!(c.is_member(&dr(2).node_id()));

    // Refused: signed by a key other than the one it names; written by a
    // non-member; then the real one; then a second one.
    assert_eq!(
        c.apply(&init(&dr(1), T + 2, &admin(10), &admin(99), &admin(11))),
        Err(Refused::NeedsAdmin)
    );
    assert_eq!(
        c.apply(&init(&dr(5), T + 2, &admin(10), &admin(99), &admin(10))),
        Err(Refused::NotAMember)
    );
    c.apply(&init(&dr(2), T + 2, &admin(10), &admin(99), &admin(10)))
        .unwrap();
    assert!(c.is_admin(&id_of(&admin(10))));
    assert_eq!(
        c.apply(&init(&dr(1), T + 3, &admin(12), &admin(99), &admin(12))),
        Err(Refused::AlreadyInitialized)
    );

    // Now a DR alone can no longer change membership...
    assert_eq!(
        c.apply(&entry(
            &dr(1),
            T + 4,
            types::DR_JOINED,
            joined_payload(&dr(3)),
            &[]
        )),
        Err(Refused::NeedsAdmin)
    );
    // ...but an admin can, through any DR, even one not (yet) a member,
    // within the free tier's two DRs.
    assert!(matches!(
        c.apply(&entry(
            &dr(3),
            T + 5,
            types::DR_JOINED,
            joined_payload(&dr(3)),
            &[&admin(10)],
        )),
        Err(Refused::LicenceLimit(_))
    ));
    c.apply(&entry(
        &dr(1),
        T + 5,
        types::DR_REMOVED,
        removed_payload(&dr(2)),
        &[&admin(10)],
    ))
    .unwrap();
    c.apply(&entry(
        &dr(3),
        T + 6,
        types::DR_JOINED,
        joined_payload(&dr(3)),
        &[&admin(10)],
    ))
    .unwrap();
    assert!(c.is_member(&dr(3).node_id()));
}

#[test]
fn a_signature_authorises_exactly_its_payload_once() {
    let mut c = with_admin();
    // Signed for removing DR 2, attached to an entry removing DR 1.
    let signed = entry(
        &dr(1),
        T + 5,
        types::DR_REMOVED,
        removed_payload(&dr(2)),
        &[&admin(10)],
    );
    let mut swapped = signed.clone();
    swapped.payload = removed_payload(&dr(1));
    assert_eq!(c.apply(&swapped), Err(Refused::NeedsAdmin));
    // Or relabelled as another entry type.
    let mut relabelled = signed.clone();
    relabelled.kind = types::ADMIN_REMOVED.into();
    assert!(c.apply(&relabelled).is_err());

    // The same signed action carried by two DRs applies once.
    c.apply(&signed).unwrap();
    let mut copy = signed.clone();
    copy.dr_id = dr(2).node_id();
    assert_eq!(c.apply(&copy), Err(Refused::Duplicate));
}

#[test]
fn an_entry_stamped_long_after_its_signature_expired_is_refused() {
    let mut c = with_admin();
    let k = admin(10);
    let payload = removed_payload(&dr(2));
    let a = Action::new(types::DR_REMOVED, vec![], &payload, id_of(&k), T, 60_000).unwrap();
    let sig = action::sign(&k, &a).encode_to_vec();
    let mut late = entry(
        &dr(1),
        T + 60_000 + 300_001,
        types::DR_REMOVED,
        payload.clone(),
        &[],
    );
    late.admin_sigs = vec![sig.clone()];
    assert_eq!(c.apply(&late), Err(Refused::NeedsAdmin));
    // Within the slack it is fine, however much later the log is replayed.
    let mut ok = late.clone();
    ok.hlc.wall_ms = T + 60_000 + 300_000;
    c.apply(&ok).unwrap();
}

#[test]
fn removed_admins_cannot_sign_and_the_last_cannot_go() {
    let mut c = with_admin();
    let (a10, a11) = (admin(10), admin(11));
    c.apply(&entry(
        &dr(1),
        T + 5,
        types::ADMIN_ADDED,
        added_payload(&a11),
        &[&a10],
    ))
    .unwrap();
    let remove = |who: &SigningKey, by: &SigningKey, wall| {
        let p = pb::AdminRemoved {
            admin_id: id_of(who).to_vec(),
            reason: "r".into(),
        };
        entry(&dr(1), wall, types::ADMIN_REMOVED, p.encode_to_vec(), &[by])
    };
    c.apply(&remove(&a11, &a10, T + 6)).unwrap();
    assert!(!c.is_admin(&id_of(&a11)));
    assert_eq!(
        c.apply(&entry(
            &dr(1),
            T + 7,
            types::DR_REMOVED,
            removed_payload(&dr(2)),
            &[&a11]
        )),
        Err(Refused::NeedsAdmin)
    );
    assert_eq!(c.apply(&remove(&a10, &a10, T + 8)), Err(Refused::LastAdmin));
}

#[test]
fn the_recovery_key_only_adds_admins_and_can_be_rotated() {
    let mut c = with_admin();
    let rk = admin(99);
    // It cannot remove a DR or add an admin the normal way.
    assert!(
        c.apply(&entry(
            &dr(1),
            T + 5,
            types::DR_REMOVED,
            removed_payload(&dr(1)),
            &[&rk]
        ))
        .is_err()
    );
    assert!(
        c.apply(&entry(
            &dr(1),
            T + 5,
            types::ADMIN_ADDED,
            added_payload(&admin(12)),
            &[&rk]
        ))
        .is_err()
    );
    // An admin cannot use the recovery path.
    assert!(
        c.apply(&entry(
            &dr(1),
            T + 5,
            types::RECOVERY_KEY_USED,
            added_payload(&admin(12)),
            &[&admin(10)]
        ))
        .is_err()
    );
    c.apply(&entry(
        &dr(1),
        T + 6,
        types::RECOVERY_KEY_USED,
        added_payload(&admin(12)),
        &[&rk],
    ))
    .unwrap();
    assert!(c.is_admin(&id_of(&admin(12))));

    let rot = pb::RecoveryKeyRotated {
        public_key: admin(98).verifying_key().to_bytes().to_vec(),
    };
    c.apply(&entry(
        &dr(1),
        T + 7,
        types::RECOVERY_KEY_ROTATED,
        rot.encode_to_vec(),
        &[&admin(10)],
    ))
    .unwrap();
    assert!(
        c.apply(&entry(
            &dr(1),
            T + 8,
            types::RECOVERY_KEY_USED,
            added_payload(&admin(13)),
            &[&rk]
        ))
        .is_err()
    );
    c.apply(&entry(
        &dr(1),
        T + 9,
        types::RECOVERY_KEY_USED,
        added_payload(&admin(13)),
        &[&admin(98)],
    ))
    .unwrap();
}

#[test]
fn a_passkey_admin_signs_control_entries() {
    use ed25519_dalek::Signer;
    use sha2::{Digest, Sha256};
    let mut c = with_admin();
    let pk = admin(50);
    let cred = WebAuthnCredential {
        credential_id: vec![0xcc; 8],
        alg: soor_auth::webauthn::EDDSA,
        public_key: pk.verifying_key().to_bytes().to_vec(),
        rp_id: "manage.example".into(),
        origin: "https://manage.example".into(),
    };
    let passkey_admin = [0x50; 32];
    let add = pb::AdminAdded {
        admin_id: passkey_admin.to_vec(),
        public_key: vec![],
        passkeys: vec![cred.encode_to_vec()],
        name: "passkey".into(),
    };
    c.apply(&entry(
        &dr(1),
        T + 5,
        types::ADMIN_ADDED,
        add.encode_to_vec(),
        &[&admin(10)],
    ))
    .unwrap();

    let payload = removed_payload(&dr(1));
    let a = Action::new(
        types::DR_REMOVED,
        vec![],
        &payload,
        passkey_admin,
        T + 6,
        600_000,
    )
    .unwrap();
    let ch = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        a.challenge(),
    );
    let client = format!(
        r#"{{"type":"webauthn.get","challenge":"{ch}","origin":"https://manage.example"}}"#
    )
    .into_bytes();
    let mut auth = Sha256::digest(b"manage.example").to_vec();
    auth.push(0x05);
    auth.extend_from_slice(&1u32.to_be_bytes());
    let mut signed = auth.clone();
    signed.extend_from_slice(&Sha256::digest(&client));
    let assertion = AdminAssertion {
        action: a.encode(),
        signer: Some(admin_assertion::Signer::Webauthn(WebAuthnAssertion {
            credential_id: cred.credential_id.clone(),
            authenticator_data: auth,
            client_data_json: client,
            signature: pk.sign(&signed).to_bytes().to_vec(),
        })),
    };
    let mut e = entry(&dr(1), T + 7, types::DR_REMOVED, payload, &[]);
    e.admin_sigs = vec![assertion.encode_to_vec()];
    c.apply(&e).unwrap();
    assert!(!c.is_member(&dr(1).node_id()));
}

fn setting(key: &str, value: &str) -> Vec<u8> {
    pb::SettingChanged {
        key: key.into(),
        value: value.into(),
    }
    .encode_to_vec()
}

#[test]
fn settings_immutability_and_addresses() {
    let mut c = with_admin();
    let a = admin(10);
    c.apply(&entry(
        &dr(1),
        T + 5,
        types::SETTING_CHANGED,
        setting("cluster.time_zone", "Asia/Riyadh"),
        &[&a],
    ))
    .unwrap();
    assert_eq!(c.settings["cluster.time_zone"], "Asia/Riyadh");
    // A DR alone cannot change settings.
    assert!(
        c.apply(&entry(
            &dr(1),
            T + 6,
            types::SETTING_CHANGED,
            setting("cluster.time_zone", "UTC"),
            &[]
        ))
        .is_err()
    );

    // An immutable DR joins; turning immutability off waits 7 days.
    let j = pb::DrJoined {
        node: Some(NodeId {
            id: dr(2).node_id().to_vec(),
        }),
        public_key: dr(2).public_key().to_vec(),
        address: "dr2:7445".into(),
        immutable: true,
        placement_seed_hash: vec![],
    };
    c.apply(&entry(
        &dr(1),
        T + 7,
        types::DR_JOINED,
        j.encode_to_vec(),
        &[&a],
    ))
    .unwrap();
    let id2 = dr(2).node_id();
    assert!(c.is_immutable(&id2, T + 8));
    let key = format!("dr.{}.immutable", hex(&id2));
    assert!(
        c.apply(&entry(
            &dr(1),
            T + 9,
            types::SETTING_CHANGED,
            setting(&key, "true"),
            &[&a]
        ))
        .is_err(),
        "only turned off"
    );
    c.apply(&entry(
        &dr(1),
        T + 10,
        types::SETTING_CHANGED,
        setting(&key, "false"),
        &[&a],
    ))
    .unwrap();
    assert!(c.is_immutable(&id2, T + 10 + 7 * 86_400_000 - 1));
    assert!(!c.is_immutable(&id2, T + 10 + 7 * 86_400_000));

    // DR 2 moves to another port.
    let key = format!("dr.{}.address", hex(&id2));
    assert!(
        c.apply(&entry(
            &dr(1),
            T + 11,
            types::SETTING_CHANGED,
            setting(&key, "no-port"),
            &[&a]
        ))
        .is_err()
    );
    c.apply(&entry(
        &dr(1),
        T + 12,
        types::SETTING_CHANGED,
        setting(&key, "dr2.example:9445"),
        &[&a],
    ))
    .unwrap();
    assert_eq!(c.members[&id2].address, "dr2.example:9445");
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn admin_deletions_and_retention_approvals() {
    let mut c = with_admin();
    let a = admin(10);
    let del = pb::SnapshotDeleted {
        snapshot_id: vec![0x33; 16],
        reason: "customer request".into(),
        request_id: vec![],
    }
    .encode_to_vec();
    // A DR's own retention deletion is not a control entry.
    let own = entry(&dr(1), T + 5, types::SNAPSHOT_DELETED, del.clone(), &[]);
    assert!(!own.is_control());
    let signed = entry(&dr(1), T + 6, types::SNAPSHOT_DELETED, del, &[&a]);
    assert!(signed.is_control());
    c.apply(&signed).unwrap();
    assert!(c.deletions.contains_key(&[0x33; 16]));

    let appr = pb::RetentionShrinkApproved {
        agent: vec![0xa1; 32],
        series: vec![0x5e; 16],
        policy: Some(soor_core::catalogue::pb::RetentionPolicy {
            keep_last: 1,
            daily: 1,
            ..Default::default()
        }),
    };
    c.apply(&entry(
        &dr(1),
        T + 7,
        types::RETENTION_SHRINK_APPROVED,
        appr.encode_to_vec(),
        &[&a],
    ))
    .unwrap();
    assert_eq!(c.retention_approvals[&([0xa1; 32], [0x5e; 16])].daily, 1);
}

#[test]
fn the_founder_may_be_immutable() {
    let g = pb::ClusterGenesis {
        cluster_id: vec![1; 16],
        founder: Some(NodeId {
            id: dr(1).node_id().to_vec(),
        }),
        founder_public_key: dr(1).public_key().to_vec(),
        founder_address: "dr1".into(),
        founder_immutable: true,
    };
    let mut c = Cluster::default();
    c.apply(&entry(
        &dr(1),
        T,
        types::CLUSTER_GENESIS,
        g.encode_to_vec(),
        &[],
    ))
    .unwrap();
    assert!(c.is_immutable(&dr(1).node_id(), T));
}
