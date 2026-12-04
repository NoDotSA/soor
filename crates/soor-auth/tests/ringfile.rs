//! Key files: passphrase and recovery code, rotation without either.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use soor_auth::Error;
use soor_auth::keyfile::Cost;
use soor_auth::ringfile::{self, Reason, Ring, Unlock};
use zeroize::Zeroizing;

const CHEAP: Cost = Cost {
    m_cost_kib: 8,
    t_cost: 1,
    p: 1,
};
const PASS: &str = "correct horse battery";

#[test]
fn a_key_file_opens_with_its_passphrase_or_recovery_code() {
    let ring = Ring::generate().unwrap();
    let id = ring.master_key_id();
    let (file, code) = ringfile::create(&ring, PASS, CHEAP).unwrap();
    assert_eq!(ringfile::master_key_id_of(&file).unwrap(), id);
    // 56 characters in 8 groups of 7.
    assert_eq!(code.len(), 63);
    assert_eq!(code.split('-').count(), 8);

    let by_pass = ringfile::open(&file, Unlock::Passphrase(PASS)).unwrap();
    let by_code = ringfile::open(&file, Unlock::Recovery(&code.to_lowercase())).unwrap();
    for r in [&by_pass.ring, &by_code.ring] {
        assert_eq!(r.master_key_id(), id);
        assert_eq!(r.keys(), vec![(1, Reason::Initial)]);
        // Same derived keys as the ring it was made from.
        assert_eq!(r.key_ring().chunk_id(b"x"), ring.key_ring().chunk_id(b"x"));
    }

    assert!(matches!(
        ringfile::open(&file, Unlock::Passphrase("wrong passphrase!")),
        Err(Error::WrongPassphrase)
    ));
    assert!(matches!(
        ringfile::open(&file, Unlock::Passphrase("short")),
        Err(Error::Passphrase)
    ));
    // A typo in the code is caught by its checksum.
    let mut typo = code.to_string();
    typo.replace_range(0..1, if typo.starts_with('A') { "B" } else { "A" });
    assert!(ringfile::open(&file, Unlock::Recovery(&typo)).is_err());
    // An admin recovery code is not a key-file code.
    let admin = soor_auth::recovery::encode(&ed25519_dalek::SigningKey::from_bytes(&[3; 32]));
    assert!(ringfile::open(&file, Unlock::Recovery(&admin)).is_err());
}

#[test]
fn a_rotation_rewrites_the_ring_and_both_unlocks_still_see_it() {
    let ring = Ring::generate().unwrap();
    let (file, code) = ringfile::create(&ring, PASS, CHEAP).unwrap();
    let mut opened = ringfile::open(&file, Unlock::Passphrase(PASS)).unwrap();
    assert_eq!(opened.ring.rotate(Reason::Routine).unwrap(), 2);
    assert_eq!(opened.ring.rotate(Reason::Compromise).unwrap(), 3);
    let file2 = opened.rewrite(&file).unwrap();

    // No recovery code was needed, yet it opens the new ring.
    let again = ringfile::open(&file2, Unlock::Recovery(&code)).unwrap();
    assert_eq!(
        again.ring.keys(),
        vec![
            (1, Reason::Initial),
            (2, Reason::Routine),
            (3, Reason::Compromise)
        ]
    );
    assert_eq!(again.ring.key_ring().current_key_id(), 3);
    // The dedup key never changes.
    assert_eq!(
        again.ring.key_ring().chunk_id(b"x"),
        ring.key_ring().chunk_id(b"x")
    );

    // A new passphrase replaces the old one; the recovery code stays.
    let file3 = again
        .with_passphrase(&file2, "a brand new passphrase", CHEAP)
        .unwrap();
    assert!(ringfile::open(&file3, Unlock::Passphrase(PASS)).is_err());
    assert!(ringfile::open(&file3, Unlock::Passphrase("a brand new passphrase")).is_ok());
    assert!(ringfile::open(&file3, Unlock::Recovery(&code)).is_ok());

    // Another repository's file cannot be rewritten with this ring.
    let (other, _) = ringfile::create(&Ring::generate().unwrap(), PASS, CHEAP).unwrap();
    assert!(again.rewrite(&other).is_err());
}

#[test]
fn damaged_or_foreign_files_are_refused() {
    let ring = Ring::generate().unwrap();
    let (file, _) = ringfile::create(&ring, PASS, CHEAP).unwrap();
    for at in [0, 9, 10, 40, file.len() - 40, file.len() - 1] {
        let mut bad = file.clone();
        bad[at] ^= 1;
        assert!(
            ringfile::open(&bad, Unlock::Passphrase(PASS)).is_err(),
            "byte {at}"
        );
    }
    assert!(ringfile::open(&file[..file.len() - 1], Unlock::Passphrase(PASS)).is_err());
    let mut longer = file.clone();
    longer.push(0);
    assert!(ringfile::open(&longer, Unlock::Passphrase(PASS)).is_err());
}

#[test]
fn rings_encode_and_check_their_ids() {
    let mut ring = Ring::from_key1(Zeroizing::new([5; 32]));
    ring.rotate(Reason::Routine).unwrap();
    let plain = ring.encode();
    assert_eq!(plain.len(), 2 * 37);
    assert_eq!(&plain[..5], &[1, 0, 0, 0, 0]);
    let back = Ring::decode(&plain).unwrap();
    assert_eq!(back.keys(), ring.keys());

    // A received key: same again is fine, a different one with that ID not.
    let (reason, k2) = ring.key(2).unwrap();
    let mut other = Ring::from_key1(Zeroizing::new([5; 32]));
    other.add(2, reason, k2.clone()).unwrap();
    other.add(2, reason, k2).unwrap();
    assert!(other.add(2, reason, Zeroizing::new([9; 32])).is_err());
    assert!(
        other
            .add(1, Reason::Routine, Zeroizing::new([9; 32]))
            .is_err()
    );
    assert!(Ring::rotate(&mut other, Reason::Initial).is_err());

    assert!(Ring::decode(&[]).is_err());
    assert!(Ring::decode(&plain[..36]).is_err());
    // Without key 1.
    assert!(Ring::decode(&plain[37..]).is_err());
}

#[test]
fn a_delivered_key_opens_only_for_its_node() {
    use soor_auth::delivery;
    let node_key = |n: u8| ed25519_dalek::SigningKey::from_bytes(&[n; 32]);
    let (a, b) = (node_key(1), node_key(2));
    let id =
        |k: &ed25519_dalek::SigningKey| *blake3::hash(&k.verifying_key().to_bytes()).as_bytes();
    let sealed =
        delivery::seal_for(&a.verifying_key().to_bytes(), &id(&a), b"the new key").unwrap();
    assert_eq!(
        delivery::open_with(&a.to_bytes(), &id(&a), &sealed)
            .unwrap()
            .as_slice(),
        b"the new key"
    );
    // Another node, or the right node under another ID, cannot open it.
    assert!(delivery::open_with(&b.to_bytes(), &id(&b), &sealed).is_err());
    assert!(delivery::open_with(&a.to_bytes(), &id(&b), &sealed).is_err());
    let mut bad = sealed.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(delivery::open_with(&a.to_bytes(), &id(&a), &bad).is_err());
    // Each sealing is fresh.
    let again = delivery::seal_for(&a.verifying_key().to_bytes(), &id(&a), b"the new key").unwrap();
    assert_ne!(sealed, again);
}
