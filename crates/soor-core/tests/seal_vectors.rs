//! Chunk sealing against the reference vectors (master key 00..1f, kind data, no compression).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;
use common::*;
use soor_core::{Compression, KeyRing, Kind, MasterKey, seal::CompressionMode};

fn ring() -> KeyRing {
    KeyRing::new(MasterKey::from_bytes(test_master()))
}

struct Vector {
    name: &'static str,
    plaintext: Vec<u8>,
    chunk_id: &'static str,
    chunk_key: &'static str,
    nonce: &'static str,
    framed_len: usize,
    storage_hash: &'static str,
    framed: Option<&'static str>,
}

fn vectors() -> Vec<Vector> {
    vec![
        Vector {
            name: "empty",
            plaintext: vec![],
            chunk_id: "60103ce3d3ccf22749fae03333f9a314c4e87c0d4fea2257716b50122af6b41d",
            chunk_key: "c6386ca50bdb34277c1fb118f8ae0e878ad89735538e6f54cbf5e35aff5801c3",
            nonce: "cacb8cbb67a0f11c4be8f6a6c82e74c82d64eff120b05e6c",
            framed_len: 68,
            storage_hash: "bd77e8d0c4f06b8f99d32921fcc22b7dc9205ed014667807ee2ee163717944d4",
            framed: Some(
                "534f4f520100010000000060103ce3d3ccf22749fae03333f9a314c4e87c0d4fea2257716b50122af6b41d00000000001000000027eb53b06feada59f0c512d1151a575f",
            ),
        },
        Vector {
            name: "abc",
            plaintext: b"abc".to_vec(),
            chunk_id: "99d8285652a5e9672ccbc18b82893265936e3d5a2295c00abfea6c6667083a58",
            chunk_key: "73a3077a6a7ff1bc768ccd989a7e9a920b909528d597d57c68db6dae002a57f3",
            nonce: "e0c3400364836a4f6663041fa96e857e8f2221696d43e3e9",
            framed_len: 71,
            storage_hash: "3b82d1b5d93da2f0c1b63c4ec54ec59a47e82ed9483d3c4facd85becb1f5d0b4",
            framed: Some(
                "534f4f520100010000000099d8285652a5e9672ccbc18b82893265936e3d5a2295c00abfea6c6667083a580300000000130000008c570225ae1b04953467dc44f8205dccbb5a7f",
            ),
        },
        Vector {
            name: "zeros_1MiB",
            plaintext: vec![0u8; MIB],
            chunk_id: "0acd23e655808ab467b1372fefaa9df7f153a37aedbf3c8cd1c17552e15dc018",
            chunk_key: "9ca01d69bae8dc22568aaa0140802da8f0b53a1e801efe6f2fe26a684f358b51",
            nonce: "da0dac4bbbbf5add4b253f12bd7f6ee2a86014879cb3570d",
            framed_len: 1_048_644,
            storage_hash: "dbaee80ad46b66e0c64d9f866098fe0c444ed8419954d330f4f853c69501747b",
            framed: None,
        },
        Vector {
            name: "pattern251_1MiB",
            plaintext: (0..MIB).map(|i| (i % 251) as u8).collect(),
            chunk_id: "1d7da419bcd04d42a74c50d30d17f2e0abb8d54d2e79e8e080d3db5b0828f68b",
            chunk_key: "7f3cf17e76617a58084db6e5f506638a09e0c3e3f70d285cc7a708de0698e355",
            nonce: "bae815bc567fb001b39177060891ae0401c8526026306c23",
            framed_len: 1_048_644,
            storage_hash: "55df1e44a26757f309dc4c4c00e7157a9659deb34d3b876a87957c4e954ef233",
            framed: None,
        },
    ]
}

#[test]
fn derived_keys_match_reference() {
    let r = ring();
    assert_eq!(
        hex::encode(r.id_key_bytes()),
        "bf281defa980741aa89fcc352de312415e449e94c6f2a4877b0a50dd4b3af90d"
    );
    assert_eq!(
        hex::encode(r.enc_key_bytes(1).unwrap()),
        "d9d9309c8d531345e3b7878853ff7f10ae289cedc9989add7f0065b64471c7f0"
    );
}

#[test]
fn seal_matches_reference_vectors() {
    let r = ring();
    for v in vectors() {
        let id = r.chunk_id(&v.plaintext);
        assert_eq!(
            hex::encode(id.as_bytes()),
            v.chunk_id,
            "{} chunk_id",
            v.name
        );

        let (key, nonce) = r.chunk_secrets(1, &id).unwrap();
        assert_eq!(hex::encode(key), v.chunk_key, "{} chunk_key", v.name);
        assert_eq!(hex::encode(nonce), v.nonce, "{} nonce", v.name);

        let sealed = r
            .seal(Kind::Data, &v.plaintext, CompressionMode::Never)
            .unwrap();
        assert_eq!(sealed.chunk_id, id, "{}", v.name);
        assert_eq!(sealed.compression, Compression::None, "{}", v.name);
        assert_eq!(sealed.framed.len(), v.framed_len, "{} framed_len", v.name);
        assert_eq!(
            hex::encode(sealed.storage_hash),
            v.storage_hash,
            "{} storage_hash",
            v.name
        );
        assert_eq!(
            hex::encode(soor_core::storage_hash(&sealed.framed)),
            v.storage_hash,
            "{}",
            v.name
        );
        if let Some(f) = v.framed {
            assert_eq!(hex::encode(&sealed.framed), f, "{} framed", v.name);
        }

        let opened = r.open(&sealed.framed).unwrap();
        assert_eq!(opened.plaintext, v.plaintext, "{} round trip", v.name);
        assert_eq!(opened.kind, Kind::Data);
        assert_eq!(opened.chunk_id, id);
    }
}

#[test]
fn same_plaintext_on_two_machines_gives_identical_ciphertext() {
    let data = splitmix64(3 * MIB + 17);
    let a = ring()
        .seal(Kind::Data, &data, CompressionMode::Auto)
        .unwrap();
    let b = ring()
        .seal(Kind::Data, &data, CompressionMode::Auto)
        .unwrap();
    assert_eq!(a.chunk_id, b.chunk_id);
    assert_eq!(a.framed, b.framed);
}

#[test]
fn reference_framed_bytes_parse_without_key() {
    let framed = unhex(vectors()[1].framed.unwrap());
    let h = soor_core::format::parse_framed(&framed).unwrap();
    assert_eq!(h.version, 1);
    assert_eq!(h.key_id, 1);
    assert_eq!(h.kind, Kind::Data);
    assert_eq!(h.plain_len, 3);
    assert_eq!(h.compression, Compression::None);
    assert_eq!(h.cipher_len, 19);
    assert_eq!(hex::encode(h.chunk_id.as_bytes()), vectors()[1].chunk_id);
}
