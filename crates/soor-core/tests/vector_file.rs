//! The code must reproduce `testvectors/v1.json` exactly. A difference is a
//! format break: fix the code, never the file.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;
use common::*;
use serde_json::Value;
use soor_core::chunker::{self, CDC_MAX, CDC_MIN, Cut};
use soor_core::{KeyRing, Kind, MasterKey, seal::CompressionMode};

const FILE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../testvectors/v1.json"
));

fn v() -> Value {
    serde_json::from_str(FILE).unwrap()
}
fn ring() -> KeyRing {
    KeyRing::new(MasterKey::from_bytes(test_master()))
}
fn cuts(v: &Value) -> Vec<Cut> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|p| Cut {
            offset: p[0].as_u64().unwrap() as usize,
            length: p[1].as_u64().unwrap() as usize,
        })
        .collect()
}
fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect()
}
fn ids(ring: &KeyRing, data: &[u8], cuts: &[Cut]) -> Vec<String> {
    cuts.iter()
        .map(|c| {
            hex::encode(
                ring.chunk_id(&data[c.offset..c.offset + c.length])
                    .as_bytes(),
            )
        })
        .collect()
}

#[test]
fn header_fields() {
    let v = v();
    assert_eq!(v["format_version"], 1);
    assert_eq!(
        v["master_key"].as_str().unwrap(),
        hex::encode(test_master())
    );
    let r = ring();
    assert_eq!(
        v["keys"]["id_key"].as_str().unwrap(),
        hex::encode(r.id_key_bytes())
    );
    assert_eq!(
        v["keys"]["enc_key"].as_str().unwrap(),
        hex::encode(r.enc_key_bytes(1).unwrap())
    );
    assert_eq!(
        v["keys"]["cdc_seed"].as_str().unwrap(),
        format!("{:#018x}", r.cdc_seed())
    );
}

#[test]
fn seal_set() {
    let r = ring();
    for s in v()["seal"].as_array().unwrap() {
        let pt: Vec<u8> = match s["name"].as_str().unwrap() {
            "empty" => vec![],
            "abc" => b"abc".to_vec(),
            "zeros_1MiB" => vec![0; MIB],
            "pattern251_1MiB" => (0..MIB).map(|i| (i % 251) as u8).collect(),
            other => panic!("unknown seal vector {other}"),
        };
        let sealed = r.seal(Kind::Data, &pt, CompressionMode::Never).unwrap();
        let (key, nonce) = r.chunk_secrets(1, &sealed.chunk_id).unwrap();
        assert_eq!(
            s["chunk_id"].as_str().unwrap(),
            hex::encode(sealed.chunk_id.as_bytes())
        );
        assert_eq!(s["chunk_key"].as_str().unwrap(), hex::encode(key));
        assert_eq!(s["nonce"].as_str().unwrap(), hex::encode(nonce));
        assert_eq!(
            s["framed_len"].as_u64().unwrap() as usize,
            sealed.framed.len()
        );
        assert_eq!(
            s["storage_hash"].as_str().unwrap(),
            hex::encode(sealed.storage_hash)
        );
        if let Some(f) = s.get("framed") {
            assert_eq!(f.as_str().unwrap(), hex::encode(&sealed.framed));
        }
    }
}

#[test]
fn cdc_set() {
    let (v, r) = (v(), ring());
    let c = &v["cdc"];
    let r8 = splitmix64(R8_LEN);
    assert_eq!(chunker::cdc_cuts(&r8, 0), cuts(&c["unseeded"]));
    let seeded = chunker::cdc_cuts(&r8, r.cdc_seed());
    assert_eq!(seeded, cuts(&c["seeded"]));
    assert_eq!(ids(&r, &r8, &seeded), strs(&c["seeded_chunk_ids"]));

    let mut shifted = vec![0xFF; 10];
    shifted.extend_from_slice(&r8);
    let shift = chunker::cdc_cuts(&shifted, r.cdc_seed());
    assert_eq!(shift, cuts(&c["shift"]));
    assert_eq!(ids(&r, &shifted, &shift), strs(&c["shift_chunk_ids"]));

    let e = &c["edge"];
    let s = r.cdc_seed();
    assert_eq!(chunker::cdc_cuts(&[], s), cuts(&e["empty"]));
    assert_eq!(chunker::cdc_cuts(&r8[..1], s), cuts(&e["one_byte_r8"]));
    assert_eq!(
        chunker::cdc_cuts(&r8[..CDC_MIN], s),
        cuts(&e["min_size_r8"])
    );
    assert_eq!(
        chunker::cdc_cuts(&vec![0; CDC_MAX], s),
        cuts(&e["max_size_zeros"])
    );
}

#[test]
fn fixed_set() {
    let (v, r) = (v(), ring());
    let data = splitmix64(R8_LEN + 123);
    let fc = chunker::fixed_cuts(data.len());
    assert_eq!(fc, cuts(&v["fixed"]["cuts"]));
    assert_eq!(ids(&r, &data, &fc), strs(&v["fixed"]["chunk_ids"]));
}

#[test]
fn compression_set() {
    let (v, r) = (v(), ring());
    let c = &v["compression"];
    let zeros = vec![0u8; MIB];
    let yes = r.seal(Kind::Data, &zeros, CompressionMode::Auto).unwrap();
    assert_eq!(c["yes"]["flag"].as_u64().unwrap(), yes.compression as u64);
    assert_eq!(
        c["yes"]["chunk_id"].as_str().unwrap(),
        hex::encode(yes.chunk_id.as_bytes())
    );
    assert_eq!(r.open(&yes.framed).unwrap().plaintext, zeros);

    let r8 = splitmix64(MIB);
    let no = r.seal(Kind::Data, &r8, CompressionMode::Auto).unwrap();
    assert_eq!(c["no"]["flag"].as_u64().unwrap(), no.compression as u64);
    assert_eq!(
        c["no"]["chunk_id"].as_str().unwrap(),
        hex::encode(no.chunk_id.as_bytes())
    );
    assert_eq!(
        c["no"]["framed_len"].as_u64().unwrap() as usize,
        no.framed.len()
    );
    assert_eq!(
        c["no"]["storage_hash"].as_str().unwrap(),
        hex::encode(no.storage_hash)
    );

    for b in c["boundary"].as_array().unwrap() {
        let (p, q, want) = (
            b[0].as_u64().unwrap(),
            b[1].as_u64().unwrap(),
            b[2].as_bool().unwrap(),
        );
        assert_eq!(
            soor_core::compress::should_store_compressed(p as usize, q as usize),
            want
        );
    }
}
