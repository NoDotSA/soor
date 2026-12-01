//! Prints the v1 test vectors (CDC, fixed-size, compression, sealing) as JSON.
//!
//! cargo run -p soor-core --example gen_vectors --features vectors > testvectors/v1.json
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

#[path = "../tests/common/mod.rs"]
mod common;

use common::*;
use soor_core::chunker::{self, CDC_MAX, CDC_MIN, Cut};
use soor_core::{KeyRing, Kind, MasterKey, seal::CompressionMode};

fn cuts_json(cuts: &[Cut]) -> String {
    let items: Vec<String> = cuts
        .iter()
        .map(|c| format!("[{}, {}]", c.offset, c.length))
        .collect();
    format!("[{}]", items.join(", "))
}

fn ids_json(ring: &KeyRing, data: &[u8], cuts: &[Cut]) -> String {
    let items: Vec<String> = cuts
        .iter()
        .map(|c| {
            format!(
                "\"{}\"",
                hex::encode(
                    ring.chunk_id(&data[c.offset..c.offset + c.length])
                        .as_bytes()
                )
            )
        })
        .collect();
    format!("[\n      {}\n    ]", items.join(",\n      "))
}

fn main() {
    let ring = KeyRing::new(MasterKey::from_bytes(test_master()));
    let seed = ring.cdc_seed();
    let r8 = splitmix64(R8_LEN);
    let mut out = Vec::new();

    // chunk sealing (kind data, compression off)
    let seal_inputs: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("abc", b"abc".to_vec()),
        ("zeros_1MiB", vec![0u8; MIB]),
        (
            "pattern251_1MiB",
            (0..MIB).map(|i| (i % 251) as u8).collect(),
        ),
    ];
    let mut seals = Vec::new();
    for (name, pt) in &seal_inputs {
        let s = ring.seal(Kind::Data, pt, CompressionMode::Never).unwrap();
        let (key, nonce) = ring.chunk_secrets(1, &s.chunk_id).unwrap();
        let framed = if s.framed.len() <= 128 {
            format!(", \"framed\": \"{}\"", hex::encode(&s.framed))
        } else {
            String::new()
        };
        seals.push(format!(
            "    {{\"name\": \"{name}\", \"chunk_id\": \"{}\", \"chunk_key\": \"{}\", \"nonce\": \"{}\", \"framed_len\": {}, \"storage_hash\": \"{}\"{framed}}}",
            hex::encode(s.chunk_id.as_bytes()),
            hex::encode(key),
            hex::encode(nonce),
            s.framed.len(),
            hex::encode(s.storage_hash),
        ));
    }
    out.push(format!(
        "  \"keys\": {{\"id_key\": \"{}\", \"enc_key\": \"{}\", \"cdc_seed\": \"{seed:#018x}\"}}",
        hex::encode(ring.id_key_bytes()),
        hex::encode(ring.enc_key_bytes(1).unwrap()),
    ));
    out.push(format!("  \"seal\": [\n{}\n  ]", seals.join(",\n")));

    // CDC
    let unseeded = chunker::cdc_cuts(&r8, 0);
    let seeded = chunker::cdc_cuts(&r8, seed);
    let mut shifted = vec![0xFFu8; 10];
    shifted.extend_from_slice(&r8);
    let shift = chunker::cdc_cuts(&shifted, seed);
    let edge: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("one_byte_r8", r8[..1].to_vec()),
        ("min_size_r8", r8[..CDC_MIN].to_vec()),
        ("max_size_zeros", vec![0u8; CDC_MAX]),
    ];
    let edge_json: Vec<String> = edge
        .iter()
        .map(|(n, d)| format!("      \"{n}\": {}", cuts_json(&chunker::cdc_cuts(d, seed))))
        .collect();
    out.push(format!(
        "  \"cdc\": {{\n    \"unseeded\": {},\n    \"seeded\": {},\n    \"seeded_chunk_ids\": {},\n    \"shift\": {},\n    \"shift_chunk_ids\": {},\n    \"edge\": {{\n{}\n    }}\n  }}",
        cuts_json(&unseeded),
        cuts_json(&seeded),
        ids_json(&ring, &r8, &seeded),
        cuts_json(&shift),
        ids_json(&ring, &shifted, &shift),
        edge_json.join(",\n"),
    ));

    // fixed-size: first 8 MiB + 123 bytes of the stream
    let fixed_in = splitmix64(R8_LEN + 123);
    let fixed = chunker::fixed_cuts(fixed_in.len());
    out.push(format!(
        "  \"fixed\": {{\n    \"cuts\": {},\n    \"chunk_ids\": {}\n  }}",
        cuts_json(&fixed),
        ids_json(&ring, &fixed_in, &fixed),
    ));

    // compression
    let yes = ring
        .seal(Kind::Data, &vec![0u8; MIB], CompressionMode::Auto)
        .unwrap();
    let no = ring
        .seal(Kind::Data, &r8[..MIB], CompressionMode::Auto)
        .unwrap();
    out.push(format!(
        "  \"compression\": {{\n    \"yes\": {{\"input\": \"zeros_1MiB\", \"flag\": {}, \"chunk_id\": \"{}\"}},\n    \"no\": {{\"input\": \"r8_first_1MiB\", \"flag\": {}, \"chunk_id\": \"{}\", \"framed_len\": {}, \"storage_hash\": \"{}\"}},\n    \"boundary\": [[100, 97, true], [100, 98, false], [0, 0, false]]\n  }}",
        yes.compression as u8,
        hex::encode(yes.chunk_id.as_bytes()),
        no.compression as u8,
        hex::encode(no.chunk_id.as_bytes()),
        no.framed.len(),
        hex::encode(no.storage_hash),
    ));

    println!(
        "{{\n  \"format_version\": 1,\n  \"master_key\": \"{}\",\n  \"generator\": \"splitmix64 state 0, u64 LE; R8 = first 8388608 bytes\",\n{}\n}}",
        hex::encode(test_master()),
        out.join(",\n")
    );
}
