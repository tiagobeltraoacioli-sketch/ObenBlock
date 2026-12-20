//! Cross-implementation check of `gnb_smh::obb_pow` against the normative
//! Python reference `reference/obb_pow.py`, through the vectors it generates
//! (`reference/obb_pow_vectors.json`): kHeavyHash, the 88-byte header, the
//! parent commitment, chain work and the launch target.

use gnb_smh::difficulty::Target;
use gnb_smh::obb_pow::{self, ParentsError, PowHeader, POW_HEADER_LEN};
use gnb_smh::kheavyhash;
use serde_json::Value;

const VECTORS: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../reference/obb_pow_vectors.json"));

fn doc() -> Value {
    serde_json::from_str(VECTORS).unwrap()
}

fn h32(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap()
}

fn parents_of(v: &Value) -> Vec<[u8; 32]> {
    v.as_array().unwrap().iter().map(h32).collect()
}

#[test]
fn kheavyhash_cases() {
    let d = doc();
    let cases = d["kheavyhash"]["kaspa"].as_array().unwrap();
    assert!(cases.len() >= 6);
    for v in cases {
        let got = kheavyhash::kheavyhash(&h32(&v["pre_pow_hash_hex"]), v["timestamp"].as_u64().unwrap(),
                                         v["nonce"].as_u64().unwrap()).unwrap();
        assert_eq!(got, h32(&v["pow_hash_hex"]));
    }
}

#[test]
fn raw_headers() {
    let d = doc();
    assert_eq!(d["constants"]["pow_header_len"].as_u64().unwrap() as usize, POW_HEADER_LEN);
    let cases = d["kheavyhash"]["headers"].as_array().unwrap();
    assert!(cases.len() >= 9);
    for v in cases {
        let bytes: [u8; POW_HEADER_LEN] = hex::decode(v["header_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
        let header = PowHeader::from_bytes(&bytes);
        assert_eq!(header.to_bytes(), bytes);
        assert_eq!(obb_pow::block_id(&bytes), h32(&v["block_id_hex"]), "{}", v["name"]);
        assert_eq!(header.id(), h32(&v["block_id_hex"]));
        assert_eq!(header.pre_pow_hash(), h32(&v["pre_pow_hash_hex"]), "{}", v["name"]);
        assert_eq!(header.pow_hash(), Some(h32(&v["pow_hash_hex"])), "{}", v["name"]);
        assert_eq!(obb_pow::verify_header(&bytes), v["valid"].as_bool().unwrap(), "{}", v["name"]);
    }
}

#[test]
fn parent_commitments_and_rules() {
    let d = doc();
    let max = d["constants"]["max_parents"].as_u64().unwrap() as usize;
    for v in d["parents"].as_array().unwrap() {
        let ps = parents_of(&v["parents"]);
        assert_eq!(obb_pow::parents_commitment(&ps), h32(&v["commitment_hex"]));
        let want = match v["check"].as_str() {
            None => Ok(()),
            Some("TooMany") => Err(ParentsError::TooMany),
            Some("Duplicate") => Err(ParentsError::Duplicate),
            Some("NotSorted") => Err(ParentsError::NotSorted),
            Some(other) => panic!("unknown verdict {other}"),
        };
        assert_eq!(obb_pow::check_parents(&ps, max), want);
    }
}

#[test]
fn chain_work() {
    let d = doc();
    let cases = d["work"].as_array().unwrap();
    assert!(cases.len() >= 50);
    for v in cases {
        let t = Target(h32(&v["target_hex"]));
        let want: u128 = v["work"].as_str().unwrap().parse().unwrap();
        assert_eq!(obb_pow::work(&t), want, "target {}", v["target_hex"]);
    }
}

#[test]
fn launch_targets() {
    let d = doc();
    for v in d["target_for_hashes"].as_array().unwrap() {
        let rate: u128 = v["hashrate"].as_str().unwrap().parse().unwrap();
        let spacing = v["spacing"].as_u64().unwrap();
        assert_eq!(obb_pow::target_for_hashes(rate, spacing), Target(h32(&v["target_hex"])), "{rate} x {spacing}");
    }
}

#[test]
fn dag_header_ids() {
    let d = doc();
    for v in d["headers"].as_array().unwrap() {
        let h = &v["header"];
        let header = PowHeader {
            version: h["version"].as_u64().unwrap() as u32,
            parents_commitment: obb_pow::parents_commitment(&parents_of(&h["parents"])),
            merkle_root: h32(&h["merkle_root_hex"]),
            time: h["timestamp"].as_u64().unwrap(),
            bits: h["bits"].as_u64().unwrap() as u32,
            nonce: h["nonce"].as_u64().unwrap(),
        };
        assert_eq!(header.id(), h32(&v["block_id_hex"]), "{}", v["name"]);
        assert_eq!(hex::encode(header.to_bytes()), v["header_hex"].as_str().unwrap(), "{}", v["name"]);
        assert_eq!(header.pre_pow_hash(), h32(&v["pre_pow_hash_hex"]), "{}", v["name"]);
        assert_eq!(header.pow_hash(), Some(h32(&v["pow_hash_hex"])), "{}", v["name"]);
    }
}
