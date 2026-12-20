//! `gnb_smh::kheavyhash` against Kaspa's own implementation.
//!
//! `tests/vectors/kheavyhash_kaspa.json` holds outputs of rusty-kaspa 0.15
//! (`kaspa-pow`'s `Matrix::generate` and `Matrix::heavy_hash`, and
//! `kaspa-hashes`' `PowHash`, compiled unchanged) for fixed and pseudo-random
//! `(pre_pow_hash, timestamp, nonce)`. A device that mines Kaspa computes
//! exactly this function.

use gnb_smh::kheavyhash::{kheavyhash, State};
use serde_json::Value;

const VECTORS: &str = include_str!("vectors/kheavyhash_kaspa.json");

#[test]
fn matches_kaspa() {
    let cases: Value = serde_json::from_str(VECTORS).unwrap();
    let cases = cases.as_array().unwrap();
    assert_eq!(cases.len(), 32);
    for v in cases {
        let pre: [u8; 32] = hex::decode(v["pre_pow_hash"].as_str().unwrap()).unwrap().try_into().unwrap();
        let (ts, nonce) = (v["timestamp"].as_u64().unwrap(), v["nonce"].as_u64().unwrap());
        let want = v["pow_hash"].as_str().unwrap();
        assert_eq!(hex::encode(kheavyhash(&pre, ts, nonce).unwrap()), want, "{v}");
        assert_eq!(hex::encode(State::new(&pre, ts).unwrap().pow_hash(nonce)), want);
    }
}
