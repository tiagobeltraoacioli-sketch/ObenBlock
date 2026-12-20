//! Test fixtures: `getblocktemplate` results built from the node's job
//! vectors (`reference/obb_job_vectors.json`, produced by
//! `node/tests/obb_kheavyhash_mining.rs`). Used by the unit tests and the
//! mock-node integration test; not part of the bridge.

use serde_json::{json, Value};

use crate::types::COINBASE_EXTRANONCE_LEN;
use crate::validator::{bitcoin_merkle_root, bits_to_target, parents_commitment, sha256d, PowHeader};

const VECTORS: &str = include_str!("../../../reference/obb_job_vectors.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).unwrap()
}

/// A `getblocktemplate` result built from vector case `i`, with the fields
/// the node returns under kHeavyHash (docs/OBENBLOCK-MINING.md §3.1, §3.2).
/// The `block` is a stand-in (the header followed by the coinbase): the
/// bridge passes it to `submitblock` without reading it.
pub fn template_from_vector(i: usize) -> Value {
    template_for(i, None, None, None)
}

/// [`template_from_vector`] with the header time replaced by `time` (and the
/// time window moved with it), for tests that run against the real clock.
/// The time is not part of `pre_pow_hash`, so that stays the vector's.
pub fn template_from_vector_at(i: usize, time: Option<u64>) -> Value {
    template_for(i, time, None, None)
}

/// The header job a node would answer for vector case `i` when asked for
/// another payout `script` and coinbase `extranonce` at `time` (a mock
/// node's `getblocktemplate`). With a script or an extranonce the coinbase
/// changes, so the Merkle root, the header and `pre_pow_hash` are
/// recomputed here by the documented rules (docs/OBENBLOCK-MINING.md §3.2,
/// §3.3); without either they are the vector's own.
pub fn template_for(i: usize, time: Option<u64>, script: Option<&[u8]>, extranonce: Option<[u8; COINBASE_EXTRANONCE_LEN]>)
    -> Value
{
    let v = vectors();
    let case = &v["cases"][i];
    let job = &case["job"];
    let parents: Vec<String> = case["parents"].as_array().unwrap().iter().map(|p| p.as_str().unwrap().to_string()).collect();
    let pb: Vec<[u8; 32]> = parents.iter().map(|p| hex::decode(p).unwrap().try_into().unwrap()).collect();
    let commitment = parents_commitment(&pb);
    let hb: [u8; 88] = hex::decode(case["expect"]["header"].as_str().unwrap()).unwrap().try_into().unwrap();
    let mut header = PowHeader::from_bytes(&hb);
    if let Some(t) = time {
        header.time = t;
    }
    let coinb1 = hex::decode(job["coinb1"].as_str().unwrap()).unwrap();
    let mut coinb2 = hex::decode(job["coinb2"].as_str().unwrap()).unwrap();
    if let Some(s) = script {
        // sequence u32 ‖ varint outputs ‖ value u64 ‖ varint len ‖ script ‖ rest
        assert!(s.len() < 0xFD);
        let old_len = coinb2[13] as usize;
        let rest = coinb2[14 + old_len..].to_vec();
        coinb2.truncate(13);
        coinb2.push(s.len() as u8);
        coinb2.extend_from_slice(s);
        coinb2.extend(rest);
    }
    let en = extranonce.unwrap_or_else(|| vector_extranonce(i));
    let mut coinbase = coinb1.clone();
    coinbase.extend_from_slice(&en);
    coinbase.extend_from_slice(&coinb2);
    let txid = sha256d(&coinbase);
    let branch: Vec<[u8; 32]> = job["merkle_branch"].as_array().unwrap().iter()
        .map(|b| hex::decode(b.as_str().unwrap()).unwrap().try_into().unwrap()).collect();
    header.merkle_root = bitcoin_merkle_root(&txid, &branch);
    if script.is_none() && extranonce.is_none() {
        assert_eq!(hex::encode(header.merkle_root), case["expect"]["merkle_root"].as_str().unwrap());
        assert_eq!(hex::encode(header.pre_pow_hash()), case["expect"]["pre_pow_hash"].as_str().unwrap());
    }
    let time = header.time;
    let bits = header.bits;
    let mut block = header.to_bytes().to_vec();
    block.extend_from_slice(&coinbase);
    // The vector's window: the parent 30 s before the job, no relief yet
    // (the next step starts 240 s after the parent).
    let parent_time = time - 30;
    let (mintime, maxtime, next_bits_time) = (parent_time, parent_time + 239, parent_time + 240);
    json!({
        "pow": "kheavyhash",
        "pow_log2_n": Value::Null,
        "height": case["height"],
        "parents": parents,
        "parent_time": parent_time,
        "bits": bits,
        "coinbase_merkle_branch": job["merkle_branch"],
        "kheavyhash": {
            "version": job["version"],
            "version_rolling_mask": "1fffe000",
            "parents_commitment": hex::encode(commitment),
            "bits": format!("{bits:08x}"),
            "target": hex::encode(bits_to_target(bits).0),
            "asert_bits": format!("{bits:08x}"),
            "curtime": time,
            "mintime": mintime,
            "maxtime": maxtime,
            "relief_step": 0,
            "next_bits_time": next_bits_time,
            "noncerange": "0000000000000000ffffffffffffffff",
            "merkle_root_rule": job["merkle_root_rule"],
            "merkle_branch": job["merkle_branch"],
            "extranonce_bytes": 8,
            "header_job": {
                "header": hex::encode(header.to_bytes()),
                "pre_pow_hash": hex::encode(header.pre_pow_hash()),
                "block": hex::encode(&block),
                "merkle_root": hex::encode(header.merkle_root),
                "coinbase_txid": hex::encode(txid),
                "time": time,
                "bits": format!("{bits:08x}"),
                "mintime": mintime,
                "maxtime": maxtime,
                "coinb1": job["coinb1"],
                "coinb2": hex::encode(&coinb2),
                "extranonce": hex::encode(en),
                "merkle_branch": job["merkle_branch"],
            }
        }
    })
}

pub fn vector_extranonce(i: usize) -> [u8; COINBASE_EXTRANONCE_LEN] {
    hex::decode(vectors()["cases"][i]["job"]["extranonce"].as_str().unwrap()).unwrap().try_into().unwrap()
}

/// The script the coinbase of vector case `i` pays: its first output's, read
/// from `coinb2` (`sequence u32 ‖ varint outputs ‖ value u64 ‖ varint len ‖
/// script …`).
pub fn vector_script(i: usize) -> Vec<u8> {
    let coinb2 = hex::decode(vectors()["cases"][i]["job"]["coinb2"].as_str().unwrap()).unwrap();
    let len = coinb2[4 + 1 + 8] as usize;
    assert!(len < 0xFD);
    coinb2[14..14 + len].to_vec()
}

pub fn n_vectors() -> usize {
    vectors()["cases"].as_array().unwrap().len()
}
