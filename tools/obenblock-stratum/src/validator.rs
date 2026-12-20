//! Share validation: the proof of work of a share and the targets it meets,
//! computed with the node's own functions.
//!
//! ```text
//! coinbase      = coinb1 ‖ extranonce ‖ coinb2                    (8 extranonce bytes)
//! coinbase_txid = SHA-256d(coinbase)
//! merkle_root   = cur = coinbase_txid; cur = SHA-256d(cur ‖ s) for s in merkle_branch   (bitcoin-sha256d)
//! pre_pow_hash  = SHA-256d("OBB-PREPOW-v1" ‖ u32le(version) ‖ parents_commitment ‖ merkle_root ‖ u32le(bits))
//! pow_hash      = kHeavyHash(pre_pow_hash, time, nonce)
//! block         <=> le256(pow_hash) <= target(bits)
//! share         <=> le256(pow_hash) <  2^224 / difficulty
//! ```
//!
//! kHeavyHash, the header, `pre_pow_hash`, target decoding and the block
//! comparison are the node's own (`gnb_smh::kheavyhash`, `gnb_smh::obb_pow`,
//! `gnb_smh::difficulty`), linked, not copied. Only the Merkle fold, which
//! lives in the node crate, is restated here; the job vectors
//! (`reference/obb_job_vectors.json`) pin it.
//!
//! The difficulty scale is the Kaspa stratum bridge's (`hasher.go`,
//! `DiffToTarget`): difficulty 1 is the target `2^224`, 2^32 expected
//! hashes per share. The reference divides in a 53-bit `big.Float` and
//! truncates; [`difficulty_to_target`] produces the same integer. Its share
//! test is strict (`pow >= target` is refused, `share_handler.go`), and so is
//! [`meets_share_target`].

pub use gnb_smh::difficulty::{bits_to_target, try_bits_to_target, Target};
pub use gnb_smh::kheavyhash::State as PowState;
pub use gnb_smh::obb_pow::{
    block_id, id_as_target_order, meets_target, parents_commitment, pre_pow_hash, sha256d, PowHeader, POW_HEADER_LEN,
};

/// The header Merkle root of a block whose coinbase txid is `coinbase_txid`:
/// Bitcoin's fold of the coinbase branch (coinbase at position 0, SHA-256d
/// nodes, bottom-up, hashing byte order). The only rule the node serves
/// header jobs under (`merkle_root_rule` = `bitcoin-sha256d`).
pub fn bitcoin_merkle_root(coinbase_txid: &[u8; 32], branch: &[[u8; 32]]) -> [u8; 32] {
    let mut h = *coinbase_txid;
    for s in branch {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&h);
        buf[32..].copy_from_slice(s);
        h = sha256d(&buf);
    }
    h
}

/// The name of the only Merkle rule this bridge mines under.
pub const MERKLE_RULE: &str = "bitcoin-sha256d";

/// `2^224`, the target of difficulty 1.
const DIFF1: f64 = 26959946667150639794667015087019630673637144422540572481103610249216.0;

/// A non-negative finite `f64` truncated to a 256-bit integer (big-endian),
/// saturating at `2^256 - 1`.
fn f64_to_u256_be(x: f64) -> [u8; 32] {
    // Also true for a NaN.
    #[allow(clippy::neg_cmp_op_on_partial_ord)]
    if !(x >= 1.0) {
        return [0u8; 32];
    }
    let bits = x.to_bits();
    let exp = ((bits >> 52) & 0x7ff) as i32 - 1075;
    let mant = (bits & ((1u64 << 52) - 1)) | (1u64 << 52);
    // `mant` has exactly 53 bits: the value fits 256 bits iff exp <= 203.
    if exp > 203 {
        return [0xff; 32];
    }
    let mut out = [0u8; 32];
    if exp <= 0 {
        let v = mant >> (-exp) as u32;
        out[24..].copy_from_slice(&v.to_be_bytes());
        return out;
    }
    // mant << exp, written byte by byte.
    let (byte_shift, bit_shift) = ((exp / 8) as usize, (exp % 8) as u32);
    let wide = (mant as u128) << bit_shift; // at most 61 bits
    for (i, b) in wide.to_le_bytes().iter().enumerate() {
        let pos = i + byte_shift; // little-endian byte index
        if *b != 0 {
            out[31 - pos] = *b;
        }
    }
    out
}

/// A 256-bit big-endian integer as the nearest-below `f64` (53 significant
/// bits kept).
fn be_to_f64(be: &[u8; 32]) -> f64 {
    be.iter().fold(0.0f64, |f, &b| f * 256.0 + b as f64)
}

/// Share difficulty to target: `floor(2^224 / difficulty)` with the quotient
/// rounded to 53 bits first, exactly as the reference bridge's
/// `DiffToTarget`. A difficulty that is not a positive finite number is the
/// zero target (nothing meets it).
pub fn difficulty_to_target(diff: f64) -> Target {
    if !(diff.is_finite() && diff > 0.0) {
        return Target([0u8; 32]);
    }
    Target(f64_to_u256_be(DIFF1 / diff))
}

/// The share test of the reference bridge: `le256(pow_hash) < target`.
pub fn meets_share_target(pow_hash: &[u8; 32], target: &Target) -> bool {
    id_as_target_order(pow_hash) < *target
}

/// The difficulty a proof-of-work hash achieved: `2^224 / le256(pow_hash)`.
pub fn pow_difficulty(pow_hash: &[u8; 32]) -> f64 {
    target_difficulty(&id_as_target_order(pow_hash))
}

/// The difficulty of a target: `2^224 / target`.
pub fn target_difficulty(t: &Target) -> f64 {
    let v = be_to_f64(&t.0);
    if v <= 0.0 {
        return f64::INFINITY;
    }
    DIFF1 / v
}

/// The network difficulty of compact `bits` on the share scale.
pub fn bits_difficulty(bits: u32) -> f64 {
    target_difficulty(&bits_to_target(bits))
}

/// The largest power of two at or below `d` (the reference's `pow2_clamp`:
/// `2^floor(log2 d)`). `d` itself when it is not a positive finite number.
pub fn pow2_floor(d: f64) -> f64 {
    if !(d.is_finite() && d > 0.0) {
        return d;
    }
    let p = 2f64.powi(d.log2().floor() as i32);
    // log2 can round up across a power of two.
    if p > d {
        p / 2.0
    } else if p * 2.0 <= d {
        p * 2.0
    } else {
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    #[test]
    fn difficulty_one_is_two_to_the_224() {
        // hasher.go: maxTarget is the float64 nearest 2^224 - 1, which is 2^224.
        assert_eq!(DIFF1, 2f64.powi(224));
        let t = difficulty_to_target(1.0);
        let mut want = [0u8; 32];
        want[3] = 1;
        assert_eq!(t.0, want);
        assert_eq!(target_difficulty(&t), 1.0);
    }

    #[test]
    fn targets_match_the_reference_division() {
        // 2^224 / 4096 = 2^212; / 0.125 = 2^227; / 8192 = 2^211.
        for (d, bit) in [(4096.0, 212u32), (0.125, 227), (8192.0, 211), (2f64.powi(-31), 255)] {
            let t = difficulty_to_target(d);
            let mut want = [0u8; 32];
            want[31 - (bit / 8) as usize] = 1 << (bit % 8);
            assert_eq!(t.0, want, "difficulty {d}");
            assert_eq!(target_difficulty(&t), d);
        }
        // A non power of two: the 53-bit quotient, truncated. 2^224 / 3 =
        // 0x5555…; a double keeps 53 bits (0x15555555555555 << 170, rounded
        // to nearest: the 54th bit is 0).
        let t = difficulty_to_target(3.0);
        assert_eq!(hex::encode(t.0), format!("{}55555555555554{}", "0".repeat(8), "0".repeat(42)));
        let d = 12617.375671633985;
        assert!((target_difficulty(&difficulty_to_target(d)) / d - 1.0).abs() < 1e-12);
    }

    #[test]
    fn the_reference_test_bits_have_the_reference_difficulty() {
        // stratum_test.go: CalculateTarget(453325233) is difficulty ~12617.3757.
        let d = bits_difficulty(453_325_233);
        assert!((12617.0..12618.0).contains(&d), "{d}");
    }

    #[test]
    fn degenerate_difficulties() {
        assert!(difficulty_to_target(0.0).is_zero());
        assert!(difficulty_to_target(f64::NAN).is_zero());
        assert!(difficulty_to_target(-1.0).is_zero());
        assert_eq!(difficulty_to_target(1e-300).0, [0xff; 32], "saturates");
        assert_eq!(difficulty_to_target(2f64.powi(-32)).0, [0xff; 32], "2^256 does not fit");
        assert!(difficulty_to_target(1e80).is_zero(), "below one");
        assert_eq!(difficulty_to_target(2f64.powi(224)).0[31], 1);
    }

    #[test]
    fn share_test_is_strict_and_block_test_is_not() {
        let t = difficulty_to_target(1.0);
        let mut at = [0u8; 32];
        at[28] = 1; // le256 = 2^224
        assert!(!meets_share_target(&at, &t), "equal is refused, as in the reference");
        assert!(meets_target(&at, &t), "a block may equal its target");
        let mut below = [0xffu8; 32];
        below[28..].copy_from_slice(&[0, 0, 0, 0]);
        assert!(meets_share_target(&below, &t));
        assert!((pow_difficulty(&at) - 1.0).abs() < 1e-12);
    }

    #[test]
    fn pow2_floor_matches_the_reference_clamp() {
        for (d, want) in [(4096.0, 4096.0), (8191.9, 4096.0), (8192.0, 8192.0), (0.3, 0.25), (1.0, 1.0), (6988.5, 4096.0),
                          (4.66e-10, 2f64.powi(-31))] {
            assert_eq!(pow2_floor(d), want, "{d}");
            assert_eq!(pow2_floor(d), 2f64.powf(d.log2().floor()));
        }
    }

    #[test]
    fn merkle_fold_and_pre_pow_match_the_job_vectors() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../../../reference/obb_job_vectors.json")).unwrap();
        let mut n = 0;
        for c in v["cases"].as_array().unwrap() {
            let job = &c["job"];
            let mut cb = hex::decode(job["coinb1"].as_str().unwrap()).unwrap();
            cb.extend(hex::decode(job["extranonce"].as_str().unwrap()).unwrap());
            cb.extend(hex::decode(job["coinb2"].as_str().unwrap()).unwrap());
            let txid = sha256d(&cb);
            assert_eq!(hex::encode(txid), c["expect"]["coinbase_txid"].as_str().unwrap());
            let branch: Vec<[u8; 32]> = job["merkle_branch"].as_array().unwrap().iter().map(|b| hex32(b.as_str().unwrap())).collect();
            let root = bitcoin_merkle_root(&txid, &branch);
            assert_eq!(hex::encode(root), c["expect"]["merkle_root"].as_str().unwrap());
            let parents: Vec<[u8; 32]> = c["parents"].as_array().unwrap().iter().map(|p| hex32(p.as_str().unwrap())).collect();
            let (version, bits) = (job["version"].as_u64().unwrap() as u32, job["bits"].as_u64().unwrap() as u32);
            let pre = pre_pow_hash(version, &parents_commitment(&parents), &root, bits);
            assert_eq!(hex::encode(pre), c["expect"]["pre_pow_hash"].as_str().unwrap());
            // Shares vary the version and the time: each carries its own
            // header, pre_pow_hash and proof.
            for s in c["shares"].as_array().unwrap() {
                let hb: [u8; POW_HEADER_LEN] = hex::decode(s["header"].as_str().unwrap()).unwrap().try_into().unwrap();
                let h = PowHeader::from_bytes(&hb);
                assert_eq!((h.version as u64, h.time, h.nonce), (s["version"].as_u64().unwrap(), s["time"].as_u64().unwrap(),
                                                               s["nonce"].as_u64().unwrap()));
                assert_eq!((h.merkle_root, h.bits), (root, bits));
                assert_eq!(hex::encode(h.pre_pow_hash()), s["pre_pow_hash"].as_str().unwrap());
                let pow = PowState::new(&h.pre_pow_hash(), h.time).unwrap().pow_hash(h.nonce);
                assert_eq!(hex::encode(pow), s["pow_hash"].as_str().unwrap());
                assert_eq!(hex::encode(block_id(&hb)), s["block_id"].as_str().unwrap());
                assert_eq!(meets_target(&pow, &bits_to_target(bits)), s["meets_target"].as_bool().unwrap());
                n += 1;
            }
        }
        assert!(n >= 6);
    }
}
