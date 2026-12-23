//! `core::fee_base` and `core::min_fee_at_size` against the Python reference
//! of rule R0 (`reference/obb_fee_base.py`, `obb_fee_base_vectors.json`):
//!
//! * the named vectors (the rows of costs of docs/MONETARY-POLICY.md and
//!   the wallet vectors), with the base of the rule R0 replaced beside each;
//! * every transaction of a small domain (three scripts, values 0 to 4, at
//!   most three coins a side: 665,856 transactions), by a digest of the
//!   bases in a fixed order;
//! * 200,000 generated transactions, by the same digest.
//!
//! The process chain is ObenBlock (set once): this file is its own test
//! process.

use gnb_crypto::core::chain::{set_process_chain, Chain};
use gnb_crypto::core::{self, Transaction, TxInput, TxOutput};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../reference/obb_fee_base_vectors.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("reference/obb_fee_base_vectors.json")).unwrap()
}

/// A transaction with `outputs`; its inputs are placeholders, one per spent
/// coin (the base reads the outputs and the spent coins only).
fn tx(spent: usize, outputs: Vec<TxOutput>) -> Transaction {
    Transaction {
        version: 3,
        inputs: (0..spent)
            .map(|i| TxInput { prev_txid: [i as u8; 32], prev_index: i as u32, script_sig: Vec::new(), sequence: u32::MAX })
            .collect(),
        outputs,
        locktime: 0,
    }
}

/// The rule R0 replaced: every output whose script no spent coin has.
fn base_before_r0(spent: &[TxOutput], outputs: &[TxOutput]) -> u128 {
    outputs
        .iter()
        .filter(|o| !spent.iter().any(|p| p.script_pubkey == o.script_pubkey))
        .map(|o| o.value as u128)
        .sum()
}

fn coins(v: &Value) -> Vec<TxOutput> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|c| TxOutput {
            script_pubkey: hex::decode(c[0].as_str().unwrap()).unwrap(),
            value: c[1].as_str().unwrap().parse().unwrap(),
        })
        .collect()
}

#[test]
fn the_named_vectors() {
    set_process_chain(Chain::ObenBlock).expect("an ObenBlock process");
    let v = vectors();
    assert_eq!(v["constants"]["min_tx_fee_sat"], core::tokenomics::MIN_TX_FEE_SAT);
    assert_eq!(v["constants"]["min_fee_rate_sat_per_kb"], core::tokenomics::MIN_FEE_RATE_SAT_PER_KB);
    assert_eq!(v["constants"]["payment_fee_bps"], core::tokenomics::PAYMENT_FEE_BPS);
    let named = v["named"].as_array().unwrap();
    assert_eq!(named.len(), 13);
    let mut moved = Vec::new();
    for row in named {
        let name = row["name"].as_str().unwrap();
        let (spent, outputs) = (coins(&row["spent"]), coins(&row["outputs"]));
        let t = tx(spent.len(), outputs.clone());
        let size = row["size_bytes"].as_u64().unwrap() as usize;
        assert_eq!(core::fee_base(&t, &spent).to_string(), row["fee_base"].as_str().unwrap(), "{name}");
        assert_eq!(core::min_fee_at_size(&t, &spent, size).to_string(), row["min_fee"].as_str().unwrap(), "{name}");
        assert_eq!(core::fee_terms(&t, &spent).min_fee(size), core::min_fee_at_size(&t, &spent, size), "{name}");
        let before = base_before_r0(&spent, &outputs);
        assert_eq!(before.to_string(), row["fee_base_before_r0"].as_str().unwrap(), "{name}");
        if before != core::fee_base(&t, &spent) {
            moved.push(name);
        }
    }
    // The rows whose base R0 changed, by name.
    assert_eq!(moved, [
        "dust_input_trick", "two_parties_on_the_net", "merge_of_two_own_scripts", "exchange_sweep", "key_rotation",
        "careless_change", "largest_values_on_both_sides",
    ]);
}

/// Every multiset of at most `max_size` items out of `items`, as
/// non-decreasing tuples: by size, then lexicographic (the reference's
/// `multisets`).
fn multisets(items: usize, max_size: usize) -> Vec<Vec<usize>> {
    fn rec(size: usize, start: usize, items: usize, prefix: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
        if size == 0 {
            out.push(prefix.clone());
            return;
        }
        for i in start..items {
            prefix.push(i);
            rec(size - 1, i, items, prefix, out);
            prefix.pop();
        }
    }
    let mut out = Vec::new();
    for size in 0..=max_size {
        rec(size, 0, items, &mut Vec::new(), &mut out);
    }
    out
}

#[test]
fn every_transaction_of_the_small_domain() {
    let v = vectors();
    let e = &v["exhaustive"];
    assert_eq!((e["scripts"].as_u64(), e["max_coins_per_side"].as_u64()), (Some(3), Some(3)));
    // Item i: script i / 5 (one byte), value i % 5.
    let sides: Vec<Vec<TxOutput>> = multisets(15, 3)
        .into_iter()
        .map(|m| m.into_iter().map(|i| TxOutput { script_pubkey: vec![0x41 + (i / 5) as u8], value: (i % 5) as u64 }).collect())
        .collect();
    assert_eq!(sides.len(), 816);
    let mut h = Sha256::new();
    let (mut count, mut differs) = (0u64, 0u64);
    for spent in &sides {
        for outputs in &sides {
            let base = core::fee_base(&tx(spent.len(), outputs.clone()), spent);
            h.update(base.to_le_bytes());
            differs += (base != base_before_r0(spent, outputs)) as u64;
            count += 1;
        }
    }
    assert_eq!(Some(count), e["count"].as_u64());
    assert_eq!(count, 665_856);
    assert_eq!(Some(differs), e["differs_from_the_rule_before_r0"].as_u64());
    assert_eq!(hex::encode(h.finalize()), e["sha256_of_bases_u128_le"].as_str().unwrap());
}

/// xorshift64*, the reference's generator.
struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn coin(&mut self) -> TxOutput {
        let script_pubkey = vec![0x41 + (self.next() % 4) as u8; 20];
        let shift = self.next() % 64;
        TxOutput { script_pubkey, value: self.next() >> shift }
    }
}

#[test]
fn generated_transactions() {
    let v = vectors();
    let g = &v["generated"];
    let seed = u64::from_str_radix(g["seed"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let mut rng = Xorshift(seed);
    let mut h = Sha256::new();
    let mut differs = 0u64;
    let count = g["count"].as_u64().unwrap();
    assert_eq!(count, 200_000);
    for _ in 0..count {
        let spent: Vec<TxOutput> = (0..rng.next() % 5).map(|_| rng.coin()).collect();
        let outputs: Vec<TxOutput> = (0..1 + rng.next() % 4).map(|_| rng.coin()).collect();
        let base = core::fee_base(&tx(spent.len(), outputs.clone()), &spent);
        h.update(base.to_le_bytes());
        differs += (base != base_before_r0(&spent, &outputs)) as u64;
    }
    assert_eq!(Some(differs), g["differs_from_the_rule_before_r0"].as_u64());
    assert_eq!(hex::encode(h.finalize()), g["sha256_of_bases_u128_le"].as_str().unwrap());
}
