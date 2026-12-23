//! The base fee rule R0 (adopted 2026-12-22 for every ObenBlock network,
//! from block 0): the value a transaction sends to others is the NET GAIN
//! PER SCRIPT,
//!
//! ```text
//! in(s)   = sum of the spent coins of script s
//! out(s)  = sum of the outputs to script s
//! sent(T) = sum over every script s with an output of max(0, out(s) - in(s))
//! min_fee(T) = max(size floor, ceil(sent(T) / 100))
//! ```
//!
//! Before R0 an output was change when its script was the script of ANY
//! spent coin, whatever that coin was worth: a payee who added one dust
//! coin of its own script made the whole payment "change" and the 1% fee
//! optional. The rows of this file are the table of the specification
//! (the fee rule report, section 0). Own test process: the chain is
//! ObenBlock, where the value part of the minimum fee applies.

use gnb_crypto::core::chain::{set_process_chain, Chain};
use gnb_crypto::core::tokenomics::{min_tx_fee_sat, payment_fee_sat};
use gnb_crypto::core::{self, Transaction, TxInput, TxOutput};

const OBB: u64 = 100_000_000;
const DUST: u64 = 546;

fn obenblock() {
    set_process_chain(Chain::ObenBlock).expect("an ObenBlock process");
}

fn coin(script: u8, value: u64) -> TxOutput {
    TxOutput { value, script_pubkey: vec![script; 20] }
}

/// A transaction with one input per spent coin and the given outputs
/// (script tag, value). Only scripts and values matter to the fee base.
fn tx(spent: &[TxOutput], outputs: &[(u8, u64)]) -> Transaction {
    Transaction {
        version: 3,
        inputs: (0..spent.len())
            .map(|i| TxInput { prev_txid: [i as u8 + 1; 32], prev_index: 0, script_sig: vec![0xAA; 70], sequence: 0 })
            .collect(),
        outputs: outputs.iter().map(|&(s, v)| coin(s, v)).collect(),
        locktime: 0,
    }
}

fn base(spent: &[TxOutput], outputs: &[(u8, u64)]) -> u128 {
    core::fee_base(&tx(spent, outputs), spent)
}

/// The rule before R0, kept here to state exactly where the two differ.
fn base_before_r0(spent: &[TxOutput], outputs: &[(u8, u64)]) -> u128 {
    outputs.iter().filter(|(s, _)| !spent.iter().any(|p| p.script_pubkey == vec![*s; 20])).map(|&(_, v)| v as u128).sum()
}

const A: u8 = 0xA1; // Alice
const B: u8 = 0xB2; // Bob
const C: u8 = 0xC3;

/// Test 16. Alice pays Bob 1,000 OBB and Bob adds 546 base units of his own
/// script: refused at the size floor, accepted at 10 OBB.
#[test]
fn dust_input_trick_owes_one_percent() {
    obenblock();
    let spent = [coin(A, 1_500 * OBB), coin(B, DUST)];
    let outputs = [(B, 1_000 * OBB + DUST), (A, 490 * OBB)];
    let t = tx(&spent, &outputs);
    assert_eq!(base_before_r0(&spent, &outputs), 0, "the hole: every output went to a spent script");
    assert_eq!(core::fee_base(&t, &spent), (1_000 * OBB) as u128, "Bob's net gain");
    let floor = min_tx_fee_sat(t.to_wire_bytes(true).len());
    assert!(floor < OBB / 100, "the size floor is far below the payment fee: {floor}");
    assert_eq!(core::min_fee_of(&t, &spent), 10 * OBB);
    assert!(core::check_min_fee(&t, floor, &spent).is_err(), "the size floor alone is refused");
    assert!(core::check_min_fee(&t, 10 * OBB - 1, &spent).is_err());
    assert_eq!(core::check_min_fee(&t, 10 * OBB, &spent), Ok(()));
    // The order of the inputs and of the outputs does not matter.
    let (spent_r, outputs_r) = ([spent[1].clone(), spent[0].clone()], [outputs[1], outputs[0]]);
    assert_eq!(base(&spent_r, &outputs_r), (1_000 * OBB) as u128);
}

/// Test 17. Where no spent script gets back more than it put in, the base
/// is what it was before R0, to the unit.
#[test]
fn net_gain_equals_the_old_rule_when_no_spent_script_gains() {
    obenblock();
    let cases: [(&[TxOutput], &[(u8, u64)]); 6] = [
        // An ordinary payment with change to the paying script.
        (&[coin(A, 1_500 * OBB)], &[(B, 1_000 * OBB), (A, 490 * OBB)]),
        // A consolidation: everything returns to the spent script.
        (&[coin(A, 7 * OBB), coin(A, 5 * OBB)], &[(A, 11 * OBB)]),
        // Change sent to a fresh script is a payment.
        (&[coin(A, 1_500 * OBB)], &[(B, 1_000 * OBB), (C, 490 * OBB)]),
        // No change at all.
        (&[coin(A, 10 * OBB)], &[(B, 9 * OBB)]),
        // A script that receives exactly what it put in.
        (&[coin(A, 10 * OBB), coin(B, 3 * OBB)], &[(B, 3 * OBB), (C, 6 * OBB)]),
        // No spent coin known (a caller with nothing to exempt).
        (&[], &[(B, 4 * OBB), (C, DUST)]),
    ];
    let want: [u128; 6] = [1_000 * OBB as u128, 0, 1_490 * OBB as u128, 9 * OBB as u128, 6 * OBB as u128, (4 * OBB + DUST) as u128];
    for (i, ((spent, outputs), want)) in cases.iter().zip(want).enumerate() {
        assert_eq!(base(spent, outputs), want, "case {i}");
        assert_eq!(base(spent, outputs), base_before_r0(spent, outputs), "case {i}: the two rules agree");
    }
}

/// Test 19. Two parties on both sides pay on the net: A in 10, out 4; B in
/// 5, out 10.94; fee 0.06. The base is B's net gain, 5.94.
#[test]
fn two_parties_on_both_sides_pay_on_the_net() {
    obenblock();
    let spent = [coin(A, 10 * OBB), coin(B, 5 * OBB)];
    let outputs = [(A, 4 * OBB), (B, 1_094_000_000)];
    assert_eq!(base_before_r0(&spent, &outputs), 0);
    assert_eq!(base(&spent, &outputs), 594_000_000);
    let t = tx(&spent, &outputs);
    assert_eq!(core::min_fee_of(&t, &spent), 5_940_000);
    assert_eq!(core::check_min_fee(&t, 6_000_000, &spent), Ok(()), "the 0.06 OBB of the example");
    assert!(core::check_min_fee(&t, 5_939_999, &spent).is_err());
}

/// Test 20. A sponsor's input that pays the fee and takes its change back
/// leaves the base at the payment.
#[test]
fn third_party_fee_input_changes_nothing() {
    obenblock();
    let alone = base(&[coin(A, 1_000 * OBB)], &[(B, 1_000 * OBB)]);
    let sponsored = base(&[coin(A, 1_000 * OBB), coin(C, 20 * OBB)], &[(B, 1_000 * OBB), (C, 10 * OBB)]);
    assert_eq!((alone, sponsored), ((1_000 * OBB) as u128, (1_000 * OBB) as u128));
}

/// Test 21. Inputs and outputs of one script are summed before they are
/// compared: three outputs against two inputs.
#[test]
fn inputs_and_outputs_of_one_script_are_summed() {
    obenblock();
    let spent = [coin(A, 2 * OBB), coin(B, 20 * OBB), coin(A, 6 * OBB)];
    let outputs = [(A, 3 * OBB), (A, 4 * OBB), (A, 5 * OBB), (B, 15 * OBB)];
    // A put in 8 and gets 12: a gain of 4. B put in 20 and gets 15: a loss.
    assert_eq!(base(&spent, &outputs), (4 * OBB) as u128);
    assert_eq!(base_before_r0(&spent, &outputs), 0);
    // Split differently, the same sums give the same base.
    assert_eq!(base(&[coin(A, 8 * OBB), coin(B, 20 * OBB)], &[(A, 12 * OBB), (B, 15 * OBB)]), (4 * OBB) as u128);
}

/// Test 22. A script that gets back less than it put in counts zero: no
/// negative term, no underflow, and its loss does not offset another
/// script's gain.
#[test]
fn a_script_that_gets_back_less_counts_zero() {
    obenblock();
    assert_eq!(base(&[coin(A, 10 * OBB)], &[(A, 4 * OBB)]), 0);
    assert_eq!(base(&[coin(A, u64::MAX), coin(A, u64::MAX)], &[(A, 1)]), 0);
    assert_eq!(base(&[coin(A, 10 * OBB), coin(B, OBB)], &[(A, OBB), (B, 3 * OBB)]), (2 * OBB) as u128,
               "A's loss of 9 does not hide B's gain of 2");
    // A zero-value output adds nothing (GnB allows it in a block).
    assert_eq!(base(&[coin(A, 10 * OBB)], &[(B, 0), (A, 9 * OBB)]), 0);
}

/// Test 25. One owner, two scripts: moving value from one own script to
/// another is charged, because consensus sees scripts and not owners. This
/// cost is deliberate; "fixing" it reopens the dust-input trick.
#[test]
fn merging_two_own_scripts_is_charged() {
    obenblock();
    // a1 with 10 and a2 with 1 in; a2 with 10.9 out.
    let spent = [coin(A, 10 * OBB), coin(C, OBB)];
    let outputs = [(C, 1_090_000_000)];
    assert_eq!(base_before_r0(&spent, &outputs), 0);
    assert_eq!(base(&spent, &outputs), 990_000_000, "9.9 OBB moved into the second script");
    // The careless change: scripts holding 1 and 100 pay 10, the change
    // (about 90) goes to the script that held 1.
    let spent = [coin(A, OBB), coin(C, 100 * OBB)];
    let careless = [(B, 10 * OBB), (A, 90 * OBB)];
    let careful = [(B, 10 * OBB), (C, 90 * OBB)];
    assert_eq!(base(&spent, &careless), (99 * OBB) as u128, "10 paid and 89 moved between own scripts");
    assert_eq!(base(&spent, &careful), (10 * OBB) as u128, "change on the script that held 100: the payment alone");
    assert_eq!(base_before_r0(&spent, &careless), (10 * OBB) as u128);
    // An exchange sweep: three deposit scripts of 100 and a dust coin of
    // the hot script; the hot script takes the rest.
    let spent = [coin(0x01, 100 * OBB), coin(0x02, 100 * OBB), coin(0x03, 100 * OBB), coin(C, DUST)];
    let sweep = [(C, 29_702_970_297 + DUST)];
    assert_eq!(base_before_r0(&spent, &sweep), 0);
    assert_eq!(base(&spent, &sweep), 29_702_970_297);
    assert_eq!(core::min_fee_of(&tx(&spent, &sweep), &spent), 297_029_703, "2.97029703 OBB");
}

/// Test 26. Exact in u128, with the largest values on either side.
#[test]
fn exact_in_u128() {
    obenblock();
    let max = u64::MAX;
    assert_eq!(base(&[], &[(A, max), (A, max), (A, max)]), 3 * max as u128);
    assert_eq!(base(&[coin(A, max), coin(A, max)], &[(A, max), (A, max), (A, max)]), max as u128);
    assert_eq!(base(&vec![coin(A, max); 4], &[(A, max), (A, max), (A, max)]), 0);
    assert_eq!(base(&[coin(A, max)], &[(B, max), (C, max), (A, max)]), 2 * max as u128);
    // The fee of an absurd base saturates; it does not wrap.
    assert_eq!(payment_fee_sat(u128::MAX), u64::MAX);
}

/// Rounding and the size floor: the minimum is max(size floor, the 1%
/// rounded UP), and the floor decides for small payments.
#[test]
fn rounding_and_the_size_floor() {
    obenblock();
    let spent = [coin(A, 1_000 * OBB)];
    let min = |paid: u64| {
        let t = tx(&spent, &[(B, paid), (A, 900 * OBB)]);
        (core::min_fee_of(&t, &spent), min_tx_fee_sat(t.to_wire_bytes(true).len()))
    };
    let (small, floor) = min(DUST);
    assert_eq!(small, floor, "a dust payment owes the size floor");
    // The first payment whose 1% passes the floor, to the unit.
    let edge = floor * 100;
    assert_eq!(min(edge).0, floor);
    assert_eq!(min(edge + 1).0, floor + 1, "rounded up: one unit over owes one unit more");
    assert_eq!(min(edge + 100).0, floor + 1);
    assert_eq!(min(edge + 101).0, floor + 2);
    assert_eq!(payment_fee_sat(1), 1);
    assert_eq!(payment_fee_sat(0), 0);
}

/// Test 18. For every transaction, what the gaining scripts gain is what
/// the losing scripts lose minus the fee; no arrangement of inputs and
/// outputs changes the base; and R0 is never below the rule before it, and
/// equal to it exactly when no spent script receives more than it put in.
#[test]
fn sent_is_losses_minus_fee() {
    obenblock();
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = |n: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % n
    };
    let mut differ = 0u32;
    for round in 0..20_000 {
        let spent: Vec<TxOutput> = (0..1 + next(4)).map(|_| coin(1 + next(4) as u8, next(1_000))).collect();
        let total_in: u64 = spent.iter().map(|c| c.value).sum();
        let mut left = total_in;
        let mut outputs: Vec<(u8, u64)> = Vec::new();
        for _ in 0..next(5) {
            let v = next(left + 1);
            left -= v;
            outputs.push((1 + next(5) as u8, v));
        }
        let fee = left as i128;
        let b = base(&spent, &outputs) as i128;
        let losses: i128 = (1..=5u8).map(|s| {
            let i: i128 = spent.iter().filter(|c| c.script_pubkey[0] == s).map(|c| c.value as i128).sum();
            let o: i128 = outputs.iter().filter(|(t, _)| *t == s).map(|&(_, v)| v as i128).sum();
            (i - o).max(0)
        }).sum();
        assert_eq!(b, losses - fee, "round {round}: {spent:?} -> {outputs:?}");
        let before = base_before_r0(&spent, &outputs) as i128;
        assert!(b >= before, "round {round}: R0 below the earlier rule");
        let a_spent_script_gains = (1..=5u8).any(|s| {
            let i: u64 = spent.iter().filter(|c| c.script_pubkey[0] == s).map(|c| c.value).sum();
            let o: u64 = outputs.iter().filter(|(t, _)| *t == s).map(|&(_, v)| v).sum();
            spent.iter().any(|c| c.script_pubkey[0] == s) && o > i
        });
        assert_eq!(b != before, a_spent_script_gains, "round {round}: {spent:?} -> {outputs:?}");
        differ += u32::from(b != before);
        let (mut rs, mut ro) = (spent.clone(), outputs.clone());
        rs.reverse();
        ro.reverse();
        assert_eq!(base(&rs, &ro) as i128, b, "round {round}: order");
    }
    assert!(differ > 500, "the sample reaches the shapes where the rules differ: {differ}");
}
