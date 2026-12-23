//! The wallet rule of the fee base R0 (docs/MONETARY-POLICY.md, "What the
//! rule means for wallets and exchanges"), on the Rust wallet:
//!
//! * W1: change returns only to a script the transaction spends, and that
//!   script gets back at most what it put in;
//! * W2: coin selection takes no superfluous coin, so the change is smaller
//!   than every selected coin;
//! * then an ordinary payment costs exactly 1% of what leaves the wallet,
//!   and the base the wallet plans with is the consensus base
//!   (`core::fee_base`) of the transaction it builds with the coins it
//!   spends.
//!
//! Tests 34 to 37, 39 and 40 of the fee specification. Test 38 (a fresh
//! change address on request) has no code to test: the project's wallets
//! have no such option, and test 35 here shows that no plan sends change to
//! a script it does not spend.
//!
//! The process chain is ObenBlock (set once): this file is its own test
//! process. Testnet keys sign for ObenBlock regtest.

use gnb_crypto::address::Network;
use gnb_crypto::core::chain::{set_process_chain, Chain};
use gnb_crypto::core::policy::{PolicyTree, SpendPolicy};
use gnb_crypto::core::tokenomics::{min_tx_fee_sat, payment_fee_sat};
use gnb_crypto::core::{self, ChainId, Transaction, TxInput, TxOutput};
use gnb_crypto::crypto;
use gnb_crypto::wallet::policy_spend::PolicySpend;
use gnb_crypto::wallet::{self, generate_keypair, BuiltPayment, Keypair, PaymentOptions, SourceForm, TxBuilder, Utxo};

const OBB: u64 = 100_000_000;

fn obenblock() {
    set_process_chain(Chain::ObenBlock).expect("an ObenBlock process");
    assert_eq!(ChainId::for_network(Network::Testnet), ChainId::ObenBlockRegtest);
}

fn coin(tag: u8, value: u64, script: &[u8]) -> Utxo {
    Utxo { txid: [tag; 32], index: 0, output: TxOutput { value, script_pubkey: script.to_vec() } }
}

fn at(next_block_height: u64) -> PaymentOptions<'static> {
    PaymentOptions { next_block_height: Some(next_block_height), ..PaymentOptions::default() }
}

fn spent_of(p: &BuiltPayment, coins: &[Utxo]) -> Vec<TxOutput> {
    p.tx.inputs
        .iter()
        .map(|i| {
            coins.iter().find(|c| c.txid == i.prev_txid && c.index == i.prev_index).expect("a listed coin").output.clone()
        })
        .collect()
}

/// xorshift64*: the generated cases are the same on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// One generated payment: the coins of the wallet's one script, the amount,
/// and whether it goes to the wallet's own script.
struct Case {
    coins: Vec<Utxo>,
    amount: u64,
    to_self: bool,
}

/// Coin sets of one to six coins between 0.01 and 60 OBB; amounts from dust
/// payments (the size floor decides) to most of the balance (the 1%
/// decides); one case in six pays the wallet's own script.
fn cases(own: &[u8], count: usize) -> Vec<Case> {
    let mut rng = Rng(0x0BB0_F337_BA5E_0001);
    (0..count)
        .map(|i| {
            let n = 1 + rng.below(6) as usize;
            let coins: Vec<Utxo> =
                (0..n).map(|j| coin((i * 8 + j) as u8, OBB / 100 + rng.below(60 * OBB), own)).collect();
            let total: u64 = coins.iter().map(|c| c.output.value).sum();
            let amount = match rng.below(4) {
                0 => 10_000 + rng.below(100_000),
                _ => 10_000 + rng.below(total * 9 / 10),
            };
            Case { coins, amount, to_self: rng.below(6) == 0 }
        })
        .collect()
}

/// Every plan the wallet builds over `cases`, with its case and the coins it
/// spends. A case the coins cannot pay is skipped; most can.
fn plans<'a>(kp: &Keypair, own: &[u8], other: &[u8], cases: &'a [Case]) -> Vec<(&'a Case, BuiltPayment, Vec<TxOutput>)> {
    let built: Vec<_> = cases
        .iter()
        .filter_map(|case| {
            let to = if case.to_self { own } else { other };
            let p = TxBuilder::build_payment_from(kp, &case.coins, SourceForm::Legacy, to, Network::Testnet, case.amount, &at(1))
                .ok()?;
            let spent = spent_of(&p, &case.coins);
            Some((case, p, spent))
        })
        .collect();
    assert!(built.len() * 4 >= cases.len() * 3, "most generated payments can be paid: {} of {}", built.len(), cases.len());
    built
}

/// Tests 34, 35 and 36, on the same generated plans (signing dominates the
/// run time, so the plans are built once).
#[test]
fn a_plan_pays_one_percent_of_what_leaves_the_wallet() {
    obenblock();
    let kp = generate_keypair(true);
    let own = kp.address_bytes();
    let other = vec![0x33u8; 20];
    let cases = cases(&own, 36);
    let plans = plans(&kp, &own, &other, &cases);
    let (mut by_value, mut by_size, mut to_self, mut several) = (0, 0, 0, 0);
    for (case, p, spent) in &plans {
        // Test 34: the consensus base of the transaction, with the coins it
        // really spends, is what leaves the wallet.
        let leaves_the_wallet = if case.to_self { 0 } else { case.amount as u128 };
        assert_eq!(core::fee_base(&p.tx, spent), leaves_the_wallet);
        // The fee the plan chose (sub-dust change that became fee aside) is
        // the consensus minimum of the signed-size upper bound: exactly 1%
        // where the 1% decides, and the size fee of at most a few hundred
        // bytes above the signed size otherwise.
        let chosen = p.fee - p.dust_to_fee;
        let one_percent = payment_fee_sat(leaves_the_wallet);
        let size_fee = min_tx_fee_sat(p.size);
        assert!(chosen >= core::min_fee_of(&p.tx, spent), "never below the consensus minimum");
        assert!(core::check_min_fee(&p.tx, p.fee, spent).is_ok());
        if one_percent >= size_fee + 2_000 * p.tx.inputs.len() as u64 {
            assert_eq!(chosen, one_percent, "exactly 1% of {} base units", case.amount);
            by_value += 1;
        } else if one_percent <= size_fee {
            assert!(chosen - size_fee <= 2_000 * p.tx.inputs.len() as u64, "{chosen} against the size fee {size_fee}");
            by_size += 1;
        }
        to_self += case.to_self as usize;
        several += (p.tx.inputs.len() > 1) as usize;

        // Test 35 (W1): every output but the payment returns to a script the
        // transaction spends, and that script gets back no more than it put
        // in.
        let put_in: u64 = spent.iter().map(|c| c.value).sum();
        assert!(spent.iter().all(|c| c.script_pubkey == own), "a payment spends one script");
        assert!(p.tx.outputs[1..].iter().all(|o| o.script_pubkey == own), "change returns to the spent script");
        let back: u64 = p.tx.outputs.iter().filter(|o| o.script_pubkey == own).map(|o| o.value).sum();
        assert!(back <= put_in, "the wallet's script gets back {back} of {put_in}");

        // Test 36 (W2): no superfluous coin. Without any one selected coin
        // the rest does not cover the amount and the fee, which is the same
        // as: what is left over is smaller than every selected coin.
        let left_over = put_in - case.amount - chosen;
        for c in spent.iter() {
            assert!(left_over < c.value, "coin of {} is superfluous: {left_over} is left over", c.value);
        }
        assert!(p.change == left_over || (p.change == 0 && p.dust_to_fee == left_over));
    }
    // The generated cases reach every branch asserted above.
    assert!(by_value >= 5 && by_size >= 2 && to_self >= 2 && several >= 5, "{by_value} {by_size} {to_self} {several}");
}

/// A hand-built transaction of version 3 (never signed: the fee base reads
/// outputs and spent coins only).
fn unsigned(spent: &[TxOutput], outputs: Vec<TxOutput>) -> Transaction {
    Transaction {
        version: 3,
        inputs: (0..spent.len())
            .map(|i| TxInput { prev_txid: [i as u8 + 1; 32], prev_index: 0, script_sig: vec![0xAA; 70], sequence: u32::MAX })
            .collect(),
        outputs,
        locktime: 0,
    }
}

/// Test 37, the careless change. Addresses holding 1 OBB and 100 OBB pay 10
/// OBB. The wallet pays from one address and returns the change to it: 0.1
/// OBB. The same payment spending both coins, with the change sent to the
/// address that held 1 OBB, costs 0.99009901 OBB, because that address gains
/// what the other one lost. The wallet cannot produce it; it is built by
/// hand. The figures are the named vector `careless_change` of
/// `reference/obb_fee_base_vectors.json`.
#[test]
fn the_careless_change_vector() {
    obenblock();
    let kp = generate_keypair(true);
    let big = kp.address_bytes();
    let small = vec![0x51u8; 20];
    let payee = vec![0x33u8; 20];

    // The wallet's plan: one script, change back to it.
    let coins = [coin(1, 100 * OBB, &big)];
    let p = TxBuilder::build_payment_from(&kp, &coins, SourceForm::Legacy, &payee, Network::Testnet, 10 * OBB, &at(1)).unwrap();
    assert_eq!(p.fee, 10_000_000, "0.1 OBB");
    assert_eq!(p.tx.outputs[1].script_pubkey, big);

    // By hand: both coins spent, the change on the address that held 1 OBB.
    let spent = [TxOutput { value: OBB, script_pubkey: small.clone() }, TxOutput { value: 100 * OBB, script_pubkey: big }];
    let careless = |fee: u64| {
        unsigned(&spent, vec![
            TxOutput { value: 10 * OBB, script_pubkey: payee.clone() },
            TxOutput { value: 101 * OBB - 10 * OBB - fee, script_pubkey: small.clone() },
        ])
    };
    let fee = 99_009_901;
    assert_eq!(core::fee_base(&careless(fee), &spent), 9_900_990_099, "10 OBB paid and 89.00990099 OBB gained");
    assert_eq!(core::min_fee_of(&careless(fee), &spent), fee, "0.99009901 OBB");
    assert!(core::check_min_fee(&careless(fee), fee, &spent).is_ok());
    assert!(core::check_min_fee(&careless(fee - 1), fee - 1, &spent).is_err());
    // The careful form of the same two-coin payment: each address gets back
    // no more than it put in, and the base is the payment alone.
    let careful = unsigned(&spent, vec![
        TxOutput { value: 10 * OBB, script_pubkey: payee.clone() },
        TxOutput { value: OBB, script_pubkey: small.clone() },
        TxOutput { value: 90 * OBB - 10_000_000, script_pubkey: spent[1].script_pubkey.clone() },
    ]);
    assert_eq!(core::fee_base(&careful, &spent), (10 * OBB) as u128);
    assert_eq!(core::min_fee_of(&careful, &spent), 10_000_000);
}

/// Test 39. A move between two scripts of one holder pays 1% of what moves,
/// also when a coin of the target script is spent with it (the shape the
/// earlier rule let through at the size fee).
#[test]
fn moves_between_own_scripts_pay_one_percent() {
    obenblock();
    let kp = generate_keypair(true);
    let legacy = kp.address_bytes();
    let own256 = kp.address256_bytes().unwrap();

    // The wallet's own move from the legacy script to the 256-bit script of
    // the same key: a payment.
    let coins = [coin(1, 100 * OBB, &legacy)];
    let p = TxBuilder::build_payment_from(&kp, &coins, SourceForm::Legacy, &own256, Network::Testnet, 50 * OBB, &at(1)).unwrap();
    assert_eq!(core::fee_base(&p.tx, &spent_of(&p, &coins)), (50 * OBB) as u128);
    assert_eq!(p.fee, 50_000_000, "1% of 50 OBB");

    // The same move with a dust coin of the target script among the inputs.
    let spent = [
        TxOutput { value: 100 * OBB, script_pubkey: legacy.clone() },
        TxOutput { value: 546, script_pubkey: own256.clone() },
    ];
    let moved = unsigned(&spent, vec![
        TxOutput { value: 50 * OBB + 546, script_pubkey: own256.clone() },
        TxOutput { value: 50 * OBB - 50_000_000, script_pubkey: legacy.clone() },
    ]);
    assert_eq!(core::fee_base(&moved, &spent), (50 * OBB) as u128, "the 256-bit script gains 50 OBB");
    assert_eq!(core::min_fee_of(&moved, &spent), 50_000_000);

    // A merge of two own scripts: 1 OBB moved into the address that holds 10.
    let (a, b) = (vec![0x41u8; 20], vec![0x42u8; 20]);
    let spent = [TxOutput { value: OBB, script_pubkey: a }, TxOutput { value: 10 * OBB, script_pubkey: b.clone() }];
    let merge = |fee: u64| unsigned(&spent, vec![TxOutput { value: 11 * OBB - fee, script_pubkey: b.clone() }]);
    let fee = 990_100;
    assert_eq!(core::fee_base(&merge(fee), &spent), (OBB - fee) as u128, "what moved, less the fee it paid");
    assert!(core::check_min_fee(&merge(fee), fee, &spent).is_ok(), "0.009901 OBB: 1% of the 1 OBB moved");
    assert!(core::check_min_fee(&merge(fee - 1), fee - 1, &spent).is_err(), "and not one base unit less");
}

/// Test 40. The bases the wallet code plans with are the consensus base of
/// the transaction it builds, with the coins that transaction spends: the
/// single-key builder that takes explicit outputs (the path of `gnb-cli`),
/// and both policy builders. A consolidation built by a policy spend (the
/// vault paying its own script) owes the size fee and no more.
#[test]
fn wallet_bases_are_the_consensus_base() {
    obenblock();
    // `TxBuilder::build_outputs`, with more coins on offer than it spends.
    let kp = generate_keypair(true);
    let own = kp.address_bytes();
    let available: Vec<(Vec<u8>, u32, TxOutput)> = (1u8..=4)
        .map(|i| (vec![i; 32], 0u32, TxOutput { value: i as u64 * 10 * OBB, script_pubkey: own.clone() }))
        .collect();
    let outputs = vec![TxOutput { value: 5 * OBB, script_pubkey: vec![0x33; 20] }];
    let built = TxBuilder::build_outputs(&kp, &available, outputs, 5_000_000, 1).unwrap();
    let spent = wallet::coins_spent_by(&built, &available).unwrap();
    assert_eq!(spent.len(), built.inputs.len());
    assert!(spent.len() < available.len(), "not every coin on offer is spent");
    assert_eq!(core::fee_base(&built, &spent), (5 * OBB) as u128);
    assert_eq!(core::min_fee_of(&built, &spent), 5_000_000, "1% of 5 OBB");
    // An input that is none of the coins on offer is an error, not a guess.
    let mut foreign = built.clone();
    foreign.inputs[0].prev_txid = [0xEE; 32];
    assert!(wallet::coins_spent_by(&foreign, &available).unwrap_err().contains("not one of the coins"));

    // A 2-of-3 policy pays 10 OBB to someone else from three of its coins.
    let keys: Vec<(Vec<u8>, Vec<u8>)> = (0..3).map(|_| crypto::generate_keypair()).collect();
    let policy = SpendPolicy::new(2, keys.iter().map(|k| k.0.clone()).collect(), 0, 0).unwrap();
    let inputs = [([1u8; 32], 0u32, 10 * OBB), ([2u8; 32], 0u32, 10 * OBB), ([3u8; 32], 0u32, 10 * OBB)];
    let pay = PolicySpend::new(Network::Testnet, policy.clone(), &inputs, vec![0x33; 20], 10 * OBB, 0, 0).unwrap();
    assert_eq!(30 * OBB - pay.outputs_total(), 10_000_000, "1% of the 10 OBB that leave the policy");
    // The same policy pays 10 OBB to its own script: a consolidation. With a
    // stand-in of value 0 for the spent coins the base would be the whole
    // 10 OBB; with the coins really spent it is zero.
    let merge = PolicySpend::new(Network::Testnet, policy.clone(), &inputs, policy.script_pubkey(), 10 * OBB, 0, 0).unwrap();
    let fee = 30 * OBB - merge.outputs_total();
    assert!(fee < 1_000_000, "the size fee alone, not 1% of 10 OBB: {fee}");
    assert!(fee >= min_tx_fee_sat(3 * 100), "{fee}");

    // A branch of a policy tree (the shape of the bridge vault): a payout of
    // 4 OBB to someone else, and a consolidation into the tree's own script.
    let recovery = SpendPolicy::new(1, vec![crypto::generate_keypair().0], 0, 0).unwrap();
    let tree = PolicyTree::new(vec![policy, recovery]).unwrap();
    let payout = PolicySpend::new_branch(
        Network::Testnet, tree.clone(), 0, &inputs, vec![TxOutput { value: 4 * OBB, script_pubkey: vec![0x33; 20] }], 0, 0,
    )
    .unwrap();
    assert_eq!(30 * OBB - payout.outputs_total(), 4_000_000, "1% of the 4 OBB that leave the tree");
    let consolidation = PolicySpend::new_branch(
        Network::Testnet, tree.clone(), 0, &inputs, vec![TxOutput { value: 4 * OBB, script_pubkey: tree.script_pubkey() }], 0, 0,
    )
    .unwrap();
    let fee = 30 * OBB - consolidation.outputs_total();
    assert!(fee < 1_000_000, "the size fee alone: {fee}");
}
