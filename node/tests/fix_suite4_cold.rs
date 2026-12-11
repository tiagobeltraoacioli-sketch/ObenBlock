//! Suite 0x0004, the cold suite (SLH-DSA-SHAKE-256s AND Falcon-1024, both
//! NIST category 5), opt-in, behind its own activation height
//! (`core::activation_suite4`; docs/CONSENSUS.md, "Suite 0x0004").
//!
//! The consensus rule:
//!
//! * below the suite's height, and wherever it is not scheduled (`NEVER`:
//!   every network but regtest in this release), a suite-0x0004 key or
//!   signature is invalid EXACTLY as a suite no release knows: a
//!   non-canonical signature for a key-hash spend, a non-hybrid policy key
//!   for a policy spend. The tests compare the verdict with that of the same
//!   bytes relabelled suite 0x0005;
//! * from it (and never below the second hardening height, whose rules the
//!   suite is specified under) a version-3 input may carry a canonical
//!   suite-0x0004 signature under a suite-0x0004 key, and a spend policy or
//!   a revealed branch may list suite-0x0004 keys next to hybrid and
//!   conservative ones. The policy witness cap does not move, so a policy
//!   witness holds at most three cold signatures.
//!
//! Every test moves the three activations on its own thread: the first
//! hardening (sighash v3) at `H1`, the second at `H2`, suite 0x0004 at `S4`.
//! The node's process runs GnB mainnet rules here (no chain is selected), so
//! the thread's DEFAULT suite-4 height is `NEVER`: the tests that set no
//! override exercise the default gate. Blocks go through the real pipeline
//! (`fix_common::accept` -> `accept::accept_block`), mempool admission and
//! templates through their real entry points.
//!
//! A cold signature takes a few seconds in the dev profile, so each test
//! signs as little as it can and reuses one signed transaction across
//! heights (a signature does not depend on the height). The cold keys are
//! generated once per process.

mod fix_common;
use fix_common::*;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use gnb::blockval::{self, SpendContext};
use gnb::consensus::BlockHash;
use gnb::core::sighash::{SighashV3Precomputed, TX_VERSION_V3};
use gnb::core::{self, activation, activation_suite4, policy, Block, Transaction, TxInput, TxOutput};
use gnb::crypto::{self, KeySuite, SecretBytes, SuiteRules};
use gnb::mempool::admission::{self, AdmissionError, AdmissionPolicy};
use gnb::template;
use sha3::{Digest, Sha3_256};

/// First hardening (sighash v3) height of these tests.
const H1: u64 = 0;
/// Second hardening height of these tests (the conservative suite).
const H2: u64 = 2;
/// Suite-0x0004 height of these tests.
const S4: u64 = 4;
const NEVER: u64 = activation::NEVER;
/// Fee of the key-hash spends (a one-input cold payment is about 33.2 kB:
/// at least 66,476 base units by size).
const FEE: u64 = 100_000;
/// Fee of the policy spends (up to three cold signatures, about 100 kB).
const POLICY_FEE: u64 = 400_000;
const SAT: u64 = 100_000_000;

type Coin = ([u8; 32], u32, TxOutput);

// ── Fixtures ─────────────────────────────────────────────────────────────────

/// A signing key of any suite.
struct Signer {
    pk: Vec<u8>,
    sk: SecretBytes,
    spk: Vec<u8>,
}

fn spk_of(pk: &[u8]) -> Vec<u8> {
    Sha3_256::digest(pk)[..20].to_vec()
}

fn signer(suite: KeySuite, seed: u8) -> Signer {
    let (pk, sk) = crypto::generate_keypair_from_seed_for_suite_secret(suite, &[seed; 32]).unwrap();
    assert_eq!(KeySuite::of_public_key(&pk), Some(suite));
    Signer { spk: spk_of(&pk), pk, sk }
}

/// The four cold (suite 0x0004) keys of this process, generated once.
fn cold_keys() -> &'static [Signer; 4] {
    static KEYS: OnceLock<[Signer; 4]> = OnceLock::new();
    KEYS.get_or_init(|| {
        let keys = [0xC1u8, 0xC2, 0xC3, 0xC4].map(|seed| signer(KeySuite::Cold, seed));
        for k in &keys {
            assert!(crypto::is_cold_public_key(&k.pk));
            assert_eq!(k.pk.len(), crypto::COLD_PUBLIC_KEY_LEN);
        }
        keys
    })
}

fn cold() -> &'static Signer {
    &cold_keys()[0]
}

fn hybrid(seed: u8) -> Signer {
    signer(KeySuite::Hybrid, seed)
}

fn conservative(seed: u8) -> Signer {
    signer(KeySuite::Conservative, seed)
}

fn suite_of(pk: &[u8]) -> u16 {
    crypto::public_key_suite_under(pk, SuiteRules::COLD).expect("a known suite")
}

fn fund(tag: u8, value: u64, spk: &[u8]) -> Coin {
    ([tag; 32], 0, out(value, spk))
}

fn unsigned(ins: &[([u8; 32], u32)], outs: Vec<TxOutput>) -> Transaction {
    Transaction {
        version: TX_VERSION_V3,
        inputs: ins.iter().map(|(t, i)| TxInput { prev_txid: *t, prev_index: *i, script_sig: vec![], sequence: u32::MAX }).collect(),
        outputs: outs,
        locktime: 0,
    }
}

/// A version-3 key-hash spend of `coin` by `k` (any suite).
fn key_spend(k: &Signer, coin: &Coin, outs: Vec<TxOutput>) -> Transaction {
    let mut tx = unsigned(&[(coin.0, coin.1)], outs);
    let pre = SighashV3Precomputed::new(&tx, std::slice::from_ref(&coin.2)).unwrap();
    let d = pre.digest(0, suite_of(&k.pk), core::node_chain_id()).unwrap();
    let sig = crypto::sign_bound_checked(&k.sk, &k.pk, &d).expect("sign");
    tx.inputs[0].script_sig = Transaction::build_script_sig(&sig, &k.pk);
    tx
}

/// The signature and key of a key-hash witness.
fn witness_of(tx: &Transaction) -> (Vec<u8>, Vec<u8>) {
    let (sig, pk) = Transaction::parse_script_sig_exact(&tx.inputs[0].script_sig).unwrap();
    (sig.to_vec(), pk.to_vec())
}

/// `tx` with input 0's witness replaced.
fn with_witness(tx: &Transaction, sig: &[u8], pk: &[u8]) -> Transaction {
    let mut t = tx.clone();
    t.inputs[0].script_sig = Transaction::build_script_sig(sig, pk);
    t
}

/// The bytes of an envelope (key or signature) relabelled as `suite`.
fn relabelled(envelope: &[u8], suite: u16) -> Vec<u8> {
    let mut e = envelope.to_vec();
    e[2..4].copy_from_slice(&suite.to_le_bytes());
    e
}

/// A policy built straight to bytes (no tooling checks).
fn raw_policy(threshold: u8, pubkeys: Vec<Vec<u8>>) -> policy::SpendPolicy {
    policy::SpendPolicy { threshold, pubkeys, after: 0, older: 0 }
}

/// A version-3 spend of `coin` (locked to `pol`), `signers[i]` signing the
/// slot of key index `slot`, each under its own suite's digest.
fn policy_spend(pol: &policy::SpendPolicy, coin: &Coin, signers: &[(&Signer, u8)]) -> Transaction {
    let mut tx = unsigned(&[(coin.0, coin.1)], vec![out(coin.2.value - POLICY_FEE, &[0x9A; 20])]);
    let pre = SighashV3Precomputed::new(&tx, std::slice::from_ref(&coin.2)).unwrap();
    let signatures = signers.iter()
        .map(|(k, slot)| {
            let d = pre.digest(0, suite_of(&k.pk), core::node_chain_id()).unwrap();
            (*slot, crypto::sign_bound_checked(&k.sk, &k.pk, &d).expect("sign"))
        })
        .collect();
    tx.inputs[0].script_sig = policy::PolicyWitness { policy: pol.clone(), signatures }.encode();
    tx
}

/// The node's full transaction rule set (`blockval::validate_tx_inputs`:
/// chain rules incl. the policy-spend rules, scripts, value, fee) for `tx`
/// spending `coin` in a block at `height`.
fn verdict(tx: &Transaction, coin: &Coin, height: u64) -> Result<u64, String> {
    let c = coin.clone();
    let lookup = move |t: &[u8; 32], i: u32| -> Result<Option<TxOutput>, String> {
        Ok((*t == c.0 && i == c.1).then(|| c.2.clone()))
    };
    let confirm = |_: &[u8; 32]| -> Result<Option<u64>, String> { Ok(Some(0)) };
    blockval::validate_tx_inputs(tx, &lookup, None, &SpendContext { height, confirm_height: &confirm })
}

/// The consensus input-script rule alone (`admission::verify_input_scripts`,
/// the function connect, reorg connect, templates and admission share).
fn scripts(tx: &Transaction, coin: &Coin, height: u64) -> Result<(), String> {
    admission::verify_input_scripts(tx, std::slice::from_ref(&coin.2), height)
}

static TAG: AtomicU64 = AtomicU64::new(0);

fn dag_height(n: &Node, b: &BlockHash) -> u64 {
    n.dag.read().get_block_data(b).unwrap().height
}

fn fee_of(n: &Node, t: &Transaction) -> u64 {
    let ins: u64 = t.inputs.iter()
        .map(|i| n.store.get_utxo(&i.prev_txid, i.prev_index).unwrap().map(|o| o.value).unwrap_or(0))
        .sum();
    ins.saturating_sub(t.outputs.iter().map(|o| o.value).sum())
}

/// A child of `parent` carrying `txs`, its coinbase claiming subsidy + fees.
fn child_where(n: &Node, parent: BlockHash, txs: Vec<Transaction>, pred: impl Fn(&BlockHash) -> bool) -> Block {
    let h = dag_height(n, &parent) + 1;
    let fees: u64 = txs.iter().map(|t| fee_of(n, t)).sum();
    let tag = format!("fix-suite4-{}-{}", h, TAG.fetch_add(1, Ordering::Relaxed));
    let mut all = vec![coinbase(&tag, core::tokenomics::block_subsidy_sat(h) + fees, vec![0xC0; 20])];
    all.extend(txs);
    mk_block_where(n, vec![parent], all, pred)
}

fn extend(n: &Node, txs: Vec<Transaction>) -> Result<BlockHash, String> {
    let b = child_where(n, sel_tip(n).unwrap(), txs, |_| true);
    accept(n, &b)
}

fn tip_height(n: &Node) -> u64 {
    dag_height(n, &sel_tip(n).unwrap())
}

fn advance_to(n: &Node, height: u64) {
    while tip_height(n) < height {
        extend(n, vec![]).unwrap();
    }
}

fn next_height(n: &Node) -> u64 {
    let d = n.dag.read();
    admission::pool_next_height(&d, &n.store, &n.mempool)
}

fn admit(n: &Node, tx: &Transaction) -> Result<[u8; 32], AdmissionError> {
    admission::admit(&n.store, &n.mempool, tx.clone(), &AdmissionPolicy::relay(next_height(n)))
}

fn spent(n: &Node, f: &Coin) -> bool {
    n.store.get_utxo(&f.0, f.1).unwrap().is_none()
}

// ── Single-key spends ────────────────────────────────────────────────────────

/// A key-hash output locked to a cold key: its spend is invalid wherever the
/// suite is not scheduled (the default of this process, and an explicit
/// `NEVER`) and below the suite's height, with exactly the old verdict (the
/// signature's suite is unknown: a non-canonical witness under sighash v3);
/// valid from the height on. A suite-4 height below the second hardening
/// height opens nothing before the latter.
#[test]
fn a_cold_key_spend_is_invalid_below_the_suite4_height_and_valid_from_it() {
    let _h1 = activation::scoped_override(H1);
    let _h2 = activation::scoped_override_v2(H2);
    let c = cold();
    let coin = fund(0x31, 2 * SAT, &c.spk);
    let tx = key_spend(c, &coin, vec![out(2 * SAT - FEE, &[0x77; 20])]);
    let (sig, pk) = witness_of(&tx);
    assert!(sig.len() <= crypto::COLD_MAX_SIGNATURE_LEN && sig.len() > 30_000, "{}", sig.len());
    assert_eq!(pk.len(), crypto::COLD_PUBLIC_KEY_LEN);

    // The default gate of this process: not scheduled.
    assert_eq!(activation_suite4::suite4_activation_height(), NEVER);
    for h in [1, H2, S4, 1_000_000] {
        let e = verdict(&tx, &coin, h).expect_err("not scheduled: invalid");
        assert!(e.contains("input 0: non-canonical signature encoding"), "{h}: {e}");
        assert!(scripts(&tx, &coin, h).is_err());
    }
    {
        let _never = activation_suite4::scoped_override(NEVER);
        for h in [1, S4, 1_000_000_000] {
            let e = verdict(&tx, &coin, h).expect_err("never scheduled: invalid");
            assert!(e.contains("non-canonical signature encoding"), "{h}: {e}");
        }
    }
    {
        let _s4 = activation_suite4::scoped_override(S4);
        for h in [H2, S4 - 1] {
            let e = verdict(&tx, &coin, h).expect_err("below the suite-4 height");
            assert!(e.contains("input 0: non-canonical signature encoding"), "the old verdict at {h}: {e}");
            assert!(scripts(&tx, &coin, h).is_err());
        }
        for h in [S4, S4 + 1, 1_000_000] {
            assert_eq!(verdict(&tx, &coin, h), Ok(FEE), "valid from the suite-4 height (height {h})");
            assert_eq!(scripts(&tx, &coin, h), Ok(()));
        }
        // The signature commits to its suite: relabelling the signature
        // envelope breaks it (as suite 0x0003 the lengths do not even
        // match; as 0x0001 neither; as 0x0005 the suite is unknown).
        for suite in [0x0001u16, 0x0002, 0x0003, 0x0005, 0x0104, 0x0400] {
            let t = with_witness(&tx, &relabelled(&sig, suite), &pk);
            assert!(verdict(&t, &coin, S4).is_err(), "signature relabelled {suite:#06x}");
        }
        // The key relabelled (an output locked to those exact bytes) is no
        // cold key: the cold signature does not verify under it.
        for suite in [0x0001u16, 0x0003, 0x0005] {
            let k = relabelled(&pk, suite);
            let kcoin = fund(0x32, 2 * SAT, &spk_of(&k));
            let mut t = unsigned(&[(kcoin.0, 0)], vec![out(2 * SAT - FEE, &[0x77; 20])]);
            t.inputs[0].script_sig = Transaction::build_script_sig(&sig, &k);
            assert!(verdict(&t, &kcoin, S4).is_err(), "key relabelled {suite:#06x}");
        }
    }
    // The suite is specified under the second hardening rules: a suite-4
    // height below the second hardening height opens nothing before it.
    {
        let _h2 = activation::scoped_override_v2(10);
        let _s4 = activation_suite4::scoped_override(1);
        for h in [1, 5, 9] {
            assert!(verdict(&tx, &coin, h).is_err(), "suite 4 at 1, hardening 2 at 10, height {h}");
        }
        assert_eq!(verdict(&tx, &coin, 10), Ok(FEE));
    }
    {
        let _h2 = activation::scoped_override_v2(NEVER);
        let _s4 = activation_suite4::scoped_override(0);
        for h in [1, S4, 1_000_000] {
            assert!(verdict(&tx, &coin, h).is_err(), "hardening 2 never scheduled, height {h}");
        }
    }
}

/// "Refused exactly as an unknown suite": the cold spend and the same bytes
/// with both envelopes relabelled suite 0x0005 (a suite no release knows) get
/// the SAME verdict, word for word, from the full rule set, the script rule
/// and admission's witness check, at every height where suite 0x0004 is not
/// valid. Where the suite is scheduled but not yet active, admission alone
/// tells them apart, and only to classify the cold one as relay policy (no
/// penalty for a peer one block ahead across the height).
#[test]
fn below_the_gate_a_cold_spend_has_the_verdict_of_an_unknown_suite() {
    let _h1 = activation::scoped_override(H1);
    let c = cold();
    let coin = fund(0x33, 2 * SAT, &c.spk);
    let outs = vec![out(2 * SAT - FEE, &[0x79; 20])];
    let tx = key_spend(c, &coin, outs.clone());
    let (sig, pk) = witness_of(&tx);
    let (sig5, pk5) = (relabelled(&sig, 0x0005), relabelled(&pk, 0x0005));
    let coin5 = fund(0x34, 2 * SAT, &spk_of(&pk5));
    let mut tx5 = unsigned(&[(coin5.0, 0)], outs);
    tx5.inputs[0].script_sig = Transaction::build_script_sig(&sig5, &pk5);

    for (h2, s4, h) in [
        (H2, NEVER, 1), (H2, NEVER, H2), (H2, NEVER, S4), (H2, NEVER, 1_000_000),
        (H2, S4, 1), (H2, S4, H2), (H2, S4, S4 - 1),
        (NEVER, 0, 1), (NEVER, 0, 1_000_000), (10, 1, 9),
    ] {
        let _h2 = activation::scoped_override_v2(h2);
        let _s4 = activation_suite4::scoped_override(s4);
        let cold_verdict = verdict(&tx, &coin, h).expect_err("the cold spend is invalid here");
        let unknown = verdict(&tx5, &coin5, h).expect_err("an unknown suite is invalid everywhere");
        assert_eq!(cold_verdict, unknown, "hardening 2 at {h2}, suite 4 at {s4}, height {h}");
        assert_eq!(scripts(&tx, &coin, h).unwrap_err(), scripts(&tx5, &coin5, h).unwrap_err(), "{h2}/{s4}/{h}");
        let prevouts = |c: &Coin| std::slice::from_ref(&c.2).to_vec();
        assert_eq!(
            admission::check_input_scripts_without_signatures_at(&tx, &prevouts(&coin), h, H1).unwrap_err(),
            admission::check_input_scripts_without_signatures_at(&tx5, &prevouts(&coin5), h, H1).unwrap_err(),
            "the assumed-valid path, {h2}/{s4}/{h}");
        let cold_admission = admission::check_witnesses_for_next_block_at(&tx, h, H1).expect_err("refused");
        let unknown_admission = admission::check_witnesses_for_next_block_at(&tx5, h, H1).expect_err("refused");
        if s4 == NEVER {
            // Not scheduled: the same classification and text too.
            assert_eq!(format!("{cold_admission:?}"), format!("{unknown_admission:?}"), "{h2}/{s4}/{h}");
        } else {
            match cold_admission {
                AdmissionError::NonStandard(m) => assert!(m.contains("cold"), "{m}"),
                e => panic!("a premature cold spend is relay policy, got {e:?}"),
            }
        }
    }
    // From the height the unknown suite keeps its verdict; the cold spend is
    // valid.
    let _h2 = activation::scoped_override_v2(H2);
    let _s4 = activation_suite4::scoped_override(S4);
    assert_eq!(verdict(&tx, &coin, S4), Ok(FEE));
    let e = verdict(&tx5, &coin5, S4).unwrap_err();
    assert!(e.contains("input 0: non-canonical signature encoding"), "{e}");
    assert_eq!(admission::check_witnesses_for_next_block_at(&tx, S4, H1), Ok(()));
    assert!(matches!(admission::check_witnesses_for_next_block_at(&tx5, S4, H1), Err(AdmissionError::Rejected(_))));
}

/// Malformed, oversized, trailing-byte and tampered cold witnesses are
/// refused from the suite-4 height (and below it, as before).
#[test]
fn malformed_cold_witnesses_are_rejected() {
    let _h1 = activation::scoped_override(H1);
    let _h2 = activation::scoped_override_v2(H2);
    let _s4 = activation_suite4::scoped_override(S4);
    let c = cold();
    let coin = fund(0x35, 2 * SAT, &c.spk);
    let tx = key_spend(c, &coin, vec![out(2 * SAT - FEE, &[0x78; 20])]);
    assert_eq!(verdict(&tx, &coin, S4), Ok(FEE), "control");
    let (sig, pk) = witness_of(&tx);
    let header = crypto::SUITE_HEADER_LEN;
    let split = header + crypto::slhdsa::shake256s::SIGNATURE_LEN;
    let flipped = |at: usize| {
        let mut s = sig.clone();
        s[at] ^= 0x01;
        s
    };
    let cases: Vec<(&str, Transaction)> = vec![
        ("trailing byte after the witness", { let mut t = tx.clone(); t.inputs[0].script_sig.push(0); t }),
        ("trailing byte after the signature", with_witness(&tx, &{ let mut s = sig.clone(); s.push(0); s }, &pk)),
        ("truncated signature", with_witness(&tx, &sig[..sig.len() - 1], &pk)),
        ("SLH-DSA half one byte short", with_witness(&tx, &{ let mut s = sig[..split - 1].to_vec(); s.extend_from_slice(&sig[split..]); s }, &pk)),
        ("SLH-DSA half one byte long", with_witness(&tx, &{ let mut s = sig[..split].to_vec(); s.push(0); s.extend_from_slice(&sig[split..]); s }, &pk)),
        ("oversized signature", with_witness(&tx, &{ let mut s = sig.clone(); s.resize(crypto::COLD_MAX_SIGNATURE_LEN + 1, 0); s }, &pk)),
        ("no Falcon half", with_witness(&tx, &sig[..split], &pk)),
        ("no SLH-DSA half", with_witness(&tx, &{ let mut s = sig[..header].to_vec(); s.extend_from_slice(&sig[split..]); s }, &pk)),
        ("signature without its envelope", with_witness(&tx, &sig[header..], &pk)),
        ("header-only signature", with_witness(&tx, &sig[..header], &pk)),
        ("empty signature", with_witness(&tx, &[], &pk)),
        // One bit in each part of the SLH-DSA signature (FIPS 205: the
        // randomizer R, the FORS signature, the hypertree signature) and in
        // the Falcon half.
        ("R tampered", with_witness(&tx, &flipped(header + 7), &pk)),
        ("FORS signature tampered", with_witness(&tx, &flipped(header + 32 + 5_000), &pk)),
        ("hypertree signature tampered", with_witness(&tx, &flipped(header + 10_592 + 9_000), &pk)),
        ("last SLH-DSA byte tampered", with_witness(&tx, &flipped(split - 1), &pk)),
        ("Falcon nonce tampered", with_witness(&tx, &flipped(split + 10), &pk)),
        ("Falcon signature tampered", with_witness(&tx, &flipped(sig.len() - 20), &pk)),
    ];
    for (what, t) in &cases {
        assert!(verdict(t, &coin, S4).is_err(), "{what}");
        assert!(verdict(t, &coin, S4 - 1).is_err(), "{what} (below the suite-4 height)");
    }
    // A public key with a trailing byte, or one byte short (an output
    // committed to that exact byte string): not a cold key.
    for (tag, bad_pk) in [(0x36u8, { let mut k = pk.clone(); k.push(0); k }), (0x37, pk[..pk.len() - 1].to_vec())] {
        let bcoin = fund(tag, 2 * SAT, &spk_of(&bad_pk));
        let mut t = unsigned(&[(bcoin.0, 0)], vec![out(2 * SAT - FEE, &[0x78; 20])]);
        t.inputs[0].script_sig = Transaction::build_script_sig(&sig, &bad_pk);
        let e = verdict(&t, &bcoin, S4).unwrap_err();
        assert!(e.contains("invalid signature") || e.contains("non-canonical"), "{e}");
    }
    // The signature of another digest (another output set) does not verify.
    let other = key_spend(c, &coin, vec![out(2 * SAT - FEE, &[0x7A; 20])]);
    let (other_sig, _) = witness_of(&other);
    assert_eq!(verdict(&other, &coin, S4), Ok(FEE), "control");
    let e = verdict(&with_witness(&tx, &other_sig, &pk), &coin, S4).unwrap_err();
    assert!(e.contains("invalid signature"), "{e}");
    // Each half alone from the other signature: both must verify.
    let mut mixed = other_sig[..split].to_vec();
    mixed.extend_from_slice(&sig[split..]);
    assert!(verdict(&with_witness(&tx, &mixed, &pk), &coin, S4).is_err(), "SLH-DSA half of another digest");
    let mut mixed = sig[..split].to_vec();
    mixed.extend_from_slice(&other_sig[split..]);
    assert!(verdict(&with_witness(&tx, &mixed, &pk), &coin, S4).is_err(), "Falcon half of another digest");
}

// ── Policy spends (multisig, trees) ──────────────────────────────────────────

/// A 2-of-3 over [hybrid, conservative, cold] spent by the hybrid key and the
/// cold key; a 1-of-2 [hybrid, cold] spent by the hybrid key ALONE. Wherever
/// suite 0x0004 is not valid both are invalid with the old verdict (the
/// revealed policy does not decode: `NotHybridKey` at the cold key's index,
/// as for a key of a suite no release knows), even the one no cold key
/// signs; from the height both are valid.
#[test]
fn policies_may_list_cold_keys_from_the_suite4_height() {
    let _h1 = activation::scoped_override(H1);
    let _h2 = activation::scoped_override_v2(H2);
    let k = hybrid(0x41);
    let v = conservative(0x42);
    let c = cold();
    let mixed = raw_policy(2, vec![k.pk.clone(), v.pk.clone(), c.pk.clone()]);
    let coin = fund(0x41, 5 * SAT, &mixed.script_pubkey());
    let tx = policy_spend(&mixed, &coin, &[(&k, 0), (c, 2)]);
    let either = raw_policy(1, vec![k.pk.clone(), c.pk.clone()]);
    let ecoin = fund(0x42, 5 * SAT, &either.script_pubkey());
    let etx = policy_spend(&either, &ecoin, &[(&k, 0)]);
    // The same two policies with the cold key relabelled suite 0x0005.
    let unknown_key = relabelled(&c.pk, 0x0005);
    let mixed5 = raw_policy(2, vec![k.pk.clone(), v.pk.clone(), unknown_key.clone()]);
    let coin5 = fund(0x43, 5 * SAT, &mixed5.script_pubkey());
    let mut tx5 = unsigned(&[(coin5.0, 0)], tx.outputs.clone());
    let signatures = policy::PolicyWitness::decode_under(&tx.inputs[0].script_sig, SuiteRules::COLD).unwrap().signatures;
    tx5.inputs[0].script_sig = policy::PolicyWitness { policy: mixed5, signatures }.encode();

    for (s4, h, valid) in [(NEVER, S4, false), (NEVER, 1_000_000, false), (S4, H2, false), (S4, S4 - 1, false),
                           (S4, S4, true), (S4, 1_000_000, true)] {
        let _s4 = activation_suite4::scoped_override(s4);
        for (t, coin_of, index) in [(&tx, &coin, 2), (&etx, &ecoin, 1)] {
            match verdict(t, coin_of, h) {
                Ok(fee) => {
                    assert!(valid, "suite 4 at {s4}, height {h}: accepted below the height");
                    assert_eq!(fee, POLICY_FEE);
                }
                Err(e) => {
                    assert!(!valid, "suite 4 at {s4}, height {h}: {e}");
                    assert!(e.contains(&format!("malformed policy witness at input 0: NotHybridKey({index})")),
                        "the old verdict: {e}");
                }
            }
        }
        // The unknown suite: the cold policy's verdict wherever the cold
        // suite is not valid, and still that verdict where it is.
        let unknown = verdict(&tx5, &coin5, h).expect_err("an unknown key suite is never a policy key");
        assert!(unknown.contains("malformed policy witness at input 0: NotHybridKey(2)"), "{unknown}");
        if !valid {
            assert_eq!(verdict(&tx, &coin, h).unwrap_err(), unknown, "suite 4 at {s4}, height {h}");
        }
    }

    let _s4 = activation_suite4::scoped_override(S4);
    // The PF-4 identity rule covers the new keys: a cold key is its own
    // identity (no second encoding), and listed twice it is refused.
    assert_eq!(policy::key_identity(&c.pk).as_ref(), c.pk.as_slice());
    let twice = raw_policy(1, vec![c.pk.clone(), c.pk.clone()]);
    let tcoin = fund(0x44, 5 * SAT, &twice.script_pubkey());
    let ttx = policy_spend(&twice, &tcoin, &[(&k, 0)]); // wrong signer on purpose: refused before any signature
    let e = verdict(&ttx, &tcoin, S4).unwrap_err();
    assert!(e.contains("DuplicateKey"), "{e}");
    // A cold key's raw body (no envelope) is not a policy key.
    let raw = raw_policy(1, vec![c.pk[crypto::SUITE_HEADER_LEN..].to_vec()]);
    let rcoin = fund(0x45, 5 * SAT, &raw.script_pubkey());
    let mut rtx = unsigned(&[(rcoin.0, 0)], vec![out(5 * SAT - POLICY_FEE, &[0x9A; 20])]);
    rtx.inputs[0].script_sig = policy::PolicyWitness { policy: raw.clone(), signatures: vec![(0, vec![0; 16])] }.encode();
    let e = verdict(&rtx, &rcoin, S4).unwrap_err();
    assert!(e.contains("NotHybridKey(0)"), "{e}");
    // Each signature is checked under its key's suite: the cold slot filled
    // with the hybrid key's or the conservative key's signature fails.
    for wrong_signer in [&k, &v] {
        let wrong = policy_spend(&mixed, &coin, &[(&k, 0), (wrong_signer, 2)]);
        let e = verdict(&wrong, &coin, S4).unwrap_err();
        assert!(e.contains("invalid signature by policy key 2"), "{e}");
    }
    // And the cold key's signature in the conservative slot.
    let cold_sig = policy::PolicyWitness::decode_under(&tx.inputs[0].script_sig, SuiteRules::COLD).unwrap().signatures[1].1.clone();
    let hybrid_sig = policy::PolicyWitness::decode_under(&tx.inputs[0].script_sig, SuiteRules::COLD).unwrap().signatures[0].1.clone();
    let mut swapped = tx.clone();
    swapped.inputs[0].script_sig = policy::PolicyWitness { policy: mixed.clone(), signatures: vec![(0, hybrid_sig), (1, cold_sig)] }.encode();
    let e = verdict(&swapped, &coin, S4).unwrap_err();
    assert!(e.contains("invalid signature by policy key 1") || e.contains("malformed policy witness"), "{e}");
}

/// The policy witness cap (`policy::MAX_POLICY_WITNESS_LEN`, also the wire
/// parser's `script_sig` cap) is NOT raised for suite 0x0004: a witness
/// holds three cold signatures and never four. A 3-of-3 over cold keys
/// spends; a witness with four cold-sized signatures is refused by the
/// decoder before any signature is verified, and the wire format cannot
/// carry it at all.
#[test]
fn a_policy_witness_holds_at_most_three_cold_signatures() {
    let _h1 = activation::scoped_override(H1);
    let _h2 = activation::scoped_override_v2(H2);
    let _s4 = activation_suite4::scoped_override(S4);
    let keys = cold_keys();
    let three = raw_policy(3, keys[..3].iter().map(|k| k.pk.clone()).collect());
    let coin = fund(0x46, 5 * SAT, &three.script_pubkey());
    let tx = policy_spend(&three, &coin, &[(&keys[0], 0), (&keys[1], 1), (&keys[2], 2)]);
    let witness_len = tx.inputs[0].script_sig.len();
    // 5 + policy (3 + 3 * (4 + 1,861) + 8) + 1 + 3 * (5 + signature): the
    // signature is 4 + 29,792 + a compact Falcon signature of 1,193..=1,462
    // bytes (about 1,270 in practice), so 98,594..=99,401 bytes.
    assert!((98_594..=99_401).contains(&witness_len), "{witness_len}");
    assert!(witness_len <= policy::MAX_POLICY_WITNESS_LEN);
    assert_eq!(verdict(&tx, &coin, S4), Ok(POLICY_FEE));
    assert!(verdict(&tx, &coin, S4 - 1).is_err());
    assert_eq!(Transaction::from_wire_bytes(&tx.to_wire_bytes(true)).unwrap().txid(), tx.txid());

    // Four: a 4-of-4 over cold keys. Its witness would be about 132 kB.
    let four = raw_policy(4, keys.iter().map(|k| k.pk.clone()).collect());
    let fcoin = fund(0x47, 5 * SAT, &four.script_pubkey());
    let mut signatures = policy::PolicyWitness::decode_under(&tx.inputs[0].script_sig, SuiteRules::COLD).unwrap().signatures;
    signatures.push((3, signatures[0].1.clone()));
    let mut ftx = unsigned(&[(fcoin.0, 0)], vec![out(5 * SAT - POLICY_FEE, &[0x9A; 20])]);
    ftx.inputs[0].script_sig = policy::PolicyWitness { policy: four.clone(), signatures }.encode();
    assert!(ftx.inputs[0].script_sig.len() > policy::MAX_POLICY_WITNESS_LEN);
    let e = verdict(&ftx, &fcoin, S4).unwrap_err();
    assert!(e.contains("TooLarge"), "{e}");
    assert!(Transaction::from_wire_bytes(&ftx.to_wire_bytes(true)).is_err(), "the wire parser's script_sig cap");
    // The tooling refuses to create such an output (it could never be
    // spent); three cold keys among more keys are fine when a quorum fits.
    assert!(policy::SpendPolicy::new_under(4, four.pubkeys.clone(), 0, 0, SuiteRules::COLD).is_err());
    assert!(policy::SpendPolicy::new_under(3, four.pubkeys.clone(), 0, 0, SuiteRules::COLD).is_ok());
    assert!(policy::SpendPolicy::new_under(3, three.pubkeys.clone(), 0, 0, SuiteRules::COLD).is_ok());
    assert!(policy::SpendPolicy::new_under(3, three.pubkeys.clone(), 0, 0, SuiteRules::HARDENING2).is_err(),
        "no cold key in a policy created under the earlier rules");
}

/// A policy-tree branch may list cold keys from the suite-4 height (branches
/// are active from the PoWit height).
#[test]
fn a_policy_tree_branch_with_cold_keys() {
    let _h1 = activation::scoped_override(H1);
    let _h2 = activation::scoped_override_v2(H2);
    let k = hybrid(0x51);
    let c = cold();
    let release = raw_policy(1, vec![c.pk.clone()]);
    let recovery = raw_policy(1, vec![k.pk.clone()]);
    let tree = policy::PolicyTree::new(vec![release.clone(), recovery]).unwrap();
    let coin = fund(0x51, 5 * SAT, &tree.script_pubkey());
    let mut tx = policy_spend(&release, &coin, &[(c, 0)]);
    let w = policy::PolicyWitness::decode_under(&tx.inputs[0].script_sig, SuiteRules::COLD).unwrap();
    tx.inputs[0].script_sig = policy::BranchWitness {
        n_branches: 2, index: 0, path: tree.path(0), branch: release, signatures: w.signatures,
    }.encode();
    let s4 = core::powit_height().max(H2) + 1;
    {
        let _s4 = activation_suite4::scoped_override(s4);
        let e = verdict(&tx, &coin, s4 - 1).unwrap_err();
        assert!(e.contains("NotHybridKey(0)"), "the old verdict: {e}");
        assert_eq!(verdict(&tx, &coin, s4), Ok(POLICY_FEE));
    }
    // Not scheduled (this process's default): the old verdict at every height.
    for h in [s4 - 1, s4, 1_000_000] {
        let e = verdict(&tx, &coin, h).unwrap_err();
        assert!(e.contains("NotHybridKey(0)"), "{h}: {e}");
    }
}

// ── The node: mempool, connect, templates, reorg connect, the cache ─────────

/// Mempool admission, block connect and the template apply the rule at the
/// height they decide for. Where the suite is not scheduled a cold spend is
/// REJECTED by admission as every unknown suite is (a non-canonical witness
/// under sighash v3) and invalid in a block. Where it is scheduled but the
/// next block is below the height, admission refuses it as relay POLICY (no
/// penalty: a peer one block ahead across the height relays it honestly; it
/// fails before any signature work) and it is invalid in a block. From the
/// height: admitted, mined by the template and connected.
#[test]
fn mempool_connect_and_template_follow_the_suite4_height() {
    let _h1 = activation::scoped_override(H1);
    let _h2 = activation::scoped_override_v2(1);
    let c = cold();
    let coin = fund(0x61, 2 * SAT, &c.spk);
    let tx = key_spend(c, &coin, vec![out(2 * SAT - FEE, &[0x62; 20])]);
    let genesis = mk_genesis(unix_now() - 10_000);
    let gh = genesis.block_hash();
    for (s4, valid) in [(NEVER, false), (2, false), (1, true)] {
        let _s4 = activation_suite4::scoped_override(s4);
        let n = node_with(&genesis, std::slice::from_ref(&coin));
        assert_eq!(next_height(&n), 1);
        match admit(&n, &tx) {
            Ok(_) => assert!(valid, "admitted below the suite-4 height ({s4})"),
            Err(AdmissionError::NonStandard(m)) => {
                assert!(!valid && s4 != NEVER, "{s4}: {m}");
                assert!(m.contains("cold"), "{m}");
            }
            Err(AdmissionError::Rejected(m)) => {
                assert_eq!(s4, NEVER, "{m}");
                assert!(m.contains("non-canonical signature encoding") && m.contains("bad-witness"), "{m}");
            }
            Err(e) => panic!("suite 4 at {s4}: {e:?}"),
        }
        // Connect: the block at height 1 carrying it.
        let b = child_where(&n, gh, vec![tx.clone()], |_| true);
        let connected = accept(&n, &b);
        assert_eq!(connected.is_ok(), valid, "connect, suite 4 at {s4}: {connected:?}");
        assert_eq!(spent(&n, &coin), valid);
    }
    // Templates: pooled for a block at the height, mined, connected.
    let _s4 = activation_suite4::scoped_override(1);
    let n = node_with(&genesis, std::slice::from_ref(&coin));
    let txid = admit(&n, &tx).expect("admitted at the suite-4 height");
    let reserve = template::miner_coinbase(u64::MAX, u64::MAX, vec![0xCB; 20]).actual_size();
    let tmpl = template::build_block_template(&n.dag, &n.store, &n.mempool, reserve).unwrap();
    assert!(tmpl.transactions.iter().any(|(t, _)| t.txid() == txid), "the template includes it");
    let cb = template::miner_coinbase(tmpl.height, tmpl.subsidy + tmpl.total_fees, vec![0xCB; 20]);
    let mut block = template::assemble_block(&tmpl, cb, unix_now()).expect("template self-check");
    while !block.validate_pow() {
        block.header.nonce += 1;
    }
    accept(&n, &block).expect("the template block is valid");
    assert!(spent(&n, &coin));
}

/// A template for a block below the suite-4 height leaves a pooled cold spend
/// out (pooled while the next block was at the height, e.g. after a reorg to
/// a shorter chain): the self-check applies the rule.
#[test]
fn a_template_below_the_suite4_height_skips_a_cold_spend() {
    let _h1 = activation::scoped_override(H1);
    let _h2 = activation::scoped_override_v2(1);
    let c = cold();
    let coin = fund(0x63, 2 * SAT, &c.spk);
    let tx = key_spend(c, &coin, vec![out(2 * SAT - FEE, &[0x64; 20])]);
    let n = node_with(&mk_genesis(unix_now() - 10_000), std::slice::from_ref(&coin));
    let txid = {
        let _s4 = activation_suite4::scoped_override(1);
        admit(&n, &tx).expect("pooled for a block at the suite-4 height")
    };
    for s4 in [2, NEVER] {
        let _s4 = activation_suite4::scoped_override(s4);
        let tmpl = template::build_block_template(&n.dag, &n.store, &n.mempool, template::EXTERNAL_COINBASE_RESERVE).unwrap();
        assert_eq!(tmpl.height, 1);
        assert!(!tmpl.transactions.iter().any(|(t, _)| t.txid() == txid), "skipped where suite 4 is at {s4}");
    }
}

/// Reorg connect runs the same rule: a fork block below S4 carrying a cold
/// spend is disqualified when its chain becomes heavier; a fork carrying it
/// at S4 wins the reorg.
#[test]
fn reorg_connect_applies_the_suite4_rule() {
    let _h1 = activation::scoped_override(H1);
    let _h2 = activation::scoped_override_v2(H2);
    let _s4 = activation_suite4::scoped_override(S4);
    let c = cold();
    let coin = fund(0x65, 2 * SAT, &c.spk);
    let tx = key_spend(c, &coin, vec![out(2 * SAT - FEE, &[0x66; 20])]);
    let n = node_with(&mk_genesis(unix_now() - 10_000), std::slice::from_ref(&coin));
    advance_to(&n, S4 - 2);
    let t = sel_tip(&n).unwrap();
    // Main chain: an empty block at S4 - 1.
    let x = child_where(&n, t, vec![], |h| h[0] >= 0xC0);
    let xh = x.block_hash();
    accept(&n, &x).unwrap();
    // Fork Y: the cold spend at S4 - 1 (invalid there); stored as a
    // fork-loser, then made heavier by Y2.
    let y = child_where(&n, t, vec![tx.clone()], |h| *h < xh);
    let yh = accept(&n, &y).expect("stored as a fork-loser, not validated yet");
    assert_eq!(applied_tip(&n), Some(xh));
    let y2 = child_where(&n, yh, vec![], |_| true);
    let err = accept(&n, &y2).unwrap_err();
    assert!(err.contains("invalid"), "{err}");
    assert_eq!(applied_tip(&n), Some(xh), "the invalid fork was disqualified on reorg connect");
    assert!(!spent(&n, &coin));
    // Fork Z: an empty block at S4 - 1, then the spend at S4, wins.
    let z = child_where(&n, t, vec![], |h| *h < xh);
    let zh = accept(&n, &z).unwrap();
    let z2 = child_where(&n, zh, vec![tx.clone()], |_| true);
    let z2h = accept(&n, &z2).expect("the spend at the suite-4 height");
    assert_eq!(applied_tip(&n), Some(z2h), "reorg to the fork carrying the valid spend");
    assert!(spent(&n, &coin));
}

/// The verified-signature cache never answers across the suite-4 height: a
/// cold spend verified (and cached) at S4 is invalid at S4 - 1 and where the
/// suite is not scheduled. The cache key carries the suite rules, so no
/// entry made under one set of rules answers under another.
#[test]
fn the_signature_cache_is_keyed_by_the_suite_rules() {
    let _h1 = activation::scoped_override(H1);
    let _h2 = activation::scoped_override_v2(H2);
    let c = cold();
    let coin = fund(0x67, 2 * SAT, &c.spk);
    let tx = key_spend(c, &coin, vec![out(2 * SAT - FEE, &[0x68; 20])]);
    let prevouts = std::slice::from_ref(&coin.2);
    {
        let _s4 = activation_suite4::scoped_override(S4);
        scripts(&tx, &coin, S4).expect("valid at the suite-4 height");
        assert!(admission::signatures_cached(&tx, prevouts, S4), "cached");
        assert!(!admission::signatures_cached(&tx, prevouts, S4 - 1), "not across the height");
        assert!(scripts(&tx, &coin, S4 - 1).is_err());
        {
            let _never = activation_suite4::scoped_override(NEVER);
            assert!(!admission::signatures_cached(&tx, prevouts, S4));
            assert!(scripts(&tx, &coin, S4).is_err(), "same height, not scheduled");
        }
        scripts(&tx, &coin, S4 + 1).expect("still valid in its own regime");
    }
    // The default gate: the cached entry does not answer.
    assert!(!admission::signatures_cached(&tx, prevouts, S4));
    assert!(scripts(&tx, &coin, S4).is_err());
    // A hybrid spend verified under the second hardening rules is verified
    // again (never answered from the cache) under the cold rules, and is
    // valid under both.
    let k = hybrid(0x69);
    let hcoin = fund(0x69, 2 * SAT, &k.spk);
    let htx = key_spend(&k, &hcoin, vec![out(2 * SAT - FEE, &[0x68; 20])]);
    let hprev = std::slice::from_ref(&hcoin.2);
    let _s4 = activation_suite4::scoped_override(S4);
    scripts(&htx, &hcoin, S4 - 1).expect("hybrid, second hardening rules");
    assert!(admission::signatures_cached(&htx, hprev, S4 - 1));
    assert!(!admission::signatures_cached(&htx, hprev, S4), "another rule set, another cache key");
    scripts(&htx, &hcoin, S4).expect("hybrid, cold rules");
    assert!(admission::signatures_cached(&htx, hprev, S4));
}

/// Relay pricing: a cold signature costs the measured multiple of a hybrid
/// verification in the gossip signature budget (relay tokens) where the
/// suite is scheduled; where it is not, it is priced as before (one token:
/// it is refused before any verification).
#[test]
fn the_relay_budget_prices_cold_signatures_by_verification_cost() {
    use gnb::mempool::relay;
    let _h1 = activation::scoped_override(H1);
    let _h2 = activation::scoped_override_v2(H2);
    let c = cold();
    let k = hybrid(0x6A);
    let ccoin = fund(0x6A, 2 * SAT, &c.spk);
    let hcoin = fund(0x6B, 2 * SAT, &k.spk);
    let ctx = key_spend(c, &ccoin, vec![out(2 * SAT - FEE, &[0x6B; 20])]);
    let htx = key_spend(&k, &hcoin, vec![out(2 * SAT - FEE, &[0x6B; 20])]);
    let (sig_c, _) = witness_of(&ctx);
    let (sig_h, _) = witness_of(&htx);
    let mixed = raw_policy(2, vec![k.pk.clone(), c.pk.clone()]);
    let pcoin = fund(0x6C, 5 * SAT, &mixed.script_pubkey());
    let mut p = unsigned(&[(pcoin.0, 0)], vec![out(5 * SAT - POLICY_FEE, &[0x6B; 20])]);
    p.inputs[0].script_sig = policy::PolicyWitness { policy: mixed, signatures: vec![(0, sig_h), (1, sig_c)] }.encode();

    // Not scheduled (the default): exactly the earlier pricing.
    assert_eq!(relay::input_signature_count(&ctx.inputs[0].script_sig), 1);
    assert_eq!(relay::input_verification_tokens(&htx.inputs[0].script_sig), 1);
    assert_eq!(relay::input_verification_tokens(&ctx.inputs[0].script_sig), 1);
    assert_eq!(relay::input_verification_tokens(&p.inputs[0].script_sig), 1, "not a policy witness of any known suite");

    let _s4 = activation_suite4::scoped_override(S4);
    assert!(relay::COLD_VERIFY_TOKENS > relay::CONSERVATIVE_VERIFY_TOKENS, "a cold check costs more than a conservative one");
    let cost = |t: &Transaction| relay::signature_gate_cost(t, t.to_wire_bytes(true).len(), S4, 0);
    assert_eq!(relay::input_signature_count(&ctx.inputs[0].script_sig), 1);
    assert_eq!(relay::input_verification_tokens(&htx.inputs[0].script_sig), 1);
    assert_eq!(relay::input_verification_tokens(&ctx.inputs[0].script_sig), relay::COLD_VERIFY_TOKENS);
    assert!(cost(&ctx) >= cost(&htx) - 1 + relay::COLD_VERIFY_TOKENS, "{} vs {}", cost(&ctx), cost(&htx));
    // A policy witness: per signature, by its suite.
    assert_eq!(relay::input_verification_tokens(&p.inputs[0].script_sig), 1 + relay::COLD_VERIFY_TOKENS);
    // The price never locks an honest transaction out: the most cold
    // signatures a standard transaction can hold (13 by size, in any mix of
    // key-hash and policy inputs), with the tokens for decoding and hashing
    // a transaction of the largest standard size twice over, cost less than
    // one connection's burst.
    let smallest_cold_signature = crypto::SUITE_HEADER_LEN + crypto::slhdsa::shake256s::SIGNATURE_LEN + 1_193;
    let most = gnb::mempool::MAX_TX_SIZE / smallest_cold_signature;
    assert_eq!(most, 13);
    let worst = most * relay::COLD_VERIFY_TOKENS + 2 * relay::bytes_tokens(2 * gnb::mempool::MAX_TX_SIZE);
    assert!(worst <= relay::SIG_BUDGET_BURST as usize, "{worst} tokens against a burst of {}", relay::SIG_BUDGET_BURST);
}

/// The assumed-valid path (`admission::check_input_scripts_without_signatures_at`,
/// which a block vouched for by the assumed-valid block runs instead of the
/// full input-script rule) applies the same witness rules of the block's
/// height: a cold spend is refused below the suite-4 height and where the
/// suite is not scheduled, and accepted from the height, exactly like the
/// full path.
#[test]
fn the_assumed_valid_path_follows_the_suite4_rule() {
    let _h1 = activation::scoped_override(H1);
    let _h2 = activation::scoped_override_v2(H2);
    let c = cold();
    let coin = fund(0x3a, 2 * SAT, &c.spk);
    let tx = key_spend(c, &coin, vec![out(2 * SAT - FEE, &[0x78; 20])]);
    let assumed = |h: u64| {
        admission::check_input_scripts_without_signatures_at(&tx, std::slice::from_ref(&coin.2), h, H1)
    };
    for h in [1, S4, 1_000_000] {
        assert!(assumed(h).is_err(), "not scheduled: the suite is unknown on the assumed path too ({h})");
        assert!(scripts(&tx, &coin, h).is_err());
    }
    let _s4 = activation_suite4::scoped_override(S4);
    assert!(assumed(S4 - 1).is_err(), "below the suite-4 height");
    assert!(scripts(&tx, &coin, S4 - 1).is_err());
    for h in [S4, S4 + 1, 1_000_000] {
        assert_eq!(assumed(h), Ok(()), "assumed path at {h}");
        assert_eq!(scripts(&tx, &coin, h), Ok(()), "full path at {h}");
    }
}

/// With the suite-4 gate open, every verdict on the other suites is the one
/// of the closed gate: hybrid and conservative spends, their policies, and
/// their refusals below the second hardening height.
#[test]
fn the_open_gate_changes_no_verdict_on_the_other_suites() {
    let _h1 = activation::scoped_override(H1);
    let _h2 = activation::scoped_override_v2(H2);
    let k = hybrid(0x71);
    let v = conservative(0x72);
    let hcoin = fund(0x71, 2 * SAT, &k.spk);
    let vcoin = fund(0x72, 2 * SAT, &v.spk);
    let htx = key_spend(&k, &hcoin, vec![out(2 * SAT - FEE, &[0x73; 20])]);
    let vtx = key_spend(&v, &vcoin, vec![out(2 * SAT - FEE, &[0x73; 20])]);
    let pol = raw_policy(1, vec![k.pk.clone(), v.pk.clone()]);
    let pcoin = fund(0x73, 5 * SAT, &pol.script_pubkey());
    let ptx = policy_spend(&pol, &pcoin, &[(&k, 0)]);
    // A suite-0x0002 (ML-DSA-65 only) labelled signature and a garbage one.
    let (hsig, hpk) = witness_of(&htx);
    let bad = with_witness(&htx, &relabelled(&hsig, 0x0002), &hpk);
    let heights = [1, H2 - 1, H2, S4 - 1, S4, S4 + 1, 1_000_000];
    let closed: Vec<_> = heights.iter()
        .map(|&h| (verdict(&htx, &hcoin, h), verdict(&vtx, &vcoin, h), verdict(&ptx, &pcoin, h), verdict(&bad, &hcoin, h),
                   format!("{:?}", admission::check_witnesses_for_next_block_at(&vtx, h, H1))))
        .collect();
    for s4 in [0, 1, S4, 1_000] {
        let _s4 = activation_suite4::scoped_override(s4);
        let open: Vec<_> = heights.iter()
            .map(|&h| (verdict(&htx, &hcoin, h), verdict(&vtx, &vcoin, h), verdict(&ptx, &pcoin, h), verdict(&bad, &hcoin, h),
                       format!("{:?}", admission::check_witnesses_for_next_block_at(&vtx, h, H1))))
            .collect();
        assert_eq!(open, closed, "suite 4 at {s4}");
    }
    // The control: these verdicts do differ across the second hardening
    // height (the comparison above is not vacuous).
    assert!(closed[1].1.is_err() && closed[2].1 == Ok(FEE));
    assert!(closed.iter().all(|c| c.0 == Ok(FEE)));
}

// ── The wallet: create, sign and spend, end to end ──────────────────────────

/// Build the template on the node's state, mine it and run it through the
/// real acceptance pipeline. Returns the template's transactions.
fn mine_template(n: &Node) -> Vec<Transaction> {
    let reserve = template::miner_coinbase(u64::MAX, u64::MAX, vec![0xCB; 20]).actual_size();
    let tmpl = template::build_block_template(&n.dag, &n.store, &n.mempool, reserve).unwrap();
    let cb = template::miner_coinbase(tmpl.height, tmpl.subsidy + tmpl.total_fees, vec![0xCB; 20]);
    let mut block = template::assemble_block(&tmpl, cb, unix_now()).expect("template self-check");
    while !block.validate_pow() {
        block.header.nonce += 1;
    }
    accept(n, &block).expect("the template block is valid");
    tmpl.transactions.into_iter().map(|(t, _)| t).collect()
}

/// The JSON-RPC methods the wallet send flow uses, served from the node's
/// state (as `fix_signatures::wallet_rpc`).
fn wallet_rpc<'a>(n: &'a Node, funds: &'a [Coin]) -> impl Fn(&str, &serde_json::Value) -> Result<serde_json::Value, String> + 'a {
    use serde_json::json;
    move |method: &str, params: &serde_json::Value| -> Result<serde_json::Value, String> {
        Ok(match method {
            "getdaginfo" => json!({
                "tip_height": tip_height(n),
                "next_block_height": admission::pool_next_height(&n.dag.read(), &n.store, &n.mempool),
            }),
            "getutxos" => json!({ "utxos": funds.iter().filter(|f| !spent(n, f)).map(|f| json!({
                "txid": hex::encode(f.0), "index": f.1, "value": f.2.value.to_string(),
                "script_pubkey": hex::encode(&f.2.script_pubkey) })).collect::<Vec<_>>() }),
            "getrawtransaction" => json!({ "error": "transaction body not available" }),
            "sendrawtransaction" => {
                let raw = hex::decode(params[0].as_str().unwrap()).unwrap();
                let tx = admission::decode_tx_strict(&raw)?;
                match admit(n, &tx) {
                    Ok(txid) => json!({ "txid": hex::encode(txid) }),
                    Err(e) => json!({ "error": e.to_string() }),
                }
            }
            _ => json!({ "error": "unknown method" }),
        })
    }
}

/// `gnb-cli send` / `gnb-wallet send` (`wallet::send::prepare_send`) with a
/// wallet key of each stronger suite, against an RPC backed by the node:
/// a cold key is refused by the wallet while the next block is below the
/// suite-4 height (nothing is signed or sent), and from the height its
/// payment passes admission, the template and the acceptance pipeline. The
/// change returns to the spending script (the form the ObenBlock fee rule
/// exempts), so the key, now public, is reused: the case
/// docs/DESIGN-suite-0004.md argues is safe with a hash-based half.
#[test]
fn the_wallet_send_flow_with_a_cold_key() {
    use gnb::wallet::payment::{FeeChoice, FeePolicy};
    use gnb::wallet::send;
    let _h1 = activation::scoped_override(H1);
    let _h2 = activation::scoped_override_v2(H2);
    let _s4 = activation_suite4::scoped_override(S4);
    let kp = gnb::wallet::generate_keypair_for_suite(false, KeySuite::Cold).expect("cold wallet key");
    assert_eq!(KeySuite::of_public_key(&kp.public_key), Some(KeySuite::Cold));
    let spk = kp.address_bytes();
    let f1 = fund(0xB0, 3 * SAT, &spk);
    let f2 = fund(0xB1, 3 * SAT, &spk);
    let funds = [f1.clone(), f2.clone()];
    let n = node_with(&mk_genesis(unix_now() - 10_000), &funds);
    let to = gnb::address::Address::from_hash([0xB2; 20], gnb::address::Network::Mainnet);
    let rpc = wallet_rpc(&n, &funds);
    let request = send::SendRequest {
        keypair: &kp, to: &to, amount: SAT, fee: FeeChoice::AUTO, fee_policy: FeePolicy::DEFAULT,
        require_verified_inputs: false, utxo_limit: 50,
    };

    // Next block below the suite-4 height: the wallet refuses, signs nothing.
    advance_to(&n, S4 - 2);
    assert_eq!(next_height(&n), S4 - 1);
    let refused = send::prepare_send(&rpc, &request).err().expect("refused below the suite-4 height");
    assert!(refused.to_string().contains("0x0004"), "{refused}");
    assert_eq!(n.mempool.size(), 0, "nothing was sent");

    // Next block at the height: signed (version 3), admitted, mined, connected.
    advance_to(&n, S4 - 1);
    assert_eq!(next_height(&n), S4);
    let prepared = send::prepare_send(&rpc, &request).expect("signed for the suite-4 height");
    let tx = &prepared.payment.tx;
    assert_eq!(tx.version, 3);
    assert!(prepared.payment.amounts_committed);
    let (sig, pk) = witness_of(tx);
    assert_eq!(pk, kp.public_key);
    assert_eq!(crypto::split_envelope(&sig).map(|(suite, _)| suite), Some(crypto::SUITE_COLD));
    // Same-script change: the second output returns to the spending script.
    assert_eq!(tx.outputs.len(), 2);
    assert!(tx.outputs.iter().any(|o| o.script_pubkey == spk), "change to the spent script");
    // The fee covers the consensus minimum of its real size.
    let size = tx.wire_size(true);
    assert!(size > 33_000 && size <= 33_238, "{size}");
    assert!(prepared.payment.fee >= core::tokenomics::min_tx_fee_sat(size), "fee {} for {size} bytes", prepared.payment.fee);
    send::broadcast(&rpc, &prepared).expect("admitted for the suite-4 height");
    assert_eq!(mine_template(&n).len(), 1);
    assert_eq!(tip_height(&n), S4);
    assert!(spent(&n, &f1) || spent(&n, &f2));

    // The change output (same script, key now public) spends again.
    let change_index = tx.outputs.iter().position(|o| o.script_pubkey == spk).unwrap() as u32;
    let change: Coin = (tx.txid(), change_index, tx.outputs[change_index as usize].clone());
    let funds = [f1.clone(), f2.clone(), change.clone()];
    let rpc = wallet_rpc(&n, &funds);
    let prepared = send::prepare_send(&rpc, &request).expect("a second payment from the reused address");
    send::broadcast(&rpc, &prepared).expect("admitted");
    assert_eq!(mine_template(&n).len(), 1);
    assert_eq!(tip_height(&n), S4 + 1);
}

// ── Measurement: a full block of cold inputs through block connect ──────────

/// The DoS bound of docs/CONSENSUS.md ("Suite 0x0004", "Cost"): the most cold
/// inputs the block size rule admits (30), in three standard-size
/// transactions, connected through the real pipeline; and the same block
/// size filled with hybrid inputs for comparison. Prints the wall time of
/// `accept_block` for each (every signature verified: nothing is cached).
///
/// ```text
/// cargo test --release -p gnb --test fix_suite4_cold -- --ignored --nocapture
/// ```
#[test]
#[ignore = "timing probe: prints the connect time of a full block of cold inputs (--release, --ignored --nocapture)"]
fn measure_a_full_block_of_cold_inputs_through_block_connect() {
    use std::time::Instant;
    let _h1 = activation::scoped_override(H1);
    let _h2 = activation::scoped_override_v2(1);
    let _s4 = activation_suite4::scoped_override(1);

    // `per_tx` inputs per transaction, each transaction paying `fee`.
    let build = |k: &Signer, tag0: u8, groups: &[usize], fee: u64| -> (Vec<Coin>, Vec<Transaction>) {
        let mut coins = Vec::new();
        let mut txs = Vec::new();
        let mut tag = tag0;
        for &inputs in groups {
            let mine: Vec<Coin> = (0..inputs).map(|i| ([tag, i as u8, 0x5E].repeat(11)[..32].try_into().unwrap(), 0, out(SAT, &k.spk))).collect();
            tag += 1;
            let mut tx = unsigned(&mine.iter().map(|c| (c.0, c.1)).collect::<Vec<_>>(),
                vec![out(inputs as u64 * SAT - fee, &[0x9B; 20])]);
            let prevouts: Vec<TxOutput> = mine.iter().map(|c| c.2.clone()).collect();
            let pre = SighashV3Precomputed::new(&tx, &prevouts).unwrap();
            for i in 0..inputs {
                let d = pre.digest(i, suite_of(&k.pk), core::node_chain_id()).unwrap();
                let sig = crypto::sign_bound(&k.sk, &d).expect("sign");
                tx.inputs[i].script_sig = Transaction::build_script_sig(&sig, &k.pk);
            }
            coins.extend(mine);
            txs.push(tx);
        }
        (coins, txs)
    };
    let genesis = mk_genesis(unix_now() - 10_000);
    let gh = genesis.block_hash();
    let k = hybrid(0x81);
    let started = Instant::now();
    let (cold_coins, cold_txs) = build(cold(), 0x10, &[12, 12, 6], 1_000_000);
    let signing = started.elapsed();
    let (hybrid_coins, hybrid_txs) = build(&k, 0x20, &[47, 47, 21], 1_000_000);
    for (name, coins, txs) in [("cold 0x0004", &cold_coins, &cold_txs), ("hybrid 0x0001", &hybrid_coins, &hybrid_txs)] {
        let n = node_with(&genesis, coins);
        let b = child_where(&n, gh, txs.clone(), |_| true);
        let size = b.wire_size();
        assert!(size <= core::MAX_BLOCK_SIZE, "{name}: {size}");
        for t in txs {
            assert!(t.wire_size(true) <= gnb::mempool::MAX_TX_SIZE, "{name}: a standard-size transaction");
        }
        let started = Instant::now();
        accept(&n, &b).expect("the full block is valid");
        let connect = started.elapsed();
        assert!(coins.iter().all(|c| spent(&n, c)));
        println!("{name}: {} inputs in {} transactions, block {size} bytes, accept_block {:.1} ms",
            coins.len(), txs.len(), connect.as_secs_f64() * 1e3);
    }
    println!("signing the 30 cold inputs took {:.1} s", signing.as_secs_f64());
    // One more cold input never fits: 31 of the smallest possible exceed the
    // block size rule on their own.
    let smallest_input = 32 + 4 + 3 + 8 + (4 + crypto::slhdsa::shake256s::SIGNATURE_LEN + 1_193) + crypto::COLD_PUBLIC_KEY_LEN + 4;
    assert!(31 * smallest_input > core::MAX_BLOCK_SIZE);
}
