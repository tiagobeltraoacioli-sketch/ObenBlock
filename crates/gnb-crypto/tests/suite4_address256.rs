//! Suite 0x0004 (cold: SLH-DSA-SHAKE-256s AND Falcon-1024) together with the
//! 256-bit single-key output form (`core::key_hash256`). Each has its own
//! activation gate (`core::activation_suite4`, `core::address256_activation`)
//! and came from its own package; this file is the evidence that the one
//! input-script rule that takes both gates
//! (`core::sighash::verify_tx_scripts_at_all_gates`) keeps them independent:
//!
//! * a cold key spends a coin of the 256-bit form exactly where BOTH gates
//!   are open, whichever opens first;
//! * one gate does not open the other's rule: the form's gate decides a
//!   hybrid key's spend of a 256-bit coin whatever the suite gate says, and
//!   the suite's gate decides a cold key's spend of a 20-byte coin whatever
//!   the form's gate says;
//! * with one gate at `NEVER` the verdict AND the error text are those of
//!   the single-gate form of the other package
//!   (`verify_tx_scripts_at_gates`, `verify_tx_scripts_with`), and with both
//!   at `NEVER` those of `verify_tx_scripts_at`, at every height tried. This
//!   also pins the argument order of the two thin forms: the heights of the
//!   two gates differ in every case.
//!
//! Real keys and real signatures; heights are arguments, no process-wide
//! state is read.

use std::sync::OnceLock;

use gnb_crypto::core::activation::NEVER;
use gnb_crypto::core::key_hash256::{self, script_for_public_key};
use gnb_crypto::core::sighash::{self, SighashV3Precomputed, TX_VERSION_V3};
use gnb_crypto::core::{ChainId, Transaction, TxInput, TxOutput};
use gnb_crypto::crypto::{self, KeySuite, SecretBytes};
use sha3::{Digest, Sha3_256};

const CHAIN: ChainId = ChainId::Mainnet;

/// The heights the rules are compared at: around both gates of every
/// schedule below, the genesis and the far future.
const HEIGHTS: [u64; 9] = [0, 199, 200, 201, 299, 300, 301, 1_000_000, u64::MAX - 1];

struct Signer {
    suite: KeySuite,
    pk: Vec<u8>,
    sk: SecretBytes,
}

fn signer(suite: KeySuite, seed: u8) -> Signer {
    let (pk, sk) = crypto::generate_keypair_from_seed_for_suite_secret(suite, &[seed; 32]).expect("a key");
    assert_eq!(KeySuite::of_public_key(&pk), Some(suite));
    Signer { suite, pk, sk }
}

/// One key of each suite, generated once (a cold key takes seconds in an
/// unoptimized build).
fn keys() -> &'static [Signer; 3] {
    static KEYS: OnceLock<[Signer; 3]> = OnceLock::new();
    KEYS.get_or_init(|| {
        [signer(KeySuite::Hybrid, 0xA1), signer(KeySuite::Conservative, 0xB3), signer(KeySuite::Cold, 0xC4)]
    })
}

fn hybrid() -> &'static Signer {
    &keys()[0]
}

fn conservative() -> &'static Signer {
    &keys()[1]
}

fn cold() -> &'static Signer {
    &keys()[2]
}

/// The 20-byte key-hash script of `pk`: the only single-key form before the
/// 256-bit one.
fn script160(pk: &[u8]) -> Vec<u8> {
    Sha3_256::digest(pk)[..20].to_vec()
}

/// The 256-bit single-key script of `pk`: `0x04 ‖ SHA3-256(enveloped key)`.
fn script256(pk: &[u8]) -> Vec<u8> {
    let script = script_for_public_key(pk).expect("an enveloped key");
    assert!(key_hash256::is_script(&script));
    assert_eq!(script.len(), key_hash256::KEY_HASH256_SPK_LEN);
    script
}

/// A version-3 transaction whose one input spends a coin locked by
/// `prev_script`, signed by `s` over the digest that commits to that script
/// and to the suite of the key.
fn spend(s: &Signer, prev_script: &[u8]) -> (Transaction, Vec<TxOutput>) {
    let prevouts = vec![TxOutput { value: 100_000_000, script_pubkey: prev_script.to_vec() }];
    let mut tx = Transaction {
        version: TX_VERSION_V3,
        inputs: vec![TxInput { prev_txid: [0x5A; 32], prev_index: 1, script_sig: vec![], sequence: u32::MAX }],
        outputs: vec![TxOutput { value: 90_000_000, script_pubkey: vec![0x77; 20] }],
        locktime: 0,
    };
    let pre = SighashV3Precomputed::new(&tx, &prevouts).unwrap();
    let digest = pre.digest(0, s.suite.id(), CHAIN).unwrap();
    let sig = crypto::sign_bound_checked(&s.sk, &s.pk, &digest).expect("a signature");
    tx.inputs[0].script_sig = Transaction::build_script_sig(&sig, &s.pk);
    (tx, prevouts)
}

/// The rule with both gates: the hardening upgrades from genesis, the cold
/// suite from `suite4`, the 256-bit form from `address256`.
fn both_gates(tx: &Transaction, prevouts: &[TxOutput], height: u64, suite4: u64, address256: u64) -> Result<(), String> {
    sighash::verify_tx_scripts_at_all_gates(tx, prevouts, CHAIN, height, 0, 0, suite4, address256).map(|_| ())
}

/// The single-gate form of the suite package: the 256-bit form does not exist.
fn suite_gate_only(tx: &Transaction, prevouts: &[TxOutput], height: u64, suite4: u64) -> Result<(), String> {
    sighash::verify_tx_scripts_at_gates(tx, prevouts, CHAIN, height, 0, 0, suite4).map(|_| ())
}

/// The single-gate form of the address package: the cold suite does not exist.
fn form_gate_only(tx: &Transaction, prevouts: &[TxOutput], height: u64, address256: u64) -> Result<(), String> {
    sighash::verify_tx_scripts_with(tx, prevouts, CHAIN, height, 0, 0, address256).map(|_| ())
}

/// The rule before either package.
fn neither_gate(tx: &Transaction, prevouts: &[TxOutput], height: u64) -> Result<(), String> {
    sighash::verify_tx_scripts_at(tx, prevouts, CHAIN, height, 0, 0).map(|_| ())
}

#[test]
fn a_cold_key_spends_a_256_bit_coin_only_where_both_gates_are_open() {
    let (tx, prevouts) = spend(cold(), &script256(&cold().pk));
    // The form first, the suite first, both at one height.
    for (suite4, address256) in [(300u64, 200u64), (200, 300), (250, 250)] {
        let open = suite4.max(address256);
        assert_eq!(both_gates(&tx, &prevouts, open, suite4, address256), Ok(()), "{suite4}/{address256}");
        assert_eq!(both_gates(&tx, &prevouts, open + 1, suite4, address256), Ok(()));
        assert_eq!(both_gates(&tx, &prevouts, u64::MAX - 1, suite4, address256), Ok(()));
        // One block below the later gate, at the earlier gate, at genesis.
        assert!(both_gates(&tx, &prevouts, open - 1, suite4, address256).is_err(), "{suite4}/{address256}");
        if suite4 != address256 {
            assert!(both_gates(&tx, &prevouts, suite4.min(address256), suite4, address256).is_err());
        }
        assert!(both_gates(&tx, &prevouts, 0, suite4, address256).is_err());
    }
    // One gate never opens: never valid, the other open from genesis.
    for height in HEIGHTS {
        assert!(both_gates(&tx, &prevouts, height, NEVER, 0).is_err(), "suite never, height {height}");
        assert!(both_gates(&tx, &prevouts, height, 0, NEVER).is_err(), "form never, height {height}");
        // Neither single-gate form accepts it at any height: each keeps the
        // other package's gate closed.
        assert!(suite_gate_only(&tx, &prevouts, height, 0).is_err(), "suite form, height {height}");
        assert!(form_gate_only(&tx, &prevouts, height, 0).is_err(), "address form, height {height}");
        assert!(neither_gate(&tx, &prevouts, height).is_err());
    }
}

#[test]
fn one_gate_does_not_open_the_rule_of_the_other() {
    // A hybrid key and a 256-bit coin: the form's gate (200) decides alone.
    let (tx, prevouts) = spend(hybrid(), &script256(&hybrid().pk));
    for suite4 in [0u64, 300, NEVER] {
        assert_eq!(both_gates(&tx, &prevouts, 200, suite4, 200), Ok(()), "suite gate {suite4}");
        assert!(both_gates(&tx, &prevouts, 199, suite4, 200).is_err(), "suite gate {suite4}");
        for height in HEIGHTS {
            assert_eq!(both_gates(&tx, &prevouts, height, suite4, 200), form_gate_only(&tx, &prevouts, height, 200),
                "suite gate {suite4}, height {height}");
            // The suite gate open from genesis opens no 256-bit coin.
            assert!(both_gates(&tx, &prevouts, height, suite4, NEVER).is_err());
        }
    }
    // A cold key and a 20-byte coin: the suite's gate (300) decides alone.
    let (tx, prevouts) = spend(cold(), &script160(&cold().pk));
    for address256 in [0u64, 200, NEVER] {
        assert_eq!(both_gates(&tx, &prevouts, 300, 300, address256), Ok(()), "form gate {address256}");
        assert!(both_gates(&tx, &prevouts, 299, 300, address256).is_err(), "form gate {address256}");
        for height in HEIGHTS {
            assert_eq!(both_gates(&tx, &prevouts, height, 300, address256), suite_gate_only(&tx, &prevouts, height, 300),
                "form gate {address256}, height {height}");
            // The form's gate open from genesis admits no cold witness.
            assert!(both_gates(&tx, &prevouts, height, NEVER, address256).is_err());
        }
    }
}

#[test]
fn with_a_gate_at_never_the_rule_is_that_of_the_single_gate_form() {
    let spends = [
        ("hybrid key, 20-byte coin", spend(hybrid(), &script160(&hybrid().pk))),
        ("hybrid key, 256-bit coin", spend(hybrid(), &script256(&hybrid().pk))),
        ("conservative key, 20-byte coin", spend(conservative(), &script160(&conservative().pk))),
        ("conservative key, 256-bit coin", spend(conservative(), &script256(&conservative().pk))),
        ("cold key, 20-byte coin", spend(cold(), &script160(&cold().pk))),
        ("cold key, 256-bit coin", spend(cold(), &script256(&cold().pk))),
    ];
    let mut accepted = 0;
    for (what, (tx, prevouts)) in &spends {
        for height in HEIGHTS {
            // Verdict and error text, not only acceptance.
            assert_eq!(both_gates(tx, prevouts, height, 300, NEVER), suite_gate_only(tx, prevouts, height, 300),
                "{what}, height {height}: the suite gate alone");
            assert_eq!(both_gates(tx, prevouts, height, NEVER, 200), form_gate_only(tx, prevouts, height, 200),
                "{what}, height {height}: the form's gate alone");
            assert_eq!(both_gates(tx, prevouts, height, NEVER, NEVER), neither_gate(tx, prevouts, height),
                "{what}, height {height}: neither gate");
            accepted += usize::from(both_gates(tx, prevouts, height, 300, 200).is_ok());
        }
    }
    // The comparison is not vacuous. With the suite from 300 and the form
    // from 200, of the nine heights: every one of the six spends is accepted
    // at the four from 300 on (24); the two 256-bit spends of the older
    // suites (hybrid, conservative) also at 200, 201 and 299 (6); the two
    // 20-byte spends of those suites also at 0, 199, 200, 201 and 299 (10).
    assert_eq!(accepted, 24 + 6 + 10);
}
