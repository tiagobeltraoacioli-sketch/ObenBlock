//! The locked founder allocation of the ObenBlock genesis ledger (owner
//! decision, 2026-12-22; docs/MONETARY-POLICY.md, "Founder allocation"), on
//! ObenBlock regtest, through the node's own code: the ledger a first boot
//! writes (`genesis_init`), the rules a block's transactions pass
//! (`blockval::validate_tx_inputs`, what the acceptance pipeline runs) and
//! mempool admission.
//!
//! * The ledger holds 36 founder tranches that sum to exactly 100,000 OBB
//!   (the remainder in the last one), and no other locked output: the team
//!   tranches and the former founder tranches are not in the set.
//! * No tranche is spendable before its height, by anyone, the founder key
//!   included: not in an earlier block, and not with a lower locktime.
//! * Each tranche is spendable from its height by the founder key of the
//!   network alone (on regtest the public test key of
//!   `vesting::OBB_REGTEST_FOUNDER_TEST_SEED`; on mainnet the key with hash
//!   e986db5149cff7499b282a048272a09aff0af4ff, whose tranches the unit tests
//!   of `core::vesting` cover).
//! * Nothing is spendable by the former founder key or by the former team
//!   keys (`crates/gnb-crypto/tests/vectors/vesting-former-20261025.json`), nor
//!   by any other key.
//! * Carry-over, founder and mining are exactly 1,000,000 OBB in base units.
//!
//! The chain id is process-wide: this binary is ObenBlock regtest.

mod fix_common;
use fix_common::*;

use std::sync::{Arc, OnceLock};

use gnb::address::Network;
use gnb::blockval::{self, SpendContext};
use gnb::coherence::ShieldedPool;
use gnb::consensus::GhostDAG;
use gnb::core::genesis::OBB_REGTEST_GENESIS_HASH;
use gnb::core::policy::{PolicyWitness, SpendPolicy};
use gnb::core::sighash::SighashVersion;
use gnb::core::vesting::{self, Tranche};
use gnb::core::{self, carryover, tokenomics, ChainId, Transaction, TxInput, TxOutput};
use gnb::crypto;
use gnb::mempool::admission::{self, AdmissionPolicy};
use gnb::mempool::Mempool;
use gnb::rpc::NodeState;
use gnb::storage::Storage;
use gnb::wallet::policy_spend::PolicySpend;
use gnb::{genesis_init, tip};
use parking_lot::RwLock;
use sha3::{Digest, Sha3_256};
use tokio::sync::broadcast;

/// The ledger of 2026-10-25, byte for byte (its SHA3-256 is the one GnB's
/// genesis text names): the former founder key and the 2-of-3 team keys.
const FORMER_SPEC: &str = include_str!("../../crates/gnb-crypto/tests/vectors/vesting-former-20261025.json");

fn regtest() {
    let _ = core::set_node_chain_id(ChainId::ObenBlockRegtest);
    assert_eq!(core::node_chain_id(), ChainId::ObenBlockRegtest, "one chain id per test binary");
}

/// The regtest founder key: public seed, so anyone holds the secret key.
fn founder() -> &'static Key {
    static K: OnceLock<Key> = OnceLock::new();
    K.get_or_init(|| {
        let (pk, sk) = crypto::generate_keypair_from_seed(vesting::OBB_REGTEST_FOUNDER_TEST_SEED).unwrap();
        let spk = Sha3_256::digest(&pk)[..20].to_vec();
        Key { pk, sk, spk }
    })
}

fn tranches() -> Vec<Tranche> {
    regtest();
    vesting::genesis_tranches().expect("the regtest founder key is set")
}

/// (former founder key, [team keys; 3], team threshold) of the former file.
fn former_keys() -> (Vec<u8>, Vec<Vec<u8>>, u8) {
    let v: serde_json::Value = serde_json::from_str(FORMER_SPEC).unwrap();
    let key = |x: &serde_json::Value| hex::decode(x.as_str().unwrap()).unwrap();
    let team: Vec<Vec<u8>> = v["team"]["pubkeys"].as_array().unwrap().iter().map(key).collect();
    (key(&v["founder"]), team, v["team"]["threshold"].as_u64().unwrap() as u8)
}

/// A spend of tranche `t` signed by `k` under `policy`, with `locktime`,
/// paying half the tranche to a key hash and the change back to the policy
/// (the consensus 1% fee on the amount sent is added by the builder).
fn spend(t: &Tranche, policy: &SpendPolicy, k: &Key, locktime: u32) -> Result<Transaction, String> {
    let mut s = PolicySpend::new(Network::Testnet, policy.clone(), &[(t.txid, t.vout, t.output.value)],
                                 vec![0x33; 20], t.output.value / 2, 0, locktime)?;
    assert_eq!(s.chain_id(), ChainId::ObenBlockRegtest);
    // The version of the height the spend is meant for (its locktime): on
    // ObenBlock every rule holds from height 0, so version 3 and sighash v3.
    s.tx.version = core::sighash::tx_version_for_height(u64::from(locktime), core::activation::hardening_activation_height());
    assert_eq!(s.tx.version, 3);
    s.sign_digest(&k.pk, |d, v| match v {
        SighashVersion::V2 => crypto::sign(&k.sk, d),
        SighashVersion::V3 => crypto::sign_bound(&k.sk, d),
    }.map_err(|e| format!("{e:?}")))?;
    s.finalize()
}

/// A spend of tranche `t` that reveals `policy` with made-up signatures (no
/// secret key of `policy` exists here), with `locktime`.
fn unsigned_reveal(t: &Tranche, policy: &SpendPolicy, signers: &[u8], locktime: u32) -> Transaction {
    let witness = PolicyWitness { policy: policy.clone(), signatures: signers.iter().map(|i| (*i, vec![0xAB; 64])).collect() };
    Transaction {
        version: core::sighash::tx_version_for_height(u64::from(locktime), core::activation::hardening_activation_height()),
        inputs: vec![TxInput { prev_txid: t.txid, prev_index: t.vout, script_sig: witness.encode(), sequence: u32::MAX }],
        outputs: vec![TxOutput { value: t.output.value / 2, script_pubkey: vec![0x33; 20] }],
        locktime,
    }
}

/// Judge `tx` as a transaction of a block at `height` against a UTXO set
/// that holds exactly the genesis tranches: every rule the acceptance
/// pipeline applies to a non-coinbase transaction.
fn judge(tx: &Transaction, ledger: &[Tranche], height: u64) -> Result<u64, String> {
    let utxo = |txid: &[u8; 32], vout: u32| -> Result<Option<TxOutput>, String> {
        Ok(ledger.iter().find(|t| &t.txid == txid && t.vout == vout).map(|t| t.output.clone()))
    };
    // The genesis ledger is confirmed at the genesis (height 0).
    let confirmed = |_: &[u8; 32]| -> Result<Option<u64>, String> { Ok(Some(0)) };
    blockval::validate_tx_inputs(tx, &utxo, None, &SpendContext { height, confirm_height: &confirmed })
}

#[test]
fn the_tranches_sum_to_exactly_the_founder_allocation() {
    let t = tranches();
    assert_eq!(t.len(), 36);
    assert_eq!(tokenomics::FOUNDER_ALLOCATION_SAT, 10_000_000_000_000, "100,000 OBB");
    assert_eq!(t.iter().map(|x| u128::from(x.output.value)).sum::<u128>(), 10_000_000_000_000);
    for x in &t[..35] {
        assert_eq!(x.output.value, 277_777_777_777, "tranche {}", x.k);
    }
    assert_eq!(t[35].output.value, 277_777_777_805, "the remainder is in the last tranche");
    // One year with nothing, then one tranche a month for three years.
    for (i, x) in t.iter().enumerate() {
        assert_eq!(x.k as usize, i + 1);
        assert_eq!(x.unlock_height, 1_051_200 + (i as u64 + 1) * 87_600);
        assert_eq!(u64::from(x.policy.after), x.unlock_height, "an absolute timelock");
        assert_eq!(x.policy.older, 0);
        assert_eq!((x.policy.threshold, x.policy.pubkeys.len()), (1, 1));
        assert_eq!(x.policy.pubkeys[0], founder().pk, "the founder key of the network, alone");
        assert_eq!(Sha3_256::digest(&x.policy.pubkeys[0])[..20], vesting::founder_key_hash(ChainId::ObenBlockRegtest));
    }
    assert_eq!((t[0].unlock_height, t[35].unlock_height), (1_138_800, 4_204_800));
}

/// Allocations plus mining: exactly 1,000,000 OBB, in base units, and what
/// the ledger and the schedule can ever issue stays below it.
#[test]
fn allocations_plus_mining_are_exactly_one_million_obb() {
    regtest();
    const OBB: u64 = 100_000_000;
    assert_eq!(tokenomics::CARRYOVER_ALLOCATION_SAT, 180_000 * OBB);
    assert_eq!(tokenomics::FOUNDER_ALLOCATION_SAT, 100_000 * OBB);
    assert_eq!(tokenomics::MINING_ALLOCATION_SAT, 720_000 * OBB);
    assert_eq!(tokenomics::CARRYOVER_ALLOCATION_SAT + tokenomics::FOUNDER_ALLOCATION_SAT + tokenomics::MINING_ALLOCATION_SAT,
               100_000_000_000_000);
    assert_eq!(tokenomics::MAX_SUPPLY_SAT, 100_000_000_000_000);
    let locked: u64 = tranches().iter().map(|t| t.output.value).sum();
    let issued = carryover::CARRYOVER_CONVERTED_TOTAL_SAT + locked + tokenomics::issued_through_sat(u64::MAX);
    assert_eq!(issued, 17_999_999_835_393 + 10_000_000_000_000 + 71_999_933_953_557);
    assert_eq!(issued, 99_999_933_788_950);
    assert!(issued < tokenomics::MAX_SUPPLY_SAT);
    // The audit's genesis ledger is the carry-over plus the founder
    // allocation, and nothing else.
    let ledger = gnb::storage::utxo_audit::GenesisLedger::NETWORK;
    assert_eq!((ledger.carryover_sat, ledger.locked_sat), (17_999_999_835_393, 10_000_000_000_000));
}

/// Every tranche, judged by the rules of a block: refused one block before
/// its height and with any lower locktime, accepted at its height and
/// later, for the founder key.
#[test]
fn no_tranche_is_spendable_before_its_height_and_each_is_after_it() {
    let ledger = tranches();
    let k = founder();
    for t in &ledger {
        let unlock = t.unlock_height;
        let at = u32::try_from(unlock).unwrap();
        // The wallet's builder refuses a locktime below the timelock.
        let why = spend(t, &t.policy, k, at - 1).unwrap_err();
        assert!(why.contains(&format!("time-locked until height {unlock}")), "tranche {}: {why}", t.k);
        let tx = spend(t, &t.policy, k, at).expect("signed by the founder key");
        // One block early: the transaction is not final yet.
        let why = judge(&tx, &ledger, unlock - 1).unwrap_err();
        assert_eq!(why, format!("non-final: locktime {unlock} > block height {}", unlock - 1), "tranche {}", t.k);
        // At its height and after it: valid, and it pays the 1% fee.
        let fee = judge(&tx, &ledger, unlock).unwrap_or_else(|e| panic!("tranche {} at its height: {e}", t.k));
        assert!(fee >= t.output.value / 2 / 100, "tranche {}: fee {fee}", t.k);
        judge(&tx, &ledger, unlock + 1).unwrap_or_else(|e| panic!("tranche {} one block later: {e}", t.k));
        // The same signed spend with a locktime that an earlier block
        // admits: the absolute timelock refuses it, even at its height.
        // (The signature commits to the locktime, so the timelock rule is
        // what answers: it is checked before the signatures.)
        for (locktime, height) in [(at - 1, unlock - 1), (at - 1, unlock), (0, unlock), (0, 1), (1, 1)] {
            let mut early = tx.clone();
            early.locktime = locktime;
            let why = judge(&early, &ledger, height).unwrap_err();
            assert_eq!(why, format!("input 0: absolute timelock: locktime {locktime} < {unlock}"),
                       "tranche {} locktime {locktime} height {height}", t.k);
        }
    }
    // The first year: nothing at all, whatever the tranche.
    let last_locked_block = 1_138_799;
    for t in &ledger {
        let tx = spend(t, &t.policy, k, u32::try_from(t.unlock_height).unwrap()).unwrap();
        assert!(judge(&tx, &ledger, last_locked_block).is_err(), "tranche {} during the cliff", t.k);
        assert!(judge(&tx, &ledger, 1_051_200).is_err(), "tranche {} at the end of the first year", t.k);
    }
}

/// After its height a tranche answers to the founder key only: not to the
/// former founder key, not to the former team keys, not to any other key,
/// and not to a signature of another key under the real policy.
#[test]
fn nothing_is_spendable_by_the_former_keys_or_by_any_other_key() {
    let ledger = tranches();
    let (former_founder, team, threshold) = former_keys();
    assert_eq!((team.len(), threshold), (3, 2), "the former team was a 2-of-3");
    assert_eq!(hex::encode(&Sha3_256::digest(&former_founder)[..20]), "52273b58c1032291d562f582c413bbf05efabcdd");
    assert_ne!(former_founder, founder().pk);
    let stranger = key();
    for t in [&ledger[0], &ledger[17], &ledger[35]] {
        let unlock = t.unlock_height;
        let at = u32::try_from(unlock).unwrap();
        // The former founder's own policy for this height, and the team's:
        // neither is the script of the tranche (or of any tranche).
        let former = SpendPolicy::new(1, vec![former_founder.clone()], at, 0).unwrap();
        let former_team = SpendPolicy::new(threshold, team.clone(), at, 0).unwrap();
        for (who, policy, signers) in [("former founder", &former, &[0u8][..]), ("former team", &former_team, &[0u8, 1][..])] {
            assert!(ledger.iter().all(|x| x.output.script_pubkey != policy.script_pubkey()), "{who}");
            let tx = unsigned_reveal(t, policy, signers, at);
            let why = judge(&tx, &ledger, unlock).unwrap_err();
            assert_eq!(why, "policy does not match the output at input 0", "{who}, tranche {}", t.k);
            // Without the timelock either.
            let open = SpendPolicy::new(policy.threshold, policy.pubkeys.clone(), 0, 0).unwrap();
            let why = judge(&unsigned_reveal(t, &open, signers, at), &ledger, unlock).unwrap_err();
            assert_eq!(why, "policy does not match the output at input 0", "{who}, tranche {}", t.k);
        }
        // Another key with its own correctly signed 1-of-1 policy.
        let own = SpendPolicy::new(1, vec![stranger.pk.clone()], at, 0).unwrap();
        let why = judge(&spend(t, &own, &stranger, at).unwrap(), &ledger, unlock).unwrap_err();
        assert_eq!(why, "policy does not match the output at input 0", "a stranger, tranche {}", t.k);
        // The real policy, signed by another key in the founder's slot.
        let mut forged = spend(t, &t.policy, founder(), at).unwrap();
        let other = spend(t, &own, &stranger, at).unwrap();
        let mut w = PolicyWitness::decode(&forged.inputs[0].script_sig).expect("a policy witness");
        let theirs = PolicyWitness::decode(&other.inputs[0].script_sig).unwrap();
        w.signatures = vec![(0, theirs.signatures[0].1.clone())];
        forged.inputs[0].script_sig = w.encode();
        let why = judge(&forged, &ledger, unlock).unwrap_err();
        assert!(!why.is_empty() && !why.contains("timelock") && !why.contains("non-final"),
                "tranche {}: refused for the signature: {why}", t.k);
        // And the founder's own spend of it is valid (the control).
        judge(&spend(t, &t.policy, founder(), at).unwrap(), &ledger, unlock).expect("the founder key spends it");
    }
}

/// ObenBlock MAINNET. Since 2026-12-22 the key file of the mainnet ledger
/// holds the founder public key: the full key of the owner's address, as the
/// owner's own transfer on the Bloch L1 published it (ML-DSA-65 then
/// Falcon-1024, 3,745 bytes, no suite header: a key from before the suite
/// envelope, like the keys of the Genesis-3 carry-over). The 36 locked
/// outputs are built from it and commit to it, and they are exactly the
/// founder allocation of the split 180,000 / 100,000 locked / 720,000 mined.
///
/// No secret key of it exists here. That the owner's keystore opens and
/// signs for this key is the owner's offline `keycheck`, on the final
/// binary, before the genesis.
#[test]
fn the_mainnet_founder_tranches_are_built_from_the_owner_key() {
    regtest();
    let id = ChainId::ObenBlockMainnet;
    assert!(!vesting::founder_key_pending(id), "the mainnet founder public key is set");
    let ledger = vesting::genesis_tranches_for(id).expect("the mainnet key file holds the founder key");
    assert_eq!(ledger.len(), 36);
    let key = ledger[0].policy.pubkeys[0].clone();
    assert_eq!(key.len(), 3_745, "the raw hybrid key the Bloch L1 transaction published");
    assert!(crypto::is_hybrid_public_key(&key));
    assert_eq!(hex::encode(Sha3_256::digest(&key)), "e986db5149cff7499b282a048272a09aff0af4ff40179cf4d9c1a6899987dbd5");
    assert_eq!(Sha3_256::digest(&key)[..20], vesting::OBB_MAINNET_FOUNDER_KEY_HASH);
    assert_eq!(vesting::founder_key_hash(id), vesting::OBB_MAINNET_FOUNDER_KEY_HASH);
    // The key file is that key and nothing else.
    let file: serde_json::Value = serde_json::from_str(vesting::founder_spec(id)).unwrap();
    assert_eq!(file, serde_json::json!({ "founder": hex::encode(&key) }));

    let mut sum = 0u64;
    for (i, t) in ledger.iter().enumerate() {
        let k = i as u32 + 1;
        assert_eq!((t.k, t.vout), (k, 0));
        assert_eq!(t.unlock_height, 1_051_200 + u64::from(k) * 87_600, "one year with nothing, then one tranche a month");
        assert_eq!((t.policy.threshold, t.policy.pubkeys.len(), u64::from(t.policy.after), t.policy.older),
                   (1, 1, t.unlock_height, 0), "tranche {k}");
        assert_eq!(t.policy.pubkeys[0], key, "the owner key, alone, in every tranche");
        // The locked output commits to that key under that height.
        let want = SpendPolicy::new(1, vec![key.clone()], u32::try_from(t.unlock_height).unwrap(), 0).unwrap();
        assert_eq!(t.output.script_pubkey, want.script_pubkey(), "tranche {k}");
        assert_eq!(t.output.script_pubkey, t.policy.script_pubkey(), "tranche {k}");
        assert_eq!(t.output.value, if k < 36 { 277_777_777_777 } else { 277_777_777_805 }, "tranche {k}");
        sum += t.output.value;
    }
    // The split, to the base unit.
    const OBB: u64 = 100_000_000;
    assert_eq!(sum, 100_000 * OBB, "the founder allocation");
    assert_eq!(sum, tokenomics::FOUNDER_ALLOCATION_SAT);
    assert_eq!((tokenomics::CARRYOVER_ALLOCATION_SAT, tokenomics::MINING_ALLOCATION_SAT), (180_000 * OBB, 720_000 * OBB));
    assert_eq!(tokenomics::CARRYOVER_ALLOCATION_SAT + sum + tokenomics::MINING_ALLOCATION_SAT, tokenomics::MAX_SUPPLY_SAT);
    assert_eq!(tokenomics::MAX_SUPPLY_SAT, 1_000_000 * OBB);
    assert_eq!(carryover::CARRYOVER_CONVERTED_TOTAL_SAT + sum + tokenomics::issued_through_sat(u64::MAX), 99_999_933_788_950);

    // 36 outpoints of their own: none is an outpoint or a script of the
    // regtest ledger, whose key anyone holds.
    let regtest_ledger = tranches();
    let mut ids: Vec<[u8; 32]> = ledger.iter().map(|t| t.txid).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 36);
    for t in &ledger {
        assert!(regtest_ledger.iter().all(|r| r.txid != t.txid && r.output.script_pubkey != t.output.script_pubkey), "tranche {}", t.k);
    }
    // It is not a former key and not the regtest test key.
    let (former_founder, team, _) = former_keys();
    assert!(key != former_founder && !team.contains(&key) && key != founder().pk);

    for t in [&ledger[0], &ledger[17], &ledger[35]] {
        let unlock = t.unlock_height;
        let at = u32::try_from(unlock).unwrap();
        // The real policy revealed with made-up signatures: one block early
        // it is not final; at its height it is refused for the signature.
        let tx = unsigned_reveal(t, &t.policy, &[0], at);
        assert_eq!(judge(&tx, &ledger, unlock - 1).unwrap_err(),
                   format!("non-final: locktime {unlock} > block height {}", unlock - 1), "tranche {}", t.k);
        let why = judge(&tx, &ledger, unlock).unwrap_err();
        assert!(!why.contains("timelock") && !why.contains("non-final") && !why.contains("does not match"),
                "tranche {}: refused for the signature: {why}", t.k);
        // A key anyone holds (the regtest founder key), correctly signed
        // under its own policy: not the script of the tranche.
        let own = SpendPolicy::new(1, vec![founder().pk.clone()], at, 0).unwrap();
        let why = judge(&spend(t, &own, founder(), at).unwrap(), &ledger, unlock).unwrap_err();
        assert_eq!(why, "policy does not match the output at input 0", "tranche {}", t.k);
    }
}

/// The founder key is a key from before the suite envelope, so the mainnet
/// tranches name a RAW public key in their policy, where every other policy
/// in these tests names an enveloped one. The same construction, with a raw
/// TEST key whose secret key is known: the pre-envelope keystore fixture
/// (published password, KEYSTORE-FIXTURES.md; a synthetic file in the layout
/// of a Bloch build before the envelope). Opened by the wallet library, it
/// signs the spend of a tranche through the wallet's own builder, and the
/// block rules and the relay rules accept the spend at its height and not
/// before. So an allocation locked to a raw key is not frozen.
///
/// It also shows that the two encodings of one key are two different policy
/// keys: the enveloped copy does not open a tranche locked to the raw key.
#[test]
fn a_tranche_locked_to_a_raw_key_is_spent_by_its_pre_envelope_keystore() {
    regtest();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crates/gnb-crypto/tests/vectors/keystore-fixtures/keystore-v2-pre-envelope.json");
    let kp = gnb::wallet::Keypair::load_encrypted_on(&path, "Correct-Horse-9-battery", Network::Mainnet)
        .expect("the pre-envelope fixture opens (reading it changes nothing)");
    assert_eq!(kp.public_key.len(), 3_745, "a raw public key, as the founder key is");
    assert_eq!(hex::encode(&Sha3_256::digest(&kp.public_key)[..20]), "a6697d0a50b32bc5a69236d060952af33acbba72");
    let ledger = vesting::tranches(&kp.public_key).expect("a raw hybrid key is a policy key");
    assert_eq!(ledger.len(), 36);
    assert_eq!(ledger.iter().map(|t| t.output.value).sum::<u64>(), tokenomics::FOUNDER_ALLOCATION_SAT);

    let enveloped = [&[0xb1u8, 0x0c, 0x01, 0x00][..], &kp.public_key[..]].concat();
    assert!(crypto::is_hybrid_public_key(&enveloped));
    let spend_as = |t: &Tranche, policy: &SpendPolicy, signer: &[u8], locktime: u32| -> Result<Transaction, String> {
        let mut s = PolicySpend::new(Network::Testnet, policy.clone(), &[(t.txid, t.vout, t.output.value)],
                                     vec![0x33; 20], t.output.value / 2, 0, locktime)?;
        s.tx.version = core::sighash::tx_version_for_height(u64::from(locktime), core::activation::hardening_activation_height());
        assert_eq!(s.tx.version, 3);
        s.sign_digest(signer, |d, v| kp.sign_tx_digest(d, v))?;
        s.finalize()
    };
    for t in [&ledger[0], &ledger[17], &ledger[35]] {
        let unlock = t.unlock_height;
        let at = u32::try_from(unlock).unwrap();
        assert_eq!(t.policy.pubkeys, vec![kp.public_key.clone()]);
        let why = spend_as(t, &t.policy, &kp.public_key, at - 1).unwrap_err();
        assert!(why.contains(&format!("time-locked until height {unlock}")), "tranche {}: {why}", t.k);
        let tx = spend_as(t, &t.policy, &kp.public_key, at).unwrap_or_else(|e| panic!("tranche {}: signed by the raw key: {e}", t.k));
        assert_eq!(judge(&tx, &ledger, unlock - 1).unwrap_err(),
                   format!("non-final: locktime {unlock} > block height {}", unlock - 1), "tranche {}", t.k);
        let fee = judge(&tx, &ledger, unlock).unwrap_or_else(|e| panic!("tranche {} at its height: {e}", t.k));
        assert!(fee >= t.output.value / 2 / 100, "tranche {}: fee {fee}", t.k);
        judge(&tx, &ledger, unlock + 1).unwrap_or_else(|e| panic!("tranche {} one block later: {e}", t.k));
        // Relay: the witness is standard.
        admission::check_standard_witnesses(&tx).unwrap_or_else(|e| panic!("tranche {}: not relayed: {e}", t.k));

        // The enveloped copy of the same key is another policy key: its
        // policy is not the script, and the builder does not take it as a
        // signer of the raw policy.
        let other = SpendPolicy::new(1, vec![enveloped.clone()], at, 0).unwrap();
        assert_ne!(other.script_pubkey(), t.output.script_pubkey);
        let why = judge(&spend_as(t, &other, &enveloped, at).unwrap(), &ledger, unlock).unwrap_err();
        assert_eq!(why, "policy does not match the output at input 0", "tranche {}", t.k);
        assert!(spend_as(t, &t.policy, &enveloped, at).is_err(), "tranche {}: the enveloped copy signed a raw policy", t.k);
    }
}

/// The open blockers of the ObenBlock mainnet genesis, as this test expects
/// them. The list in the source is `genesis::OBB_MAINNET_GENESIS_BLOCKERS`;
/// an entry is removed there and here in the commit that closes it, so that
/// emptying the list is a change in a test as well as in the list.
const OPEN_MAINNET_GENESIS_BLOCKERS: [&str; 8] = [
    "base-fee-rule-r0",
    "bridge-vault-set",
    "growth-cap-floor",
    "handoff-rule",
    "activation-mechanism",
    "mainnet-launch-bits",
    "owner-keycheck",
    "second-design-review",
];

/// `gnb-mine-genesis`: the regtest genesis in the tree is what the tool
/// finds with one thread (the smallest nonce), and the tool refuses the
/// ObenBlock mainnet genesis while the founder public key is pending.
/// The key was written on 2026-12-22. For a few hours nothing refused the
/// search of the mainnet genesis; since the successor latch the tool
/// refuses it while a blocker is open, and names each one. What keeps a
/// mainnet node from starting is still the launch placeholder genesis.
#[test]
fn the_genesis_miner_follows_the_founder_key() {
    use gnb::core::genesis::{self, OBB_REGTEST_GENESIS_NONCE};
    let exe = env!("CARGO_BIN_EXE_gnb-mine-genesis");
    let run = |args: &[&str]| std::process::Command::new(exe).args(args).output().expect("gnb-mine-genesis runs");
    let out = run(&["--chain", "obenblock", "--regtest", "--threads", "1"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}{}", String::from_utf8_lossy(&out.stderr));
    assert!(text.contains(&format!("pub const OBB_REGTEST_GENESIS_NONCE: u64 = {OBB_REGTEST_GENESIS_NONCE};")), "{text}");
    assert!(text.contains(&format!("genesis block id (raw digest): {}", hex::encode(OBB_REGTEST_GENESIS_HASH))), "{text}");
    assert!(text.contains(&format!("key hash {}", hex::encode(vesting::founder_key_hash(ChainId::ObenBlockRegtest)))), "{text}");
    assert!(!text.contains("REHEARSAL"));

    if vesting::founder_key_pending(ChainId::ObenBlockMainnet) {
        let out = run(&["--chain", "obenblock", "--timestamp", "1792281600", "--threads", "1"]);
        let (text, err) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(2), "{text}{err}");
        assert!(err.contains(vesting::FOUNDER_KEY_PENDING) && err.contains("--rehearsal") && err.contains("gnb-cli --chain obenblock --mainnet pubkey <keystore.json>"), "{err}");
        assert!(!text.contains("genesis search") && !text.contains("Found in"), "nothing was searched: {text}");
        assert!(genesis::launch_refusal(ChainId::ObenBlockMainnet).is_some());
    } else {
        // The key is set (2026-12-22). The successor of that latch: the
        // search of the mainnet genesis is refused while the list of open
        // blockers in the source is not empty
        // (`genesis::OBB_MAINNET_GENESIS_BLOCKERS`), and the refusal names
        // every entry. The wait is bounded: a miner that nothing refuses
        // starts 2^32 SHA-256d, and is stopped here.
        let mut child = std::process::Command::new(exe)
            .args(["--chain", "obenblock", "--timestamp", "1792281600", "--threads", "1"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("gnb-mine-genesis runs");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while child.try_wait().unwrap().is_none() {
            if std::time::Instant::now() >= deadline {
                child.kill().unwrap();
                let _ = child.wait();
                panic!("the search of the mainnet genesis started: nothing refused it");
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let out = child.wait_with_output().unwrap();
        let (text, err) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(2), "{text}{err}");
        for name in OPEN_MAINNET_GENESIS_BLOCKERS {
            assert!(err.contains(&format!("[{name}]")), "the refusal names {name}: {err}");
        }
        assert!(err.contains("OBB_MAINNET_GENESIS_BLOCKERS") && err.contains("--rehearsal"), "{err}");
        // The names expected here are the list in the source, no more and no less.
        let listed: Vec<&str> = genesis::genesis_blockers(ChainId::ObenBlockMainnet).iter().map(|b| b.name).collect();
        assert_eq!(listed, OPEN_MAINNET_GENESIS_BLOCKERS);
        assert!(genesis::genesis_blockers(ChainId::ObenBlockRegtest).is_empty());
        assert!(!err.contains(vesting::FOUNDER_KEY_PENDING), "the key is not what is missing: {err}");
        assert!(!text.contains("genesis search") && !text.contains("Found in"), "nothing was searched: {text}");
        // A node is still refused by the launch placeholder, as before.
        assert!(genesis::launch_refusal(ChainId::ObenBlockMainnet).is_some());
    }
    // GnB has no rehearsal.
    let out = run(&["--rehearsal"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--rehearsal is an ObenBlock option"));
}

fn snapshot() -> Vec<u8> {
    let gz = concat!(env!("CARGO_MANIFEST_DIR"), "/../genesis/bloch-g3-carryover.tsv.gz");
    let out = std::process::Command::new("gzip").args(["-dc", gz]).output().expect("gzip");
    assert!(out.status.success(), "gunzip the shipped snapshot");
    out.stdout
}

/// A first boot on regtest: the ledger in the data directory is the 36
/// founder tranches (and the carry-over), the outputs of the former ledger
/// are not there, and the live node refuses to relay a founder spend now.
#[test]
fn a_first_boot_writes_the_founder_tranches_and_no_former_output() {
    regtest();
    let tmp = tempfile::TempDir::new().unwrap();
    let store = Arc::new(Storage::open(&tmp.path().join("db")).unwrap());
    let dag = Arc::new(RwLock::new(GhostDAG::with_default_k()));
    assert_eq!(genesis_init::initialise(&store, &dag, &snapshot()), Ok(OBB_REGTEST_GENESIS_HASH));
    let (tip_tx, _) = broadcast::channel::<tip::TipChanged>(64);
    let n = Node {
        path: tmp.path().join("db"), _tmp: tmp, dag, store,
        mempool: Arc::new(Mempool::new()), node_state: Arc::new(RwLock::new(NodeState::default())),
        shielded: Arc::new(RwLock::new(ShieldedPool::new())), tip_tx,
    };
    let ledger = tranches();
    let mut locked = 0u64;
    for t in &ledger {
        let o = n.store.get_utxo(&t.txid, t.vout).unwrap().expect("founder tranche in the set");
        assert_eq!((o.value, &o.script_pubkey), (t.output.value, &t.output.script_pubkey));
        assert!(n.store.is_genesis_ledger_txid(&t.txid).unwrap());
        locked += o.value;
    }
    assert_eq!(locked, tokenomics::FOUNDER_ALLOCATION_SAT);
    assert_eq!(n.store.get_meta("vesting_sha3").unwrap().unwrap(), vesting::spec_sha3(ChainId::ObenBlockRegtest).to_vec());

    // The outputs of the ledger of 2026-10-25 (former founder key, team
    // 2-of-3; `txid = SHA3-256("GNB-VESTING-v1" ‖ role ‖ k ‖ policy hash)`)
    // do not exist.
    let (former_founder, team, threshold) = former_keys();
    for k in 1..=tokenomics::VESTING_TRANCHES {
        let after = u32::try_from(tokenomics::vesting_unlock_height(k)).unwrap();
        for (tag, policy) in [(b'F', SpendPolicy::new(1, vec![former_founder.clone()], after, 0).unwrap()),
                              (b'T', SpendPolicy::new(threshold, team.clone(), after, 0).unwrap())] {
            let mut h = Sha3_256::new();
            h.update(b"GNB-VESTING-v1");
            h.update([tag]);
            h.update(k.to_le_bytes());
            h.update(policy.hash());
            let txid: [u8; 32] = h.finalize().into();
            assert_eq!(n.store.get_utxo(&txid, 0).unwrap().map(|o| o.value), None, "former {} tranche {k}", tag as char);
            assert!(!n.store.is_genesis_ledger_txid(&txid).unwrap());
        }
    }

    // The supply audit of the booted set: carry-over plus the founder
    // allocation, to the base unit.
    let a = gnb::storage::utxo_audit::run_periodic_audit(&n.store).expect("audit");
    assert!(a.supply_ok(), "{a:?}");
    assert_eq!(a.total_sat, u128::from(carryover::CARRYOVER_CONVERTED_TOTAL_SAT) + u128::from(tokenomics::FOUNDER_ALLOCATION_SAT));
    assert_eq!(a.total_sat, 27_999_999_835_393);

    // The live node, at height 0: a correctly signed spend of tranche 1 is
    // not admitted to the mempool (the next block is height 1).
    let t = &ledger[0];
    let tx = spend(t, &t.policy, founder(), u32::try_from(t.unlock_height).unwrap()).unwrap();
    let policy = AdmissionPolicy::relay(admission::next_block_height(&n.dag.read()));
    let err = admission::admit(&n.store, &n.mempool, tx, &policy).unwrap_err();
    assert!(format!("{err:?}").contains("non-final: locktime 1138800 > block height 1"), "{err:?}");
    assert!(n.store.get_utxo(&t.txid, t.vout).unwrap().is_some(), "still locked");
}

/// The one line the owner runs for the pending founder public key,
/// `gnb-cli --chain obenblock --mainnet pubkey <keystore.json>`, on the only
/// kind of single-key file a Bloch tool writes: a version-2 keystore. The
/// file is the one the Bloch command-line wallet itself wrote (a TEST KEY
/// with a published password: `crates/gnb-crypto/tests/vectors/
/// keystore-fixtures`, KEYSTORE-FIXTURES.md). Nobody's real keystore is read.
///
/// The command prints the full public key and nothing else on standard
/// output, the key is the key of the file's address, the file is not
/// changed, and the key-file rule of the genesis ledger accepts that key
/// under its own key hash and under no other.
#[test]
fn the_owner_command_prints_the_public_key_of_a_bloch_keystore_and_changes_nothing() {
    use std::process::{Command, Stdio};
    const KEY_HASH: &str = "4c2c19d8ea9945bc1c9799a9ea958df76a3e45a6";
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crates/gnb-crypto/tests/vectors/keystore-fixtures/bloch-cli-keystore-v2.json");
    let dir = tempfile::tempdir().unwrap();
    let wallet = dir.path().join("keystore.json");
    let original = std::fs::read(&fixture).expect("the Bloch keystore fixture");
    std::fs::write(&wallet, &original).unwrap();
    let password_dir = tempfile::tempdir().unwrap();
    let password = password_dir.path().join("password.txt");
    std::fs::write(&password, "Testpassword1!\n").unwrap();
    let run = |flags: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_gnb-cli"))
            .args(flags).arg("pubkey").arg(&wallet)
            .env_remove("GNB_RPC_API_KEY").env_remove("GNB_WALLET_PASSWORD")
            .env("GNB_WALLET_PASSWORD_FILE", &password)
            .stdin(Stdio::null())
            .output().expect("run gnb-cli")
    };
    let untouched = |what: &str| {
        assert_eq!(std::fs::read(&wallet).unwrap(), original, "{what}: the keystore changed");
        let names: Vec<String> = std::fs::read_dir(dir.path()).unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec!["keystore.json".to_string()], "{what}: a file was written beside the keystore");
    };

    // The documented line.
    let out = run(&["--chain", "obenblock", "--mainnet"]);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "the documented command failed: {stderr}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1, "one line on standard output: the key");
    let line = stdout.trim_end_matches('\n');
    assert!(line.bytes().all(|b| b.is_ascii_hexdigit()), "hex only");
    let key = hex::decode(line).unwrap();
    assert_eq!(key.len(), 3_749, "an enveloped hybrid public key");
    assert_eq!(&key[..4], &[0xb1, 0x0c, 0x01, 0x00], "suite header of the hybrid key");
    let hash: [u8; 20] = Sha3_256::digest(&key)[..20].try_into().unwrap();
    assert_eq!(hex::encode(hash), KEY_HASH, "it is the key of the address the file records");
    assert!(String::from_utf8_lossy(&original).contains(&format!("bloch1q{KEY_HASH}")), "the file names its bloch1q address");
    untouched("pubkey");

    // The same line is in every refusal that asks for the key. Until
    // 2026-12-22 this was read from `launch_refusal` of mainnet, whose key
    // was pending; with the key written no network's file is pending, so
    // the refusal is read where it is made: the key-file rule on a pending
    // file. (The pending branches of `launch_refusal` and `mining_refusal`
    // carry the same line and are no longer reachable on any network.)
    let pending = format!("{{\"founder\": \"{}\"}}", vesting::FOUNDER_KEY_PENDING);
    let asks = vesting::parse_spec(&pending, &vesting::OBB_MAINNET_FOUNDER_KEY_HASH).unwrap_err();
    assert!(asks.contains("`gnb-cli --chain obenblock --mainnet pubkey <keystore.json>`")
            && asks.contains("apply_founder_key.py") && asks.contains(vesting::FOUNDER_KEY_PENDING), "{asks}");
    // What still refuses a mainnet node: the launch placeholder genesis.
    // It no longer asks for the key.
    let placeholder = core::genesis::launch_refusal(ChainId::ObenBlockMainnet).expect("the mainnet genesis is the launch placeholder");
    assert!(placeholder.contains("genesis is not mined yet") && !placeholder.contains("pubkey <keystore.json>"), "{placeholder}");

    // The key file of the genesis ledger takes a key only under its own key
    // hash: this key is not the founder key of ObenBlock mainnet.
    let spec = format!("{{\"founder\": \"{line}\"}}");
    assert_eq!(vesting::parse_spec(&spec, &hash).expect("the key under its own hash"), key);
    let refused = vesting::parse_spec(&spec, &vesting::OBB_MAINNET_FOUNDER_KEY_HASH).unwrap_err();
    assert!(refused.contains(KEY_HASH) && refused.contains("e986db5149cff7499b282a048272a09aff0af4ff"), "{refused}");

    // Without the network a version-2 file is not opened, and the message
    // says which flag is missing.
    let out = run(&["--chain", "obenblock"]);
    assert!(!out.status.success(), "a version-2 keystore opened without a stated network");
    assert!(out.stdout.is_empty(), "no key printed");
    let why = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(why.contains("--mainnet"), "{why}");
    untouched("pubkey without a network");
}
