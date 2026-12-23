//! Rule R0 through the node, and "one function decides the fee base".
//!
//! R0 (adopted 2026-12-22 for every ObenBlock network, from block 0): the
//! value a transaction sends to others is the net gain per script,
//! `sum over scripts of max(0, out(s) - in(s))` (`core::fee_base`). The rule
//! it replaced called an output change whenever its script was the script of
//! any spent coin, so a payee that added one dust coin of its own script made
//! the whole payment change and the 1% optional.
//!
//! Two things are pinned here:
//!
//! 1. Behaviour: the admission check of the mempool, the block template and
//!    block validation refuse the same under-paying dust-input transaction
//!    and accept the same transaction once it pays 1%.
//! 2. Source: outside `gnb_crypto::core`, no code prices a transaction with a
//!    base of its own making. Every call site is listed; a new one fails this
//!    test until it is added here on purpose.
//!
//! The chain id is process-wide and fixed once, so this runs in its own test
//! process.

mod fix_common;
use fix_common::*;

use gnb::core::pow_scheme::OBB_BLOCK_VERSION;
use gnb::core::{self, ChainId, Transaction, TxInput, TxOutput};
use gnb::{crypto, template};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// A SHA-256d nonce at the regtest pow limit (about two hashes).
fn mine(b: &mut core::Block) {
    b.header.version = OBB_BLOCK_VERSION;
    while !b.validate_pow() {
        b.header.nonce += 1;
    }
}

/// A version-3 spend whose input `i` is signed by `keys[i]` (two parties in
/// one transaction; `spent` holds the coin of each input, in order).
fn signed_by(keys: &[&Key], inputs: &[([u8; 32], u32)], spent: &[TxOutput], outputs: Vec<TxOutput>) -> Transaction {
    let mut tx = Transaction {
        version: core::sighash::TX_VERSION_V3,
        inputs: inputs
            .iter()
            .map(|(t, i)| TxInput { prev_txid: *t, prev_index: *i, script_sig: vec![], sequence: u32::MAX })
            .collect(),
        outputs,
        locktime: 0,
    };
    let pre = core::sighash::SighashV3Precomputed::new(&tx, spent).expect("one spent output per input");
    for (i, k) in keys.iter().enumerate() {
        let suite = crypto::public_key_suite(&k.pk).expect("enveloped public key");
        let digest = pre.digest(i, suite, core::node_chain_id()).expect("input index in range");
        let sig = crypto::sign_bound(&k.sk, &digest).expect("sign");
        tx.inputs[i].script_sig = Transaction::build_script_sig(&sig, &k.pk);
    }
    tx
}

const OBB: u64 = 100_000_000;

/// Test 13 of the fee specification, for R0: Alice pays Bob 10 OBB and Bob
/// adds 546 base units of his own script. Under the earlier rule Bob's
/// output was "change" and the size floor was enough. Now the admission
/// check, the template and a block all ask for 0.1 OBB.
#[test]
fn mempool_template_and_block_agree_on_the_dust_input_trick() {
    core::set_node_chain_id(ChainId::ObenBlockRegtest).expect("fresh process");
    let _act = core::activation::scoped_override(0);
    let _live = core::liveness::scoped_override(0);
    let genesis = mk_genesis(unix_now() - 10_000);
    let (alice, bob) = (key(), key());
    let a1 = ([0x7Au8; 32], 0u32, out(15 * OBB, &alice.spk));
    let b1 = ([0x7Bu8; 32], 0u32, out(546, &bob.spk));
    let a2 = ([0x7Cu8; 32], 0u32, out(15 * OBB, &alice.spk));
    let b2 = ([0x7Du8; 32], 0u32, out(546, &bob.spk));
    let n = node_with(&genesis, &[a1.clone(), b1.clone(), a2.clone(), b2.clone()]);

    // Bob receives 10 OBB and his own 546 back; Alice takes her change.
    let outputs = |fee: u64| vec![out(10 * OBB + 546, &bob.spk), out(5 * OBB - fee, &alice.spk)];

    // The trick: a fee of 0.05 OBB, far above the size floor, half of the 1%.
    let trick_fee = 5_000_000;
    let trick_spent = [a1.2.clone(), b1.2.clone()];
    let trick = signed_by(&[&alice, &bob], &[(a1.0, 0), (b1.0, 0)], &trick_spent, outputs(trick_fee));
    assert_eq!(core::fee_base(&trick, &trick_spent), (10 * OBB) as u128, "Bob's script gains 10 OBB");
    assert_eq!(core::min_fee_of(&trick, &trick_spent), 10_000_000, "0.1 OBB");
    let size_floor = core::tokenomics::min_tx_fee_sat(trick.to_wire_bytes(true).len());
    assert!(size_floor < trick_fee, "the trick pays well above the size floor ({size_floor})");

    // The same payment at exactly 1%.
    let honest_fee = 10_000_000;
    let honest_spent = [a2.2.clone(), b2.2.clone()];
    let honest = signed_by(&[&alice, &bob], &[(a2.0, 0), (b2.0, 0)], &honest_spent, outputs(honest_fee));
    assert_eq!(core::min_fee_of(&honest, &honest_spent), honest_fee);

    // 1. The admission check of the mempool.
    let err = gnb::accept::validate_tx_standalone(&trick, &n.store, 1).unwrap_err();
    assert!(err.contains("below consensus minimum 10000000"), "{err}");
    assert_eq!(gnb::accept::validate_tx_standalone(&honest, &n.store, 1), Ok(honest_fee));

    // 2. The block template: a pool that holds both (the trick put there
    //    directly, as a pool filled under other rules would hold it) yields a
    //    template with the honest one alone.
    n.mempool.add(trick.clone(), trick_fee).unwrap();
    n.mempool.add(honest.clone(), honest_fee).unwrap();
    let tmpl =
        template::build_block_template(&n.dag, &n.store, &n.mempool, template::EXTERNAL_COINBASE_RESERVE).unwrap();
    let txids: Vec<_> = tmpl.transactions.iter().map(|(t, _)| t.txid()).collect();
    assert_eq!(txids, vec![honest.txid()], "the template drops the dust-input trick");
    assert_eq!(tmpl.total_fees, honest_fee);

    // 3. A block: one that carries the trick is invalid, refused by the
    //    floor no witness can lower (the size without signatures, and the
    //    same base); the block with the honest payment is valid.
    let mut bad_tmpl = tmpl.clone();
    bad_tmpl.transactions = vec![(trick.clone(), trick_fee)];
    bad_tmpl.total_fees = trick_fee;
    let mut bad = template::assemble_block(&bad_tmpl, bad_tmpl.miner_coinbase(vec![0xC2; 20]), unix_now()).unwrap();
    mine(&mut bad);
    let err = accept(&n, &bad).unwrap_err();
    assert!(err.contains("below consensus minimum 10000000"), "{err}");
    assert!(err.contains("whatever its script_sigs"), "refused by the witness-free floor: {err}");

    let mut good = template::assemble_block(&tmpl, tmpl.miner_coinbase(vec![0xC1; 20]), unix_now()).unwrap();
    mine(&mut good);
    accept(&n, &good).expect("the payment at 1% is valid in a block");
}

// ── Source test ──────────────────────────────────────────────────────────────

/// `text` without its `#[cfg(test)]` modules and items, and without comment
/// lines. A test module is cut by brace depth from its `mod … {` line.
fn non_test_code(text: &str) -> String {
    let mut out = String::new();
    let mut depth: Option<i64> = None;
    let mut pending = false;
    for line in text.lines() {
        let t = line.trim_start();
        let braces = line.matches('{').count() as i64 - line.matches('}').count() as i64;
        if let Some(d) = depth {
            let d = d + braces;
            depth = (d > 0).then_some(d);
            continue;
        }
        if t.starts_with("#[cfg(test)]") {
            pending = true;
            continue;
        }
        if pending {
            pending = false;
            let is_mod = t.starts_with("mod ") || t.starts_with("pub mod ") || t.starts_with("pub(crate) mod ");
            if is_mod && line.contains('{') {
                depth = (braces > 0).then_some(braces);
                continue;
            }
            if t.starts_with("use ") || is_mod {
                continue;
            }
        }
        if !t.starts_with("//") {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn rust_files(dir: &Path, into: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, into);
        } else if path.extension().is_some_and(|x| x == "rs") {
            into.push(path);
        }
    }
}

/// Test 43 of the fee specification. Outside `gnb_crypto::core`:
///
/// * nothing calls the arithmetic that takes a base as a number
///   (`min_tx_fee_for_sat`, `min_tx_fee_on`, `payment_fee_sat`); the one
///   exception is `payment_fee_for_sat(10_000)` in the RPC, which shows the
///   rate in basis points and prices no transaction;
/// * every caller of the functions that price a transaction
///   (`check_min_fee`, `min_fee_of`, `min_fee_at_size`, `fee_terms`,
///   `fee_base`) is in the table below, with its number of call sites.
///
/// Inside `core`, [`core::FeeTerms`] has a private field and one
/// constructor, so no other crate can make terms from a number.
#[test]
fn one_function_decides_the_fee_base() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("the node crate sits in the repository root");
    let core_dir = repo.join("crates/gnb-crypto/src/core");
    let mut files = Vec::new();
    for root in ["crates/gnb-crypto/src", "crates/gnb-wallet-wasm/src", "node/src", "tools/obenblock-stratum/src"] {
        rust_files(&repo.join(root), &mut files);
    }
    files.sort();
    assert!(files.len() > 100, "the source tree was found ({} files)", files.len());

    const BY_NUMBER: [&str; 4] = ["min_tx_fee_for_sat(", "min_tx_fee_on(", "payment_fee_sat(", "payment_fee_for_sat("];
    const PRICING: [&str; 5] = ["check_min_fee(", "min_fee_of(", "min_fee_at_size(", "fee_terms(", "fee_base("];
    let mut found: BTreeMap<(String, &str), usize> = BTreeMap::new();
    for file in &files {
        if file.starts_with(&core_dir) {
            continue;
        }
        let name = file.strip_prefix(repo).unwrap().to_string_lossy().replace('\\', "/");
        let code = non_test_code(&std::fs::read_to_string(file).unwrap());
        for needle in BY_NUMBER {
            let mut hits = code.matches(needle).count();
            if needle == "payment_fee_for_sat(" && name == "node/src/rpc/mod.rs" {
                let rate = code.matches("payment_fee_for_sat(10_000)").count();
                assert_eq!(rate, 3, "the RPC shows the rate in basis points in three answers");
                hits -= rate;
            }
            assert_eq!(hits, 0, "{name} prices with a base given as a number: `{needle}`");
        }
        for needle in PRICING {
            let hits = code.matches(needle).count();
            if hits > 0 {
                found.insert((name.clone(), needle), hits);
            }
        }
    }
    let expected: BTreeMap<(String, &str), usize> = [
        // Wallet: the draft a plan is priced on, the built transaction it is
        // compared with, and the guard of an unsigned build.
        ("crates/gnb-crypto/src/wallet/payment.rs", "fee_terms(", 3),
        // Both policy builders, on the coins really spent.
        ("crates/gnb-crypto/src/wallet/policy_spend.rs", "min_fee_at_size(", 2),
        ("crates/gnb-crypto/src/wallet/pqpsbt.rs", "check_min_fee(", 1),
        // The browser wallet's estimate, on a draft that pays a script the
        // wallet does not spend.
        ("crates/gnb-wallet-wasm/src/lib.rs", "min_fee_at_size(", 1),
        // Block validation: the floor no witness can lower, and the full
        // size; the mempool's re-check after a connect.
        ("node/src/accept.rs", "min_fee_at_size(", 1),
        ("node/src/accept.rs", "check_min_fee(", 2),
        // The vault lock and the policy funding commands, on the coins the
        // built transaction spends.
        ("node/src/bin/gnb-cli.rs", "min_fee_of(", 2),
        ("node/src/blockval.rs", "check_min_fee(", 1),
        ("node/src/mempool/admission.rs", "check_min_fee(", 1),
        ("node/src/template.rs", "check_min_fee(", 1),
    ]
    .into_iter()
    .map(|(file, needle, hits)| ((file.to_string(), needle), hits))
    .collect();
    assert_eq!(found, expected, "the call sites that price a transaction outside `core`");

    // Inside `core`: terms are made from a transaction and its coins only.
    let core_mod = std::fs::read_to_string(core_dir.join("mod.rs")).unwrap();
    assert!(core_mod.contains("pub struct FeeTerms {\n    base: u128,\n}"), "the base of `FeeTerms` is private");
    assert_eq!(core_mod.matches("FeeTerms { base").count(), 1, "one constructor: `fee_terms`");
    assert!(core_mod.contains("FeeTerms { base: fee_base(tx, prevouts) }"));
    // The earlier name of the base is gone from the code.
    for file in &files {
        let text = std::fs::read_to_string(file).unwrap();
        assert!(!text.contains("paid_to_others_sat"), "{} still names the earlier base function", file.display());
    }
}
