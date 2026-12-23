//! A block with a shielded transaction is invalid on ObenBlock, and no
//! environment variable changes that.
//!
//! `GNB_SHIELDED_VERIFY` is read in one place
//! (`coherence::ShieldedVerifier::from_env`). Its only accepting arm is
//! compiled under `cfg(feature = "sp1-verify")`, and the `gnb` crate declares
//! no such feature: the dependency is not in the workspace nor in the lock
//! file. `SHIELDED_SPEND_VKEY_HASH` and `GNB_SP1_VKEY` are read by that arm
//! alone. So the one verifier of every build of this source is `RejectAll`,
//! and `accept_block` refuses a block that carries a shielded transaction
//! with a check that names no chain.
//!
//! If a variable could make one node accept what another refuses, two nodes
//! of the same release would split by their environment. This file pins that
//! it cannot:
//!
//! 1. Behaviour: with the variable unset and with every value an operator
//!    might try, the same shielded block is refused for the same reason, and
//!    the same block without its shielded transaction is accepted.
//! 2. Source: the feature does not exist, and the variable and the pin are
//!    named in no other file of the node.
//!
//! The chain is ObenBlock regtest, the only ObenBlock chain a test can mine
//! on. The check that refuses (`accept_block`) and the verifier are the same
//! code on mainnet and on the test network: neither reads the chain.
//!
//! The chain id is process-wide and the test changes the environment, so it
//! is one test in its own process.

mod fix_common;
use fix_common::*;

use gnb::coherence::{ShieldedTx, ShieldedVerifier, SpendPublic};
use gnb::core::pow_scheme::OBB_BLOCK_VERSION;
use gnb::core::{self, Block, ChainId};
use gnb::template;
use std::path::{Path, PathBuf};

const VARIABLE: &str = "GNB_SHIELDED_VERIFY";
const REFUSAL: &str = "shielded consensus rejection: ProofInvalid (no shielded verifier active)";

fn mine(b: &mut Block) {
    b.header.version = OBB_BLOCK_VERSION;
    while !b.validate_pow() {
        b.header.nonce += 1;
    }
}

/// The next block of `n`'s chain as a miner assembles it (coinbase only),
/// paying `tag`.
fn next_block(n: &Node, tag: u8) -> Block {
    let tmpl =
        template::build_block_template(&n.dag, &n.store, &n.mempool, template::EXTERNAL_COINBASE_RESERVE).unwrap();
    let mut b = template::assemble_block(&tmpl, tmpl.miner_coinbase(vec![tag; 20]), unix_now()).unwrap();
    mine(&mut b);
    b
}

/// `b` with one shielded transaction, its coinbase commitment and header
/// root rewritten for the new body, and mined: every other rule holds.
fn with_a_shielded_transaction(mut b: Block, anchor: [u8; 32]) -> Block {
    b.shielded_transactions =
        vec![ShieldedTx { anchor, nullifiers: vec![[0x51; 32]], outputs: vec![[0x52; 32]], fee: 0, proof: vec![1], binding_sig: vec![] }];
    let commitment = core::block_rules::expected_coinbase_commitment(&b);
    b.transactions[0].inputs[0].script_sig[..core::block_rules::COINBASE_COMMITMENT_LEN].copy_from_slice(&commitment);
    b.header.merkle_root = b.body_merkle_root();
    b.header.nonce = 0;
    mine(&mut b);
    b
}

#[test]
fn a_shielded_block_is_refused_whatever_the_environment_says() {
    core::set_node_chain_id(ChainId::ObenBlockRegtest).expect("fresh process");
    let _act = core::activation::scoped_override(0);
    let _live = core::liveness::scoped_override(0);
    let genesis = mk_genesis(unix_now() - 10_000);

    let settings: [Option<&str>; 7] =
        [None, Some("sp1"), Some("SP1"), Some("1"), Some("true"), Some("groth16"), Some("")];
    for setting in settings {
        match setting {
            Some(v) => std::env::set_var(VARIABLE, v),
            None => std::env::remove_var(VARIABLE),
        }
        // The verifier a node builds from this environment.
        let verifier = ShieldedVerifier::from_env();
        assert!(matches!(verifier, ShieldedVerifier::RejectAll), "{setting:?}");
        assert!(!verifier.is_active(), "{setting:?}");
        let public = SpendPublic { anchor: [0; 32], nullifiers: vec![[0x51; 32]], out_commitments: vec![[0x52; 32]], fee: 0 };
        assert!(!verifier.verify(&public, &[1]), "{setting:?}");

        // A node started in this environment (its pool reads the variable).
        let n = node_with(&genesis, &[]);
        assert!(!n.shielded.read().verifier.is_active(), "{setting:?}");

        let plain = next_block(&n, 0xC1);
        let anchor = n.shielded.read().anchor();
        let shielded = with_a_shielded_transaction(next_block(&n, 0xC2), anchor);
        assert_eq!(shielded.validate_structure(), Ok(()), "only the shielded rule stands against it ({setting:?})");
        assert_eq!(core::block_rules::check_coinbase_commitment(&shielded), Ok(()));

        let err = accept(&n, &shielded).unwrap_err();
        assert_eq!(err, REFUSAL, "{setting:?}");
        assert!(!n.dag.read().has_block(&shielded.block_hash()), "{setting:?}");
        // The control: the same parent, no shielded transaction.
        accept(&n, &plain).unwrap_or_else(|e| panic!("the block without a shielded transaction is valid ({setting:?}): {e}"));
    }
    std::env::remove_var(VARIABLE);

    // ── Source ───────────────────────────────────────────────────────────
    let node_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = std::fs::read_to_string(node_dir.join("Cargo.toml")).unwrap();
    let features: Vec<&str> = manifest
        .split("\n[")
        .find(|section| section.starts_with("features]"))
        .expect("the [features] table")
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect();
    assert!(features.len() > 3);
    assert!(!features.iter().any(|l| l.contains("sp1")), "no feature compiles an accepting verifier: {features:?}");
    let lock = std::fs::read_to_string(node_dir.join("../Cargo.lock")).unwrap();
    assert!(lock.contains("name = \"gnb\"") && !lock.contains("name = \"sp1"), "the SP1 crates are not in the lock file");

    // The variable, the pin and the key path are named in one file.
    fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                rust_files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    rust_files(&node_dir.join("src"), &mut files);
    rust_files(&node_dir.join("../crates/gnb-crypto/src"), &mut files);
    rust_files(&node_dir.join("../crates/coherence-core/src"), &mut files);
    assert!(files.len() > 100, "{} files", files.len());
    for name in [VARIABLE, "SHIELDED_SPEND_VKEY_HASH", "GNB_SP1_VKEY"] {
        let named: Vec<String> = files
            .iter()
            .filter(|f| std::fs::read_to_string(f).unwrap().contains(name))
            .map(|f| f.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(named, ["verifier.rs"], "{name}");
    }
    // In that file the accepting variant exists only under the feature that
    // does not exist: without the variant no code can build such a verifier.
    let verifier = std::fs::read_to_string(node_dir.join("src/coherence/verifier.rs")).unwrap();
    let lines: Vec<&str> = verifier.lines().map(str::trim).collect();
    let variant = lines.iter().position(|l| *l == "Sp1(sp1_backend::Sp1Verifier),").expect("the variant's line");
    assert_eq!(lines[variant - 1], "#[cfg(feature = \"sp1-verify\")]");
    let backend = lines.iter().position(|l| *l == "mod sp1_backend {").expect("the backend's module");
    assert_eq!(lines[backend - 1], "#[cfg(feature = \"sp1-verify\")]");
    assert_eq!(lines.iter().filter(|l| l.contains("RejectAll => false")).count(), 1);
}
