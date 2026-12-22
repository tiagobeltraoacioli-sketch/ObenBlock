//! G3-RESTORE through the real `gnb-cli` binary: what `restorewallet`
//! refuses before it asks for the recovery phrase.
//!
//! One phrase derives a different hybrid key under each seed rule: `v2`, the
//! BIP39 rule of every ObenBlock and GnB tool, and `v1`, the older rule of
//! the Bloch wallet, whose keys the Genesis-3 carry-over pays. The command
//! takes `--seed-version v1|v2` and `--address <expected>` and never assumes
//! a rule. These tests cover the part that needs no phrase:
//!
//! * an unknown or missing seed rule value is refused;
//! * the older rule is refused for the conservative and cold suites, which
//!   never used it;
//! * an expected address that is not a single-key address of the network is
//!   refused.
//!
//! Each refusal comes before the prompt and writes no file. The phrase is
//! read from the terminal only (never from a pipe or the environment), so
//! the flows behind the prompt are covered at the library level:
//! `wallet::audit_2026_10_wallet_fixes::restore_keypair_never_assumes_a_seed_rule`,
//! `restore_candidates_match_the_bloch_wallet_core_under_v1_and_bip39_under_v2`
//! and `the_legacy_seed_rule_is_refused_for_the_other_suites`, the function
//! the command calls with exactly these arguments.

use std::process::{Command, Output, Stdio};

use gnb::address::{Address, AddressFamily, Network};

const GNB_MAINNET: &[&str] = &[];
const OBB_MAINNET: &[&str] = &["--chain", "obenblock"];
const OBB_REGTEST: &[&str] = &["--chain", "obenblock", "--regtest"];

fn run(chain: &[&str], args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gnb-cli"))
        .args(chain).args(args).env_remove("GNB_RPC_API_KEY").stdin(Stdio::null())
        .output().expect("run offline CLI")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// The command failed with `needle` in its message, before the prompt, and
/// wrote no wallet file.
fn refused_before_the_prompt(chain: &[&str], extra: &[&str], needle: &str) {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("restored.json");
    let mut args = vec!["restorewallet", path.to_str().unwrap()];
    args.extend_from_slice(extra);
    let out = run(chain, &args);
    let e = stderr(&out);
    assert!(!out.status.success(), "{chain:?} {extra:?} must be refused");
    assert!(e.contains(needle), "{chain:?} {extra:?}: expected `{needle}` in: {e}");
    assert!(!e.contains("Recovery phrase"), "{chain:?} {extra:?}: refused before the prompt: {e}");
    assert!(!path.exists(), "{chain:?} {extra:?}: no wallet file");
}

#[test]
fn an_unknown_or_missing_seed_rule_is_refused() {
    for chain in [GNB_MAINNET, OBB_MAINNET] {
        for bad in ["v3", "V1", "bip39", "1"] {
            refused_before_the_prompt(chain, &["--seed-version", bad], "unknown seed rule");
        }
        refused_before_the_prompt(chain, &["--seed-version"], "--seed-version needs a value");
        refused_before_the_prompt(chain, &["--address"], "--address needs a value");
    }
}

/// The older rule belongs to hybrid keys. On ObenBlock regtest, where the
/// conservative and cold suites are scheduled, naming it for one of them is
/// refused with the reason (and not by the suite's own schedule check).
#[test]
fn the_older_seed_rule_is_refused_for_the_conservative_and_cold_suites() {
    for suite in ["conservative", "cold"] {
        for rule in ["v1", "v1-pbkdf2-sha256"] {
            refused_before_the_prompt(OBB_REGTEST, &["--suite", suite, "--seed-version", rule], "hybrid keys only");
        }
    }
}

#[test]
fn an_expected_address_of_another_network_or_no_address_is_refused() {
    let hash = [0x5a; 20];
    let testnet_obb = Address::from_hash(hash, Network::Testnet).to_string_in(AddressFamily::ObenBlock);
    let testnet_gnb = Address::from_hash(hash, Network::Testnet).to_string();
    refused_before_the_prompt(OBB_MAINNET, &["--address", &testnet_obb], "not a single-key address of this network");
    refused_before_the_prompt(GNB_MAINNET, &["--address", &testnet_gnb], "not a single-key address of this network");
    for chain in [GNB_MAINNET, OBB_MAINNET] {
        refused_before_the_prompt(chain, &["--address", "not-an-address"], "not a single-key address of this network");
        refused_before_the_prompt(chain, &["--seed-version", "v1", "--address", "bloch1q00"],
            "not a single-key address of this network");
    }
    // The GnB tools do not read an obb1 address: it belongs to the other chain.
    let main_obb = Address::from_hash(hash, Network::Mainnet).to_string_in(AddressFamily::ObenBlock);
    refused_before_the_prompt(GNB_MAINNET, &["--address", &main_obb], "not a single-key address of this network");
}
