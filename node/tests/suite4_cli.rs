//! Suite 0x0004 through the real `gnb-cli` binary: the commands that need no
//! password, on every chain the binary can select.
//!
//! * A cold key is created, restored or put in a policy only where the suite
//!   is scheduled (ObenBlock regtest in this release). On GnB mainnet, GnB
//!   testnet and ObenBlock mainnet the commands refuse before they prompt
//!   for anything or write a file: coins locked to such a key could never
//!   move there.
//! * `restorewallet` does not guess a suite where the default for new keys
//!   is not the hybrid suite.
//! * A policy whose quorum could need four cold signatures is refused with
//!   the reason.
//!
//! The password-prompting flows (`newwallet`, `send`, `policysign`) are
//! covered at the library level (`wallet::tests`, `wallet::payment`,
//! `wallet::policy_spend`) and, for the send flow, against a node in
//! `fix_suite4_cold.rs`.

use std::path::Path;
use std::process::{Command, Output, Stdio};

use gnb::crypto::{self, KeySuite};

const GNB_MAINNET: &[&str] = &[];
const GNB_TESTNET: &[&str] = &["--testnet"];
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

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A file holding the hex of the seeded public key of `suite`.
fn key_file(dir: &Path, name: &str, suite: KeySuite, seed: u8) -> String {
    let (pk, _sk) = crypto::generate_keypair_from_seed_for_suite_secret(suite, &[seed; 32]).unwrap();
    assert_eq!(KeySuite::of_public_key(&pk), Some(suite));
    let path = dir.join(name);
    std::fs::write(&path, hex::encode(pk)).unwrap();
    path.to_str().unwrap().to_string()
}

/// `address: …` and `policy:  …` of a successful `policyaddress`.
fn address_and_policy(out: &Output) -> (String, String) {
    assert!(out.status.success(), "policyaddress failed: {}", stderr(out));
    let text = stdout(out);
    let field = |label: &str| text.lines().find_map(|l| l.strip_prefix(label)).map(|v| v.trim().to_string())
        .unwrap_or_else(|| panic!("no `{label}` line in {text}"));
    (field("address:"), field("policy:"))
}

#[test]
fn a_cold_key_is_created_only_where_the_suite_is_scheduled() {
    let tmp = tempfile::tempdir().unwrap();
    for (chain, why) in [
        (GNB_MAINNET, "the second hardening upgrade is not scheduled on this chain"),
        (GNB_TESTNET, "suite 0x0004 is not scheduled on this chain"),
        (OBB_MAINNET, "suite 0x0004 is not scheduled on this chain"),
    ] {
        for command in ["newwallet", "restorewallet"] {
            for suite in ["cold", "0x0004", "4"] {
                let path = tmp.path().join(format!("{command}-{}-{suite}.json", chain.join("")));
                let out = run(chain, &[command, path.to_str().unwrap(), "--suite", suite]);
                let e = stderr(&out);
                assert!(!out.status.success(), "{chain:?} {command} --suite {suite} must be refused");
                assert!(e.contains("0x0004") && e.contains(why), "{chain:?} {command}: {e}");
                // Refused before any prompt, key generation or file.
                assert!(!e.contains("assword") && !e.contains("phrase"), "{chain:?} {command}: {e}");
                assert!(!stdout(&out).contains("Generating"), "{}", stdout(&out));
                assert!(!path.exists(), "{chain:?} {command}: a file was written");
            }
        }
    }
    // An unknown suite name, and a flag without its value, on every chain.
    for chain in [GNB_MAINNET, GNB_TESTNET, OBB_MAINNET, OBB_REGTEST] {
        let path = tmp.path().join("unknown.json");
        for name in ["mldsa", "0x0002", "0x0005", "slh"] {
            let out = run(chain, &["newwallet", path.to_str().unwrap(), "--suite", name]);
            assert!(!out.status.success());
            assert!(stderr(&out).contains("unknown signature suite"), "{}", stderr(&out));
        }
        let out = run(chain, &["newwallet", path.to_str().unwrap(), "--suite"]);
        assert!(!out.status.success());
        assert!(stderr(&out).contains("--suite needs a value"), "{}", stderr(&out));
        assert!(!path.exists());
    }
}

/// On a chain whose default for new keys is not the hybrid suite (ObenBlock
/// regtest in this release: conservative), `restorewallet` without `--suite`
/// is refused before it asks for the phrase: one phrase restores a different
/// address per suite.
#[test]
fn restorewallet_asks_for_the_suite_where_the_default_is_not_hybrid() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("restored.json");
    let out = run(OBB_REGTEST, &["restorewallet", path.to_str().unwrap()]);
    let e = stderr(&out);
    assert!(!out.status.success());
    assert!(e.contains("--suite"), "{e}");
    assert!(!e.contains("Recovery phrase"), "refused before the prompt: {e}");
    assert!(!path.exists());
    // The library rule the command applies, on every chain of this build.
    use gnb::core::ChainId;
    assert_eq!(gnb::wallet::default_key_suite(ChainId::Mainnet), KeySuite::Hybrid);
    assert_eq!(gnb::wallet::default_key_suite(ChainId::Testnet), KeySuite::Hybrid);
    assert_eq!(gnb::wallet::default_key_suite(ChainId::ObenBlockMainnet), KeySuite::Hybrid);
    assert_eq!(gnb::wallet::default_key_suite(ChainId::ObenBlockRegtest), KeySuite::Conservative);
}

#[test]
fn policy_commands_carry_cold_keys_only_where_the_suite_is_scheduled() {
    let tmp = tempfile::tempdir().unwrap();
    let cold: Vec<String> = (0..4u8)
        .map(|i| key_file(tmp.path(), &format!("cold{i}.pub"), KeySuite::Cold, 0xD0 + i))
        .collect();
    let hybrid = key_file(tmp.path(), "hybrid.pub", KeySuite::Hybrid, 0xE0);
    let conservative = key_file(tmp.path(), "conservative.pub", KeySuite::Conservative, 0xE1);

    // ObenBlock regtest: a 2-of-3 over cold, hybrid and conservative keys.
    let (address, policy) = address_and_policy(&run(OBB_REGTEST, &["policyaddress", "2", &cold[0], &hybrid, &conservative]));
    let decoded = gnb::core::policy::SpendPolicy::decode_under(&hex::decode(&policy).unwrap(), crypto::SuiteRules::COLD).unwrap();
    assert!(decoded.has_cold_key() && decoded.has_conservative_key());
    assert_eq!((decoded.threshold, decoded.pubkeys.len()), (2, 3));
    // The policy is not one of the earlier rules.
    assert!(gnb::core::policy::SpendPolicy::decode_under(&hex::decode(&policy).unwrap(), crypto::SuiteRules::HARDENING2).is_err());
    // Three cold keys, any quorum of which fits the witness cap.
    for m in ["1", "2", "3"] {
        address_and_policy(&run(OBB_REGTEST, &["policyaddress", m, &cold[0], &cold[1], &cold[2]]));
    }
    address_and_policy(&run(OBB_REGTEST, &["policyaddress", "3", &cold[0], &cold[1], &cold[2], &cold[3]]));
    // Four cold signatures never fit: refused with the reason.
    let out = run(OBB_REGTEST, &["policyaddress", "4", &cold[0], &cold[1], &cold[2], &cold[3]]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("at most three cold"), "{}", stderr(&out));
    assert!(stdout(&out).is_empty(), "no address is printed for a refused policy");
    // Three cold keys and a hybrid one, all four required: three cold
    // signatures and a hybrid one still fit (108,000 bytes at most).
    address_and_policy(&run(OBB_REGTEST, &["policyaddress", "4", &cold[0], &cold[1], &cold[2], &hybrid]));
    // 4-of-7 over three cold and four hybrid keys: the quorum of the three
    // cold keys and one hybrid key would need 119,259 bytes, over the cap,
    // so the policy is refused although its all-hybrid quorum would fit.
    let more: Vec<String> = (1..4u8)
        .map(|i| key_file(tmp.path(), &format!("hybrid{i}.pub"), KeySuite::Hybrid, 0xE0 + 2 * i))
        .collect();
    let out = run(OBB_REGTEST, &["policyaddress", "4", &cold[0], &cold[1], &cold[2], &hybrid, &more[0], &more[1], &more[2]]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("at most three cold"), "{}", stderr(&out));
    address_and_policy(&run(OBB_REGTEST, &["policyaddress", "3", &cold[0], &cold[1], &cold[2], &hybrid, &more[0], &more[1], &more[2]]));

    // An unsigned spend of the mixed policy for the next block.
    let spend = tmp.path().join("spend.json");
    let utxo = format!("{}:0:500000000", "ab".repeat(32));
    let out = run(OBB_REGTEST, &["policyspend", &policy, &address, "1.0", "--utxo", &utxo, "--fee", "0.005",
                                 "--next-height", "1", "--out", spend.to_str().unwrap()]);
    assert!(out.status.success(), "policyspend on regtest: {}", stderr(&out));
    assert!(std::fs::read_to_string(&spend).unwrap().contains(&policy), "the spend file carries the policy");

    // Every other chain: no policy address with a cold key, and no spend of
    // such a policy.
    for (chain, why) in [
        (GNB_MAINNET, "the second hardening upgrade is not scheduled on this chain"),
        (GNB_TESTNET, "suite 0x0004 is not scheduled on this chain"),
        (OBB_MAINNET, "suite 0x0004 is not scheduled on this chain"),
    ] {
        for keys in [vec![cold[0].as_str()], vec![hybrid.as_str(), cold[0].as_str()]] {
            let mut args = vec!["policyaddress", "1"];
            args.extend(keys);
            let out = run(chain, &args);
            let e = stderr(&out);
            assert!(!out.status.success(), "{chain:?}: a cold policy key must be refused");
            assert!(e.contains("0x0004") && e.contains(why), "{chain:?}: {e}");
            assert!(stdout(&out).is_empty(), "{chain:?}: {}", stdout(&out));
        }
        // The control: the hybrid key alone is a policy on every chain.
        let (hybrid_address, _) = address_and_policy(&run(chain, &["policyaddress", "1", &hybrid]));
        let refused = tmp.path().join(format!("refused-{}.json", chain.join("")));
        let out = run(chain, &["policyspend", &policy, &hybrid_address, "1.0", "--utxo", &utxo, "--fee", "0.005",
                               "--next-height", "1", "--out", refused.to_str().unwrap()]);
        let e = stderr(&out);
        assert!(!out.status.success(), "{chain:?}: a spend of a cold policy must be refused");
        assert!(e.contains("0x0004") || e.contains("conservative"), "{chain:?}: {e}");
        assert!(!refused.exists(), "{chain:?}: a spend file was written");
    }
}
