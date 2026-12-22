//! The public ObenBlock test network (`--chain obenblock --testnet`, chain
//! id 0x4F42_0003) through the binaries: the node no longer says "no public
//! testnet", and it does not start, because that network's genesis is the
//! test network placeholder (and a test-pow-limit build does not run on it
//! at all, like mainnet); the genesis miner knows the network, asks for its
//! launch time, and refuses the flag on GnB.

use std::process::Command;

use gnb::core::genesis::{self, OBB_TESTNET_GENESIS_MINE_COMMAND};
use gnb::core::{self, ChainId};

#[test]
fn the_node_knows_the_public_test_network_and_does_not_start_on_the_placeholder() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("testnet-data");
    let out = Command::new(env!("CARGO_BIN_EXE_gnb"))
        .args(["--chain", "obenblock", "--testnet", "--data-dir"]).arg(&data)
        .output().expect("the node binary runs");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(!err.contains("no public testnet"), "the network exists: {err}");
    assert!(!err.contains("mutually exclusive") && !err.contains("unexpected argument"), "{err}");
    let placeholder = genesis::launch_refusal(ChainId::ObenBlockTestnet).expect("the test network genesis is a placeholder");
    assert!(placeholder.contains(OBB_TESTNET_GENESIS_MINE_COMMAND), "{placeholder}");
    if core::TEST_POW_LIMIT {
        // The test binaries of this package are test-pow-limit builds: the
        // first refusal is the build's, as on mainnet.
        assert!(err.contains("test-pow-limit") && err.contains("public test network") && err.contains("--regtest"), "{err}");
    } else {
        assert!(err.contains(&placeholder), "{err}");
    }
    assert!(!data.exists(), "nothing is written for a network the node refuses");

    // Both test flags at once name no network.
    let out = Command::new(env!("CARGO_BIN_EXE_gnb"))
        .args(["--chain", "obenblock", "--testnet", "--regtest", "--data-dir"]).arg(&data)
        .output().expect("the node binary runs");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("mutually exclusive"));
    assert!(!data.exists());
}

#[test]
fn the_genesis_miner_knows_the_public_test_network() {
    let run = |args: &[&str]| Command::new(env!("CARGO_BIN_EXE_gnb-mine-genesis")).args(args).output().expect("gnb-mine-genesis runs");
    // The launch time is asked for, as for mainnet: nothing is searched.
    let out = run(&["--chain", "obenblock", "--testnet", "--threads", "1"]);
    let (text, err) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(2), "{text}{err}");
    assert!(err.contains("mainnet and testnet need --timestamp"), "{err}");
    assert!(!text.contains("genesis search") && !text.contains("Found in"), "nothing was searched: {text}");
    // GnB's genesis is one for both its networks: the flag is refused there.
    for args in [&["--testnet", "--timestamp", "1792281600"][..], &["--chain", "gnb", "--testnet", "--timestamp", "1792281600"][..]] {
        let out = run(args);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {err}");
        assert!(err.contains("--testnet needs --chain obenblock"), "{args:?}: {err}");
    }
    // One network per run.
    let out = run(&["--chain", "obenblock", "--testnet", "--regtest"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("genesis search"));
    // The latch on the real search is mainnet's (`OBB_MAINNET_GENESIS_BLOCKERS`):
    // it does not touch this network.
    assert_eq!(genesis::mining_refusal(ChainId::ObenBlockTestnet, false), None);
    assert!(genesis::mining_refusal(ChainId::ObenBlockMainnet, false).is_some() || genesis::genesis_blockers(ChainId::ObenBlockMainnet).is_empty());
}
