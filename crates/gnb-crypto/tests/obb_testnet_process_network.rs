//! ObenBlock has two networks of the test address family: the local regtest
//! (chain id 0x4F42_0002) and the public test network (0x4F42_0003). An
//! address does not say which one a key is used on, so a process started
//! for a test network fixes it (`chain::set_process_network`), and from
//! then on a key of the test family signs for that network and no other.
//! Own test process: the selection is process-wide and fixed once.

use gnb_crypto::address::{self, Address, AddressFamily, Network};
use gnb_crypto::core::chain::{self, Chain, GNB_TESTNET, OBENBLOCK_MAINNET, OBENBLOCK_REGTEST, OBENBLOCK_TESTNET};
use gnb_crypto::core::genesis::OBB_TESTNET_GENESIS_TIMESTAMP;
use gnb_crypto::core::pow_scheme::{self, PowScheme, Sha256dParams};
use gnb_crypto::core::sighash::{self, SighashVersion};
use gnb_crypto::core::{self, ChainId, TxOutput};
use gnb_crypto::wallet::{generate_keypair, PaymentOptions, SourceForm, TxBuilder, Utxo};

const SAT: u64 = 100_000_000;

#[test]
fn a_process_started_for_the_public_test_network_signs_for_it_alone() {
    // Nothing selected yet: the chain's default test network is regtest.
    assert_eq!(chain::process_test_network(), None);
    assert_eq!(ChainId::for_chain(Chain::ObenBlock, Network::Testnet), ChainId::ObenBlockRegtest);

    assert_eq!(chain::set_process_network(&OBENBLOCK_TESTNET), Ok(()));
    assert_eq!(chain::process_chain(), Chain::ObenBlock);
    assert_eq!(chain::process_test_network(), Some(ChainId::ObenBlockTestnet));
    assert_eq!(ChainId::for_network(Network::Testnet), ChainId::ObenBlockTestnet);
    assert_eq!(ChainId::for_network(Network::Mainnet), ChainId::ObenBlockMainnet);
    assert_eq!(address::process_family(), AddressFamily::ObenBlock);
    // The chain's default stays what it was for whoever names the chain.
    assert_eq!(ChainId::for_chain(Chain::ObenBlock, Network::Testnet), ChainId::ObenBlockRegtest);

    // Idempotent; a main network of the same chain fixes nothing more.
    assert_eq!(chain::set_process_network(&OBENBLOCK_TESTNET), Ok(()));
    assert_eq!(chain::set_process_network(&OBENBLOCK_MAINNET), Ok(()));
    assert_eq!(ChainId::for_network(Network::Testnet), ChainId::ObenBlockTestnet);
    // The other test network of the chain and the other chain are refused,
    // and the refusal names what the process already is.
    let other = chain::set_process_network(&OBENBLOCK_REGTEST).unwrap_err();
    assert!(other.contains("already") && other.contains("testnet"), "{other}");
    let gnb = chain::set_process_network(&GNB_TESTNET).unwrap_err();
    assert!(gnb.contains("already") && gnb.to_lowercase().contains("obenblock"), "{gnb}");
    assert_eq!(chain::process_test_network(), Some(ChainId::ObenBlockTestnet));

    // A test-family key signs for the public test network: the consensus
    // script check passes under its chain id and under no other.
    let kp = generate_keypair(true);
    let to = generate_keypair(true);
    let (own, dest) = (kp.address_bytes().to_vec(), to.address_bytes().to_vec());
    let coins = [Utxo { txid: [7; 32], index: 0, output: TxOutput { value: 100 * SAT, script_pubkey: own.clone() } }];
    let opts = PaymentOptions { next_block_height: Some(1), ..PaymentOptions::default() };
    let p = TxBuilder::build_payment_from(&kp, &coins, SourceForm::Legacy, &dest, Network::Testnet, 10 * SAT, &opts).unwrap();
    let spent = [coins[0].output.clone()];
    let verify = |id: ChainId| sighash::verify_tx_scripts_with(&p.tx, &spent, id, 1, 0, 0, core::activation::NEVER);
    assert_eq!(verify(ChainId::ObenBlockTestnet), Ok(SighashVersion::V3));
    for id in ChainId::ALL {
        if id != ChainId::ObenBlockTestnet {
            assert!(verify(id).is_err(), "a public test network spend must not verify on {id:?}");
        }
    }
    // A mainnet address is not an address of the test family, and the reverse.
    let main = generate_keypair(false);
    assert!(Address::parse_for_network(&main.address, Network::Testnet).is_err());
    assert!(Address::parse_for_network(&kp.address, Network::Mainnet).is_err());

    // A node of the other test network does not start in this process, and
    // the refusal binds nothing: the node of this network then starts with
    // its own proof-of-work parameters.
    assert_eq!(core::set_node_chain_id(ChainId::ObenBlockRegtest), Err(ChainId::ObenBlockMainnet));
    assert_eq!(core::set_node_chain_id(ChainId::Testnet), Err(ChainId::ObenBlockMainnet));
    assert_eq!(core::set_node_chain_id(ChainId::ObenBlockTestnet), Ok(()));
    assert_eq!(core::node_chain_id(), ChainId::ObenBlockTestnet);
    assert_eq!(pow_scheme::node_pow_scheme(),
               PowScheme::Sha256d(Sha256dParams::obenblock_testnet(OBB_TESTNET_GENESIS_TIMESTAMP)));
    assert_eq!(core::set_node_chain_id(ChainId::ObenBlockRegtest), Err(ChainId::ObenBlockTestnet));
    assert_eq!(core::set_node_chain_id(ChainId::ObenBlockMainnet), Err(ChainId::ObenBlockTestnet));
}
