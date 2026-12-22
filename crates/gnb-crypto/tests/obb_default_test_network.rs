//! A process that selected ObenBlock and no test network (a mainnet node, a
//! tool that only names the chain): a key of the test address family signs
//! for the chain's default test network, the local regtest, exactly as
//! before the public test network existed. A regtest node then fixes
//! regtest, and the public test network can no longer be selected. Own test
//! process.

use gnb_crypto::address::Network;
use gnb_crypto::core::chain::{self, Chain, OBENBLOCK_MAINNET, OBENBLOCK_REGTEST, OBENBLOCK_TESTNET};
use gnb_crypto::core::{self, ChainId};

#[test]
fn without_a_selection_the_test_family_is_regtest() {
    assert_eq!(chain::set_process_network(&OBENBLOCK_MAINNET), Ok(()));
    assert_eq!(chain::process_chain(), Chain::ObenBlock);
    assert_eq!(chain::process_test_network(), None, "a main network fixes the chain only");
    assert_eq!(ChainId::for_network(Network::Testnet), ChainId::ObenBlockRegtest);
    assert_eq!(ChainId::for_network(Network::Mainnet), ChainId::ObenBlockMainnet);

    // A regtest node fixes regtest as the test network of the process.
    assert_eq!(core::set_node_chain_id(ChainId::ObenBlockRegtest), Ok(()));
    assert_eq!(chain::process_test_network(), Some(ChainId::ObenBlockRegtest));
    assert_eq!(ChainId::for_network(Network::Testnet), ChainId::ObenBlockRegtest);
    assert_eq!(chain::set_process_network(&OBENBLOCK_REGTEST), Ok(()));
    let refused = chain::set_process_network(&OBENBLOCK_TESTNET).unwrap_err();
    assert!(refused.contains("already") && refused.contains("regtest"), "{refused}");
    assert_eq!(core::set_node_chain_id(ChainId::ObenBlockTestnet), Err(ChainId::ObenBlockRegtest));
    assert_eq!(ChainId::for_network(Network::Testnet), ChainId::ObenBlockRegtest);
}
