//! The regtest override of the 256-bit single-key form's activation height
//! (`core::address256_activation::set_regtest_address256_height_override`,
//! the node's `--address256-height`): it moves ObenBlock regtest and nothing
//! else, is set once, and a different second value is refused.
//!
//! The override and the node's chain id are process-wide and set once, so
//! this file is its own test process and has one test.

use gnb_crypto::core::activation::NEVER;
use gnb_crypto::core::address256_activation as a256;
use gnb_crypto::core::key_hash256::{self, OutputForm, OutputRules};
use gnb_crypto::core::{self, ChainId};

#[test]
fn the_regtest_override_moves_obenblock_regtest_only() {
    let script = key_hash256::script(&[0x11; 32]);

    // Before any override: the schedule (regtest from genesis, every other
    // network never).
    assert_eq!(a256::address256_activation_height_for_signer(ChainId::ObenBlockRegtest), 0);
    assert_eq!(a256::address256_activation_height(), NEVER, "an unset chain id is GnB mainnet");

    assert_eq!(a256::set_regtest_address256_height_override(120), Ok(()));
    assert_eq!(a256::set_regtest_address256_height_override(120), Ok(()), "the same value again is accepted");
    assert_eq!(a256::set_regtest_address256_height_override(7), Err(120), "a different value is refused");
    assert_eq!(a256::set_regtest_address256_height_override(NEVER), Err(120));

    // Wallets (no node chain id): ObenBlock regtest moved, nothing else did.
    assert_eq!(a256::address256_activation_height_for_signer(ChainId::ObenBlockRegtest), 120);
    for id in [ChainId::Mainnet, ChainId::Testnet, ChainId::ObenBlockMainnet] {
        assert_eq!(a256::address256_activation_height_for_signer(id), NEVER, "{id:?}");
        assert!(!OutputRules::for_signer(u64::MAX - 1, id).key_hash256(), "{id:?}");
    }
    assert!(!OutputRules::for_signer(119, ChainId::ObenBlockRegtest).key_hash256());
    assert!(OutputRules::for_signer(120, ChainId::ObenBlockRegtest).key_hash256());
    // The schedule constants are what they were.
    assert_eq!(a256::address256_activation_height_for_chain(ChainId::ObenBlockRegtest), 0);
    assert_eq!(a256::REGTEST_ADDRESS256_ACTIVATION_HEIGHT, 0);

    // A process that is not ObenBlock regtest does not read the override.
    assert_eq!(a256::address256_activation_height(), NEVER);
    assert_eq!(key_hash256::output_form_at(&script, 1_000_000), None);

    // The node on ObenBlock regtest does.
    core::set_node_chain_id(ChainId::ObenBlockRegtest).expect("fresh process");
    assert_eq!(a256::address256_activation_height(), 120);
    assert!(!a256::address256_active_at(119));
    assert!(a256::address256_active_at(120));
    assert_eq!(key_hash256::output_form_at(&script, 119), None);
    assert_eq!(key_hash256::output_form_at(&script, 120), Some(OutputForm::KeyHash256));
    assert_eq!(key_hash256::output_form_at(&[0x22; 20], 119), Some(OutputForm::PubkeyHash));

    // A thread override (tests) still comes first, and ends with its guard.
    {
        let _g = a256::scoped_override_address256(5);
        assert_eq!(a256::address256_activation_height(), 5);
        assert_eq!(a256::address256_activation_height_for_signer(ChainId::ObenBlockMainnet), 5);
    }
    assert_eq!(a256::address256_activation_height(), 120);
}
