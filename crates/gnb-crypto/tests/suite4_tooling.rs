//! Suite 0x0004 and the tooling that stays hybrid-only.
//!
//! Static public descriptors (`docs/DESCRIPTORS.md`) and PQ-PSBT v1
//! (`docs/PQ-PSBT.md`) carry suite-0x0001 keys only: they refuse a suite
//! 0x0003 key today, and suite 0x0004 changes nothing there. These tests pin
//! that the new key type is REFUSED by name of the same rule, never
//! half-accepted (a descriptor that parsed a cold key would compute a script
//! its own restore path refuses, and a 31 kB signature does not fit a
//! PQ-PSBT v1 signature field). Policies do accept cold keys, from the suite-4
//! height: `core::policy` and `wallet::policy_spend` test that.

use gnb_crypto::address::Network;
use gnb_crypto::crypto::{self, KeySuite, SuiteRules};
use gnb_crypto::wallet::descriptor::{Descriptor, PublicPool};

fn keys() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let hybrid = crypto::generate_keypair_from_seed_for_suite_secret(KeySuite::Hybrid, &[0x61; 32]).unwrap().0;
    let conservative = crypto::generate_keypair_from_seed_for_suite_secret(KeySuite::Conservative, &[0x62; 32]).unwrap().0;
    let cold = crypto::generate_keypair_from_seed_for_suite_secret(KeySuite::Cold, &[0x63; 32]).unwrap().0;
    (hybrid, conservative, cold)
}

#[test]
fn descriptors_refuse_cold_and_conservative_keys_alike() {
    let (hybrid, conservative, cold) = keys();
    assert_eq!(cold.len(), crypto::COLD_PUBLIC_KEY_LEN);
    assert!(crypto::is_cold_public_key(&cold));
    // The control: the hybrid key is a descriptor key in every position.
    let h = hex::encode(&hybrid);
    for body in [format!("gnbd1(mainnet,pkh({h}))"), format!("gnbd1(testnet,policy(1,0,0,{h}))"),
                 format!("gnbd1(mainnet,tree(policy(1,0,0,{h}),policy(1,7,0,{h})))")] {
        let descriptor = Descriptor::create(&body).unwrap_or_else(|e| panic!("{body:.40}: {e}"));
        assert_eq!(Descriptor::parse(descriptor.as_str()).unwrap(), descriptor);
    }
    // Neither stronger suite is one, alone or beside a hybrid key, on
    // creation or on restore.
    for (name, key) in [("conservative", &conservative), ("cold", &cold)] {
        let k = hex::encode(key);
        for body in [
            format!("gnbd1(mainnet,pkh({k}))"),
            format!("gnbd1(testnet,pkh({k}))"),
            format!("gnbd1(mainnet,policy(1,0,0,{k}))"),
            format!("gnbd1(mainnet,policy(1,0,0,{h},{k}))"),
            format!("gnbd1(mainnet,policy(2,0,0,{k},{h}))"),
            format!("gnbd1(mainnet,tree(policy(1,0,0,{h}),policy(1,7,0,{k})))"),
        ] {
            assert_eq!(Descriptor::create(&body).unwrap_err(), "unsupported public key representation",
                "{name}: {body:.48}");
            // A checksum computed for the refused body does not make it
            // parse either.
            let checksum = gnb_crypto::wallet::descriptor::checksum(&body).unwrap();
            assert_eq!(Descriptor::parse(&format!("{body}#{checksum}")).unwrap_err(),
                "unsupported public key representation", "{name}: {body:.48}");
        }
        for network in [Network::Mainnet, Network::Testnet] {
            assert_eq!(PublicPool::from_public_keys(network, &[k.clone()]).unwrap_err(),
                "unsupported public key representation", "{name}");
            assert_eq!(PublicPool::from_public_keys(network, &[h.clone(), k.clone()]).unwrap_err(),
                "unsupported public key representation", "{name}");
        }
    }
    // The raw (headerless) form exists for suite 0x0001 only: a cold key
    // without its header is no key of any suite.
    let headerless = &cold[crypto::SUITE_HEADER_LEN..];
    assert_eq!(crypto::public_key_suite_under(headerless, SuiteRules::COLD), None);
    assert_eq!(Descriptor::create(&format!("gnbd1(mainnet,pkh({}))", hex::encode(headerless))).unwrap_err(),
        "unsupported public key representation");
}

/// The suite names a wallet option takes, and that every suite id round
/// trips: `--suite` in `gnb-wallet` and `gnb-cli` parses with this function.
#[test]
fn the_suite_option_names_every_suite_and_nothing_else() {
    for suite in KeySuite::ALL {
        assert_eq!(KeySuite::parse(suite.name()).unwrap(), suite);
        assert_eq!(KeySuite::parse(&format!("0x{:04x}", suite.id())).unwrap(), suite);
        assert_eq!(KeySuite::parse(&suite.id().to_string()).unwrap(), suite);
    }
    assert_eq!(KeySuite::parse("cold").unwrap(), KeySuite::Cold);
    assert_eq!(KeySuite::Cold.id(), crypto::SUITE_COLD);
    assert_eq!(KeySuite::parse("conservative").unwrap().id(), crypto::SUITE_CONSERVATIVE);
    assert_eq!(crypto::SUITE_CONSERVATIVE, 0x0003, "SUITE_CONSERVATIVE keeps meaning 0x0003");
    assert_eq!(crypto::SUITE_COLD, 0x0004);
    // As for the two earlier names: case and surrounding blanks are ignored.
    for accepted in ["Cold", "COLD", " cold ", "0X0004"] {
        assert_eq!(KeySuite::parse(accepted).unwrap(), KeySuite::Cold, "{accepted:?}");
    }
    // Suite 0x0002 (ML-DSA-65 alone) is no wallet suite; unknown ids and
    // near misses name nothing.
    for refused in ["", "0x0002", "2", "0x0005", "5", "0", "slh", "256s", "0x4", "04", "cold4", "hybrid,cold"] {
        assert!(KeySuite::parse(refused).is_err(), "{refused:?} must not name a suite");
    }
}
