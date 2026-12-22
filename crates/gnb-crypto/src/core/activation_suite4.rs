//! Activation of signature suite 0x0004 (SLH-DSA-SHAKE-256s AND Falcon-1024,
//! the cold suite; `docs/CONSENSUS.md`, "Suite 0x0004",
//! `docs/DESIGN-suite-0004.md`).
//!
//! The suite has its own schedule, next to the two hardening upgrades of
//! [`super::activation`] and with the same API: one constant per network, the
//! `*_for_network` / `*_for_chain` lookups, the process-wide height with a
//! per-thread test override, the signer's height, and the inclusive
//! predicate (`height >= activation height`, [`is_active_at`]; here with
//! [`NEVER`] never open).
//!
//! | network | suite-0x0004 activation height |
//! | --- | --- |
//! | GnB mainnet | [`MAINNET_SUITE4_ACTIVATION_HEIGHT`] = [`NEVER`] |
//! | GnB testnet | [`TESTNET_SUITE4_ACTIVATION_HEIGHT`] = [`NEVER`] |
//! | ObenBlock mainnet | [`OBENBLOCK_SUITE4_ACTIVATION_HEIGHT`] = [`NEVER`] until the owner schedules it |
//! | regtest (ObenBlock regtest) | [`REGTEST_SUITE4_ACTIVATION_HEIGHT`] = 0 (active from genesis) |
//!
//! GnB's two networks never activate the suite: a node of this release
//! validates and produces exactly the bytes of the earlier release there.
//! ObenBlock mainnet stays at [`NEVER`] until the owner sets a height at
//! release (derive it like `activation::MAINNET_HARDENING_ACTIVATION_HEIGHT`:
//! a height on the difficulty schedule far enough ahead for every node to
//! upgrade, checked against the real tip).
//!
//! # What the height gates
//!
//! Below the height (and wherever it is [`NEVER`]) a suite-0x0004 key or
//! signature is refused exactly as an unknown suite was before this module
//! existed: a non-canonical signature in a key-hash witness, `NotHybridKey`
//! for a policy key. From it, suite 0x0004 is valid in sighash-v3 transaction
//! signatures (key-hash witnesses and spend-policy keys), and a policy
//! signature may be up to 32 KiB. The mapping from a block height to the
//! suites valid in it is ONE function, `core::sighash::suite_rules_at_gates`
//! (`crypto::SuiteRules::at_gates`).
//!
//! The suite builds on the second hardening upgrade (sighash v3, the PF-4
//! key-identity rule, suite 0x0003): `crypto::SuiteRules::at_gates` holds it
//! closed below the second hardening height whatever this module says, so no
//! schedule can open suite 0x0004 before the rules it is specified under.
//!
//! # Which height
//!
//! The header height of the block that contains the transaction (mempool and
//! producers: the next block's height), as for every other transaction rule
//! (`super::activation`, "Which height").
//!
//! # One schedule per suite
//!
//! `activation.rs` advises reusing a height unless a rule needs its own
//! schedule. This one does: suite 0x0004 is opt-in and loosens the rules (it
//! makes more transactions valid), so it can ship dormant on a live network
//! and be scheduled by the owner independently of any fix. The integration
//! of the post-quantum hardening round may fold this height into a shared
//! one; every consumer reads it through this module only.

use std::cell::Cell;

use super::activation::ActivationNetwork;
use super::ChainId;

pub use super::activation::NEVER;

/// `true` iff the suite-0x0004 gate with activation height
/// `activation_height` is open for a block at `height`: the inclusive
/// predicate of `activation::is_active_at`, except that [`NEVER`] is never
/// open. `activation::is_active_at(u64::MAX, NEVER)` is true (the sentinel
/// is the largest height). This gate makes MORE transactions valid, so that
/// corner would open the suite at the one height `u64::MAX` on a network
/// that never scheduled it; it is unreachable in practice and excluded
/// here, so that "not scheduled" means the earlier rules at every `u64`
/// height.
#[inline]
pub const fn is_active_at(height: u64, activation_height: u64) -> bool {
    activation_height != NEVER && super::activation::is_active_at(height, activation_height)
}

/// GnB mainnet never activates suite 0x0004 in this release.
pub const MAINNET_SUITE4_ACTIVATION_HEIGHT: u64 = NEVER;

/// GnB testnet never activates suite 0x0004 in this release (unlike the
/// hardening upgrades, which its testnet runs from genesis): GnB's networks
/// stay byte-identical.
pub const TESTNET_SUITE4_ACTIVATION_HEIGHT: u64 = NEVER;

/// Regtest (ObenBlock regtest) activates suite 0x0004 from genesis.
pub const REGTEST_SUITE4_ACTIVATION_HEIGHT: u64 = 0;

/// ObenBlock mainnet: not scheduled ([`NEVER`]) until the owner sets the
/// height at release.
pub const OBENBLOCK_SUITE4_ACTIVATION_HEIGHT: u64 = NEVER;

/// Suite-0x0004 activation height for a network.
pub const fn suite4_activation_height_for_network(net: ActivationNetwork) -> u64 {
    match net {
        ActivationNetwork::Mainnet => MAINNET_SUITE4_ACTIVATION_HEIGHT,
        ActivationNetwork::Testnet => TESTNET_SUITE4_ACTIVATION_HEIGHT,
        ActivationNetwork::Regtest => REGTEST_SUITE4_ACTIVATION_HEIGHT,
        ActivationNetwork::ObenBlockMainnet | ActivationNetwork::ObenBlockTestnet => OBENBLOCK_SUITE4_ACTIVATION_HEIGHT,
    }
}

/// Suite-0x0004 activation height for a chain id.
pub const fn suite4_activation_height_for_chain(id: ChainId) -> u64 {
    match id {
        ChainId::Mainnet => MAINNET_SUITE4_ACTIVATION_HEIGHT,
        ChainId::Testnet => TESTNET_SUITE4_ACTIVATION_HEIGHT,
        ChainId::ObenBlockMainnet | ChainId::ObenBlockTestnet => OBENBLOCK_SUITE4_ACTIVATION_HEIGHT,
        ChainId::ObenBlockRegtest => REGTEST_SUITE4_ACTIVATION_HEIGHT,
    }
}

thread_local! {
    static THREAD_OVERRIDE: Cell<Option<u64>> = const { Cell::new(None) };
}

/// The process-wide suite-0x0004 activation height. Same precedence as
/// `activation::hardening_activation_height`: a [`scoped_override`] on the
/// calling thread, then the node's chain id (`super::node_chain_id()`, GnB
/// mainnet when no chain was selected).
pub fn suite4_activation_height() -> u64 {
    if let Some(h) = THREAD_OVERRIDE.with(|c| c.get()) {
        return h;
    }
    suite4_activation_height_for_chain(super::node_chain_id())
}

/// Suite-0x0004 activation height for a signer of chain `id`: the signer's
/// own chain, never the node's global (a wallet signs for the chain of its
/// address), unless a test override is active on the thread.
pub fn suite4_activation_height_for_signer(id: ChainId) -> u64 {
    if let Some(h) = THREAD_OVERRIDE.with(|c| c.get()) {
        return h;
    }
    suite4_activation_height_for_chain(id)
}

/// `true` iff the suite-0x0004 gate is open at `height` under the
/// process-wide activation height. (Whether the suite is VALID there also
/// needs the second hardening rules: `core::sighash::suite_rules_for_height`.)
pub fn suite4_active_at(height: u64) -> bool {
    is_active_at(height, suite4_activation_height())
}

/// Guard returned by [`scoped_override`]; restores the previous value on drop.
#[must_use = "the override ends when the guard is dropped"]
pub struct OverrideGuard {
    previous: Option<u64>,
}

impl Drop for OverrideGuard {
    fn drop(&mut self) {
        let prev = self.previous;
        THREAD_OVERRIDE.with(|c| c.set(prev));
    }
}

/// Override [`suite4_activation_height`] on the **calling thread** until the
/// returned guard is dropped (tests only; see `activation::scoped_override`).
/// Independent of the hardening upgrades' overrides.
pub fn scoped_override(activation_height: u64) -> OverrideGuard {
    let previous = THREAD_OVERRIDE.with(|c| c.replace(Some(activation_height)));
    OverrideGuard { previous }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::activation;

    fn chain_id_unset() -> bool {
        super::super::NODE_CHAIN_ID.get().is_none()
    }

    /// The schedule of this release: closed on every live network, open on
    /// regtest only.
    #[test]
    fn schedule_is_never_on_every_live_network_and_genesis_on_regtest() {
        assert_eq!(MAINNET_SUITE4_ACTIVATION_HEIGHT, NEVER);
        assert_eq!(TESTNET_SUITE4_ACTIVATION_HEIGHT, NEVER);
        assert_eq!(OBENBLOCK_SUITE4_ACTIVATION_HEIGHT, NEVER);
        assert_eq!(REGTEST_SUITE4_ACTIVATION_HEIGHT, 0);
        for id in [ChainId::Mainnet, ChainId::Testnet, ChainId::ObenBlockMainnet] {
            assert_eq!(suite4_activation_height_for_chain(id), NEVER, "{id:?}");
            assert_eq!(suite4_activation_height_for_signer(id), NEVER, "{id:?}");
        }
        assert_eq!(suite4_activation_height_for_chain(ChainId::ObenBlockRegtest), 0);
        for id in [ChainId::Mainnet, ChainId::Testnet, ChainId::ObenBlockMainnet, ChainId::ObenBlockRegtest] {
            assert_eq!(
                suite4_activation_height_for_chain(id),
                suite4_activation_height_for_network(ActivationNetwork::from(id)),
                "{id:?}"
            );
        }
        // A process that selected no chain keeps GnB mainnet's schedule.
        if chain_id_unset() {
            assert_eq!(suite4_activation_height(), NEVER);
            assert!(!suite4_active_at(u64::MAX - 1));
            assert!(!suite4_active_at(u64::MAX), "NEVER is never");
        }
    }

    /// The suite never activates below the second hardening upgrade it is
    /// specified under, on any network (and `SuiteRules::at_gates` enforces
    /// it for any future pair of heights).
    #[test]
    fn the_suite_follows_the_second_hardening_on_every_network() {
        for net in [ActivationNetwork::Mainnet, ActivationNetwork::Testnet, ActivationNetwork::Regtest,
                    ActivationNetwork::ObenBlockMainnet] {
            assert!(
                suite4_activation_height_for_network(net) >= activation::hardening2_activation_height_for_network(net),
                "{net:?}"
            );
        }
    }

    #[test]
    fn boundary_is_inclusive() {
        assert!(!is_active_at(99, 100));
        assert!(is_active_at(100, 100));
        assert!(is_active_at(0, 0));
        assert!(!is_active_at(u64::MAX - 1, NEVER));
        // NEVER is never, also at the sentinel's own height, where the
        // shared predicate of the hardening upgrades says "active".
        assert!(!is_active_at(u64::MAX, NEVER));
        assert!(activation::is_active_at(u64::MAX, NEVER));
        assert!(is_active_at(u64::MAX, u64::MAX - 1));
    }

    #[test]
    fn override_is_scoped_per_thread_and_independent_of_the_hardening_overrides() {
        let first = activation::hardening_activation_height();
        let second = activation::hardening2_activation_height();
        let before = suite4_activation_height();
        {
            let _g = scoped_override(5);
            assert_eq!(suite4_activation_height(), 5);
            assert!(!suite4_active_at(4));
            assert!(suite4_active_at(5));
            assert_eq!(suite4_activation_height_for_signer(ChainId::Mainnet), 5);
            assert_eq!(suite4_activation_height_for_signer(ChainId::ObenBlockMainnet), 5);
            assert_eq!(activation::hardening_activation_height(), first);
            assert_eq!(activation::hardening2_activation_height(), second);
            {
                let _inner = scoped_override(NEVER);
                assert_eq!(suite4_activation_height(), NEVER);
            }
            assert_eq!(suite4_activation_height(), 5);
            // Another thread does not see this thread's override.
            let other = std::thread::spawn(suite4_activation_height).join().unwrap();
            assert_eq!(other, before);
            // The hardening overrides do not move this height.
            let _h1 = activation::scoped_override(1);
            let _h2 = activation::scoped_override_v2(2);
            assert_eq!(suite4_activation_height(), 5);
        }
        assert_eq!(suite4_activation_height(), before);
        assert_eq!(suite4_activation_height_for_signer(ChainId::ObenBlockRegtest), REGTEST_SUITE4_ACTIVATION_HEIGHT);
    }
}
