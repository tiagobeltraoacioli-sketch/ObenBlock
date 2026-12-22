//! Activation schedule of the 256-bit single-key output form
//! ([`super::key_hash256`], docs/DESIGN-address-256.md).
//!
//! The form is a consensus change (a new valid `script_pubkey`), so it is
//! gated exactly like the hardening upgrades of [`super::activation`], on its
//! own schedule:
//!
//! | network | activation height |
//! | --- | --- |
//! | GnB mainnet | [`MAINNET_ADDRESS256_ACTIVATION_HEIGHT`] = [`NEVER`] |
//! | GnB testnet | [`TESTNET_ADDRESS256_ACTIVATION_HEIGHT`] = [`NEVER`] |
//! | ObenBlock mainnet | [`OBENBLOCK_ADDRESS256_ACTIVATION_HEIGHT`] = [`NEVER`] until the owner schedules it |
//! | ObenBlock regtest | [`REGTEST_ADDRESS256_ACTIVATION_HEIGHT`] = 0 (active from genesis) |
//!
//! GnB's two networks are not part of this change: with [`NEVER`] a node of
//! either validates and produces exactly the bytes it did before this module
//! existed. (The hardening upgrades set the GnB testnet to 0; this gate does
//! not, because the form is an ObenBlock decision and GnB stays byte-identical.)
//!
//! A gated rule applies to a block iff `block_height >= activation_height`
//! ([`super::activation::is_active_at`]), and below the height the old
//! behaviour is reproduced exactly: a 33-byte script that starts with the
//! form's tag is then "neither a key hash nor a policy", with the error
//! strings the node produced before.
//!
//! # Which height
//!
//! Every rule gated here is a transaction rule that runs before the block
//! reaches GhostDAG, so it compares the **header height** of the block that
//! contains the transaction (`accept_block`; [`super::activation`], "Which
//! height"). Relay policy, block templates and wallets compare the height of
//! the next block (`getdaginfo` `next_block_height`).
//!
//! # Relation to the hardening upgrades
//!
//! A coin of the new form is spent only under sighash v3 (the first hardening
//! upgrade) and its witness names a suite under the rules of the block's
//! height (the second upgrade for suite 0x0003). The form is therefore in
//! force only where the first hardening upgrade is too:
//! [`super::key_hash256::OutputRules::at`] takes both heights and requires
//! both. On every network this schedule is at or above the first hardening
//! height (test `schedule_is_at_or_above_the_hardening_height`), so the
//! effective height is this module's.
//!
//! # API
//!
//! The same shape as [`super::activation`]: per-network constants,
//! [`address256_activation_height_for_network`] /
//! [`address256_activation_height_for_chain`], the process-wide
//! [`address256_activation_height`] (a test override on the calling thread
//! first, then the node's chain), [`address256_activation_height_for_signer`]
//! for wallets, [`address256_active_at`], and [`scoped_override_address256`]
//! for tests. One addition, for rehearsing the boundary with real binaries:
//! [`set_regtest_address256_height_override`], honoured only on ObenBlock
//! regtest (the node's `--address256-height`, refused on every other network,
//! as `--powit-height` is on mainnet).
//!
//! # Scheduling the ObenBlock mainnet height
//!
//! Changing [`OBENBLOCK_ADDRESS256_ACTIVATION_HEIGHT`] from [`NEVER`] is a
//! coordinated network upgrade: every node, miner and wallet must run a
//! build that carries the same height before the chain reaches it. Its
//! copies in the independent references move with it: the generator of the
//! consensus vectors (`crates/gnb-crypto/tests/gen_consensus_vectors.rs`
//! pins its own activation height per case and is unaffected) and
//! `reference/gnb_validity.py` (which takes the height as an argument). The
//! pinned web-wallet core compiles the height in
//! ([`address256_activation_height_for_signer`]) and must be rebuilt and
//! re-pinned when it starts using the form.

use std::cell::Cell;
use std::sync::OnceLock;

use super::activation::{is_active_at, ActivationNetwork, NEVER};
use super::ChainId;

/// GnB mainnet: the form is not planned there.
pub const MAINNET_ADDRESS256_ACTIVATION_HEIGHT: u64 = NEVER;

/// GnB testnet: not planned either (GnB networks stay byte-identical).
pub const TESTNET_ADDRESS256_ACTIVATION_HEIGHT: u64 = NEVER;

/// ObenBlock regtest: active from genesis (the pattern of the hardening
/// upgrades on test networks). [`set_regtest_address256_height_override`]
/// moves it for a rehearsal of the boundary.
pub const REGTEST_ADDRESS256_ACTIVATION_HEIGHT: u64 = 0;

/// ObenBlock mainnet: not scheduled. The owner sets the height at release
/// (module documentation, "Scheduling the ObenBlock mainnet height").
pub const OBENBLOCK_ADDRESS256_ACTIVATION_HEIGHT: u64 = NEVER;

/// Activation height of the 256-bit single-key output form for a network.
pub const fn address256_activation_height_for_network(net: ActivationNetwork) -> u64 {
    match net {
        ActivationNetwork::Mainnet => MAINNET_ADDRESS256_ACTIVATION_HEIGHT,
        ActivationNetwork::Testnet => TESTNET_ADDRESS256_ACTIVATION_HEIGHT,
        ActivationNetwork::Regtest => REGTEST_ADDRESS256_ACTIVATION_HEIGHT,
        ActivationNetwork::ObenBlockMainnet | ActivationNetwork::ObenBlockTestnet => OBENBLOCK_ADDRESS256_ACTIVATION_HEIGHT,
    }
}

/// Activation height of the 256-bit single-key output form for a chain id.
pub const fn address256_activation_height_for_chain(id: ChainId) -> u64 {
    match id {
        ChainId::Mainnet => MAINNET_ADDRESS256_ACTIVATION_HEIGHT,
        ChainId::Testnet => TESTNET_ADDRESS256_ACTIVATION_HEIGHT,
        ChainId::ObenBlockMainnet | ChainId::ObenBlockTestnet => OBENBLOCK_ADDRESS256_ACTIVATION_HEIGHT,
        ChainId::ObenBlockRegtest => REGTEST_ADDRESS256_ACTIVATION_HEIGHT,
    }
}

thread_local! {
    static THREAD_OVERRIDE: Cell<Option<u64>> = const { Cell::new(None) };
}

static REGTEST_OVERRIDE: OnceLock<u64> = OnceLock::new();

/// Move the activation height of **ObenBlock regtest** for this process (the
/// node's `--address256-height`, to rehearse the boundary with real
/// binaries). Set once, at start-up, before any block is validated. The value
/// is read only when the node's chain is ObenBlock regtest: on every other
/// chain it has no effect, and the node refuses the flag there.
///
/// `Err(current)` when a different height was already set.
pub fn set_regtest_address256_height_override(height: u64) -> Result<(), u64> {
    match REGTEST_OVERRIDE.set(height) {
        Ok(()) => Ok(()),
        Err(_) => {
            let cur = *REGTEST_OVERRIDE.get().expect("OnceLock set");
            if cur == height { Ok(()) } else { Err(cur) }
        }
    }
}

/// The schedule of `id`, with the regtest override applied to ObenBlock
/// regtest only.
fn height_for_chain_with_regtest_override(id: ChainId) -> u64 {
    if id == ChainId::ObenBlockRegtest {
        if let Some(h) = REGTEST_OVERRIDE.get() {
            return *h;
        }
    }
    address256_activation_height_for_chain(id)
}

/// The process-wide activation height of the 256-bit single-key output form.
///
/// Order of precedence, as [`super::activation::hardening_activation_height`]:
/// 1. a [`scoped_override_address256`] active on the calling thread (tests);
/// 2. the node's chain id (`set_node_chain_id`), with the regtest override on
///    ObenBlock regtest;
/// 3. otherwise the height of `node_chain_id()`'s default (GnB mainnet:
///    [`NEVER`]).
pub fn address256_activation_height() -> u64 {
    if let Some(h) = THREAD_OVERRIDE.with(|c| c.get()) {
        return h;
    }
    height_for_chain_with_regtest_override(super::node_chain_id())
}

/// Activation height for a signer of chain `id` (wallets never call
/// `set_node_chain_id`; see
/// [`super::activation::hardening_activation_height_for_signer`]): a
/// [`scoped_override_address256`] on the calling thread, otherwise the
/// schedule of `id` (with the regtest override, when the process set one).
pub fn address256_activation_height_for_signer(id: ChainId) -> u64 {
    if let Some(h) = THREAD_OVERRIDE.with(|c| c.get()) {
        return h;
    }
    height_for_chain_with_regtest_override(id)
}

/// `true` iff the schedule alone puts the form in force at `height` under the
/// process-wide activation height. Consensus code uses
/// [`super::key_hash256::OutputRules::for_height`], which also requires the
/// first hardening upgrade.
pub fn address256_active_at(height: u64) -> bool {
    is_active_at(height, address256_activation_height())
}

/// Guard returned by [`scoped_override_address256`]; restores the previous
/// value on drop.
#[must_use = "the override ends when the guard is dropped"]
pub struct Address256OverrideGuard {
    previous: Option<u64>,
}

impl Drop for Address256OverrideGuard {
    fn drop(&mut self) {
        let prev = self.previous;
        THREAD_OVERRIDE.with(|c| c.set(prev));
    }
}

/// Override [`address256_activation_height`] on the **calling thread** until
/// the returned guard is dropped (tests only; see
/// [`super::activation::scoped_override`]). Independent of the overrides of
/// the hardening upgrades.
pub fn scoped_override_address256(activation_height: u64) -> Address256OverrideGuard {
    let previous = THREAD_OVERRIDE.with(|c| c.replace(Some(activation_height)));
    Address256OverrideGuard { previous }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::activation;

    fn chain_id_unset() -> bool {
        super::super::NODE_CHAIN_ID.get().is_none()
    }

    /// The schedule of this round: only ObenBlock regtest has the form; no
    /// mainnet and no GnB network does until a height is chosen.
    #[test]
    fn schedule_matches_the_decision() {
        assert_eq!(MAINNET_ADDRESS256_ACTIVATION_HEIGHT, NEVER);
        assert_eq!(TESTNET_ADDRESS256_ACTIVATION_HEIGHT, NEVER);
        assert_eq!(OBENBLOCK_ADDRESS256_ACTIVATION_HEIGHT, NEVER);
        assert_eq!(REGTEST_ADDRESS256_ACTIVATION_HEIGHT, 0);
        for id in [ChainId::Mainnet, ChainId::Testnet, ChainId::ObenBlockMainnet, ChainId::ObenBlockRegtest] {
            assert_eq!(
                address256_activation_height_for_chain(id),
                address256_activation_height_for_network(ActivationNetwork::from(id))
            );
        }
        assert_eq!(address256_activation_height_for_chain(ChainId::ObenBlockRegtest), 0);
        assert_eq!(address256_activation_height_for_chain(ChainId::ObenBlockMainnet), NEVER);
    }

    /// The form needs sighash v3: on every network its height is at or above
    /// the first hardening height (and the second's on every network that
    /// has the form at all).
    #[test]
    fn schedule_is_at_or_above_the_hardening_height() {
        for net in [
            ActivationNetwork::Mainnet,
            ActivationNetwork::Testnet,
            ActivationNetwork::Regtest,
            ActivationNetwork::ObenBlockMainnet,
        ] {
            let a = address256_activation_height_for_network(net);
            assert!(a >= activation::hardening_activation_height_for_network(net), "{net:?}");
            if a != NEVER {
                assert!(a >= activation::hardening2_activation_height_for_network(net), "{net:?}");
            }
        }
    }

    #[test]
    fn unset_chain_id_defaults_to_never_and_override_is_scoped() {
        if chain_id_unset() {
            assert_eq!(address256_activation_height(), NEVER);
            assert!(!address256_active_at(u64::MAX - 1));
        }
        let before = address256_activation_height();
        let hardening = activation::hardening_activation_height();
        {
            let _g = scoped_override_address256(7);
            assert_eq!(address256_activation_height(), 7);
            assert!(!address256_active_at(6));
            assert!(address256_active_at(7));
            assert_eq!(address256_activation_height_for_signer(ChainId::ObenBlockMainnet), 7);
            // Independent of the hardening overrides.
            assert_eq!(activation::hardening_activation_height(), hardening);
            {
                let _inner = scoped_override_address256(NEVER);
                assert_eq!(address256_activation_height(), NEVER);
            }
            assert_eq!(address256_activation_height(), 7);
            // Another thread does not see this thread's override.
            let other = std::thread::spawn(address256_activation_height).join().unwrap();
            assert_eq!(other, before);
        }
        assert_eq!(address256_activation_height(), before);
    }

    /// Signers follow their own chain's schedule unless a test override is
    /// active on the thread. (No test of this binary sets the regtest
    /// override: it is process-wide.)
    #[test]
    fn signer_height_follows_the_signer_chain() {
        assert_eq!(address256_activation_height_for_signer(ChainId::Mainnet), NEVER);
        assert_eq!(address256_activation_height_for_signer(ChainId::Testnet), NEVER);
        assert_eq!(address256_activation_height_for_signer(ChainId::ObenBlockMainnet), NEVER);
        assert_eq!(address256_activation_height_for_signer(ChainId::ObenBlockRegtest), REGTEST_ADDRESS256_ACTIVATION_HEIGHT);
    }
}
