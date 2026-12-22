//! Activation of the witness key version 2 (scheme 1: ML-DSA-65 AND
//! Falcon-1024 AND a hash-based one-time signature;
//! `docs/DESIGN-powit-kes-hash.md`, `core::kes_hash`).
//!
//! This gate admits scheme 1 and nothing else. A later scheme (the reserved
//! scheme 2, Falcon-1024 AND hash-based) needs its own gate next to this
//! one and an entry in `kes_hash::key_version`; until then its key byte is
//! no key on any network at any height.
//!
//! Two heights per chain, both read against a witness duty's height (a
//! vote's target height; the opening height of an exit's or a rejoin's
//! epoch), so the rule needs no block context and a finality certificate
//! is judged as the chain judged its votes:
//!
//! * **activation** `A` ([`kes_hash_activation_height_for_chain`]): a
//!   signature by a version 2 key is valid iff the duty height is at or
//!   above `A`. Below it a version 2 key is what it is today, a key whose
//!   depth byte is out of range: every signature invalid.
//! * **legacy sunset** `S` ([`legacy_kes_sunset_height_for_chain`]): a
//!   signature by a version 1 key (hybrid ML-DSA-65 ‖ Falcon-1024 leaves) is
//!   valid iff the duty height is below `S`. The default is [`NEVER`] on
//!   every network: version 1 keys stay valid until their witness registers
//!   a version 2 key. DESIGN-powit-kes-hash.md §8 states what that costs and
//!   when a sunset may be scheduled (never while version 1 keys hold a
//!   third of a configuration's weight: their votes would stop counting
//!   and finality with them).
//!
//! Defaults: ObenBlock mainnet [`NEVER`] / [`NEVER`] until the owner
//! schedules the fork; ObenBlock regtest `0` / [`NEVER`]; the GnB networks
//! [`NEVER`] / [`NEVER`] (GnB runs PoWit, which this key version is not
//! wired into). With both at their mainnet defaults every byte a node
//! validates or produces is what it was before this module existed.
//!
//! The API follows `core::activation` (per-chain `const fn`, a process-wide
//! getter, a signer variant, a thread-scoped override for tests). PoCI
//! consensus code knows the chain it validates and reads the per-chain
//! value ([`kes_hash_activation_height_of`]).

use std::cell::Cell;

use super::activation::{self, NEVER};
use super::ChainId;

/// GnB mainnet and testnet: the key version never activates.
pub const GNB_KES_HASH_ACTIVATION_HEIGHT: u64 = NEVER;

/// ObenBlock mainnet: not scheduled. Scheduling it is the owner's decision
/// and a hard fork.
pub const OBENBLOCK_MAINNET_KES_HASH_ACTIVATION_HEIGHT: u64 = NEVER;

/// ObenBlock regtest: from the genesis block.
pub const OBENBLOCK_REGTEST_KES_HASH_ACTIVATION_HEIGHT: u64 = 0;

/// The legacy sunset of every network: version 1 keys are accepted until
/// their witness re-registers.
pub const LEGACY_KES_SUNSET_HEIGHT: u64 = NEVER;

/// Activation height of the witness key version 2 on a chain.
pub const fn kes_hash_activation_height_for_chain(id: ChainId) -> u64 {
    match id {
        ChainId::Mainnet | ChainId::Testnet => GNB_KES_HASH_ACTIVATION_HEIGHT,
        // The public test network: the witness key format of mainnet.
        ChainId::ObenBlockMainnet | ChainId::ObenBlockTestnet => OBENBLOCK_MAINNET_KES_HASH_ACTIVATION_HEIGHT,
        ChainId::ObenBlockRegtest => OBENBLOCK_REGTEST_KES_HASH_ACTIVATION_HEIGHT,
    }
}

/// Height from which version 1 witness keys are refused on a chain.
pub const fn legacy_kes_sunset_height_for_chain(id: ChainId) -> u64 {
    match id {
        ChainId::Mainnet | ChainId::Testnet | ChainId::ObenBlockMainnet | ChainId::ObenBlockRegtest
        | ChainId::ObenBlockTestnet => LEGACY_KES_SUNSET_HEIGHT,
    }
}

// The mainnet defaults this round must ship with.
const _: () = assert!(kes_hash_activation_height_for_chain(ChainId::ObenBlockMainnet) == NEVER);
const _: () = assert!(kes_hash_activation_height_for_chain(ChainId::ObenBlockTestnet) == NEVER);
const _: () = assert!(kes_hash_activation_height_for_chain(ChainId::Mainnet) == NEVER);
const _: () = assert!(kes_hash_activation_height_for_chain(ChainId::Testnet) == NEVER);
const _: () = assert!(legacy_kes_sunset_height_for_chain(ChainId::ObenBlockMainnet) == NEVER);
const _: () = assert!(legacy_kes_sunset_height_for_chain(ChainId::Mainnet) == NEVER);

thread_local! {
    static ACTIVATION_OVERRIDE: Cell<Option<u64>> = const { Cell::new(None) };
    static SUNSET_OVERRIDE: Cell<Option<u64>> = const { Cell::new(None) };
}

/// The activation height consensus code applies on the chain `chain_id`
/// names: a [`scoped_override`] on the calling thread (tests), then the
/// chain's constant. An unknown chain id never activates.
pub fn kes_hash_activation_height_of(chain_id: u32) -> u64 {
    if let Some(h) = ACTIVATION_OVERRIDE.with(|c| c.get()) {
        return h;
    }
    match ChainId::from_u32(chain_id) {
        Some(id) => kes_hash_activation_height_for_chain(id),
        None => NEVER,
    }
}

/// The legacy sunset height consensus code applies on the chain `chain_id`
/// names: a [`scoped_override_sunset`] on the calling thread (tests), then
/// the chain's constant. An unknown chain id has none.
pub fn legacy_kes_sunset_height_of(chain_id: u32) -> u64 {
    if let Some(h) = SUNSET_OVERRIDE.with(|c| c.get()) {
        return h;
    }
    match ChainId::from_u32(chain_id) {
        Some(id) => legacy_kes_sunset_height_for_chain(id),
        None => NEVER,
    }
}

/// `true` iff a version 2 key may sign a duty of `height` on `chain_id`.
/// [`NEVER`] means never: also not at the height `u64::MAX` itself, where
/// the plain comparison of `activation::is_active_at` would say yes.
pub fn kes_hash_active_at(chain_id: u32, height: u64) -> bool {
    let a = kes_hash_activation_height_of(chain_id);
    a != NEVER && activation::is_active_at(height, a)
}

/// `true` iff a version 1 key may still sign a duty of `height` on
/// `chain_id`: always, at every height, while the sunset is [`NEVER`] (the
/// default; a version 1 signature is then judged exactly as before this
/// module existed).
pub fn legacy_kes_accepted_at(chain_id: u32, height: u64) -> bool {
    let s = legacy_kes_sunset_height_of(chain_id);
    s == NEVER || !activation::is_active_at(height, s)
}

/// The process-wide activation height: a [`scoped_override`] on the calling
/// thread, then the node's chain id (`core::node_chain_id`: until a node
/// sets it, the mainnet of the process chain). For reporting (RPC);
/// validation reads [`kes_hash_activation_height_of`] with the chain id of
/// what it validates.
pub fn kes_hash_activation_height() -> u64 {
    kes_hash_activation_height_of(process_chain().to_u32())
}

/// The process-wide legacy sunset height (see [`kes_hash_activation_height`]).
pub fn legacy_kes_sunset_height() -> u64 {
    legacy_kes_sunset_height_of(process_chain().to_u32())
}

fn process_chain() -> ChainId {
    super::node_chain_id()
}

/// The activation height a signer of `chain` applies (an offline tool has
/// no process chain id): the thread override, then the chain's constant.
pub fn kes_hash_activation_height_for_signer(chain: ChainId) -> u64 {
    kes_hash_activation_height_of(chain.to_u32())
}

/// Guard returned by [`scoped_override`] and [`scoped_override_sunset`];
/// restores the previous value on drop.
#[must_use = "the override ends when the guard is dropped"]
pub struct OverrideGuard {
    cell: &'static std::thread::LocalKey<Cell<Option<u64>>>,
    previous: Option<u64>,
}

impl Drop for OverrideGuard {
    fn drop(&mut self) {
        let prev = self.previous;
        self.cell.with(|c| c.set(prev));
    }
}

/// Override the activation height on the calling thread until the guard is
/// dropped (tests only; see `activation::scoped_override`).
pub fn scoped_override(activation_height: u64) -> OverrideGuard {
    let previous = ACTIVATION_OVERRIDE.with(|c| c.replace(Some(activation_height)));
    OverrideGuard { cell: &ACTIVATION_OVERRIDE, previous }
}

/// Override the legacy sunset height on the calling thread until the guard
/// is dropped (tests only).
pub fn scoped_override_sunset(sunset_height: u64) -> OverrideGuard {
    let previous = SUNSET_OVERRIDE.with(|c| c.replace(Some(sunset_height)));
    OverrideGuard { cell: &SUNSET_OVERRIDE, previous }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OBB: u32 = ChainId::ObenBlockMainnet.to_u32();
    const REG: u32 = ChainId::ObenBlockRegtest.to_u32();
    const GNB: u32 = ChainId::Mainnet.to_u32();

    #[test]
    fn mainnet_defaults_are_never() {
        for chain in [OBB, GNB, ChainId::Testnet.to_u32(), 0xDEAD_BEEF] {
            assert_eq!(kes_hash_activation_height_of(chain), NEVER, "{chain:#x}");
            assert_eq!(legacy_kes_sunset_height_of(chain), NEVER, "{chain:#x}");
            for h in [0, 1, 1_000_000, u64::MAX - 1, u64::MAX] {
                assert!(!kes_hash_active_at(chain, h));
                assert!(legacy_kes_accepted_at(chain, h));
            }
        }
        // No test in this crate sets the node chain id: the process-wide
        // getters read a mainnet (GnB's, or ObenBlock's if a test selected
        // that process chain), and both never activate.
        assert_eq!(kes_hash_activation_height(), NEVER);
        assert_eq!(legacy_kes_sunset_height(), NEVER);
    }

    #[test]
    fn regtest_activates_at_genesis_and_keeps_version_1() {
        assert_eq!(kes_hash_activation_height_of(REG), 0);
        assert_eq!(kes_hash_activation_height_for_signer(ChainId::ObenBlockRegtest), 0);
        assert!(kes_hash_active_at(REG, 0) && kes_hash_active_at(REG, 12_345));
        assert_eq!(legacy_kes_sunset_height_of(REG), NEVER);
        assert!(legacy_kes_accepted_at(REG, 0) && legacy_kes_accepted_at(REG, u64::MAX - 1));
    }

    #[test]
    fn overrides_are_scoped_nested_and_independent() {
        {
            let _a = scoped_override(100);
            assert_eq!(kes_hash_activation_height_of(OBB), 100);
            assert_eq!(kes_hash_activation_height(), 100);
            assert!(!kes_hash_active_at(OBB, 99) && kes_hash_active_at(OBB, 100));
            // The sunset is untouched by the activation override.
            assert!(legacy_kes_accepted_at(OBB, 100));
            {
                let _s = scoped_override_sunset(200);
                assert!(legacy_kes_accepted_at(OBB, 199) && !legacy_kes_accepted_at(OBB, 200));
                assert_eq!(legacy_kes_sunset_height(), 200);
                let _inner = scoped_override(NEVER);
                assert!(!kes_hash_active_at(REG, 0));
            }
            assert_eq!(kes_hash_activation_height_of(OBB), 100);
            assert!(legacy_kes_accepted_at(OBB, 200));
        }
        assert_eq!(kes_hash_activation_height_of(OBB), NEVER);
        assert_eq!(kes_hash_activation_height_of(REG), 0);
    }

    #[test]
    fn an_override_does_not_leak_to_other_threads() {
        let _a = scoped_override(5);
        let other = std::thread::spawn(|| kes_hash_activation_height_of(OBB)).join().unwrap();
        assert_eq!(other, NEVER);
    }
}
