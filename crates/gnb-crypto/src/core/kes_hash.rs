//! Witness key version 2: forward-secure Falcon-1024 AND hash-based one-time
//! signatures (`docs/DESIGN-powit-kes-hash.md`).
//!
//! A version 1 key (`core::kes`) signs with a hybrid ML-DSA-65 ‖ Falcon-1024
//! leaf per epoch: two lattice schemes. A version 2 key signs every duty
//! twice, with two unrelated families, and both must verify:
//!
//! * a **Falcon-1024** leaf per epoch (the repository's `clean`
//!   implementation, canonical compact encoding), under a SHA3-256 Merkle
//!   tree as in version 1, and
//! * a **WOTS+ one-time key under an XMSS tree**, exactly FIPS 205 §5 and §6
//!   over SHAKE256 with `n = 32`, `lg_w = 4` (`core::hashsig`), sixteen
//!   one-time keys per epoch.
//!
//! ```text
//! seed_{e+1} = SHA3("OBB-KES-v2/step" ‖ seed_e)
//! Falcon_e   = Falcon-1024 key pair generated from SHA3("OBB-KES-v2/falcon" ‖ seed_e)
//! SK.seed_e  = SHA3("OBB-KES-v2/xmss" ‖ seed_e)
//! PK.seed    = SHA3("OBB-KES-v2/pkseed" ‖ u32le(chain_id) ‖ u8(d) ‖ seed_0)
//! FL_e       = SHA3("OBB-KES-v2/fpk" ‖ falcon_pk_e)
//! fnode      = SHA3("OBB-KES-v2/fnode" ‖ left ‖ right)          falcon_root over 2^d leaves
//! xmss_root  = root of the FIPS 205 XMSS tree of height d + 4 (layer 0,
//!              tree 0) whose leaf 16e + s is the WOTS+ key s of epoch e,
//!              generated from SK.seed_e
//! root       = SHA3("OBB-KES-v2/root" ‖ u32le(chain_id) ‖ u8(d) ‖ falcon_root ‖ PK.seed ‖ xmss_root)
//! KesPublic  = { depth: 0x80 | d, root }
//! witness id = SHA3("GNB-KES-v1/id" ‖ u8(depth) ‖ root)[0..20]   (unchanged formula)
//! ```
//!
//! The one-time leaf is a function of the duty, never a counter
//! ([`Duty`]): a vote for a target at height `t` uses slot
//! `(t mod epoch_len) / checkpoint_interval` of epoch `t / epoch_len`, an
//! exit slot 14, a rejoin slot 15. Two different messages under one leaf
//! are therefore two different messages for one duty.
//!
//! What each half signs, for the 32-byte duty digest `m` (the PoCI v3
//! attestation message, the exit message, the rejoin message; each commits
//! the chain id and `u8(depth) ‖ root`, hence the key version and both
//! trees):
//!
//! * Falcon-1024 signs `"OBB-KES-v2/sig" ‖ 0x02 ‖ m` (47 bytes): a tag no
//!   other Falcon signer of this repository produces, so the half cannot be
//!   moved into or out of suite 0x0001, suite 0x0003 or a version 1 leaf;
//! * WOTS+ signs `m`.
//!
//! The signature travels in a [`KesSignature`] with no change of wire
//! format: `index` = epoch, `leaf_pk` = the Falcon-1024 public key (1,793
//! bytes), `path` = the Falcon tree's `d` sibling hashes, and
//!
//! ```text
//! sig = u16le(falcon_len) ‖ falcon_sig ‖ PK.seed[32] ‖ sig_wots[67·32] ‖ AUTH[(d + 4)·32]
//! ```
//!
//! Forward security: a signer at epoch `e` holds `seed_e` only. Every
//! Falcon secret key and every WOTS+ secret of an earlier epoch derives
//! from an earlier seed, which the step erased.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use crate::crypto::SecretBytes;

use super::activation_kes_hash as gate;
use super::hashsig::{self, Adrs, Node, N};
use super::kes::{self, KesPublic, KesSignature, KesSigner};
use super::powit::poci::{self, PociParams};
use super::powit::{Attestation, Checkpoint, WitnessExit, WitnessRejoin};
use super::ChainId;

const DS_STEP: &[u8] = b"OBB-KES-v2/step";
const DS_FALCON: &[u8] = b"OBB-KES-v2/falcon";
const DS_XMSS: &[u8] = b"OBB-KES-v2/xmss";
const DS_PKSEED: &[u8] = b"OBB-KES-v2/pkseed";
const DS_FPK: &[u8] = b"OBB-KES-v2/fpk";
const DS_FNODE: &[u8] = b"OBB-KES-v2/fnode";
const DS_ROOT: &[u8] = b"OBB-KES-v2/root";
/// Prefix of the message the Falcon-1024 half signs.
pub const DS_SIG: &[u8; 14] = b"OBB-KES-v2/sig";

/// `KesPublic::depth` of a version 2 key is `VERSION_BIT | d`.
pub const VERSION_BIT: u8 = 0x80;
/// The bits of `KesPublic::depth` that name the key version.
const VERSION_MASK: u8 = 0xE0;
/// Deepest tree accepted, as for version 1 (65,536 epochs).
pub const MAX_DEPTH: u8 = kes::MAX_DEPTH;
/// One-time keys per epoch: `2^SLOT_BITS`.
pub const SLOT_BITS: u32 = 4;
pub const SLOTS: u32 = 1 << SLOT_BITS;
/// Vote slots are `0..MAX_VOTE_SLOTS`; 12 are used on mainnet, 4 on regtest.
pub const MAX_VOTE_SLOTS: u64 = 14;
/// The one-time key of an epoch's exit message.
pub const SLOT_EXIT: u8 = 14;
/// The one-time key of an epoch's rejoin message.
pub const SLOT_REJOIN: u8 = 15;
/// Component tag of the Falcon-1024 half (the value suite signatures use
/// for their Falcon component, `crypto::COMPONENT_FALCON1024`).
pub const COMPONENT_FALCON1024: u8 = crate::crypto::COMPONENT_FALCON1024;
/// Bytes the Falcon-1024 half signs: prefix ‖ component ‖ digest.
pub const FALCON_MESSAGE_LEN: usize = DS_SIG.len() + 1 + 32;
/// Bytes of the Falcon-1024 public key a signature carries.
pub const FALCON_PK_LEN: usize = crate::crypto::FALCON_PUBKEY_LEN;

const _: () = assert!(FALCON_MESSAGE_LEN == 47 && COMPONENT_FALCON1024 == 0x02);
const _: () = assert!(SLOT_EXIT as u64 >= MAX_VOTE_SLOTS && SLOT_REJOIN as u32 == SLOTS - 1 && SLOT_EXIT != SLOT_REJOIN);
// Every vote slot of both ObenBlock clocks has its own one-time key.
const _: () = assert!(clock_fits(&poci::OBB_MAINNET_POCI) && clock_fits(&poci::OBB_REGTEST_POCI));
// The tallest tree, d = 16, is within the primitive's range.
const _: () = assert!(MAX_DEPTH as u32 + SLOT_BITS <= hashsig::MAX_HEIGHT);
// The largest signature fits the KES signature field of the wire format.
const _: () = assert!(sig_len(MAX_DEPTH, gnb_secret::pq::FALCON1024_SIGNATURE_BYTES) <= kes::MAX_LEAF_SIG_LEN);
const _: () = assert!(FALCON_PK_LEN <= kes::MAX_LEAF_PK_LEN);

/// Whether an epoch of `p` has a whole number of checkpoint slots and no
/// more than [`MAX_VOTE_SLOTS`] of them.
pub const fn clock_fits(p: &PociParams) -> bool {
    p.checkpoint_interval > 0 && p.epoch_len % p.checkpoint_interval == 0
        && p.epoch_len / p.checkpoint_interval <= MAX_VOTE_SLOTS
}

/// Bytes of `KesSignature::sig` for depth `d` and a Falcon signature of
/// `falcon_len` bytes.
pub const fn sig_len(d: u8, falcon_len: usize) -> usize {
    2 + falcon_len + N + hashsig::xmss_sig_len(d as u32 + SLOT_BITS)
}

fn h(parts: &[&[u8]]) -> [u8; 32] {
    let mut s = Sha3_256::new();
    for p in parts {
        s.update(p);
    }
    s.finalize().into()
}

// ── Key version ──────────────────────────────────────────────────────────────

/// The version a `KesPublic::depth` byte names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyVersion {
    /// Hybrid ML-DSA-65 ‖ Falcon-1024 leaves (`core::kes`), depth `1..=16`.
    V1 { depth: u8 },
    /// Falcon-1024 AND hash-based (this module), depth `d = 1..=16`.
    V2 { depth: u8 },
}

/// The version of a witness key, `None` for a depth byte no version uses
/// (every signature of such a key is invalid, as it always was).
pub fn key_version(public: &KesPublic) -> Option<KeyVersion> {
    let d = public.depth & !VERSION_MASK;
    match public.depth & VERSION_MASK {
        0 if d >= 1 && d <= kes::MAX_DEPTH => Some(KeyVersion::V1 { depth: d }),
        VERSION_BIT if d >= 1 && d <= MAX_DEPTH => Some(KeyVersion::V2 { depth: d }),
        _ => None,
    }
}

/// Epochs a key of either version can sign (`0` for an invalid depth
/// byte). `KesPublic::epochs` shifts by the raw byte and is for version 1.
pub fn key_epochs(public: &KesPublic) -> u64 {
    match key_version(public) {
        Some(KeyVersion::V1 { depth }) | Some(KeyVersion::V2 { depth }) => 1u64 << depth,
        None => 0,
    }
}

// ── Derivations (reference/obb_kes_hash.py) ──────────────────────────────────

/// `seed <- SHA3("OBB-KES-v2/step" ‖ seed)` in place, through a wiped
/// temporary (as `core::kes`).
fn step_in_place(seed: &mut [u8]) {
    let mut hasher = Sha3_256::new();
    hasher.update(DS_STEP);
    hasher.update(&*seed);
    let mut next = Zeroizing::new([0u8; 32]);
    hasher.finalize_into(sha3::digest::generic_array::GenericArray::from_mut_slice(&mut next[..]));
    seed.copy_from_slice(&next[..]);
}

/// `seed_{e+1}` from `seed_e`.
pub fn step(seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut next = Zeroizing::new(*seed);
    step_in_place(&mut next[..]);
    next
}

/// The 32-byte seed of epoch `e`'s Falcon-1024 key generation.
pub fn falcon_keygen_seed(seed: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(h(&[DS_FALCON, seed]))
}

/// `SK.seed` of epoch `e`'s sixteen one-time keys.
pub fn xmss_sk_seed(seed: &[u8]) -> Zeroizing<Node> {
    Zeroizing::new(h(&[DS_XMSS, seed]))
}

/// `PK.seed` of a key: public, bound to the chain and the depth.
pub fn pk_seed_of(chain_id: u32, d: u8, seed0: &[u8; 32]) -> Node {
    h(&[DS_PKSEED, &chain_id.to_le_bytes(), &[d], seed0])
}

/// The address of a key's single XMSS tree: layer 0, tree 0.
fn tree_adrs() -> Adrs {
    Adrs::new(0, 0)
}

/// The node of height [`SLOT_BITS`] over epoch `epoch`'s one-time keys.
pub fn epoch_subtree_root(sk_seed: &Node, epoch: u32, pk_seed: &Node) -> Node {
    hashsig::xmss_node(sk_seed, epoch, SLOT_BITS, pk_seed, &tree_adrs())
}

/// One level up: the nodes of height `z` from those of height `z - 1`.
fn xmss_level_up(pk_seed: &Node, z: u32, below: &[Node]) -> Vec<Node> {
    let adrs = tree_adrs();
    below.chunks_exact(2).enumerate().map(|(i, c)| hashsig::tree_node(pk_seed, &adrs, z, i as u32, &c[0], &c[1])).collect()
}

/// The XMSS root over the `2^d` epoch subtree roots.
pub fn xmss_root_of(pk_seed: &Node, subtree_roots: &[Node]) -> Node {
    assert!(subtree_roots.len().is_power_of_two());
    let (mut level, mut z) = (subtree_roots.to_vec(), SLOT_BITS);
    while level.len() > 1 {
        z += 1;
        level = xmss_level_up(pk_seed, z, &level);
    }
    level[0]
}

/// FIPS 205 Algorithm 10 for the one-time key `slot` of `epoch` (leaf
/// `16 · epoch + slot`): `sig_wots ‖ AUTH`. The [`SLOT_BITS`] lowest AUTH
/// nodes come from the epoch's `SK.seed`, the `d` upper ones from the
/// stored epoch roots, so no other epoch's secret is needed.
pub fn xmss_sign_epoch(msg: &[u8; 32], sk_seed: &Node, epoch: u64, slot: u8, pk_seed: &Node, subtree_roots: &[Node])
    -> Vec<u8>
{
    assert!(subtree_roots.len().is_power_of_two() && (epoch as usize) < subtree_roots.len() && u32::from(slot) < SLOTS);
    let leaf = (epoch as u32) << SLOT_BITS | u32::from(slot);
    let adrs = tree_adrs();
    let mut wots_adrs = adrs;
    wots_adrs.set_type_and_clear(hashsig::WOTS_HASH);
    wots_adrs.set_key_pair_address(leaf);
    let d = subtree_roots.len().trailing_zeros();
    let mut out = Vec::with_capacity(hashsig::xmss_sig_len(d + SLOT_BITS));
    out.extend_from_slice(&hashsig::wots_sign(msg, sk_seed, pk_seed, &wots_adrs));
    for j in 0..SLOT_BITS {
        out.extend_from_slice(&hashsig::xmss_node(sk_seed, (leaf >> j) ^ 1, j, pk_seed, &adrs));
    }
    let (mut level, mut i, mut z) = (subtree_roots.to_vec(), epoch as usize, SLOT_BITS);
    while level.len() > 1 {
        out.extend_from_slice(&level[i ^ 1]);
        z += 1;
        level = xmss_level_up(pk_seed, z, &level);
        i >>= 1;
    }
    out
}

/// The leaf of the Falcon tree for a Falcon-1024 public key.
pub fn falcon_leaf_hash(falcon_pk: &[u8]) -> [u8; 32] {
    h(&[DS_FPK, falcon_pk])
}

fn falcon_node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    h(&[DS_FNODE, l, r])
}

/// The Falcon tree's root over the `2^d` leaf hashes.
pub fn falcon_root_of(leaves: &[[u8; 32]]) -> [u8; 32] {
    assert!(leaves.len().is_power_of_two());
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = level.chunks_exact(2).map(|c| falcon_node(&c[0], &c[1])).collect();
    }
    level[0]
}

/// The Falcon tree's authentication path of leaf `epoch`, bottom up.
pub fn falcon_path_of(leaves: &[[u8; 32]], epoch: u64) -> Vec<[u8; 32]> {
    let (mut level, mut i, mut path) = (leaves.to_vec(), epoch as usize, Vec::new());
    while level.len() > 1 {
        path.push(level[i ^ 1]);
        level = level.chunks_exact(2).map(|c| falcon_node(&c[0], &c[1])).collect();
        i >>= 1;
    }
    path
}

/// `KesPublic::root` of a version 2 key.
pub fn key_root(chain_id: u32, d: u8, falcon_root: &[u8; 32], pk_seed: &Node, xmss_root: &Node) -> [u8; 32] {
    h(&[DS_ROOT, &chain_id.to_le_bytes(), &[d], falcon_root, pk_seed, xmss_root])
}

/// The 47 bytes the Falcon-1024 half signs for the duty digest `m`.
pub fn falcon_message(m: &[u8; 32]) -> [u8; FALCON_MESSAGE_LEN] {
    let mut out = [0u8; FALCON_MESSAGE_LEN];
    out[..DS_SIG.len()].copy_from_slice(DS_SIG);
    out[DS_SIG.len()] = COMPONENT_FALCON1024;
    out[DS_SIG.len() + 1..].copy_from_slice(m);
    out
}

/// `KesSignature::sig` of a version 2 signature.
pub fn encode_sig(falcon_sig: &[u8], pk_seed: &Node, sig_xmss: &[u8]) -> Vec<u8> {
    assert!(falcon_sig.len() <= u16::MAX as usize);
    let mut out = Vec::with_capacity(2 + falcon_sig.len() + N + sig_xmss.len());
    out.extend_from_slice(&(falcon_sig.len() as u16).to_le_bytes());
    out.extend_from_slice(falcon_sig);
    out.extend_from_slice(pk_seed);
    out.extend_from_slice(sig_xmss);
    out
}

/// The parts of a version 2 `KesSignature::sig` for depth `d`:
/// `(falcon_sig, PK.seed, SIG_XMSS)`. The length must be exact.
pub fn decode_sig(blob: &[u8], d: u8) -> Option<(&[u8], Node, &[u8])> {
    if blob.len() < 2 || d == 0 || d > MAX_DEPTH {
        return None;
    }
    let flen = u16::from_le_bytes([blob[0], blob[1]]) as usize;
    if blob.len() != sig_len(d, flen) {
        return None;
    }
    let (falcon_sig, rest) = blob[2..].split_at(flen);
    let (pk_seed, sig_xmss) = rest.split_at(N);
    Some((falcon_sig, pk_seed.try_into().expect("n bytes"), sig_xmss))
}

// ── Duties ───────────────────────────────────────────────────────────────────

/// What a witness signs, as far as the key is concerned: the epoch whose
/// leaf signs it, the one-time slot inside that epoch, and the height the
/// activation gates are read against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Duty {
    pub epoch: u64,
    pub slot: u8,
    pub height: u64,
}

impl Duty {
    /// A vote for a target at `target_height`: the slot is the target's
    /// position among its epoch's checkpoint slots. `None` when the height
    /// is not a checkpoint slot or the clock has no one-time key for it
    /// (more than [`MAX_VOTE_SLOTS`] slots per epoch): a version 2 key signs
    /// no such vote and none verifies, so a vote's one-time key and its
    /// target height determine each other.
    pub fn vote(params: &PociParams, target_height: u64) -> Option<Duty> {
        if params.epoch_len == 0 || params.checkpoint_interval == 0 || target_height % params.checkpoint_interval != 0 {
            return None;
        }
        let slot = (target_height % params.epoch_len) / params.checkpoint_interval;
        if slot >= MAX_VOTE_SLOTS {
            return None;
        }
        Some(Duty { epoch: target_height / params.epoch_len, slot: slot as u8, height: target_height })
    }

    /// The exit message of `epoch`; `None` when the epoch's opening height
    /// does not fit 64 bits (no key reaches such an epoch).
    pub fn exit(params: &PociParams, epoch: u64) -> Option<Duty> {
        Some(Duty { epoch, slot: SLOT_EXIT, height: epoch.checked_mul(params.epoch_len)? })
    }

    /// The rejoin message of `epoch` (as [`Self::exit`]).
    pub fn rejoin(params: &PociParams, epoch: u64) -> Option<Duty> {
        Some(Duty { epoch, slot: SLOT_REJOIN, height: epoch.checked_mul(params.epoch_len)? })
    }

    /// The one-time leaf of the key's XMSS tree: `16 · epoch + slot`
    /// (saturating; a key has at most 2^20 leaves).
    pub fn leaf(&self) -> u64 {
        self.epoch.saturating_mul(u64::from(SLOTS)).saturating_add(u64::from(self.slot))
    }
}

// ── Verification ─────────────────────────────────────────────────────────────

/// Everything of the version 2 verification except the Falcon-1024
/// signature check: the key version, the epoch and slot, the signature's
/// exact layout, the Falcon public key's place in the Falcon tree, the
/// one-time signature (FIPS 205 Algorithm 11) and the key commitment.
/// Returns the Falcon signature that must still verify under `s.leaf_pk`
/// over [`falcon_message`]`(msg)`; `None` rejects.
pub fn verify_hash_half<'a>(chain_id: u32, public: &KesPublic, epoch: u64, slot: u8, msg: &[u8; 32],
                            s: &'a KesSignature) -> Option<&'a [u8]> {
    let Some(KeyVersion::V2 { depth: d }) = key_version(public) else { return None };
    if epoch >= 1u64 << d || u32::from(slot) >= SLOTS {
        return None;
    }
    if u64::from(s.index) != epoch || s.path.len() != d as usize || s.leaf_pk.len() != FALCON_PK_LEN {
        return None;
    }
    let (falcon_sig, pk_seed, sig_xmss) = decode_sig(&s.sig, d)?;
    // The Falcon tree: leaf `epoch`.
    let mut node = falcon_leaf_hash(&s.leaf_pk);
    let mut i = epoch;
    for sib in &s.path {
        node = if i & 1 == 0 { falcon_node(&node, sib) } else { falcon_node(sib, &node) };
        i >>= 1;
    }
    // The hash half: FIPS 205 Algorithm 11 for leaf 16·epoch + slot.
    let leaf = (epoch as u32) << SLOT_BITS | u32::from(slot);
    let xmss_root = hashsig::xmss_pk_from_sig(leaf, sig_xmss, msg, &pk_seed, &tree_adrs(), u32::from(d) + SLOT_BITS)?;
    if key_root(chain_id, d, &node, &pk_seed, &xmss_root) != public.root {
        return None;
    }
    Some(falcon_sig)
}

/// Verify `s` as the version 2 key `public`'s signature of the duty digest
/// `msg` with the one-time key `slot` of epoch `epoch` on chain `chain_id`.
/// Both halves must verify: [`verify_hash_half`], then the Falcon-1024
/// signature (canonical compact encoding) over the version-bound message.
/// No activation gate is read here ([`verify_duty`] does).
pub fn verify(chain_id: u32, public: &KesPublic, epoch: u64, slot: u8, msg: &[u8; 32], s: &KesSignature) -> bool {
    match verify_hash_half(chain_id, public, epoch, slot, msg, s) {
        Some(falcon_sig) => crate::crypto::falcon::verify_canonical(&s.leaf_pk, &falcon_message(msg), falcon_sig),
        None => false,
    }
}

/// The one consensus entry point for a witness signature of either key
/// version: `sig` is `key`'s signature of the duty digest `msg` for `duty`
/// on chain `chain_id`.
///
/// * version 1: `kes::verify` with the leaf of `duty.epoch`, while the
///   legacy sunset has not been reached at `duty.height`;
/// * version 2: [`verify`], from the activation height on;
/// * any other depth byte: invalid.
pub fn verify_duty(chain_id: u32, key: &KesPublic, duty: &Duty, msg: &[u8; 32], sig: &KesSignature) -> bool {
    match key_version(key) {
        Some(KeyVersion::V1 { .. }) => {
            gate::legacy_kes_accepted_at(chain_id, duty.height) && kes::verify(key, duty.epoch, msg, sig)
        }
        Some(KeyVersion::V2 { .. }) => {
            gate::kes_hash_active_at(chain_id, duty.height) && verify(chain_id, key, duty.epoch, duty.slot, msg, sig)
        }
        None => false,
    }
}

/// A PoCI vote's signature (either key version): `sig` is `key`'s signature
/// of the v3 message digest `msg` for a target at `target_height`. A
/// version 2 vote must name a checkpoint slot: a slot and a one-time key
/// then determine each other, so two valid version 2 votes under one
/// one-time key are two votes for one target height.
///
/// A version 1 key: `kes::verify` with the leaf of the target's epoch, the
/// arguments this check always had, while the legacy sunset is not reached.
pub fn verify_vote(params: &PociParams, key: &KesPublic, target_height: u64, msg: &[u8; 32], sig: &KesSignature) -> bool {
    match key_version(key) {
        Some(KeyVersion::V1 { .. }) => {
            gate::legacy_kes_accepted_at(params.chain_id, target_height)
                && kes::verify(key, params.epoch_of(target_height), msg, sig)
        }
        Some(KeyVersion::V2 { .. }) => match Duty::vote(params, target_height) {
            Some(duty) => verify_duty(params.chain_id, key, &duty, msg, sig),
            None => false,
        },
        None => false,
    }
}

/// [`verify_duty`] for an exit or a rejoin, whose callers hold the raw
/// chain id only. A version 1 key on a chain without PoCI parameters (GnB)
/// is verified as before; a version 2 key needs the chain's clock and is
/// invalid there.
fn verify_epoch_duty(chain_id: u32, key: &KesPublic, epoch: u64, slot: u8, msg: &[u8; 32], sig: &KesSignature) -> bool {
    // An epoch beyond the key signs nothing (`kes::verify` and [`verify`]
    // both say so); checked first, so the opening height below is at most
    // 2^16 epochs and cannot overflow whatever epoch the wire names.
    if epoch >= key_epochs(key) {
        return false;
    }
    match ChainId::from_u32(chain_id).and_then(PociParams::for_chain) {
        Some(pp) => match epoch.checked_mul(pp.epoch_len) {
            Some(height) => verify_duty(chain_id, key, &Duty { epoch, slot, height }, msg, sig),
            None => false,
        },
        None => matches!(key_version(key), Some(KeyVersion::V1 { .. })) && kes::verify(key, epoch, msg, sig),
    }
}

/// A witness exit's signature (either key version).
pub fn verify_exit(chain_id: u32, key: &KesPublic, epoch: u64, msg: &[u8; 32], sig: &KesSignature) -> bool {
    verify_epoch_duty(chain_id, key, epoch, SLOT_EXIT, msg, sig)
}

/// A witness rejoin's signature (either key version).
pub fn verify_rejoin(chain_id: u32, key: &KesPublic, epoch: u64, msg: &[u8; 32], sig: &KesSignature) -> bool {
    verify_epoch_duty(chain_id, key, epoch, SLOT_REJOIN, msg, sig)
}

// ── Signer ───────────────────────────────────────────────────────────────────

/// Epoch `e`'s Falcon-1024 key pair from `seed_e`, the secret key in secret
/// memory. Deterministic: the key generator reads the seeded stream only.
fn falcon_leaf_keypair(seed: &[u8]) -> (Vec<u8>, SecretBytes) {
    let fseed = falcon_keygen_seed(seed);
    let out = pqcrypto_internals::with_seeded_rng_scope(&fseed, crate::crypto::falcon::keypair_secret);
    gnb_secret::scrub_stack();
    out
}

/// Epoch `e`'s Falcon-1024 public key from `seed_e` (tests and tools; the
/// secret key is generated and wiped).
pub fn falcon_leaf_public(seed: &[u8; 32]) -> Vec<u8> {
    falcon_leaf_keypair(seed).0
}

/// The secret side of a version 2 key: current epoch, current seed, and the
/// public tree data authentication paths need. Never holds an earlier seed.
///
/// One-time discipline. The signing entry points take the duty, not a leaf
/// number, and compute the message themselves, so a leaf is tied to its
/// duty by construction. A signer also remembers, for its lifetime, the
/// digest each leaf signed and refuses another one. Across restarts the
/// node's signer guard holds that record on disk and persists it before a
/// signature is released (`powit_signer::VoteGuard`).
pub struct KesHashSigner {
    chain_id: u32,
    depth: u8,
    epoch: u64,
    seed: SecretBytes,
    pk_seed: Node,
    falcon_leaves: Vec<[u8; 32]>,
    subtree_roots: Vec<Node>,
    root: [u8; 32],
    used: HashMap<u64, [u8; 32]>,
}

gnb_secret::assert_not_copy_or_clone!(KesHashSigner);

impl KesHashSigner {
    /// Derive every epoch's Falcon-1024 public key and one-time subtree from
    /// `seed0` and keep only their hashes. `progress(e)` is called after
    /// each epoch (key generation is slow at depth 12).
    ///
    /// The key belongs to `chain_id`: it enters `PK.seed` and the root, and
    /// this signer signs for no other chain.
    pub fn generate(
        chain_id: u32,
        depth: u8,
        seed0: impl std::borrow::Borrow<[u8; 32]>,
        mut progress: impl FnMut(u64),
    ) -> Result<Self, String> {
        let seed0: &[u8; 32] = seed0.borrow();
        if depth == 0 || depth > MAX_DEPTH {
            return Err(format!("kes-hash depth must be 1..={MAX_DEPTH}"));
        }
        let n = 1u64 << depth;
        let pk_seed = pk_seed_of(chain_id, depth, seed0);
        let mut falcon_leaves = Vec::with_capacity(n as usize);
        let mut subtree_roots = Vec::with_capacity(n as usize);
        let mut s = SecretBytes::from_slice(seed0);
        for e in 0..n {
            let (pk, _sk) = falcon_leaf_keypair(&s);
            falcon_leaves.push(falcon_leaf_hash(&pk));
            let sk_seed = xmss_sk_seed(&s);
            subtree_roots.push(epoch_subtree_root(&sk_seed, e as u32, &pk_seed));
            step_in_place(&mut s);
            progress(e + 1);
        }
        drop(s);
        gnb_secret::scrub_stack();
        let root = key_root(chain_id, depth, &falcon_root_of(&falcon_leaves), &pk_seed, &xmss_root_of(&pk_seed, &subtree_roots));
        Ok(KesHashSigner {
            chain_id, depth, epoch: 0, seed: SecretBytes::from_slice(seed0), pk_seed, falcon_leaves, subtree_roots,
            root, used: HashMap::new(),
        })
    }

    pub fn public(&self) -> KesPublic {
        KesPublic { depth: VERSION_BIT | self.depth, root: self.root }
    }

    pub fn chain_id(&self) -> u32 {
        self.chain_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn pk_seed(&self) -> &Node {
        &self.pk_seed
    }

    pub fn falcon_leaves(&self) -> &[[u8; 32]] {
        &self.falcon_leaves
    }

    pub fn subtree_roots(&self) -> &[Node] {
        &self.subtree_roots
    }

    /// Advance to `epoch`, erasing every earlier seed and with it every
    /// earlier epoch's Falcon secret key and one-time secrets. Refuses to
    /// go back.
    pub fn evolve_to(&mut self, epoch: u64) -> Result<(), String> {
        if epoch < self.epoch {
            return Err(format!("kes: cannot go back from epoch {} to {}", self.epoch, epoch));
        }
        if epoch >= 1u64 << self.depth {
            return Err("kes: key exhausted; generate a new witness key".into());
        }
        for _ in self.epoch..epoch {
            step_in_place(&mut self.seed);
        }
        gnb_secret::scrub_stack();
        if epoch != self.epoch {
            // Leaves of earlier epochs can no longer be signed with.
            self.used.clear();
        }
        self.epoch = epoch;
        Ok(())
    }

    /// The digest this signer's one-time key `duty` signed in this process.
    pub fn signed_digest(&self, duty: &Duty) -> Option<[u8; 32]> {
        self.used.get(&duty.leaf()).copied()
    }

    /// Sign the duty digest `msg` with the current epoch's Falcon key and
    /// its one-time key `slot`. Private: callers name a duty.
    fn sign_slot(&mut self, slot: u8, msg: &[u8; 32]) -> Result<KesSignature, String> {
        if u32::from(slot) >= SLOTS {
            return Err(format!("kes-hash: no one-time key {slot} in an epoch"));
        }
        let leaf64 = self.epoch * u64::from(SLOTS) + u64::from(slot);
        // One message per one-time key. Fail closed: the key of this slot
        // stays spent, the other slots are unaffected.
        if let Some(earlier) = self.used.get(&leaf64) {
            if earlier != msg {
                return Err(format!(
                    "kes-hash: one-time key {slot} of epoch {} already signed another message; refusing to reuse it",
                    self.epoch));
            }
        }
        // Hash half: FIPS 205 Algorithm 10 with this epoch's SK.seed.
        let sk_seed = xmss_sk_seed(&self.seed);
        let sig_xmss = xmss_sign_epoch(msg, &sk_seed, self.epoch, slot, &self.pk_seed, &self.subtree_roots);
        drop(sk_seed);

        // Lattice half: this epoch's Falcon-1024 key over the bound message.
        let (falcon_pk, falcon_sk) = falcon_leaf_keypair(&self.seed);
        let falcon_sig = crate::crypto::falcon::sign(&falcon_sk, &falcon_message(msg))
            .map_err(|e| format!("kes-hash sign: {e:?}"))?;
        drop(falcon_sk);
        gnb_secret::scrub_stack();

        let sig = KesSignature {
            index: self.epoch as u32,
            leaf_pk: falcon_pk,
            sig: encode_sig(&falcon_sig, &self.pk_seed, &sig_xmss),
            path: falcon_path_of(&self.falcon_leaves, self.epoch),
        };
        // A signature that does not verify is never released (a fault while
        // signing must not put a second chain position on the wire).
        if !verify(self.chain_id, &self.public(), self.epoch, slot, msg, &sig) {
            return Err("kes-hash sign: the signature produced does not verify; nothing released".into());
        }
        self.used.insert(leaf64, *msg);
        Ok(sig)
    }

    /// The PoCI parameters of this key's chain.
    fn params(&self) -> Result<PociParams, String> {
        ChainId::from_u32(self.chain_id).and_then(PociParams::for_chain)
            .ok_or_else(|| format!("kes-hash: chain {:#010x} has no PoCI finality", self.chain_id))
    }

    /// Sign the PoCI v3 vote `source -> target` naming `config_id`. The
    /// signer must already be at `epoch(target.height)`. `chain_id` must be
    /// the key's chain.
    pub fn sign_vote(&mut self, chain_id: u32, config_id: &[u8; 32], source: Checkpoint, target: Checkpoint)
        -> Result<Attestation, String>
    {
        let pp = self.check_chain(chain_id)?;
        let Some(duty) = Duty::vote(&pp, target.height) else {
            return Err("kes-hash: a vote's target must be a checkpoint slot".into());
        };
        if duty.epoch != self.epoch {
            return Err(format!("kes-hash: the signer is at epoch {}, the target's epoch is {}", self.epoch, duty.epoch));
        }
        let witness = self.public();
        let msg = poci::attestation_message_v3(chain_id, config_id, &witness, &source, &target);
        let sig = self.sign_slot(duty.slot, &msg)?;
        Ok(Attestation { source, target, witness, sig })
    }

    /// Sign the exit message of the current epoch.
    pub fn sign_exit(&mut self, chain_id: u32) -> Result<WitnessExit, String> {
        self.check_chain(chain_id)?;
        let (witness, epoch) = (self.public(), self.epoch);
        let msg = super::liveness::exit_message_raw(chain_id, &witness, epoch);
        let sig = self.sign_slot(SLOT_EXIT, &msg)?;
        Ok(WitnessExit { witness, epoch, sig })
    }

    /// Sign the rejoin message of the current epoch.
    pub fn sign_rejoin(&mut self, chain_id: u32) -> Result<WitnessRejoin, String> {
        self.check_chain(chain_id)?;
        let (witness, epoch) = (self.public(), self.epoch);
        let msg = poci::rejoin_message(chain_id, &witness, epoch);
        let sig = self.sign_slot(SLOT_REJOIN, &msg)?;
        Ok(WitnessRejoin { witness, epoch, sig })
    }

    fn check_chain(&self, chain_id: u32) -> Result<PociParams, String> {
        if chain_id != self.chain_id {
            return Err(format!("kes-hash: this key belongs to chain {:#010x}, not {:#010x}", self.chain_id, chain_id));
        }
        self.params()
    }

    /// Tests only: sign an arbitrary digest with an arbitrary slot of the
    /// current epoch. Production code signs duties.
    #[doc(hidden)]
    pub fn sign_slot_for_tests(&mut self, slot: u8, msg: &[u8; 32]) -> Result<KesSignature, String> {
        self.sign_slot(slot, msg)
    }

    /// Secret state for encrypted storage: depth byte ‖ epoch ‖ seed, in
    /// secret memory (the layout of a version 1 key's state; the depth byte
    /// carries the version bit).
    pub fn secret_bytes(&self) -> SecretBytes {
        let mut v = SecretBytes::zeroed(41);
        v[0] = VERSION_BIT | self.depth;
        v[1..9].copy_from_slice(&self.epoch.to_le_bytes());
        v[9..41].copy_from_slice(&self.seed);
        v
    }

    /// Rebuild from stored secret state and the public tree data; the root
    /// must match.
    pub fn from_parts(secret: &[u8], chain_id: u32, pk_seed: Node, falcon_leaves: Vec<[u8; 32]>,
                      subtree_roots: Vec<Node>, expected: &KesPublic) -> Result<Self, String> {
        if secret.len() != 41 {
            return Err("kes-hash: bad secret state".into());
        }
        let Some(KeyVersion::V2 { depth }) = key_version(expected) else {
            return Err("kes-hash: not a version 2 public key".into());
        };
        let n = 1u64 << depth;
        if secret[0] != expected.depth || falcon_leaves.len() as u64 != n || subtree_roots.len() as u64 != n {
            return Err("kes-hash: state does not match the public key".into());
        }
        let epoch = u64::from_le_bytes(secret[1..9].try_into().unwrap());
        if epoch >= n {
            return Err("kes-hash: stored epoch beyond the key".into());
        }
        let seed = SecretBytes::from_slice(&secret[9..41]);
        let root = key_root(chain_id, depth, &falcon_root_of(&falcon_leaves), &pk_seed, &xmss_root_of(&pk_seed, &subtree_roots));
        if root != expected.root {
            return Err("kes-hash: tree data does not match the root".into());
        }
        // The stored seed must be this key's seed of `epoch`: its Falcon
        // key and one-time subtree are the ones the trees commit to.
        let (pk, _sk) = falcon_leaf_keypair(&seed);
        let sk_seed = xmss_sk_seed(&seed);
        if falcon_leaf_hash(&pk) != falcon_leaves[epoch as usize]
            || epoch_subtree_root(&sk_seed, epoch as u32, &pk_seed) != subtree_roots[epoch as usize]
        {
            return Err("kes-hash: the stored seed is not this key's seed of the stored epoch".into());
        }
        Ok(KesHashSigner { chain_id, depth, epoch, seed, pk_seed, falcon_leaves, subtree_roots, root, used: HashMap::new() })
    }
}

fn concat_hex(nodes: &[[u8; 32]]) -> String {
    let mut out = Vec::with_capacity(nodes.len() * 32);
    for n in nodes {
        out.extend_from_slice(n);
    }
    hex::encode(out)
}

fn split_hex(s: &str, what: &str) -> Result<Vec<[u8; 32]>, String> {
    let raw = hex::decode(s).map_err(|e| format!("kes-hash {what}: {e}"))?;
    if raw.len() % 32 != 0 {
        return Err(format!("kes-hash {what}: bad length"));
    }
    Ok(raw.chunks(32).map(|c| c.try_into().unwrap()).collect())
}

/// Key file format version of a version 2 witness key.
pub const KEY_FILE_VERSION: u32 = 2;

/// Encrypted on-disk version 2 witness key: public part in clear, secret
/// state under the wallet's Argon2id + AES-256-GCM keyfile (as
/// `kes::KesKeyFile`, whose `version` is 1).
#[derive(Serialize, Deserialize)]
pub struct KesHashKeyFile {
    pub version: u32,
    pub chain_id: u32,
    pub public: KesPublic,
    /// Informational; the authoritative epoch is inside the encrypted state.
    pub epoch_hint: u64,
    pub pk_seed_hex: String,
    pub falcon_leaves_hex: String,
    pub subtree_roots_hex: String,
    pub secret: crate::wallet::encryption::EncryptedKeyfile,
}

impl KesHashKeyFile {
    pub fn seal(signer: &KesHashSigner, password: &str) -> Result<Self, String> {
        let public = signer.public();
        let secret = crate::wallet::encryption::EncryptedKeyfile::encrypt(
            &signer.secret_bytes(), &public.root, crate::address::Network::Mainnet, password)
            .map_err(|e| format!("kes seal: {e:?}"))?;
        Ok(KesHashKeyFile {
            version: KEY_FILE_VERSION,
            chain_id: signer.chain_id,
            public,
            epoch_hint: signer.epoch,
            pk_seed_hex: hex::encode(signer.pk_seed),
            falcon_leaves_hex: concat_hex(&signer.falcon_leaves),
            subtree_roots_hex: concat_hex(&signer.subtree_roots),
            secret,
        })
    }

    pub fn open(&self, password: &str) -> Result<KesHashSigner, String> {
        if self.version != KEY_FILE_VERSION {
            return Err(format!("kes-hash key file: version {} is not {KEY_FILE_VERSION}", self.version));
        }
        let (secret, _public, _net) = self.secret.decrypt(password).map_err(|e| format!("kes open: {e:?}"))?;
        let secret = SecretBytes::from_vec(secret);
        let pk_seed: Node = hex::decode(&self.pk_seed_hex).ok().and_then(|v| v.try_into().ok())
            .ok_or("kes-hash PK.seed: bad length")?;
        KesHashSigner::from_parts(&secret, self.chain_id, pk_seed, split_hex(&self.falcon_leaves_hex, "falcon leaves")?,
                                  split_hex(&self.subtree_roots_hex, "subtree roots")?, &self.public)
    }

    /// Write atomically (temp file + rename), as `kes::KesKeyFile::save`.
    pub fn save(&self, path: &std::path::Path) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, &json).map_err(|e| format!("kes save: {e}"))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("kes save: {e}"))
    }
}

// ── Either key version ───────────────────────────────────────────────────────

/// A witness key file of either version.
pub enum WitnessKeyFile {
    V1(kes::KesKeyFile),
    V2(KesHashKeyFile),
}

impl WitnessKeyFile {
    /// Read a key file; its `version` field selects the format (1 or 2).
    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        let b = std::fs::read(path).map_err(|e| format!("kes load: {e}"))?;
        let probe: serde_json::Value = serde_json::from_slice(&b).map_err(|e| format!("kes load: {e}"))?;
        match probe.get("version").and_then(|v| v.as_u64()) {
            Some(v) if v == u64::from(KEY_FILE_VERSION) => {
                serde_json::from_value(probe).map(WitnessKeyFile::V2).map_err(|e| format!("kes load: {e}"))
            }
            // Version 1 exactly as `KesKeyFile::load` reads it (it never
            // checked the number).
            _ => serde_json::from_slice(&b).map(WitnessKeyFile::V1).map_err(|e| format!("kes load: {e}")),
        }
    }

    pub fn public(&self) -> KesPublic {
        match self {
            WitnessKeyFile::V1(f) => f.public,
            WitnessKeyFile::V2(f) => f.public,
        }
    }

    pub fn open(&self, password: &str) -> Result<WitnessSigner, String> {
        match self {
            WitnessKeyFile::V1(f) => f.open(password).map(WitnessSigner::V1),
            WitnessKeyFile::V2(f) => f.open(password).map(WitnessSigner::V2),
        }
    }
}

/// A witness signer of either key version: what the node's witness duty and
/// the offline tools hold.
pub enum WitnessSigner {
    V1(KesSigner),
    V2(KesHashSigner),
}

impl WitnessSigner {
    pub fn public(&self) -> KesPublic {
        match self {
            WitnessSigner::V1(s) => s.public(),
            WitnessSigner::V2(s) => s.public(),
        }
    }

    pub fn epoch(&self) -> u64 {
        match self {
            WitnessSigner::V1(s) => s.epoch(),
            WitnessSigner::V2(s) => s.epoch(),
        }
    }

    pub fn evolve_to(&mut self, epoch: u64) -> Result<(), String> {
        match self {
            WitnessSigner::V1(s) => s.evolve_to(epoch),
            WitnessSigner::V2(s) => s.evolve_to(epoch),
        }
    }

    /// The key file to store for the signer's current state, as JSON.
    pub fn seal_json(&self, password: &str) -> Result<Vec<u8>, String> {
        match self {
            WitnessSigner::V1(s) => serde_json::to_vec_pretty(&kes::KesKeyFile::seal(s, password)?),
            WitnessSigner::V2(s) => serde_json::to_vec_pretty(&KesHashKeyFile::seal(s, password)?),
        }
        .map_err(|e| format!("kes save: {e}"))
    }

    /// Seal the current state and write the key file atomically (temp file
    /// + rename), as `kes::KesKeyFile::save` does.
    pub fn save(&self, password: &str, path: &std::path::Path) -> Result<(), String> {
        match self {
            WitnessSigner::V1(s) => kes::KesKeyFile::seal(s, password)?.save(path),
            WitnessSigner::V2(s) => KesHashKeyFile::seal(s, password)?.save(path),
        }
    }

    /// The one-time leaf a version 2 key spends on a vote for
    /// `target_height`, `None` for a version 1 key (no one-time state).
    pub fn vote_leaf(&self, params: &PociParams, target_height: u64) -> Option<u64> {
        match self {
            WitnessSigner::V1(_) => None,
            WitnessSigner::V2(_) => Duty::vote(params, target_height).map(|d| d.leaf()),
        }
    }

    /// Sign the PoCI v3 vote with the signer's key version.
    pub fn sign_vote_v3(&mut self, chain_id: u32, config_id: &[u8; 32], source: Checkpoint, target: Checkpoint)
        -> Result<Attestation, String>
    {
        match self {
            WitnessSigner::V1(s) => Attestation::sign_v3(chain_id, config_id, source, target, s),
            WitnessSigner::V2(s) => s.sign_vote(chain_id, config_id, source, target),
        }
    }

    pub fn sign_exit(&mut self, chain_id: u32) -> Result<WitnessExit, String> {
        match self {
            WitnessSigner::V1(s) => WitnessExit::sign(chain_id, s),
            WitnessSigner::V2(s) => s.sign_exit(chain_id),
        }
    }

    pub fn sign_rejoin(&mut self, chain_id: u32) -> Result<WitnessRejoin, String> {
        match self {
            WitnessSigner::V1(s) => WitnessRejoin::sign(chain_id, s),
            WitnessSigner::V2(s) => s.sign_rejoin(chain_id),
        }
    }
}

#[cfg(test)]
mod tests;
