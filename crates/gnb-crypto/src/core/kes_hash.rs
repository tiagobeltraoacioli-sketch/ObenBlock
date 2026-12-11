//! Witness key version 2: forward-secure ML-DSA-65 AND Falcon-1024 AND
//! hash-based one-time signatures (`docs/DESIGN-powit-kes-hash.md`).
//!
//! A version 1 key (`core::kes`) signs with a hybrid ML-DSA-65 ‖ Falcon-1024
//! leaf per epoch: two lattice schemes. A version 2 key of scheme 1 (the
//! only scheme of this round) keeps that leaf whole and adds a signature
//! from an unrelated family next to it; all three must verify:
//!
//! * the **hybrid ML-DSA-65 ‖ Falcon-1024** leaf of the epoch, generated,
//!   encoded and checked as a version 1 leaf is (suite 0x0001 envelope,
//!   canonical compact Falcon encoding), under a SHA3-256 Merkle tree as in
//!   version 1, and
//! * a **WOTS+ one-time key under an XMSS tree**, exactly FIPS 205 §5 and §6
//!   over SHAKE256 with `n = 32`, `lg_w = 4` (`core::hashsig`), sixteen
//!   one-time keys per epoch.
//!
//! ```text
//! seed_{e+1} = SHA3("OBB-KES-v2/step" ‖ seed_e)
//! leaf_e     = hybrid key pair from SHA3("OBB-KES-v2/leaf" ‖ seed_e)
//!              (crypto::generate_keypair_from_seed, as a version 1 leaf)
//! SK.seed_e  = SHA3("OBB-KES-v2/xmss" ‖ seed_e)
//! PK.seed    = SHA3("OBB-KES-v2/pkseed" ‖ u32le(chain_id) ‖ u8(scheme) ‖ u8(d) ‖ seed_0)
//! L_e        = SHA3("OBB-KES-v2/lpk" ‖ pk_e)
//! node       = SHA3("OBB-KES-v2/node" ‖ left ‖ right)           leaf_root over 2^d leaves
//! xmss_root  = root of the FIPS 205 XMSS tree of height d + 4 (layer 0,
//!              tree 0) whose leaf 16e + s is the WOTS+ key s of epoch e,
//!              generated from SK.seed_e
//! root       = SHA3("OBB-KES-v2/root" ‖ u32le(chain_id) ‖ u8(scheme) ‖ u8(d)
//!                   ‖ leaf_root ‖ PK.seed ‖ xmss_root)
//! KesPublic  = { depth: 0x80 | scheme << 5 | d, root }             (1 s s d d d d d)
//! witness id = SHA3("GNB-KES-v1/id" ‖ u8(depth) ‖ root)[0..20]   (unchanged formula)
//! ```
//!
//! The scheme identifier is in what is registered (the key byte, and through
//! it the witness id), in `PK.seed`, in the root and in what the lattice
//! components sign. Scheme 1 is the triple scheme. Scheme 2 is reserved for
//! a leaner composition (Falcon-1024 and the hash-based half) that a later
//! gate of its own may admit without a new format; it is not implemented,
//! and every scheme value other than 1 is no key ([`key_version`]).
//!
//! The one-time leaf is a function of the duty, never a counter
//! ([`Duty`]): a vote for a target at height `t` uses slot
//! `(t mod epoch_len) / checkpoint_interval` of epoch `t / epoch_len`, an
//! exit slot 14, a rejoin slot 15. Two different messages under one leaf
//! are therefore two different messages for one duty.
//!
//! What each part signs, for the 32-byte duty digest `m` (the PoCI v3
//! attestation message, the exit message, the rejoin message; each commits
//! the chain id and `u8(depth) ‖ root`, hence the key version, the scheme
//! and both trees):
//!
//! * ML-DSA-65 signs `"OBB-KES-v2/sig" ‖ u8(scheme) ‖ 0x01 ‖ m` and
//!   Falcon-1024 signs `"OBB-KES-v2/sig" ‖ u8(scheme) ‖ 0x02 ‖ m` (48 bytes
//!   each; [`component_message`]). This is the repository's suite-bound
//!   technique (`crypto::bound_component_message`: tag ‖ suite ‖ component ‖
//!   digest) with this key version's own tag and the scheme in the suite's
//!   place: no other signer of this repository produces such a message, so
//!   neither lattice signature can be moved into or out of a version 1
//!   leaf signature, a suite 0x0001 or 0x0002 signature or suite 0x0003;
//! * WOTS+ signs `m`.
//!
//! The signature travels in a [`KesSignature`] with no change of wire
//! format: `index` = epoch, `leaf_pk` = the hybrid public key (3,749 bytes,
//! as in version 1), `path` = the leaf tree's `d` sibling hashes, and
//!
//! ```text
//! sig = u16le(lattice_len) ‖ lattice_sig ‖ PK.seed[32] ‖ sig_wots[67·32] ‖ AUTH[(d + 4)·32]
//! lattice_sig = B1 0C 01 00 ‖ mldsa_sig[3309] ‖ falcon_sig (compact)
//! ```
//!
//! Forward security: a signer at epoch `e` holds `seed_e` only. Every
//! lattice secret key and every WOTS+ secret of an earlier epoch derives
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
const DS_LEAF: &[u8] = b"OBB-KES-v2/leaf";
const DS_XMSS: &[u8] = b"OBB-KES-v2/xmss";
const DS_PKSEED: &[u8] = b"OBB-KES-v2/pkseed";
// Not ".../pk": no tag of this module is a prefix of another (".../pkseed").
const DS_PK: &[u8] = b"OBB-KES-v2/lpk";
const DS_NODE: &[u8] = b"OBB-KES-v2/node";
const DS_ROOT: &[u8] = b"OBB-KES-v2/root";
/// Prefix of the message each lattice component signs.
pub const DS_SIG: &[u8; 14] = b"OBB-KES-v2/sig";

/// `KesPublic::depth` of a version 2 key is
/// `VERSION_BIT | scheme << SCHEME_SHIFT | d`: `1 s s d d d d d`.
pub const VERSION_BIT: u8 = 0x80;
/// Position of the two scheme bits in `KesPublic::depth`.
pub const SCHEME_SHIFT: u32 = 5;
/// The scheme bits of `KesPublic::depth`.
const SCHEME_MASK: u8 = 0x60;
/// The depth bits of `KesPublic::depth`.
const DEPTH_MASK: u8 = 0x1F;
/// Scheme 1, the only one of this round: a hybrid ML-DSA-65 ‖ Falcon-1024
/// leaf per epoch AND sixteen WOTS+ one-time keys per epoch under XMSS.
pub const SCHEME_TRIPLE: u8 = 0x01;
/// Scheme 2, reserved: Falcon-1024 AND the hash-based half. Not implemented;
/// a key that names it is no key until a gate of its own admits it.
pub const SCHEME_RESERVED_LEAN: u8 = 0x02;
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
/// Component id of the ML-DSA-65 signature (the value suite signatures use,
/// `crypto::COMPONENT_MLDSA65`).
pub const COMPONENT_MLDSA65: u8 = crate::crypto::COMPONENT_MLDSA65;
/// Component id of the Falcon-1024 signature (`crypto::COMPONENT_FALCON1024`).
pub const COMPONENT_FALCON1024: u8 = crate::crypto::COMPONENT_FALCON1024;
/// Bytes a lattice component signs: prefix ‖ scheme ‖ component ‖ digest.
pub const COMPONENT_MESSAGE_LEN: usize = DS_SIG.len() + 1 + 1 + 32;
/// Bytes of the hybrid public key a signature carries: the suite 0x0001
/// envelope, as a version 1 leaf.
pub const LEAF_PK_LEN: usize = crate::crypto::HYBRID_PUBLIC_KEY_LEN;
/// Most bytes of the hybrid signature inside a version 2 signature:
/// envelope ‖ ML-DSA-65 ‖ the longest compact Falcon-1024 encoding.
pub const MAX_LATTICE_SIG_LEN: usize =
    crate::crypto::SUITE_HEADER_LEN + crate::crypto::MLDSA_SIG_LEN + gnb_secret::pq::FALCON1024_SIGNATURE_BYTES;

const _: () = assert!(COMPONENT_MESSAGE_LEN == 48 && COMPONENT_MLDSA65 == 0x01 && COMPONENT_FALCON1024 == 0x02);
// Neither the 32 bytes a version 1 leaf and a legacy transaction signature
// sign nor the 47 bytes of a suite-bound transaction message.
const _: () = assert!(COMPONENT_MESSAGE_LEN != 32 && COMPONENT_MESSAGE_LEN != crate::crypto::BOUND_COMPONENT_MESSAGE_LEN);
const _: () = assert!(LEAF_PK_LEN == 3749);
// The scheme fits its two bits and is not zero.
const _: () = assert!(SCHEME_TRIPLE != 0 && SCHEME_TRIPLE << SCHEME_SHIFT & !SCHEME_MASK == 0
    && SCHEME_RESERVED_LEAN << SCHEME_SHIFT & !SCHEME_MASK == 0 && SCHEME_TRIPLE != SCHEME_RESERVED_LEAN);
const _: () = assert!(VERSION_BIT | SCHEME_MASK | DEPTH_MASK == 0xFF && VERSION_BIT & SCHEME_MASK == 0
    && SCHEME_MASK & DEPTH_MASK == 0 && MAX_DEPTH <= DEPTH_MASK);
const _: () = assert!(SLOT_EXIT as u64 >= MAX_VOTE_SLOTS && SLOT_REJOIN as u32 == SLOTS - 1 && SLOT_EXIT != SLOT_REJOIN);
// Every vote slot of both ObenBlock clocks has its own one-time key.
const _: () = assert!(clock_fits(&poci::OBB_MAINNET_POCI) && clock_fits(&poci::OBB_REGTEST_POCI));
// The tallest tree, d = 16, is within the primitive's range.
const _: () = assert!(MAX_DEPTH as u32 + SLOT_BITS <= hashsig::MAX_HEIGHT);
// The largest signature fits the KES signature field of the wire format.
const _: () = assert!(sig_len(MAX_DEPTH, MAX_LATTICE_SIG_LEN) <= kes::MAX_LEAF_SIG_LEN);
const _: () = assert!(MAX_LATTICE_SIG_LEN <= u16::MAX as usize);
const _: () = assert!(LEAF_PK_LEN <= kes::MAX_LEAF_PK_LEN);

/// Whether an epoch of `p` has a whole number of checkpoint slots and no
/// more than [`MAX_VOTE_SLOTS`] of them.
pub const fn clock_fits(p: &PociParams) -> bool {
    p.checkpoint_interval > 0 && p.epoch_len % p.checkpoint_interval == 0
        && p.epoch_len / p.checkpoint_interval <= MAX_VOTE_SLOTS
}

/// Bytes of `KesSignature::sig` for depth `d` and a hybrid signature of
/// `lattice_len` bytes (envelope included).
pub const fn sig_len(d: u8, lattice_len: usize) -> usize {
    2 + lattice_len + N + hashsig::xmss_sig_len(d as u32 + SLOT_BITS)
}

/// `KesPublic::depth` of a version 2 key of `scheme` and depth `d`.
pub const fn key_byte(scheme: u8, d: u8) -> u8 {
    VERSION_BIT | (scheme << SCHEME_SHIFT) & SCHEME_MASK | d & DEPTH_MASK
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
    /// This module: `scheme` (only [`SCHEME_TRIPLE`] in this round: ML-DSA-65
    /// AND Falcon-1024 AND hash-based), depth `d = 1..=16`.
    V2 { scheme: u8, depth: u8 },
}

/// The version of a witness key, `None` for a depth byte no version uses
/// (every signature of such a key is invalid, as it always was): a version
/// 1 byte is `1..=16`; a version 2 byte has bit 7 set, a scheme this round
/// admits in bits 5-6 and a depth `1..=16` in bits 0-4.
pub fn key_version(public: &KesPublic) -> Option<KeyVersion> {
    let d = public.depth & DEPTH_MASK;
    let scheme = (public.depth & SCHEME_MASK) >> SCHEME_SHIFT;
    if public.depth & VERSION_BIT == 0 {
        return (scheme == 0 && d >= 1 && d <= kes::MAX_DEPTH).then_some(KeyVersion::V1 { depth: d });
    }
    // Any other scheme value is refused: no code verifies it.
    (scheme == SCHEME_TRIPLE && d >= 1 && d <= MAX_DEPTH).then_some(KeyVersion::V2 { scheme, depth: d })
}

/// Epochs a key of either version can sign (`0` for an invalid depth
/// byte). `KesPublic::epochs` shifts by the raw byte and is for version 1.
pub fn key_epochs(public: &KesPublic) -> u64 {
    match key_version(public) {
        Some(KeyVersion::V1 { depth }) | Some(KeyVersion::V2 { depth, .. }) => 1u64 << depth,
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

/// `seed_{e+1}` from `seed_e` (tests and tools; the signer steps in place).
/// Like [`leaf_keygen_seed`] and [`xmss_sk_seed`] it returns a secret by
/// value: the copy it is returned through stays in this function's dead
/// frame, so a caller that must leave no residue calls
/// `gnb_secret::scrub_stack()` when it is done, and lets the value drop
/// where it lives (a moved `Zeroizing` is wiped at its new place only).
pub fn step(seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut next = Zeroizing::new(*seed);
    step_in_place(&mut next[..]);
    next
}

/// The 32-byte seed of epoch `e`'s hybrid key generation.
pub fn leaf_keygen_seed(seed: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(h(&[DS_LEAF, seed]))
}

/// `SK.seed` of epoch `e`'s sixteen one-time keys.
pub fn xmss_sk_seed(seed: &[u8]) -> Zeroizing<Node> {
    Zeroizing::new(h(&[DS_XMSS, seed]))
}

/// `PK.seed` of a key: public, bound to the chain, the scheme and the depth.
pub fn pk_seed_of(chain_id: u32, scheme: u8, d: u8, seed0: &[u8; 32]) -> Node {
    h(&[DS_PKSEED, &chain_id.to_le_bytes(), &[scheme, d], seed0])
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

/// The leaf of the leaf tree for an epoch's hybrid public key.
pub fn leaf_hash(leaf_pk: &[u8]) -> [u8; 32] {
    h(&[DS_PK, leaf_pk])
}

fn leaf_node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    h(&[DS_NODE, l, r])
}

/// The leaf tree's root over the `2^d` leaf hashes.
pub fn leaf_root_of(leaves: &[[u8; 32]]) -> [u8; 32] {
    assert!(leaves.len().is_power_of_two());
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = level.chunks_exact(2).map(|c| leaf_node(&c[0], &c[1])).collect();
    }
    level[0]
}

/// The leaf tree's authentication path of leaf `epoch`, bottom up.
pub fn leaf_path_of(leaves: &[[u8; 32]], epoch: u64) -> Vec<[u8; 32]> {
    let (mut level, mut i, mut path) = (leaves.to_vec(), epoch as usize, Vec::new());
    while level.len() > 1 {
        path.push(level[i ^ 1]);
        level = level.chunks_exact(2).map(|c| leaf_node(&c[0], &c[1])).collect();
        i >>= 1;
    }
    path
}

/// `KesPublic::root` of a version 2 key.
pub fn key_root(chain_id: u32, scheme: u8, d: u8, leaf_root: &[u8; 32], pk_seed: &Node, xmss_root: &Node) -> [u8; 32] {
    h(&[DS_ROOT, &chain_id.to_le_bytes(), &[scheme, d], leaf_root, pk_seed, xmss_root])
}

/// The 48 bytes lattice component `component` of a `scheme` key signs for
/// the duty digest `m`: `"OBB-KES-v2/sig" ‖ scheme ‖ component ‖ m`.
pub fn component_message(scheme: u8, component: u8, m: &[u8; 32]) -> [u8; COMPONENT_MESSAGE_LEN] {
    let mut out = [0u8; COMPONENT_MESSAGE_LEN];
    out[..DS_SIG.len()].copy_from_slice(DS_SIG);
    out[DS_SIG.len()] = scheme;
    out[DS_SIG.len() + 1] = component;
    out[DS_SIG.len() + 2..].copy_from_slice(m);
    out
}

/// `KesSignature::sig` of a version 2 signature. `lattice_sig` is the
/// hybrid signature in its canonical suite 0x0001 envelope.
pub fn encode_sig(lattice_sig: &[u8], pk_seed: &Node, sig_xmss: &[u8]) -> Vec<u8> {
    assert!(lattice_sig.len() <= u16::MAX as usize);
    let mut out = Vec::with_capacity(2 + lattice_sig.len() + N + sig_xmss.len());
    out.extend_from_slice(&(lattice_sig.len() as u16).to_le_bytes());
    out.extend_from_slice(lattice_sig);
    out.extend_from_slice(pk_seed);
    out.extend_from_slice(sig_xmss);
    out
}

/// The parts of a version 2 `KesSignature::sig` for depth `d`:
/// `(lattice_sig, PK.seed, SIG_XMSS)`. The length must be exact.
pub fn decode_sig(blob: &[u8], d: u8) -> Option<(&[u8], Node, &[u8])> {
    if blob.len() < 2 || d == 0 || d > MAX_DEPTH {
        return None;
    }
    let llen = u16::from_le_bytes([blob[0], blob[1]]) as usize;
    if blob.len() != sig_len(d, llen) {
        return None;
    }
    let (lattice_sig, rest) = blob[2..].split_at(llen);
    let (pk_seed, sig_xmss) = rest.split_at(N);
    Some((lattice_sig, pk_seed.try_into().expect("n bytes"), sig_xmss))
}

/// The two halves of a hybrid public key or signature body: the first
/// `first_len` bytes are the ML-DSA-65 part, the rest the Falcon-1024 part.
/// `None` unless `enveloped` is a suite 0x0001 envelope longer than that.
fn hybrid_parts(enveloped: &[u8], first_len: usize) -> Option<(&[u8], &[u8])> {
    match crate::crypto::split_envelope(enveloped) {
        Some((crate::crypto::SUITE_MLDSA65_FALCON1024, body)) if body.len() > first_len => Some(body.split_at(first_len)),
        _ => None,
    }
}

/// Which lattice components of the hybrid signature `lattice_sig` verify
/// under the hybrid public key `leaf_pk` for the duty digest `msg`, each
/// over its own [`component_message`]: `(ML-DSA-65, Falcon-1024)`. The
/// encodings are checked first and are the canonical ones of suite 0x0001
/// (`crypto::is_canonical_signature_encoding`: exact ML-DSA length, compact
/// Falcon encoding, nothing after it); a key or signature that is not in
/// that form verifies in neither component. The component verifiers are the
/// repository's own, one entry point per primitive
/// (`crypto::verify_mldsa65_raw`, `crypto::falcon::verify_canonical`).
pub fn verify_lattice_components(scheme: u8, leaf_pk: &[u8], msg: &[u8; 32], lattice_sig: &[u8]) -> (bool, bool) {
    if scheme != SCHEME_TRIPLE || leaf_pk.len() != LEAF_PK_LEN || !crate::crypto::is_canonical_signature_encoding(lattice_sig) {
        return (false, false);
    }
    let (Some((mpk, fpk)), Some((msig, fsig))) = (hybrid_parts(leaf_pk, crate::crypto::MLDSA_PUBKEY_LEN),
                                                  hybrid_parts(lattice_sig, crate::crypto::MLDSA_SIG_LEN))
    else {
        return (false, false);
    };
    (crate::crypto::verify_mldsa65_raw(mpk, &component_message(scheme, COMPONENT_MLDSA65, msg), msig),
     crate::crypto::falcon::verify_canonical(fpk, &component_message(scheme, COMPONENT_FALCON1024, msg), fsig))
}

/// The lattice half of a version 2 signature: both components verify.
pub fn verify_lattice_half(scheme: u8, leaf_pk: &[u8], msg: &[u8; 32], lattice_sig: &[u8]) -> bool {
    verify_lattice_components(scheme, leaf_pk, msg, lattice_sig) == (true, true)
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

/// Everything of the version 2 verification except the two lattice
/// signature checks: the key version and scheme, the epoch and slot, the
/// signature's exact layout, the hybrid public key's place in the leaf
/// tree, the one-time signature (FIPS 205 Algorithm 11) and the key
/// commitment. Returns the hybrid signature that must still verify under
/// `s.leaf_pk` ([`verify_lattice_half`]); `None` rejects.
pub fn verify_hash_half<'a>(chain_id: u32, public: &KesPublic, epoch: u64, slot: u8, msg: &[u8; 32],
                            s: &'a KesSignature) -> Option<&'a [u8]> {
    let Some(KeyVersion::V2 { scheme, depth: d }) = key_version(public) else { return None };
    if epoch >= 1u64 << d || u32::from(slot) >= SLOTS {
        return None;
    }
    if u64::from(s.index) != epoch || s.path.len() != d as usize || s.leaf_pk.len() != LEAF_PK_LEN {
        return None;
    }
    let (lattice_sig, pk_seed, sig_xmss) = decode_sig(&s.sig, d)?;
    // The leaf tree: leaf `epoch`.
    let mut node = leaf_hash(&s.leaf_pk);
    let mut i = epoch;
    for sib in &s.path {
        node = if i & 1 == 0 { leaf_node(&node, sib) } else { leaf_node(sib, &node) };
        i >>= 1;
    }
    // The hash half: FIPS 205 Algorithm 11 for leaf 16·epoch + slot.
    let leaf = (epoch as u32) << SLOT_BITS | u32::from(slot);
    let xmss_root = hashsig::xmss_pk_from_sig(leaf, sig_xmss, msg, &pk_seed, &tree_adrs(), u32::from(d) + SLOT_BITS)?;
    if key_root(chain_id, scheme, d, &node, &pk_seed, &xmss_root) != public.root {
        return None;
    }
    Some(lattice_sig)
}

/// Verify `s` as the version 2 key `public`'s signature of the duty digest
/// `msg` with the one-time key `slot` of epoch `epoch` on chain `chain_id`.
/// All three signatures must verify: [`verify_hash_half`] (the one-time
/// signature and both trees), then ML-DSA-65 and Falcon-1024 (canonical
/// encodings), each over its scheme-bound [`component_message`]. No
/// activation gate is read here ([`verify_duty`] does).
pub fn verify(chain_id: u32, public: &KesPublic, epoch: u64, slot: u8, msg: &[u8; 32], s: &KesSignature) -> bool {
    let Some(KeyVersion::V2 { scheme, .. }) = key_version(public) else { return false };
    match verify_hash_half(chain_id, public, epoch, slot, msg, s) {
        Some(lattice_sig) => verify_lattice_half(scheme, &s.leaf_pk, msg, lattice_sig),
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

/// Epoch `e`'s hybrid ML-DSA-65 ‖ Falcon-1024 key pair from `seed_e`, the
/// secret key in secret memory: the seeded hybrid key generation a version
/// 1 leaf uses (`crypto::generate_keypair_from_seed_secret`), from this key
/// version's own leaf seed. Both keys are in their suite 0x0001 envelope.
fn leaf_keypair(seed: &[u8]) -> Result<(Vec<u8>, SecretBytes), String> {
    let leaf_seed = leaf_keygen_seed(seed);
    crate::crypto::generate_keypair_from_seed_secret(&leaf_seed[..]).map_err(|e| format!("kes-hash leaf keygen: {e:?}"))
}

/// What a key commits to for one epoch, from that epoch's seed: the hash of
/// its hybrid public key (a leaf of the leaf tree) and the root of its
/// sixteen one-time keys (the node of height [`SLOT_BITS`] of the XMSS
/// tree). Both are public. Every secret this derives (the hybrid key
/// generation seed, the hybrid secret key, `SK.seed`) lives in this
/// function's frame or below it, never in the caller's: the caller calls
/// `gnb_secret::scrub_stack()` when it is done with the seed.
#[inline(never)]
fn epoch_commitments(seed: &[u8], epoch: u32, pk_seed: &Node) -> Result<([u8; 32], Node), String> {
    let (pk, _sk) = leaf_keypair(seed)?;
    // Wiped where it lives when this function returns. It is never moved:
    // a moved `Zeroizing` is wiped at its new place only and leaves its
    // bytes at the old one (`tests/kes_hash_secret_hygiene.rs` found
    // `SK.seed` left by an explicit `drop(sk_seed)`).
    let sk_seed = xmss_sk_seed(seed);
    Ok((leaf_hash(&pk), epoch_subtree_root(&sk_seed, epoch, pk_seed)))
}

/// Epoch `e`'s hybrid public key from `seed_e` (tests and tools; the
/// secret key is generated and wiped).
pub fn leaf_public(seed: &[u8; 32]) -> Result<Vec<u8>, String> {
    leaf_keypair(seed).map(|(pk, _sk)| pk)
}

/// The hybrid signature of the duty digest `msg` under the scheme-bound
/// component messages, in the canonical suite 0x0001 envelope:
/// `B1 0C 01 00 ‖ mldsa_sig ‖ falcon_sig`. `leaf_sk` is the enveloped hybrid
/// secret key. Each component is signed by the repository's signer of that
/// primitive (`gnb_secret::pq::mldsa65_sign` with its length check, as
/// `crypto::sign` does; `crypto::falcon::sign`).
fn lattice_sign(scheme: u8, leaf_sk: &[u8], msg: &[u8; 32]) -> Result<Vec<u8>, String> {
    let (msk, fsk) = hybrid_parts(leaf_sk, crate::crypto::MLDSA_SECRET_LEN).ok_or("kes-hash sign: bad leaf secret key")?;
    let msig = gnb_secret::pq::mldsa65_sign(msk, &component_message(scheme, COMPONENT_MLDSA65, msg))
        .map_err(|e| format!("kes-hash sign: ML-DSA-65: {e}"))?;
    if msig.len() != crate::crypto::MLDSA_SIG_LEN {
        return Err(format!("kes-hash sign: ML-DSA-65 signer returned {} bytes", msig.len()));
    }
    let fsig = crate::crypto::falcon::sign(fsk, &component_message(scheme, COMPONENT_FALCON1024, msg))
        .map_err(|e| format!("kes-hash sign: Falcon-1024: {e:?}"))?;
    gnb_secret::scrub_stack();
    let mut body = msig;
    body.extend_from_slice(&fsig);
    Ok(crate::crypto::wrap_envelope(crate::crypto::SUITE_MLDSA65_FALCON1024, &body))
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
    /// Always [`SCHEME_TRIPLE`] in this round.
    scheme: u8,
    depth: u8,
    epoch: u64,
    seed: SecretBytes,
    pk_seed: Node,
    /// The leaf tree's `2^depth` leaf hashes (hybrid public keys).
    leaves: Vec<[u8; 32]>,
    subtree_roots: Vec<Node>,
    root: [u8; 32],
    used: HashMap<u64, [u8; 32]>,
}

gnb_secret::assert_not_copy_or_clone!(KesHashSigner);

impl KesHashSigner {
    /// A key of scheme 1 (ML-DSA-65 AND Falcon-1024 AND hash-based): derive
    /// every epoch's hybrid public key and one-time subtree from `seed0`
    /// and keep only their hashes. `progress(e)` is called after each epoch
    /// (key generation is slow at depth 12).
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
        let scheme = SCHEME_TRIPLE;
        let n = 1u64 << depth;
        let pk_seed = pk_seed_of(chain_id, scheme, depth, seed0);
        let mut leaves = Vec::with_capacity(n as usize);
        let mut subtree_roots = Vec::with_capacity(n as usize);
        let mut s = SecretBytes::from_slice(seed0);
        for e in 0..n {
            let (leaf, subtree_root) = epoch_commitments(&s, e as u32, &pk_seed)?;
            leaves.push(leaf);
            subtree_roots.push(subtree_root);
            step_in_place(&mut s);
            progress(e + 1);
        }
        drop(s);
        gnb_secret::scrub_stack();
        let root = key_root(chain_id, scheme, depth, &leaf_root_of(&leaves), &pk_seed, &xmss_root_of(&pk_seed, &subtree_roots));
        Ok(KesHashSigner {
            chain_id, scheme, depth, epoch: 0, seed: SecretBytes::from_slice(seed0), pk_seed, leaves, subtree_roots,
            root, used: HashMap::new(),
        })
    }

    pub fn public(&self) -> KesPublic {
        KesPublic { depth: key_byte(self.scheme, self.depth), root: self.root }
    }

    pub fn chain_id(&self) -> u32 {
        self.chain_id
    }

    /// The key's scheme ([`SCHEME_TRIPLE`]).
    pub fn scheme(&self) -> u8 {
        self.scheme
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn pk_seed(&self) -> &Node {
        &self.pk_seed
    }

    /// The leaf tree's leaf hashes, one per epoch.
    pub fn leaves(&self) -> &[[u8; 32]] {
        &self.leaves
    }

    pub fn subtree_roots(&self) -> &[Node] {
        &self.subtree_roots
    }

    /// Advance to `epoch`, erasing every earlier seed and with it every
    /// earlier epoch's lattice secret keys and one-time secrets. Refuses to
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

    /// Hash half of a signature: FIPS 205 Algorithm 10 with this epoch's
    /// `SK.seed`, which is wiped where it lives when this returns (never
    /// moved, see [`epoch_commitments`]).
    #[inline(never)]
    fn sign_hash_half(&self, slot: u8, msg: &[u8; 32]) -> Vec<u8> {
        let sk_seed = xmss_sk_seed(&self.seed);
        xmss_sign_epoch(msg, &sk_seed, self.epoch, slot, &self.pk_seed, &self.subtree_roots)
    }

    /// Lattice half of a signature: this epoch's hybrid public key, and
    /// ML-DSA-65 and Falcon-1024 each over its scheme-bound component
    /// message. The secret key is in secret memory and wiped on return.
    #[inline(never)]
    fn sign_lattice_half(&self, msg: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), String> {
        let (leaf_pk, leaf_sk) = leaf_keypair(&self.seed)?;
        let lattice_sig = lattice_sign(self.scheme, &leaf_sk, msg)?;
        Ok((leaf_pk, lattice_sig))
    }

    /// Sign the duty digest `msg` with the current epoch's hybrid key and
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
        // The two halves, each in a frame of its own below this one: this
        // frame holds no secret, and the scrub that follows covers theirs
        // whatever happened in them (also when the lattice half failed).
        let sig_xmss = self.sign_hash_half(slot, msg);
        let lattice = self.sign_lattice_half(msg);
        gnb_secret::scrub_stack();
        let (leaf_pk, lattice_sig) = lattice?;

        let sig = KesSignature {
            index: self.epoch as u32,
            leaf_pk,
            sig: encode_sig(&lattice_sig, &self.pk_seed, &sig_xmss),
            path: leaf_path_of(&self.leaves, self.epoch),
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

    /// Unit tests of this crate only (not compiled into any other build):
    /// sign an arbitrary digest with an arbitrary slot of the current epoch.
    /// Production code signs duties; no public entry point takes a slot.
    #[cfg(test)]
    pub(crate) fn sign_slot_for_tests(&mut self, slot: u8, msg: &[u8; 32]) -> Result<KesSignature, String> {
        self.sign_slot(slot, msg)
    }

    /// Secret state for encrypted storage: depth byte ‖ epoch ‖ seed, in
    /// secret memory (the layout of a version 1 key's state; the depth byte
    /// carries the version bit).
    pub fn secret_bytes(&self) -> SecretBytes {
        let mut v = SecretBytes::zeroed(41);
        v[0] = key_byte(self.scheme, self.depth);
        v[1..9].copy_from_slice(&self.epoch.to_le_bytes());
        v[9..41].copy_from_slice(&self.seed);
        v
    }

    /// Rebuild from stored secret state and the public tree data; the root
    /// must match.
    pub fn from_parts(secret: &[u8], chain_id: u32, pk_seed: Node, leaves: Vec<[u8; 32]>,
                      subtree_roots: Vec<Node>, expected: &KesPublic) -> Result<Self, String> {
        if secret.len() != 41 {
            return Err("kes-hash: bad secret state".into());
        }
        let Some(KeyVersion::V2 { scheme, depth }) = key_version(expected) else {
            return Err("kes-hash: not a version 2 public key of a scheme this build signs with".into());
        };
        let n = 1u64 << depth;
        if secret[0] != expected.depth || leaves.len() as u64 != n || subtree_roots.len() as u64 != n {
            return Err("kes-hash: state does not match the public key".into());
        }
        let epoch = u64::from_le_bytes(secret[1..9].try_into().unwrap());
        if epoch >= n {
            return Err("kes-hash: stored epoch beyond the key".into());
        }
        let seed = SecretBytes::from_slice(&secret[9..41]);
        let root = key_root(chain_id, scheme, depth, &leaf_root_of(&leaves), &pk_seed, &xmss_root_of(&pk_seed, &subtree_roots));
        if root != expected.root {
            return Err("kes-hash: tree data does not match the root".into());
        }
        // The stored seed must be this key's seed of `epoch`: its hybrid
        // key and one-time subtree are the ones the trees commit to.
        let commitments = epoch_commitments(&seed, epoch as u32, &pk_seed);
        // The frames of that derivation held hash states of the seed, the
        // key generation seed, the hybrid secret key's source and SK.seed
        // (version 1's `from_parts` derives nothing and needs no scrub).
        gnb_secret::scrub_stack();
        let (leaf, subtree_root) = commitments?;
        if leaf != leaves[epoch as usize] || subtree_root != subtree_roots[epoch as usize] {
            return Err("kes-hash: the stored seed is not this key's seed of the stored epoch".into());
        }
        Ok(KesHashSigner { chain_id, scheme, depth, epoch, seed, pk_seed, leaves, subtree_roots, root, used: HashMap::new() })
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
    /// The leaf tree's leaf hashes (one per epoch), concatenated.
    pub leaves_hex: String,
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
            leaves_hex: concat_hex(&signer.leaves),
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
        KesHashSigner::from_parts(&secret, self.chain_id, pk_seed, split_hex(&self.leaves_hex, "leaves")?,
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
            WitnessKeyFile::V1(f) => {
                // A file read as version 1 whose key byte is no version 1
                // key (a version 2 file relabelled as version 1, a damaged
                // file) never opened: `kes::KesSigner::from_parts` shifts by
                // that byte and panics on it under overflow checks. It is
                // refused here with an error instead. A version 1 key has
                // depth 1..=16 (`kes::KesSigner::generate`), so no key the
                // tools ever wrote is affected.
                if !matches!(key_version(&f.public), Some(KeyVersion::V1 { .. })) {
                    return Err(format!("kes open: key byte {:#04x} is not a version 1 witness key", f.public.depth));
                }
                f.open(password).map(WitnessSigner::V1)
            }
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

// CRY-4: a holder of a witness secret is never duplicated implicitly.
gnb_secret::assert_not_copy_or_clone!(WitnessSigner);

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
