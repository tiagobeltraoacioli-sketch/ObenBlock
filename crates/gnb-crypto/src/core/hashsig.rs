//! WOTS+ and XMSS exactly as FIPS 205 specifies them (Stateless Hash-Based
//! Digital Signature Standard, August 2024), over SHAKE256:
//!
//! * §4.1 `toByte`, `base_2b` (Algorithms 3, 4)
//! * §4.2 the 32-byte address `ADRS` ([`Adrs`], Table 1)
//! * §5 WOTS+: [`chain`], [`wots_pk_gen`], [`wots_sign`],
//!   [`wots_pk_from_sig`] (Algorithms 5 to 8)
//! * §6 XMSS: [`xmss_node`], [`xmss_sign`], [`xmss_pk_from_sig`]
//!   (Algorithms 9 to 11)
//! * §11.1 `PRF`, `F`, `H`, `T_l` = `SHAKE256(PK.seed ‖ ADRS ‖ ·, 256)`
//!
//! with the WOTS+ parameters of SLH-DSA-SHAKE-256s/256f (Table 2): `n = 32`,
//! `lg_w = 4`, so `w = 16`, `len_1 = 64`, `len_2 = 3`, `len = 67`. Nothing
//! here is ObenBlock's own: the tree height `h'` is an argument, as in the
//! standard's algorithms, and the caller fixes it (`core::kes_hash`).
//!
//! The executable reference is `reference/obb_kes_hash.py`, written from the
//! standard's text. Three independent checks pin this module:
//! `tests/kes_hash_vectors.rs` (the reference's vectors),
//! `tests/acvp_slhdsa_shake256_xmss.rs` (the official NIST ACVP vectors of
//! SLH-DSA-SHAKE-256s and -256f: every public key root, every verification
//! verdict and every XMSS signature inside the official signatures) and
//! `tests/hashsig_differential.rs` (RustCrypto's `slh-dsa`).
//!
//! A WOTS+ key is ONE-TIME: two signatures of different messages under one
//! key pair address reveal enough chain values to forge others. This module
//! is stateless and cannot enforce that; `core::kes_hash` (one leaf per duty)
//! and the node's signer guard do.

use sha3::digest::{ExtendableOutput, Update};
use sha3::Shake256;
use zeroize::Zeroizing;

/// Security parameter `n` in bytes.
pub const N: usize = 32;
/// `lg_w`: bits per WOTS+ digit.
pub const LG_W: u32 = 4;
/// `w = 2^lg_w`.
pub const W: u32 = 1 << LG_W;
/// `len_1 = ceil(8n / lg_w)`.
pub const LEN1: usize = 64;
/// `len_2 = floor(log2(len_1 (w - 1)) / lg_w) + 1`.
pub const LEN2: usize = 3;
/// `len = len_1 + len_2`: chains per WOTS+ key.
pub const LEN: usize = LEN1 + LEN2;
/// Bytes of a WOTS+ signature (`len · n`).
pub const WOTS_SIG_LEN: usize = LEN * N;
/// Tallest XMSS tree this module handles (the key pair address is 32 bits;
/// `core::kes_hash` uses at most 20).
pub const MAX_HEIGHT: u32 = 20;

const _: () = assert!(LEN1 == (8 * N + LG_W as usize - 1) / LG_W as usize);
// len_2: 64 · 15 = 960 needs 10 bits, floor(log2(960)) = 9, 9 / 4 + 1 = 3.
const _: () = assert!(LEN1 * (W as usize - 1) == 960 && LEN2 == 9 / LG_W as usize + 1);

/// An `n`-byte value: a tree node, a chain value, a seed.
pub type Node = [u8; N];

/// Bytes of an XMSS signature for a tree of height `hp`: `(len + h') · n`.
pub const fn xmss_sig_len(hp: u32) -> usize {
    (LEN + hp as usize) * N
}

// ── §4.2 ADRS ────────────────────────────────────────────────────────────────

/// Address types (FIPS 205 Table 1).
pub const WOTS_HASH: u32 = 0;
pub const WOTS_PK: u32 = 1;
pub const TREE: u32 = 2;
pub const FORS_TREE: u32 = 3;
pub const FORS_ROOTS: u32 = 4;
pub const WOTS_PRF: u32 = 5;
pub const FORS_PRF: u32 = 6;

/// The 32-byte address: layer (4) ‖ tree (12) ‖ type (4) ‖ three 4-byte
/// words (key pair address at offset 20, chain address / tree height at 24,
/// hash address / tree index at 28). Every integer is big-endian.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adrs([u8; 32]);

impl Adrs {
    /// `toByte(0, 32)` with the layer and tree addresses set.
    pub fn new(layer: u32, tree: u128) -> Self {
        let mut a = Adrs([0u8; 32]);
        a.set_layer_address(layer);
        a.set_tree_address(tree);
        a
    }

    pub fn set_layer_address(&mut self, layer: u32) {
        self.0[0..4].copy_from_slice(&layer.to_be_bytes());
    }

    /// The 12-byte tree address; `tree` must be below 2^96.
    pub fn set_tree_address(&mut self, tree: u128) {
        assert!(tree >> 96 == 0, "the tree address is 12 bytes");
        self.0[4..16].copy_from_slice(&tree.to_be_bytes()[4..16]);
    }

    /// `setTypeAndClear`: the type, and zero in the twelve bytes after it.
    pub fn set_type_and_clear(&mut self, kind: u32) {
        self.0[16..20].copy_from_slice(&kind.to_be_bytes());
        self.0[20..32].fill(0);
    }

    pub fn set_key_pair_address(&mut self, i: u32) {
        self.0[20..24].copy_from_slice(&i.to_be_bytes());
    }

    pub fn key_pair_address(&self) -> u32 {
        u32::from_be_bytes([self.0[20], self.0[21], self.0[22], self.0[23]])
    }

    pub fn set_chain_address(&mut self, i: u32) {
        self.0[24..28].copy_from_slice(&i.to_be_bytes());
    }

    /// Same word as the chain address.
    pub fn set_tree_height(&mut self, z: u32) {
        self.set_chain_address(z);
    }

    pub fn set_hash_address(&mut self, i: u32) {
        self.0[28..32].copy_from_slice(&i.to_be_bytes());
    }

    /// Same word as the hash address.
    pub fn set_tree_index(&mut self, i: u32) {
        self.set_hash_address(i);
    }

    pub fn tree_index(&self) -> u32 {
        u32::from_be_bytes([self.0[28], self.0[29], self.0[30], self.0[31]])
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

// ── §11.1 SHAKE256 ───────────────────────────────────────────────────────────

/// `F`, `H` and `T_l`: `SHAKE256(PK.seed ‖ ADRS ‖ M, 8n)`.
pub fn thash(pk_seed: &Node, adrs: &Adrs, m: &[u8]) -> Node {
    let mut out = [0u8; N];
    thash_into(pk_seed, adrs, m, &mut out);
    out
}

fn thash_into(pk_seed: &Node, adrs: &Adrs, m: &[u8], out: &mut Node) {
    let mut s = Shake256::default();
    s.update(pk_seed);
    s.update(&adrs.0);
    s.update(m);
    s.finalize_xof_into(out);
}

/// `PRF(PK.seed, SK.seed, ADRS) = SHAKE256(PK.seed ‖ ADRS ‖ SK.seed, 8n)`,
/// written into wiped storage.
fn prf_into(pk_seed: &Node, sk_seed: &Node, adrs: &Adrs, out: &mut Node) {
    thash_into(pk_seed, adrs, sk_seed, out);
}

// ── §4.1 ─────────────────────────────────────────────────────────────────────

/// Algorithm 4 for `b = lg_w = 4`: the first `out.len()` base-16 digits of
/// `x` (high nibble first).
fn base_16(x: &[u8], out: &mut [u8]) {
    for (i, d) in out.iter_mut().enumerate() {
        let byte = x[i / 2];
        *d = if i % 2 == 0 { byte >> 4 } else { byte & 0x0F };
    }
}

/// The `len` base-`w` digits WOTS+ signs for an `n`-byte message: its 64
/// digits, then the 3 digits of the checksum (Algorithm 7 lines 1 to 7,
/// identical in Algorithm 8).
pub fn wots_digits(m: &Node) -> [u8; LEN] {
    let mut msg = [0u8; LEN];
    base_16(m, &mut msg[..LEN1]);
    let mut csum: u32 = 0;
    for d in &msg[..LEN1] {
        csum += W - 1 - u32::from(*d);
    }
    // csum <- csum << ((8 - ((len_2 · lg_w) mod 8)) mod 8): 4 bits.
    csum <<= (8 - ((LEN2 as u32 * LG_W) % 8)) % 8;
    // toByte(csum, ceil(len_2 · lg_w / 8)): 2 bytes.
    let bytes = [(csum >> 8) as u8, csum as u8];
    base_16(&bytes, &mut msg[LEN1..]);
    msg
}

// ── §5 WOTS+ ─────────────────────────────────────────────────────────────────

/// Algorithm 5 in place: `s` steps of `F` from position `i`. `adrs` must be
/// a `WOTS_HASH` address with the key pair and chain addresses set.
fn chain_in_place(x: &mut Node, i: u32, s: u32, pk_seed: &Node, adrs: &mut Adrs) {
    for j in i..i + s {
        adrs.set_hash_address(j);
        let mut next = Zeroizing::new([0u8; N]);
        thash_into(pk_seed, adrs, &x[..], &mut next);
        x.copy_from_slice(&next[..]);
    }
}

/// Algorithm 5: `chain(X, i, s, PK.seed, ADRS)`.
pub fn chain(x: &Node, i: u32, s: u32, pk_seed: &Node, adrs: &Adrs) -> Node {
    let mut adrs = *adrs;
    let mut out = *x;
    chain_in_place(&mut out, i, s, pk_seed, &mut adrs);
    out
}

/// Lines 1 to 3 of Algorithms 6 and 7: the `WOTS_PRF` address of the key
/// pair of `adrs`.
fn sk_adrs_of(adrs: &Adrs) -> Adrs {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(WOTS_PRF);
    sk_adrs.set_key_pair_address(adrs.key_pair_address());
    sk_adrs
}

/// The `WOTS_PK` address of the key pair of `adrs`, and `T_len` over the
/// chain ends.
fn compress_pk(pk_seed: &Node, adrs: &Adrs, ends: &[u8]) -> Node {
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(WOTS_PK);
    pk_adrs.set_key_pair_address(adrs.key_pair_address());
    thash(pk_seed, &pk_adrs, ends)
}

/// Algorithm 6: the WOTS+ public key of the key pair `adrs` names (a
/// `WOTS_HASH` address with the key pair address set).
pub fn wots_pk_gen(sk_seed: &Node, pk_seed: &Node, adrs: &Adrs) -> Node {
    let mut adrs = *adrs;
    let mut sk_adrs = sk_adrs_of(&adrs);
    let mut ends = [0u8; WOTS_SIG_LEN];
    // Every value of a chain below its end is secret.
    let mut tmp = Zeroizing::new([0u8; N]);
    for i in 0..LEN {
        sk_adrs.set_chain_address(i as u32);
        prf_into(pk_seed, sk_seed, &sk_adrs, &mut tmp);
        adrs.set_chain_address(i as u32);
        chain_in_place(&mut tmp, 0, W - 1, pk_seed, &mut adrs);
        ends[i * N..(i + 1) * N].copy_from_slice(&tmp[..]);
    }
    compress_pk(pk_seed, &adrs, &ends)
}

/// Algorithm 7: the WOTS+ signature of the `n`-byte message `m` by the key
/// pair `adrs` names. ONE message per key pair, ever.
pub fn wots_sign(m: &Node, sk_seed: &Node, pk_seed: &Node, adrs: &Adrs) -> [u8; WOTS_SIG_LEN] {
    let msg = wots_digits(m);
    let mut adrs = *adrs;
    let mut sk_adrs = sk_adrs_of(&adrs);
    let mut sig = [0u8; WOTS_SIG_LEN];
    let mut tmp = Zeroizing::new([0u8; N]);
    for i in 0..LEN {
        sk_adrs.set_chain_address(i as u32);
        prf_into(pk_seed, sk_seed, &sk_adrs, &mut tmp);
        adrs.set_chain_address(i as u32);
        chain_in_place(&mut tmp, 0, u32::from(msg[i]), pk_seed, &mut adrs);
        sig[i * N..(i + 1) * N].copy_from_slice(&tmp[..]);
    }
    sig
}

/// Algorithm 8: the WOTS+ public key a signature of `m` commits to.
pub fn wots_pk_from_sig(sig: &[u8; WOTS_SIG_LEN], m: &Node, pk_seed: &Node, adrs: &Adrs) -> Node {
    let msg = wots_digits(m);
    let mut adrs = *adrs;
    let mut ends = [0u8; WOTS_SIG_LEN];
    for i in 0..LEN {
        adrs.set_chain_address(i as u32);
        let mut tmp: Node = sig[i * N..(i + 1) * N].try_into().expect("n bytes");
        let d = u32::from(msg[i]);
        chain_in_place(&mut tmp, d, W - 1 - d, pk_seed, &mut adrs);
        ends[i * N..(i + 1) * N].copy_from_slice(&tmp);
    }
    compress_pk(pk_seed, &adrs, &ends)
}

// ── §6 XMSS ──────────────────────────────────────────────────────────────────

/// Lines 6 to 10 of Algorithm 9: the node of height `z >= 1` and index `i`
/// from its two children. Only the layer and tree addresses of `adrs` are
/// read.
pub fn tree_node(pk_seed: &Node, adrs: &Adrs, z: u32, i: u32, left: &Node, right: &Node) -> Node {
    let mut adrs = *adrs;
    adrs.set_type_and_clear(TREE);
    adrs.set_tree_height(z);
    adrs.set_tree_index(i);
    let mut both = [0u8; 2 * N];
    both[..N].copy_from_slice(left);
    both[N..].copy_from_slice(right);
    thash(pk_seed, &adrs, &both)
}

/// Algorithm 9: the node of height `z` and index `i` of the XMSS tree
/// `adrs` names (its layer and tree addresses).
pub fn xmss_node(sk_seed: &Node, i: u32, z: u32, pk_seed: &Node, adrs: &Adrs) -> Node {
    // Its leaves, [i · 2^z, (i + 1) · 2^z), are 32-bit key pair addresses.
    assert!(z <= MAX_HEIGHT && (u64::from(i) + 1) << z <= 1u64 << 32, "node outside a 32-bit tree");
    if z == 0 {
        let mut a = *adrs;
        a.set_type_and_clear(WOTS_HASH);
        a.set_key_pair_address(i);
        return wots_pk_gen(sk_seed, pk_seed, &a);
    }
    let lnode = xmss_node(sk_seed, 2 * i, z - 1, pk_seed, adrs);
    let rnode = xmss_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs);
    tree_node(pk_seed, adrs, z, i, &lnode, &rnode)
}

/// Algorithm 10: `SIG_XMSS = sig_wots (len · n) ‖ AUTH (h' · n)` of `m` by
/// leaf `idx` of the tree of height `hp`. ONE message per leaf, ever.
pub fn xmss_sign(m: &Node, sk_seed: &Node, idx: u32, pk_seed: &Node, adrs: &Adrs, hp: u32) -> Vec<u8> {
    assert!(hp <= MAX_HEIGHT && u64::from(idx) < 1u64 << hp, "leaf outside the tree");
    let mut out = Vec::with_capacity(xmss_sig_len(hp));
    let mut a = *adrs;
    a.set_type_and_clear(WOTS_HASH);
    a.set_key_pair_address(idx);
    out.extend_from_slice(&wots_sign(m, sk_seed, pk_seed, &a));
    for j in 0..hp {
        let k = (idx >> j) ^ 1;
        out.extend_from_slice(&xmss_node(sk_seed, k, j, pk_seed, adrs));
    }
    out
}

/// Algorithm 11: the root an XMSS signature of `m` by leaf `idx` commits
/// to. `None` when the signature is not exactly `(len + h') · n` bytes, the
/// leaf is outside the tree or the tree is taller than [`MAX_HEIGHT`].
pub fn xmss_pk_from_sig(idx: u32, sig_xmss: &[u8], m: &Node, pk_seed: &Node, adrs: &Adrs, hp: u32) -> Option<Node> {
    if hp > MAX_HEIGHT || u64::from(idx) >= 1u64 << hp || sig_xmss.len() != xmss_sig_len(hp) {
        return None;
    }
    let mut a = *adrs;
    a.set_type_and_clear(WOTS_HASH);
    a.set_key_pair_address(idx);
    let sig: &[u8; WOTS_SIG_LEN] = sig_xmss[..WOTS_SIG_LEN].try_into().expect("checked length");
    let auth = &sig_xmss[WOTS_SIG_LEN..];
    let mut node = wots_pk_from_sig(sig, m, pk_seed, &a);
    a.set_type_and_clear(TREE);
    a.set_tree_index(idx);
    for k in 0..hp {
        a.set_tree_height(k + 1);
        let sib = &auth[k as usize * N..(k as usize + 1) * N];
        let mut both = [0u8; 2 * N];
        if (idx >> k) & 1 == 0 {
            a.set_tree_index(a.tree_index() / 2);
            both[..N].copy_from_slice(&node);
            both[N..].copy_from_slice(sib);
        } else {
            a.set_tree_index((a.tree_index() - 1) / 2);
            both[..N].copy_from_slice(sib);
            both[N..].copy_from_slice(&node);
        }
        node = thash(pk_seed, &a, &both);
    }
    Some(node)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(label: u8) -> Node {
        let mut out = [0u8; N];
        let mut s = Shake256::default();
        s.update(b"hashsig unit test");
        s.update(&[label]);
        s.finalize_xof_into(&mut out);
        out
    }

    #[test]
    fn adrs_layout_is_table_1() {
        let mut a = Adrs::new(0x0102_0304, 0x0506_0708_090A_0B0C_0D0E_0F10);
        a.set_type_and_clear(WOTS_HASH);
        a.set_key_pair_address(0x1112_1314);
        a.set_chain_address(0x1516_1718);
        a.set_hash_address(0x191A_1B1C);
        let want: Vec<u8> = (1u8..=16).chain([0, 0, 0, 0]).chain(0x11u8..=0x1C).collect();
        assert_eq!(&a.as_bytes()[..], &want[..]);
        assert_eq!((a.key_pair_address(), a.tree_index()), (0x1112_1314, 0x191A_1B1C));
        // setTypeAndClear keeps layer and tree, zeroes the three words.
        a.set_type_and_clear(TREE);
        assert_eq!(&a.as_bytes()[..16], &want[..16]);
        assert_eq!(&a.as_bytes()[16..], &[0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        // Tree height and tree index are the chain and hash address words.
        a.set_tree_height(7);
        a.set_tree_index(9);
        assert_eq!(&a.as_bytes()[24..], &[0, 0, 0, 7, 0, 0, 0, 9]);
    }

    #[test]
    fn digits_and_checksum() {
        let zero = wots_digits(&[0u8; N]);
        assert!(zero[..LEN1].iter().all(|d| *d == 0));
        assert_eq!(&zero[LEN1..], &[0x3, 0xC, 0x0]); // 64 · 15 = 0x3C0
        let ones = wots_digits(&[0xFF; N]);
        assert!(ones[..LEN1].iter().all(|d| *d == 15));
        assert_eq!(&ones[LEN1..], &[0, 0, 0]);
        let mut m = [0u8; N];
        m[0] = 0x1F;
        let d = wots_digits(&m);
        assert_eq!((d[0], d[1]), (1, 15));
        assert_eq!(&d[LEN1..], &[0x3, 0xB, 0x0]); // 960 - 16 = 0x3B0
    }

    /// The property the checksum exists for: no message's digit vector
    /// dominates another's, so a signature never reveals every chain value
    /// another message needs.
    #[test]
    fn no_digit_vector_dominates_another() {
        let ds: Vec<[u8; LEN]> = (0u8..40).map(|i| wots_digits(&bytes(i))).collect();
        for (i, a) in ds.iter().enumerate() {
            for (j, b) in ds.iter().enumerate() {
                if i != j {
                    assert!(a.iter().zip(b.iter()).any(|(x, y)| x < y), "{i} dominates {j}");
                }
            }
        }
    }

    #[test]
    fn chain_composes() {
        let (x, pk_seed) = (bytes(1), bytes(2));
        let mut a = Adrs::new(0, 0);
        a.set_type_and_clear(WOTS_HASH);
        a.set_key_pair_address(3);
        a.set_chain_address(5);
        let whole = chain(&x, 0, 15, &pk_seed, &a);
        let part = chain(&chain(&x, 0, 6, &pk_seed, &a), 6, 9, &pk_seed, &a);
        assert_eq!(whole, part);
        assert_eq!(chain(&x, 4, 0, &pk_seed, &a), x);
        // The position is part of the tweak.
        assert_ne!(chain(&x, 0, 1, &pk_seed, &a), chain(&x, 1, 1, &pk_seed, &a));
    }

    #[test]
    fn wots_round_trip_and_separation() {
        let (sk_seed, pk_seed, m) = (bytes(3), bytes(4), bytes(5));
        let mut a = Adrs::new(0, 0);
        a.set_type_and_clear(WOTS_HASH);
        a.set_key_pair_address(9);
        let pk = wots_pk_gen(&sk_seed, &pk_seed, &a);
        let sig = wots_sign(&m, &sk_seed, &pk_seed, &a);
        assert_eq!(wots_pk_from_sig(&sig, &m, &pk_seed, &a), pk);
        // Another message, key pair, tree, layer or PK.seed: another key.
        assert_ne!(wots_pk_from_sig(&sig, &bytes(6), &pk_seed, &a), pk);
        let mut other = a;
        other.set_key_pair_address(10);
        assert_ne!(wots_pk_from_sig(&sig, &m, &pk_seed, &other), pk);
        assert_ne!(wots_pk_gen(&sk_seed, &pk_seed, &other), pk);
        let mut other = Adrs::new(0, 1);
        other.set_type_and_clear(WOTS_HASH);
        other.set_key_pair_address(9);
        assert_ne!(wots_pk_from_sig(&sig, &m, &pk_seed, &other), pk);
        let mut other = Adrs::new(1, 0);
        other.set_type_and_clear(WOTS_HASH);
        other.set_key_pair_address(9);
        assert_ne!(wots_pk_from_sig(&sig, &m, &pk_seed, &other), pk);
        assert_ne!(wots_pk_from_sig(&sig, &m, &bytes(7), &a), pk);
        // Every byte of the signature is bound.
        for pos in [0, N - 1, N, 33 * N + 5, WOTS_SIG_LEN - 1] {
            let mut bad = sig;
            bad[pos] ^= 1;
            assert_ne!(wots_pk_from_sig(&bad, &m, &pk_seed, &a), pk, "byte {pos}");
        }
    }

    #[test]
    fn xmss_round_trip_every_leaf() {
        let (sk_seed, pk_seed, m) = (bytes(8), bytes(9), bytes(10));
        let adrs = Adrs::new(0, 0);
        let hp = 3;
        let root = xmss_node(&sk_seed, 0, hp, &pk_seed, &adrs);
        for idx in 0..(1u32 << hp) {
            let sig = xmss_sign(&m, &sk_seed, idx, &pk_seed, &adrs, hp);
            assert_eq!(sig.len(), xmss_sig_len(hp));
            assert_eq!(xmss_pk_from_sig(idx, &sig, &m, &pk_seed, &adrs, hp), Some(root));
            // The leaf index is bound (its WOTS+ address and its path).
            for other in 0..(1u32 << hp) {
                if other != idx {
                    assert_ne!(xmss_pk_from_sig(other, &sig, &m, &pk_seed, &adrs, hp), Some(root));
                }
            }
            // So is every authentication node.
            for k in 0..hp as usize {
                let mut bad = sig.clone();
                bad[WOTS_SIG_LEN + k * N] ^= 0x80;
                assert_ne!(xmss_pk_from_sig(idx, &bad, &m, &pk_seed, &adrs, hp), Some(root));
            }
        }
    }

    #[test]
    fn xmss_refuses_malformed_input() {
        let (sk_seed, pk_seed, m) = (bytes(11), bytes(12), bytes(13));
        let adrs = Adrs::new(0, 0);
        let sig = xmss_sign(&m, &sk_seed, 1, &pk_seed, &adrs, 2);
        assert!(xmss_pk_from_sig(1, &sig, &m, &pk_seed, &adrs, 2).is_some());
        assert_eq!(xmss_pk_from_sig(1, &sig[..sig.len() - 1], &m, &pk_seed, &adrs, 2), None);
        let mut long = sig.clone();
        long.push(0);
        assert_eq!(xmss_pk_from_sig(1, &long, &m, &pk_seed, &adrs, 2), None);
        // A height the bytes do not match, a leaf outside the tree, a tree
        // too tall.
        assert_eq!(xmss_pk_from_sig(1, &sig, &m, &pk_seed, &adrs, 3), None);
        assert_eq!(xmss_pk_from_sig(4, &sig, &m, &pk_seed, &adrs, 2), None);
        let tall = vec![0u8; xmss_sig_len(MAX_HEIGHT + 1)];
        assert_eq!(xmss_pk_from_sig(0, &tall, &m, &pk_seed, &adrs, MAX_HEIGHT + 1), None);
    }

    #[test]
    fn tree_node_is_the_inner_step_of_xmss_node() {
        let (sk_seed, pk_seed) = (bytes(14), bytes(15));
        let adrs = Adrs::new(2, 77);
        let l = xmss_node(&sk_seed, 2, 1, &pk_seed, &adrs);
        let r = xmss_node(&sk_seed, 3, 1, &pk_seed, &adrs);
        assert_eq!(tree_node(&pk_seed, &adrs, 2, 1, &l, &r), xmss_node(&sk_seed, 1, 2, &pk_seed, &adrs));
    }
}
