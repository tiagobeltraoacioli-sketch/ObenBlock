//! Test scaffolding: the parts of SLH-DSA around its XMSS layers (FIPS 205
//! §7 hypertree walk, §8 `fors_pkFromSig`, §9 `slh_verify_internal`, §11.1
//! `H_msg`), for the two SHAKE parameter sets whose WOTS+ and XMSS use the
//! parameters of `core::hashsig` (n = 32, lg_w = 4). ObenBlock does not use
//! SLH-DSA-SHAKE-256; these exist so that official SLH-DSA vectors and a
//! second SLH-DSA implementation can exercise `hashsig`'s code. Every WOTS+
//! and XMSS step below is `hashsig`'s.

#![allow(dead_code)]

use gnb_crypto::core::hashsig::{self, Adrs, Node, LEN, N};
use sha3::digest::{ExtendableOutput, Update};
use sha3::Shake256;

/// An SLH-DSA-SHAKE-256 parameter set (FIPS 205 Table 2).
#[derive(Clone, Copy, Debug)]
pub struct Params {
    pub name: &'static str,
    pub h: u32,
    pub d: u32,
    pub hp: u32,
    pub a: u32,
    pub k: u32,
    pub m: usize,
}

pub const SHAKE_256S: Params = Params { name: "SLH-DSA-SHAKE-256s", h: 64, d: 8, hp: 8, a: 14, k: 22, m: 47 };
pub const SHAKE_256F: Params = Params { name: "SLH-DSA-SHAKE-256f", h: 68, d: 17, hp: 4, a: 9, k: 35, m: 49 };

pub fn params(name: &str) -> Params {
    [SHAKE_256S, SHAKE_256F].into_iter().find(|p| p.name == name).expect("a SHAKE-256 parameter set")
}

impl Params {
    pub fn sig_len(&self) -> usize {
        (1 + self.k as usize * (1 + self.a as usize) + self.h as usize + self.d as usize * LEN) * N
    }

    pub fn fors_len(&self) -> usize {
        self.k as usize * (1 + self.a as usize) * N
    }

    pub fn xmss_len(&self) -> usize {
        hashsig::xmss_sig_len(self.hp)
    }
}

fn node(bytes: &[u8]) -> Node {
    bytes.try_into().expect("n bytes")
}

/// Algorithm 4.
fn base_2b(x: &[u8], b: u32, out_len: usize) -> Vec<u32> {
    let (mut i, mut bits, mut total, mut out) = (0usize, 0u32, 0u64, Vec::with_capacity(out_len));
    for _ in 0..out_len {
        while bits < b {
            total = (total << 8) + u64::from(x[i]);
            i += 1;
            bits += 8;
        }
        bits -= b;
        out.push(((total >> bits) & ((1u64 << b) - 1)) as u32);
        total &= (1u64 << bits) - 1;
    }
    out
}

fn to_int(x: &[u8]) -> u128 {
    x.iter().fold(0u128, |acc, b| (acc << 8) | u128::from(*b))
}

/// Algorithm 17.
fn fors_pk_from_sig(p: &Params, sig_fors: &[u8], md: &[u8], pk_seed: &Node, adrs: &Adrs) -> Node {
    let (a, k) = (p.a as usize, p.k as usize);
    let indices = base_2b(md, p.a, k);
    let mut adrs = *adrs;
    let mut roots = Vec::with_capacity(k * N);
    for i in 0..k {
        let base = i * (a + 1) * N;
        adrs.set_tree_height(0);
        adrs.set_tree_index(((i as u32) << p.a) + indices[i]);
        let mut cur = hashsig::thash(pk_seed, &adrs, &sig_fors[base..base + N]);
        for j in 0..a {
            let sib = &sig_fors[base + (j + 1) * N..base + (j + 2) * N];
            adrs.set_tree_height(j as u32 + 1);
            let both = if (indices[i] >> j) & 1 == 0 {
                adrs.set_tree_index(adrs.tree_index() / 2);
                [&cur[..], sib].concat()
            } else {
                adrs.set_tree_index((adrs.tree_index() - 1) / 2);
                [sib, &cur[..]].concat()
            };
            cur = hashsig::thash(pk_seed, &adrs, &both);
        }
        roots.extend_from_slice(&cur);
    }
    let mut pk_adrs = adrs;
    pk_adrs.set_type_and_clear(hashsig::FORS_ROOTS);
    pk_adrs.set_key_pair_address(adrs.key_pair_address());
    hashsig::thash(pk_seed, &pk_adrs, &roots)
}

/// One XMSS signature of a hypertree signature: its layer, tree address and
/// leaf, and its bytes.
pub struct Layer<'a> {
    pub layer: u32,
    pub tree: u128,
    pub leaf: u32,
    pub sig: &'a [u8],
}

impl Layer<'_> {
    pub fn adrs(&self) -> Adrs {
        Adrs::new(self.layer, self.tree)
    }
}

/// Algorithm 20 lines 1 to 12 and the walk of Algorithm 13: the FORS public
/// key the bottom XMSS layer signs, and the XMSS signatures bottom up.
/// `None` when the signature has the wrong length.
pub fn split<'a>(p: &Params, m: &[u8], sig: &'a [u8], pk: &[u8]) -> Option<(Node, Vec<Layer<'a>>)> {
    if sig.len() != p.sig_len() || pk.len() != 2 * N {
        return None;
    }
    let (pk_seed, pk_root) = (node(&pk[..N]), &pk[N..]);
    let (r, rest) = sig.split_at(N);
    let (sig_fors, sig_ht) = rest.split_at(p.fors_len());
    let mut digest = vec![0u8; p.m];
    let mut s = Shake256::default();
    s.update(r);
    s.update(&pk_seed);
    s.update(pk_root);
    s.update(m);
    s.finalize_xof_into(&mut digest);
    let per_layer = p.h / p.d;
    let n_md = ((p.k * p.a + 7) / 8) as usize;
    let n_tree = ((p.h - per_layer + 7) / 8) as usize;
    let n_leaf = ((per_layer + 7) / 8) as usize;
    let md = &digest[..n_md];
    let mut idx_tree = to_int(&digest[n_md..n_md + n_tree]) & ((1u128 << (p.h - per_layer)) - 1);
    let mut idx_leaf = (to_int(&digest[n_md + n_tree..n_md + n_tree + n_leaf]) & ((1u128 << per_layer) - 1)) as u32;
    let mut adrs = Adrs::new(0, idx_tree);
    adrs.set_type_and_clear(hashsig::FORS_TREE);
    adrs.set_key_pair_address(idx_leaf);
    let pk_fors = fors_pk_from_sig(p, sig_fors, md, &pk_seed, &adrs);
    let mut layers = Vec::with_capacity(p.d as usize);
    for j in 0..p.d {
        if j > 0 {
            idx_leaf = (idx_tree & ((1u128 << p.hp) - 1)) as u32;
            idx_tree >>= p.hp;
        }
        let at = j as usize * p.xmss_len();
        layers.push(Layer { layer: j, tree: idx_tree, leaf: idx_leaf, sig: &sig_ht[at..at + p.xmss_len()] });
    }
    Some((pk_fors, layers))
}

/// Algorithm 20 (`slh_verify_internal`) with `hashsig::xmss_pk_from_sig` as
/// every XMSS step.
pub fn slh_verify_internal(p: &Params, m: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    let Some((mut cur, layers)) = split(p, m, sig, pk) else { return false };
    let pk_seed = node(&pk[..N]);
    for l in &layers {
        match hashsig::xmss_pk_from_sig(l.leaf, l.sig, &cur, &pk_seed, &l.adrs(), p.hp) {
            Some(root) => cur = root,
            None => return false,
        }
    }
    cur[..] == pk[N..]
}
