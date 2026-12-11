//! Differential test of `core::hashsig` (the WOTS+ and XMSS code of the
//! witness key version 2) against a second, independent FIPS 205
//! implementation: RustCrypto's `slh-dsa` (a dev-dependency only, never
//! linked into a build artifact), on SLH-DSA-SHAKE-256f, whose WOTS+ and
//! XMSS layers use `hashsig`'s parameters (n = 32, lg_w = 4, 17 layers of
//! height 4).
//!
//! The NIST vectors (`tests/acvp_slhdsa_shake256_xmss.rs`) are fixed
//! inputs. Here the inputs are pseudo-random: on fresh keys and messages
//! `hashsig` must give the other implementation's public key root,
//! reproduce every XMSS signature inside its signatures byte for byte, and
//! give the SAME verdict on its signatures and on mutations of them
//! (through the SLH-DSA scaffolding of `hashsig_common`, whose XMSS steps
//! are `hashsig`'s).
//!
//! RustCrypto's code is generic and instantiated in this test crate: an
//! SLH-DSA-SHAKE-256f signature takes several seconds here, so the number
//! of signatures is small.

mod hashsig_common;

use gnb_crypto::core::hashsig::{self, Adrs, Node, N};
use hashsig_common::{slh_verify_internal, split, SHAKE_256F};
use slh_dsa::{Shake256f, Signature, SigningKey, VerifyingKey};

/// Deterministic test stream (SplitMix64).
struct Stream(u64);
impl Stream {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn node(b: &[u8]) -> Node {
    b.try_into().unwrap()
}

fn other_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::<Shake256f>::try_from(pk) else { return false };
    let Ok(sig) = Signature::<Shake256f>::try_from(sig) else { return false };
    vk.slh_verify_internal(&[msg], &sig).is_ok()
}

#[test]
fn public_key_roots_agree_on_pseudo_random_seeds() {
    let mut s = Stream(0x0256_F5EE);
    for _ in 0..4 {
        let (sk_seed, sk_prf, pk_seed) = (s.bytes(N), s.bytes(N), s.bytes(N));
        let other = SigningKey::<Shake256f>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
        let pk = other.as_ref().to_bytes().as_slice().to_vec();
        assert_eq!(&pk[..N], &pk_seed[..]);
        let root = hashsig::xmss_node(&node(&sk_seed), 0, SHAKE_256F.hp, &node(&pk_seed), &Adrs::new(SHAKE_256F.d - 1, 0));
        assert_eq!(&root[..], &pk[N..]);
    }
}

#[test]
fn every_xmss_layer_of_an_independent_signature_is_reproduced_and_verdicts_agree() {
    let p = SHAKE_256F;
    let mut s = Stream(0x0256_F516);
    for round in 0..2 {
        let (sk_seed, sk_prf, pk_seed) = (s.bytes(N), s.bytes(N), s.bytes(N));
        let other = SigningKey::<Shake256f>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
        let pk = other.as_ref().to_bytes().as_slice().to_vec();
        let msg = s.bytes(40 + round * 100);
        // The deterministic variant: opt_rand = PK.seed (None).
        let sig = other.slh_sign_internal(&[&msg[..]], None).to_bytes().as_slice().to_vec();
        assert_eq!(sig.len(), p.sig_len());
        assert!(other_verify(&pk, &msg, &sig), "the other implementation accepts its own signature");
        assert!(slh_verify_internal(&p, &msg, &sig, &pk), "hashsig accepts it");

        // Signing: every XMSS signature of the hypertree, from the seeds.
        let (sk_seed, pk_seed) = (node(&sk_seed), node(&pk_seed));
        let (mut m, layers) = split(&p, &msg, &sig, &pk).unwrap();
        assert_eq!(layers.len(), 17);
        for l in &layers {
            assert_eq!(&hashsig::xmss_sign(&m, &sk_seed, l.leaf, &pk_seed, &l.adrs(), p.hp)[..], l.sig, "layer {}", l.layer);
            m = hashsig::xmss_pk_from_sig(l.leaf, l.sig, &m, &pk_seed, &l.adrs(), p.hp).unwrap();
        }
        assert_eq!(&m[..], &pk[N..]);

        // Verification: the same verdict on mutations. The hypertree part
        // starts after R and SIG_FORS; each layer is 67 chain values then 4
        // authentication nodes.
        let ht = N + p.fors_len();
        let layer_len = p.xmss_len();
        let mut positions = vec![0, N - 1, N, ht - 1];
        for layer in [0usize, 1, 8, 16] {
            let at = ht + layer * layer_len;
            positions.extend([at, at + 31 * N + 3, at + 66 * N + 31, at + 67 * N, at + 70 * N + 31]);
        }
        positions.push(sig.len() - 1);
        for pos in positions {
            let mut bad = sig.clone();
            bad[pos] ^= 1 << (s.next() % 8);
            let (ours, theirs) = (slh_verify_internal(&p, &msg, &bad, &pk), other_verify(&pk, &msg, &bad));
            assert_eq!(ours, theirs, "byte {pos}");
            assert!(!ours, "byte {pos}: a changed signature is rejected");
        }
        // Another message, another key, wrong lengths.
        let mut other_msg = msg.clone();
        other_msg[0] ^= 1;
        assert_eq!(slh_verify_internal(&p, &other_msg, &sig, &pk), other_verify(&pk, &other_msg, &sig));
        assert!(!slh_verify_internal(&p, &other_msg, &sig, &pk));
        let mut other_pk = pk.clone();
        other_pk[N + 5] ^= 1;
        assert_eq!(slh_verify_internal(&p, &msg, &sig, &other_pk), other_verify(&other_pk, &msg, &sig));
        assert!(!slh_verify_internal(&p, &msg, &sig, &other_pk));
        assert!(!slh_verify_internal(&p, &msg, &sig[..sig.len() - 1], &pk) && !other_verify(&pk, &msg, &sig[..sig.len() - 1]));
    }
}
