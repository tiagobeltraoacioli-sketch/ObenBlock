//! Suite 0x0004: differential test of the cold suite's SLH-DSA-SHAKE-256s
//! (`crypto::slhdsa::shake256s`, backed by the pinned `fips205` crate)
//! against a second, independent FIPS 205 implementation: RustCrypto's
//! `slh-dsa` (a dev-dependency only, never linked into a build artifact).
//! The SHAKE-128s counterpart, with the rationale, is
//! `slhdsa_differential.rs`.
//!
//! The verifier is the consensus-critical half, so it gets the most cases:
//! on pseudo-random keys, messages and contexts both implementations must
//! accept the production signatures and give the SAME verdict on single-byte
//! and truncation mutations of them, other messages, contexts and keys, and
//! random garbage. Key generation must agree byte for byte. Signing
//! agreement is established through the NIST ACVP sigGen vectors
//! (`tests/acvp_slhdsa256s.rs` for `fips205`, RustCrypto's own test suite
//! for `slh-dsa`); signatures are compared here only through verification
//! (RustCrypto's generic code is instantiated unoptimized in this test
//! crate, where one of its signatures takes minutes).

use gnb_crypto::crypto::{self, slhdsa, SuiteRules};
use gnb_crypto::crypto::slhdsa::shake256s;
use slh_dsa::{Shake128s, Shake256s, Signature, SigningKey, VerifyingKey};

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

/// RustCrypto's SHAKE-256s verdict (pure, with context). A signature of the
/// wrong length is invalid for both (FIPS 205 Algorithm 20, step 1).
fn other_verify(pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::<Shake256s>::try_from(pk) else { return false };
    let Ok(sig) = Signature::<Shake256s>::try_from(sig) else { return false };
    vk.try_verify_with_context(msg, ctx, &sig).is_ok()
}

/// RustCrypto's SHAKE-128s verdict (the other parameter set).
fn other_verify_128s(pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::<Shake128s>::try_from(pk) else { return false };
    let Ok(sig) = Signature::<Shake128s>::try_from(sig) else { return false };
    vk.try_verify_with_context(msg, ctx, &sig).is_ok()
}

#[test]
fn key_generation_agrees_on_a_pseudo_random_seed_triple() {
    let mut s = Stream(0x0004_5EED);
    let (sk_seed, sk_prf, pk_seed) = (s.bytes(32), s.bytes(32), s.bytes(32));
    let mut pk = [0u8; shake256s::PUBLIC_KEY_LEN];
    let mut sk = [0u8; shake256s::SECRET_KEY_LEN];
    shake256s::keypair_from_seeds_into(&sk_seed, &sk_prf, &pk_seed, &mut pk, &mut sk).unwrap();
    let other = SigningKey::<Shake256s>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
    assert_eq!(&sk[..], other.to_bytes().as_slice(), "secret keys differ");
    assert_eq!(&pk[..], other.as_ref().to_bytes().as_slice(), "public keys differ");
}

#[test]
fn verifiers_agree_on_valid_signatures_and_every_mutation() {
    let mut s = Stream(0x0004_D1FF);
    for round in 0..2 {
        let (sk_seed, sk_prf, pk_seed) = (s.bytes(32), s.bytes(32), s.bytes(32));
        let mut pk = [0u8; shake256s::PUBLIC_KEY_LEN];
        let mut sk = [0u8; shake256s::SECRET_KEY_LEN];
        shake256s::keypair_from_seeds_into(&sk_seed, &sk_prf, &pk_seed, &mut pk, &mut sk).unwrap();
        let msg_len = (s.next() % 300) as usize;
        let msg = s.bytes(msg_len);
        // Round 0: the consensus form (empty context); round 1: a context.
        let ctx_len = (s.next() % 256) as usize;
        let ctx = if round == 0 { vec![] } else { s.bytes(ctx_len) };
        let opt_rand = s.bytes(32);
        let ours = shake256s::sign_with_context_and_randomness(&sk, &msg, &ctx, &opt_rand).unwrap();
        assert_eq!(ours.len(), shake256s::SIGNATURE_LEN);
        assert!(shake256s::verify_with_context(&pk, &msg, &ours, &ctx));
        assert!(other_verify(&pk, &msg, &ours, &ctx), "round {round}: RustCrypto rejects a fips205 signature");
        if ctx.is_empty() {
            assert!(shake256s::verify(&pk, &msg, &ours));
        }
        // Same verdict on mutations: R (byte 0), the FORS part (10,560
        // bytes) and each of the eight 2,400-byte hypertree layers (a flip
        // every 509 bytes: at least four per layer), truncations and
        // extensions, another message, another context, a flipped key byte.
        let mut checked = 0;
        for i in (0..ours.len()).step_by(509) {
            let mut m = ours.clone();
            m[i] ^= 1 << (i % 8);
            let verdict = shake256s::verify_with_context(&pk, &msg, &m, &ctx);
            assert_eq!(verdict, other_verify(&pk, &msg, &m, &ctx), "round {round}, byte {i}");
            assert!(!verdict, "round {round}: a mutated signature verified (byte {i})");
            checked += 1;
        }
        assert!(checked >= 58);
        for len in [0, 1, 32, slhdsa::SIGNATURE_LEN, shake256s::SIGNATURE_LEN - 1, shake256s::SIGNATURE_LEN + 1] {
            let mut m = ours.clone();
            m.resize(len, 0);
            assert!(!shake256s::verify_with_context(&pk, &msg, &m, &ctx));
            assert!(!other_verify(&pk, &msg, &m, &ctx));
        }
        let mut other_msg = msg.clone();
        other_msg.push(1);
        assert!(!shake256s::verify_with_context(&pk, &other_msg, &ours, &ctx));
        assert!(!other_verify(&pk, &other_msg, &ours, &ctx));
        let mut other_ctx = ctx.clone();
        other_ctx.push(1);
        assert!(!shake256s::verify_with_context(&pk, &msg, &ours, &other_ctx));
        assert!(!other_verify(&pk, &msg, &ours, &other_ctx));
        for i in [0usize, 31, 32, 63] {
            let mut k = pk;
            k[i] ^= 0x80;
            assert!(!shake256s::verify_with_context(&k, &msg, &ours, &ctx));
            assert!(!other_verify(&k, &msg, &ours, &ctx));
        }
        // Random garbage of the right length.
        let garbage = s.bytes(shake256s::SIGNATURE_LEN);
        assert!(!shake256s::verify_with_context(&pk, &msg, &garbage, &ctx));
        assert!(!other_verify(&pk, &msg, &garbage, &ctx));
        // Neither implementation's SHAKE-128s verifier accepts any prefix
        // of the SHAKE-256s objects.
        let (small_pk, small_sig) = (&pk[..slhdsa::PUBLIC_KEY_LEN], &ours[..slhdsa::SIGNATURE_LEN]);
        assert!(!slhdsa::verify_with_context(small_pk, &msg, small_sig, &ctx));
        assert!(!other_verify_128s(small_pk, &msg, small_sig, &ctx));
        assert!(!slhdsa::verify_with_context(&pk, &msg, &ours, &ctx));
        assert!(!other_verify_128s(&pk, &msg, &ours, &ctx));
    }
}

/// The SLH-DSA component of a production cold transaction signature (suite
/// 0x0004, component 0x04 over its bound message) verifies under the
/// independent implementation too, and only over that message: not over the
/// Falcon component's message, not over suite 0x0003's SLH-DSA message for
/// the same digest, and not over the bare digest.
#[test]
fn the_slh_dsa_half_of_a_cold_signature_verifies_independently() {
    let digest = [0x7Du8; 32];
    let (pk, sk) = crypto::generate_cold_keypair_from_seed_secret(&[0x7E; 32]).unwrap();
    let sig = crypto::sign_bound(&sk, &digest).unwrap();
    assert!(crypto::verify_bound_under(&pk, &digest, &sig, SuiteRules::COLD));
    let h = crypto::SUITE_HEADER_LEN;
    let slh_pk = &pk[h..h + shake256s::PUBLIC_KEY_LEN];
    let slh_sig = &sig[h..h + shake256s::SIGNATURE_LEN];
    let msg = crypto::bound_component_message(crypto::SUITE_COLD, crypto::COMPONENT_SLHDSA_SHAKE256S, &digest);
    assert!(other_verify(slh_pk, &msg, slh_sig, &[]));
    for wrong in [
        crypto::bound_component_message(crypto::SUITE_COLD, crypto::COMPONENT_FALCON1024, &digest),
        crypto::bound_component_message(crypto::SUITE_COLD, crypto::COMPONENT_SLHDSA_SHAKE128S, &digest),
        crypto::bound_component_message(crypto::SUITE_CONSERVATIVE, crypto::COMPONENT_SLHDSA_SHAKE128S, &digest),
        crypto::bound_component_message(crypto::SUITE_CONSERVATIVE, crypto::COMPONENT_SLHDSA_SHAKE256S, &digest),
    ] {
        assert!(!other_verify(slh_pk, &wrong, slh_sig, &[]));
    }
    assert!(!other_verify(slh_pk, &digest, slh_sig, &[]), "never the bare digest");
}
