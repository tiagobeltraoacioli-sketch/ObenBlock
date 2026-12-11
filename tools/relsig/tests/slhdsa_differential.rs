//! Differential test of this tool's SLH-DSA-SHAKE-256s (`relsig::slh`,
//! backed by the pinned `fips205` crate) against a second, independent
//! FIPS 205 implementation: RustCrypto's `slh-dsa` (a dev-dependency only,
//! never linked into the `relsig` binary).
//!
//! The two crates share no code (different authors, different hash crate
//! generations: sha3 0.10 and 0.11). On pseudo-random keys, messages and
//! contexts:
//!
//! * key generation agrees byte for byte;
//! * signing agrees byte for byte, for the deterministic variant and for a
//!   given `opt_rand`, with the release context of this tool and with
//!   contexts of other lengths (0 and 255 bytes included);
//! * each verifier accepts the other's signatures, and both give the SAME
//!   verdict on single-bit mutations across the whole signature (R, the FORS
//!   part, every hypertree layer), on truncated and extended signatures, on
//!   another message, another context, another key, and on random bytes.
//!
//! So a release signature made by this tool can be checked by a verifier
//! written on the other crate, and a bug in either shows as a disagreement.

use relsig::slh;
use slh_dsa::{Shake256s, Signature, SigningKey, VerifyingKey};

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
    fn seed(&mut self) -> [u8; slh::N] {
        self.bytes(slh::N).try_into().unwrap()
    }
}

/// RustCrypto's verdict (pure, with context). A key or a signature of the
/// wrong length is invalid for both (FIPS 205 Algorithm 24).
fn other_verify(pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::<Shake256s>::try_from(pk) else { return false };
    let Ok(sig) = Signature::<Shake256s>::try_from(sig) else { return false };
    vk.try_verify_with_context(msg, ctx, &sig).is_ok()
}

/// RustCrypto's signature (pure, with context and an explicit `opt_rand`).
fn other_sign(sk: &[u8], msg: &[u8], ctx: &[u8], opt_rand: &[u8]) -> Vec<u8> {
    let sk = SigningKey::<Shake256s>::try_from(sk).expect("RustCrypto refuses the secret key");
    sk.try_sign_with_context(msg, ctx, Some(opt_rand)).expect("RustCrypto signer").to_bytes().to_vec()
}

#[test]
fn key_generation_agrees_on_pseudo_random_seed_triples() {
    let mut s = Stream(0x0256_5EED);
    for _ in 0..3 {
        let (sk_seed, sk_prf, pk_seed) = (s.seed(), s.seed(), s.seed());
        let (pk, sk) = slh::keypair_from_seeds(&sk_seed, &sk_prf, &pk_seed);
        let other = SigningKey::<Shake256s>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
        assert_eq!(&sk[..], other.to_bytes().as_slice(), "secret keys differ");
        assert_eq!(&pk[..], other.as_ref().to_bytes().as_slice(), "public keys differ");
    }
}

#[test]
fn signing_agrees_byte_for_byte() {
    let mut s = Stream(0x0256_5167);
    let release_context = slh::context("obenblock").unwrap();
    for round in 0..4 {
        let (pk, sk) = slh::keypair_from_seeds(&s.seed(), &s.seed(), &s.seed());
        let msg_len = (s.next() % 2000) as usize;
        let msg = s.bytes(msg_len);
        let ctx = match round {
            0 => release_context.clone(),
            1 => vec![],
            2 => s.bytes(slh::MAX_CONTEXT_LEN),
            _ => {
                let len = (s.next() % 255) as usize;
                s.bytes(len)
            }
        };
        // Rounds 0 and 1: the deterministic variant (opt_rand = PK.seed);
        // rounds 2 and 3: a given opt_rand (the hedged variant's input).
        let opt_rand: [u8; slh::N] = if round < 2 { pk[..slh::N].try_into().unwrap() } else { s.seed() };
        let ours = slh::sign_with_randomness(&sk, &msg, &ctx, &opt_rand).unwrap();
        let theirs = other_sign(&sk[..], &msg, &ctx, &opt_rand);
        assert_eq!(ours.len(), slh::SIGNATURE_LEN);
        assert!(ours == theirs, "round {round}: the two implementations sign differently");
        assert!(slh::verify(&pk, &msg, &theirs, &ctx) && other_verify(&pk, &msg, &ours, &ctx), "round {round}");
    }
}

#[test]
fn verifiers_agree_on_valid_signatures_and_every_mutation() {
    let mut s = Stream(0x0256_D1FF);
    for round in 0..2 {
        let (pk, sk) = slh::keypair_from_seeds(&s.seed(), &s.seed(), &s.seed());
        let msg_len = (s.next() % 3000) as usize;
        let msg = s.bytes(msg_len);
        // Round 0: the release context of this tool; round 1: random bytes.
        let ctx_len = 1 + (s.next() % 255) as usize;
        let ctx = if round == 0 { slh::context("bloch").unwrap() } else { s.bytes(ctx_len) };
        let ours = slh::sign_with_randomness(&sk, &msg, &ctx, &s.seed()).unwrap();
        assert!(slh::verify(&pk, &msg, &ours, &ctx));
        assert!(other_verify(&pk, &msg, &ours, &ctx), "round {round}: RustCrypto rejects a fips205 signature");
        // Same verdict on mutations: one flipped bit every 97 bytes covers R
        // (bytes 0..32), the FORS part (32..10,592) and each of the eight
        // hypertree layers (2,400 bytes each).
        let mut checked = 0;
        for i in (0..ours.len()).step_by(97) {
            let mut m = ours.clone();
            m[i] ^= 1 << (i % 8);
            let verdict = slh::verify(&pk, &msg, &m, &ctx);
            assert_eq!(verdict, other_verify(&pk, &msg, &m, &ctx), "round {round}, byte {i}");
            assert!(!verdict, "round {round}: a mutated signature verified (byte {i})");
            checked += 1;
        }
        assert!(checked >= 300);
        for len in [0, 1, 32, 7_856, slh::SIGNATURE_LEN - 1, slh::SIGNATURE_LEN + 1, 49_856] {
            let mut m = ours.clone();
            m.resize(len, 0);
            assert!(!slh::verify(&pk, &msg, &m, &ctx), "length {len}");
            assert!(!other_verify(&pk, &msg, &m, &ctx), "length {len}");
        }
        let mut other_msg = msg.clone();
        other_msg.push(1);
        assert!(!slh::verify(&pk, &other_msg, &ours, &ctx));
        assert!(!other_verify(&pk, &other_msg, &ours, &ctx));
        let mut other_ctx = ctx.clone();
        other_ctx[0] ^= 1;
        assert!(!slh::verify(&pk, &msg, &ours, &other_ctx));
        assert!(!other_verify(&pk, &msg, &ours, &other_ctx));
        assert!(!slh::verify(&pk, &msg, &ours, b""));
        assert!(!other_verify(&pk, &msg, &ours, b""));
        for i in [0usize, 31, 32, 63] {
            let mut k = pk;
            k[i] ^= 0x80;
            assert!(!slh::verify(&k, &msg, &ours, &ctx), "key byte {i}");
            assert!(!other_verify(&k, &msg, &ours, &ctx), "key byte {i}");
        }
        // Random bytes of the right length.
        let garbage = s.bytes(slh::SIGNATURE_LEN);
        assert!(!slh::verify(&pk, &msg, &garbage, &ctx));
        assert!(!other_verify(&pk, &msg, &garbage, &ctx));
    }
}
