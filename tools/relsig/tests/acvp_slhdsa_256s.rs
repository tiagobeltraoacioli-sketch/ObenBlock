//! The official NIST ACVP SLH-DSA-SHAKE-256s vectors (FIPS 205) against the
//! signer and the verifier of this tool (`relsig::slh`, the pinned `fips205`
//! crate). See vectors/ACVP-SLHDSA-256S-PROVENANCE.md for the exact source
//! and scope; the method is the one of crates/gnb-crypto/tests/acvp_slhdsa.rs
//! (SHAKE-128s) in the repository this tool was written in.
//!
//! * keyGen (10 cases): `slh::keypair_from_seeds` (FIPS 205 Algorithm 18)
//!   reproduces every official key pair, byte for byte.
//! * sigGen, pure external interface (14 cases, deterministic and hedged,
//!   contexts of 0 to 255 bytes): `slh::sign_with_randomness` (Algorithm 22)
//!   reproduces every official signature (compared by SHA-256), and
//!   `slh::verify` accepts it under its context and under no other.
//! * sigGen, internal interface (14 cases): the dependency's
//!   `slh_sign_internal` (Algorithm 19) reproduces every official signature.
//! * sigVer, pure external interface (14 cases, 2 valid): the production
//!   verifier gives every official verdict, wrong lengths included.
//! * sigVer, internal interface (14 cases): the dependency's
//!   `slh_verify_internal` gives every official verdict.

use relsig::{hexs, slh};
use serde_json::Value;
use sha2::{Digest, Sha256};

const FIXTURE: &[u8] = include_bytes!("vectors/acvp-slhdsa-shake256s.json");
const FIXTURE_SHA256: &str = "abb26126067c3a2ef737880cc63761c5e99159675e96e3e6c7c67ce31c47a62a";

fn fixture() -> Value {
    assert_eq!(hexs::encode(&Sha256::digest(FIXTURE)), FIXTURE_SHA256, "the vendored ACVP fixture was edited");
    let v: Value = serde_json::from_slice(FIXTURE).unwrap();
    assert_eq!(v["parameterSet"], "SLH-DSA-SHAKE-256s");
    assert_eq!(v["source"], "usnistgov/ACVP-Server@975de31eb83d87039ec88934fdc47d8c312b892d");
    v
}

fn cases(mode: &str) -> Vec<Value> {
    fixture()[mode].as_array().unwrap().clone()
}

fn bytes(case: &Value, field: &str) -> Vec<u8> {
    hexs::decode(case[field].as_str().unwrap_or("")).unwrap_or_else(|| panic!("{field} of tcId {} is not lowercase hex", case["tcId"]))
}

fn array<const N: usize>(case: &Value, field: &str) -> [u8; N] {
    bytes(case, field).try_into().unwrap_or_else(|_| panic!("{field} of tcId {} is not {N} bytes", case["tcId"]))
}

#[test]
fn keygen_reproduces_every_official_key_pair() {
    let cases = cases("keyGen");
    assert_eq!(cases.len(), 10);
    for case in cases {
        let (pk, sk) = slh::keypair_from_seeds(&array(&case, "skSeed"), &array(&case, "skPrf"), &array(&case, "pkSeed"));
        assert_eq!(pk.to_vec(), bytes(&case, "pk"), "ACVP keyGen tcId {} (pk)", case["tcId"]);
        assert_eq!(sk.to_vec(), bytes(&case, "sk"), "ACVP keyGen tcId {} (sk)", case["tcId"]);
        slh::check_secret_key(&sk).unwrap();
    }
}

#[test]
fn pure_signing_reproduces_every_official_signature() {
    let pure: Vec<Value> = cases("sigGen").into_iter().filter(|c| c["signatureInterface"] == "external" && c["preHash"] == "pure").collect();
    assert_eq!(pure.len(), 14);
    let (mut deterministic, mut longest_context, mut empty_context) = (0, 0, 0);
    for case in pure {
        let sk: [u8; slh::SECRET_KEY_LEN] = array(&case, "sk");
        let pk: [u8; slh::PUBLIC_KEY_LEN] = array(&case, "pk");
        let (msg, ctx) = (bytes(&case, "message"), bytes(&case, "context"));
        let opt_rand: [u8; slh::N] = if case["deterministic"] == true {
            deterministic += 1;
            pk[..slh::N].try_into().unwrap() // FIPS 205: the deterministic variant signs with PK.seed
        } else {
            array(&case, "additionalRandomness")
        };
        let sig = slh::sign_with_randomness(&sk, &msg, &ctx, &opt_rand).unwrap();
        assert_eq!(sig.len(), case["signatureLen"].as_u64().unwrap() as usize);
        assert_eq!(sig.len(), slh::SIGNATURE_LEN);
        assert_eq!(hexs::encode(&Sha256::digest(&sig)), case["signatureSha256"].as_str().unwrap(), "ACVP sigGen tcId {}", case["tcId"]);
        assert!(slh::verify(&pk, &msg, &sig, &ctx), "tcId {}", case["tcId"]);
        // The context is bound: the same signature under another context
        // (one byte longer, or the release context of this tool) is refused.
        let mut other = ctx.clone();
        if other.len() == slh::MAX_CONTEXT_LEN {
            other.pop();
            longest_context += 1;
        } else {
            other.push(0);
        }
        assert!(!slh::verify(&pk, &msg, &sig, &other), "tcId {}", case["tcId"]);
        assert!(!slh::verify(&pk, &msg, &sig, b"relsig/v1/obenblock"), "tcId {}", case["tcId"]);
        if ctx.is_empty() {
            empty_context += 1;
        }
    }
    assert_eq!(deterministic, 7, "tgId 29 is deterministic, tgId 65 hedged");
    assert_eq!(longest_context, 2, "tcId 253 and 568 use the longest context, 255 bytes");
    assert_eq!(empty_context, 2, "tcId 256 and 569 use the empty context");
}

/// A rand_core 0.6 generator that yields one fixed buffer (the vector's
/// `additionalRandomness`).
struct Fixed(Vec<u8>);
impl rand_core::RngCore for Fixed {
    fn next_u32(&mut self) -> u32 {
        unimplemented!()
    }
    fn next_u64(&mut self) -> u64 {
        unimplemented!()
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.try_fill_bytes(dest).unwrap()
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        dest.copy_from_slice(&self.0[..dest.len()]);
        Ok(())
    }
}
impl rand_core::CryptoRng for Fixed {}

#[test]
#[allow(deprecated)] // fips205 exposes the internal interface only for these NIST vectors
fn internal_signing_reproduces_every_official_signature() {
    use fips205::slh_dsa_shake_256s::PrivateKey;
    use fips205::traits::{SerDes, Signer};
    let internal: Vec<Value> = cases("sigGen").into_iter().filter(|c| c["signatureInterface"] == "internal").collect();
    assert_eq!(internal.len(), 14);
    for case in internal {
        let sk = PrivateKey::try_from_bytes(&array(&case, "sk")).unwrap();
        let hedged = case["deterministic"] == false;
        let mut rng = Fixed(if hedged { bytes(&case, "additionalRandomness") } else { vec![0; slh::N] });
        let sig = sk._test_only_raw_sign(&mut rng, &bytes(&case, "message"), hedged).unwrap();
        assert_eq!(hexs::encode(&Sha256::digest(sig)), case["signatureSha256"].as_str().unwrap(), "ACVP internal sigGen tcId {}", case["tcId"]);
    }
}

#[test]
fn pure_verification_gives_every_official_verdict() {
    let pure: Vec<Value> = cases("sigVer").into_iter().filter(|c| c["signatureInterface"] == "external" && c["preHash"] == "pure").collect();
    assert_eq!(pure.len(), 14);
    assert_eq!(pure.iter().filter(|c| c["testPassed"] == true).count(), 2);
    let (mut too_small, mut too_large) = (0, 0);
    for case in pure {
        let (pk, msg, sig, ctx) = (bytes(&case, "pk"), bytes(&case, "message"), bytes(&case, "signature"), bytes(&case, "context"));
        let expected = case["testPassed"].as_bool().unwrap();
        if sig.len() != slh::SIGNATURE_LEN {
            assert!(!expected);
            if sig.len() < slh::SIGNATURE_LEN {
                too_small += 1;
            } else {
                too_large += 1;
            }
        }
        assert_eq!(slh::verify(&pk, &msg, &sig, &ctx), expected, "ACVP sigVer tcId {} ({})", case["tcId"], case["reason"]);
        // Every official positive has a non-empty context here (tcId 399:
        // 154 bytes, tcId 405: 74 bytes): without it the signature is refused.
        if expected {
            assert!(!ctx.is_empty());
            assert!(!slh::verify(&pk, &msg, &sig, b""), "tcId {}", case["tcId"]);
        }
    }
    assert_eq!((too_small, too_large), (2, 2), "two 29,791-byte and two 29,793-byte signatures");
}

#[test]
#[allow(deprecated)]
fn internal_verification_gives_every_official_verdict() {
    use fips205::slh_dsa_shake_256s::{PublicKey, SIG_LEN};
    use fips205::traits::{SerDes, Verifier};
    let internal: Vec<Value> = cases("sigVer").into_iter().filter(|c| c["signatureInterface"] == "internal").collect();
    assert_eq!(internal.len(), 14);
    assert_eq!(internal.iter().filter(|c| c["testPassed"] == true).count(), 2);
    for case in internal {
        let pk = PublicKey::try_from_bytes(&array(&case, "pk")).unwrap();
        let sig = bytes(&case, "signature");
        let verdict = match <[u8; SIG_LEN]>::try_from(sig.as_slice()) {
            Ok(sig) => pk._test_only_raw_verify(&bytes(&case, "message"), &sig).unwrap(),
            Err(_) => false, // FIPS 205 Algorithm 20, step 1: a wrong length is invalid
        };
        assert_eq!(verdict, case["testPassed"].as_bool().unwrap(), "ACVP internal sigVer tcId {}", case["tcId"]);
    }
}
